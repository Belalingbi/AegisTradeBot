"""Synchronous Pre-Trade Risk Gate with Asset-Class Calibration & Hash-Chained WORM Audit."""

from __future__ import annotations

import json
import threading
import uuid
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from ..models.domain import (
    AccountSnapshot,
    AssetClass,
    BrokerMode,
    MarketContext,
    OrderRequest,
    OrderSide,
    OrderType,
    RiskRejectCode,
    utc_now_iso,
)
from ..security.crypto import canonical_json, sha256_hex
from ..storage.database import Database


@dataclass
class KillSwitchState:
    global_active: bool = False
    accounts: set[str] = field(default_factory=set)
    strategies: set[str] = field(default_factory=set)
    reason: str = ""


@dataclass
class AssetRiskPolicy:
    asset_class: AssetClass
    max_quote_age_ms: int
    max_clock_skew_ms: int
    max_daily_loss_pct: Decimal
    max_leverage: Decimal
    max_order_notional: Decimal
    max_slippage_bps: int
    max_book_impact_ratio: Decimal
    critical_margin_ratio: Decimal
    allowed_symbols: set[str]
    force_reduce_only: bool = False


def default_risk_policies() -> dict[AssetClass, AssetRiskPolicy]:
    """Calibrated starting profiles from TRADE BOT.docx TRD."""
    return {
        AssetClass.EQUITIES: AssetRiskPolicy(
            asset_class=AssetClass.EQUITIES,
            max_quote_age_ms=1000,
            max_clock_skew_ms=500,
            max_daily_loss_pct=Decimal("-2.0"),
            max_leverage=Decimal("2.0"),
            max_order_notional=Decimal("50000"),
            max_slippage_bps=15,
            max_book_impact_ratio=Decimal("0.10"),
            critical_margin_ratio=Decimal("0.85"),
            allowed_symbols={"AAPL", "MSFT", "NVDA", "SPY", "TSLA", "EURUSD"},
        ),
        AssetClass.CRYPTO: AssetRiskPolicy(
            asset_class=AssetClass.CRYPTO,
            max_quote_age_ms=500,
            max_clock_skew_ms=500,
            max_daily_loss_pct=Decimal("-3.5"),
            max_leverage=Decimal("3.0"),
            max_order_notional=Decimal("25000"),
            max_slippage_bps=50,
            max_book_impact_ratio=Decimal("0.10"),
            critical_margin_ratio=Decimal("0.80"),
            allowed_symbols={"BTC-USD", "ETH-USD", "SOL-USD", "AVAX-USD", "BNB-USD"},
        ),
        AssetClass.DERIVATIVES: AssetRiskPolicy(
            asset_class=AssetClass.DERIVATIVES,
            max_quote_age_ms=500,
            max_clock_skew_ms=300,
            max_daily_loss_pct=Decimal("-2.0"),
            max_leverage=Decimal("5.0"),
            max_order_notional=Decimal("100000"),
            max_slippage_bps=25,
            max_book_impact_ratio=Decimal("0.08"),
            critical_margin_ratio=Decimal("0.75"),
            allowed_symbols={"ES-FUT", "NQ-FUT", "BTC-PERP", "ETH-PERP"},
        ),
    }


class RiskGate:
    """Synchronous pre-trade gate — every order MUST pass before broker submission."""

    def __init__(self, db: Database, allow_live_trading: bool = False) -> None:
        self.db = db
        self.allow_live_trading = allow_live_trading
        self.kill_switch = KillSwitchState()
        self.policies = default_risk_policies()
        self._lock = threading.RLock()

    def _order_digest(self, req: OrderRequest) -> str:
        return sha256_hex(
            canonical_json(
                {
                    "idempotency_key": req.idempotency_key,
                    "strategy_id": req.strategy_id,
                    "symbol": req.symbol,
                    "side": req.side.value,
                    "order_type": req.order_type.value,
                    "quantity": str(req.quantity),
                    "price": str(req.price) if req.price is not None else None,
                    "stop_price": str(req.stop_price) if req.stop_price is not None else None,
                    "time_in_force": req.time_in_force.value,
                    "reduce_only": req.reduce_only,
                    "max_slippage_bps": req.max_slippage_bps,
                }
            )
        )

    def _build_decision(
        self,
        *,
        verdict: str,
        reject_code: RiskRejectCode | None,
        reject_reason: str | None,
        req: OrderRequest,
        account_snap: AccountSnapshot,
        market_ctx: MarketContext,
        broker_mode: BrokerMode,
        projected_leverage: Decimal = Decimal("0"),
        est_slippage_bps: Decimal = Decimal("0"),
    ) -> dict[str, Any]:
        return {
            "decision_id": str(uuid.uuid4()),
            "idempotency_key": req.idempotency_key,
            "strategy_id": req.strategy_id,
            "account_id": account_snap.account_id,
            "asset_class": market_ctx.asset_class.value,
            "verdict": verdict,
            "reject_code": reject_code.value if reject_code else None,
            "reject_reason": reject_reason,
            "evaluated_at_utc": utc_now_iso(),
            "adjusted_order": None,
            "audit_record": {
                "event_hash": "",
                "prev_hash": "",
                "order_request_digest": self._order_digest(req),
                "broker_mode": broker_mode.value,
                "risk_snapshot": {
                    "equity": str(account_snap.equity),
                    "daily_pnl_pct": str(account_snap.daily_pnl_pct),
                    "projected_leverage": str(projected_leverage.quantize(Decimal("0.0001"))),
                    "market_data_age_ms": market_ctx.quote_age_ms,
                    "clock_skew_ms": market_ctx.clock_skew_ms,
                    "estimated_slippage_bps": float(est_slippage_bps),
                },
            },
        }

    def _emit_and_cache(
        self, decision: dict[str, Any], req_digest: str
    ) -> dict[str, Any]:
        stored = self.db.append_audit_event(decision)
        self.db.put_idempotency_if_absent(
            decision["idempotency_key"], req_digest, stored
        )
        return stored

    @staticmethod
    def _is_strictly_reducing(current_qty: Decimal, side: OrderSide, order_qty: Decimal) -> bool:
        """Return True iff order strictly reduces an existing opposite-side position without crossing zero."""
        if order_qty <= 0 or current_qty == 0:
            return False
        if current_qty > 0 and side == OrderSide.SELL and order_qty <= current_qty:
            return True
        if current_qty < 0 and side == OrderSide.BUY and order_qty <= abs(current_qty):
            return True
        return False

    def evaluate(
        self,
        req: OrderRequest,
        account_snap: AccountSnapshot,
        market_ctx: MarketContext,
        broker_mode: BrokerMode,
    ) -> dict[str, Any]:
        with self._lock:
            return self._evaluate_locked(req, account_snap, market_ctx, broker_mode)

    def _evaluate_locked(
        self,
        req: OrderRequest,
        account_snap: AccountSnapshot,
        market_ctx: MarketContext,
        broker_mode: BrokerMode,
    ) -> dict[str, Any]:
        req_digest = self._order_digest(req)

        # 0. Idempotency check (anti-double-order on retry)
        cached = self.db.get_idempotency(req.idempotency_key)
        if cached is not None:
            if cached["request_digest"] != req_digest:
                dec = self._build_decision(
                    verdict="REJECT",
                    reject_code=RiskRejectCode.RG_IDEMPOTENCY_CONFLICT,
                    reject_reason="Different order payload for existing idempotency_key",
                    req=req,
                    account_snap=account_snap,
                    market_ctx=market_ctx,
                    broker_mode=broker_mode,
                )
                return self.db.append_audit_event(dec)
            replayed = json.loads(cached["decision_json"])
            replayed["verdict"] = "REPLAY_CACHED"
            return replayed

        policy = self.policies[market_ctx.asset_class]

        def reject(
            code: RiskRejectCode,
            reason: str,
            proj_lev: Decimal = Decimal("0"),
            slip: Decimal = Decimal("0"),
        ) -> dict[str, Any]:
            dec = self._build_decision(
                verdict="REJECT",
                reject_code=code,
                reject_reason=reason,
                req=req,
                account_snap=account_snap,
                market_ctx=market_ctx,
                broker_mode=broker_mode,
                projected_leverage=proj_lev,
                est_slippage_bps=slip,
            )
            return self._emit_and_cache(dec, req_digest)

        # Live mode safety gate
        if broker_mode == BrokerMode.LIVE and not self.allow_live_trading:
            return reject(
                RiskRejectCode.RG_LIVE_MODE_DISABLED,
                "Live trading is disabled by server policy (AEGIS_ALLOW_LIVE_TRADING=false)",
            )

        # 1. Kill-switch (global, account, strategy)
        if (
            self.kill_switch.global_active
            or account_snap.account_id in self.kill_switch.accounts
            or req.strategy_id in self.kill_switch.strategies
        ):
            return reject(
                RiskRejectCode.RG_KILL_SWITCH_ACTIVE,
                f"Emergency kill-switch active: {self.kill_switch.reason or 'halted'}",
            )

        # 2. Clock drift (NTP sync for HMAC/JWT broker signatures)
        if abs(market_ctx.clock_skew_ms) > policy.max_clock_skew_ms:
            return reject(
                RiskRejectCode.RG_CLOCK_DRIFT,
                f"Clock skew {market_ctx.clock_skew_ms}ms exceeds limit {policy.max_clock_skew_ms}ms",
            )

        # 3. Market window & data freshness
        if not market_ctx.is_session_open and req.order_type == OrderType.MARKET:
            return reject(
                RiskRejectCode.RG_MARKET_CLOSED,
                "Market orders are blocked outside trading session",
            )
        if market_ctx.quote_age_ms > policy.max_quote_age_ms:
            return reject(
                RiskRejectCode.RG_STALE_MARKET_DATA,
                f"Stale market data ({market_ctx.quote_age_ms}ms > {policy.max_quote_age_ms}ms)",
            )

        # 4. Symbol allowlist & REDUCE_ONLY enforcement
        if req.symbol not in policy.allowed_symbols:
            return reject(
                RiskRejectCode.RG_SYMBOL_NOT_ALLOWED,
                f"Symbol {req.symbol} is not in allowlist for {market_ctx.asset_class.value}",
            )

        pos = account_snap.positions.get(req.symbol)
        current_qty = pos.quantity if pos else Decimal("0")
        strictly_reducing = self._is_strictly_reducing(current_qty, req.side, req.quantity)
        if (req.reduce_only or policy.force_reduce_only or account_snap.in_liquidation_watch) and not strictly_reducing:
            return reject(
                RiskRejectCode.RG_REDUCE_ONLY_VIOLATION,
                "REDUCE_ONLY active: order must strictly reduce an existing position without flipping direction",
            )

        # 5. Daily drawdown breach & critical margin ratio (allow strictly-reducing unwind orders)
        if account_snap.daily_pnl_pct <= policy.max_daily_loss_pct:
            policy.force_reduce_only = True
            if not strictly_reducing:
                return reject(
                    RiskRejectCode.RG_DAILY_DRAWDOWN_BREACH,
                    f"Daily PnL {account_snap.daily_pnl_pct}% breached limit {policy.max_daily_loss_pct}%; REDUCE_ONLY activated",
                )

        if account_snap.margin_ratio >= policy.critical_margin_ratio and not strictly_reducing:
            return reject(
                RiskRejectCode.RG_MARGIN_RATIO_CRITICAL,
                f"Margin ratio {account_snap.margin_ratio} >= critical {policy.critical_margin_ratio}",
            )

        # 6. Notional, projected leverage, book impact, estimated slippage
        mkt_px = market_ctx.bid if req.side == OrderSide.SELL else market_ctx.ask
        if req.price is not None and req.order_type in (OrderType.LIMIT, OrderType.STOP_LIMIT):
            # Conservative worst-case notional prevents lowball marketable LIMIT SELL from bypassing caps
            ref_price = max(req.price, mkt_px)
        elif req.stop_price is not None and req.order_type == OrderType.STOP:
            ref_price = max(req.stop_price, mkt_px)
        else:
            ref_price = mkt_px

        order_notional = req.quantity * ref_price
        if not strictly_reducing and order_notional > policy.max_order_notional:
            return reject(
                RiskRejectCode.RG_NOTIONAL_LIMIT_EXCEEDED,
                f"Order notional {order_notional} exceeds cap {policy.max_order_notional}",
            )

        signed_qty = req.quantity if req.side == OrderSide.BUY else -req.quantity
        other_notional = sum(
            (abs(p.quantity) * p.mark_price for sym, p in account_snap.positions.items() if sym != req.symbol),
            Decimal("0"),
        )
        projected_symbol_notional = abs(current_qty + signed_qty) * ref_price

        if account_snap.equity <= 0:
            if not strictly_reducing:
                return reject(
                    RiskRejectCode.RG_MARGIN_RATIO_CRITICAL,
                    f"Non-positive account equity ({account_snap.equity}); exposure-increasing orders blocked",
                )
            projected_leverage = Decimal("0")
        else:
            projected_leverage = (other_notional + projected_symbol_notional) / account_snap.equity

        if not strictly_reducing and projected_leverage > policy.max_leverage:
            return reject(
                RiskRejectCode.RG_MAX_LEVERAGE_EXCEEDED,
                f"Projected leverage {projected_leverage:.2f}x exceeds max {policy.max_leverage}x",
                proj_lev=projected_leverage,
            )

        max_qty_from_book = market_ctx.top_of_book_depth * policy.max_book_impact_ratio
        if req.quantity > max_qty_from_book:
            return reject(
                RiskRejectCode.RG_BOOK_IMPACT_EXCEEDED,
                f"Order qty {req.quantity} exceeds {policy.max_book_impact_ratio * 100}% of top-of-book depth ({market_ctx.top_of_book_depth})",
                proj_lev=projected_leverage,
            )

        mid = (market_ctx.bid + market_ctx.ask) / Decimal("2")
        spread_bps = ((market_ctx.ask - market_ctx.bid) / mid * Decimal("10000")) if mid > 0 else Decimal("0")
        impact_bps = (req.quantity / market_ctx.top_of_book_depth * Decimal("25")) if market_ctx.top_of_book_depth > 0 else Decimal("0")
        est_slippage_bps = (spread_bps / Decimal("2")) + impact_bps

        max_allowed_slip = Decimal(min(policy.max_slippage_bps, req.max_slippage_bps or policy.max_slippage_bps))
        if est_slippage_bps > max_allowed_slip:
            return reject(
                RiskRejectCode.RG_SLIPPAGE_TOO_HIGH,
                f"Estimated slippage {est_slippage_bps:.2f} bps exceeds max {max_allowed_slip} bps",
                proj_lev=projected_leverage,
                slip=est_slippage_bps,
            )

        # 7. ALLOW + hash-chained WORM audit
        decision = self._build_decision(
            verdict="ALLOW",
            reject_code=None,
            reject_reason=None,
            req=req,
            account_snap=account_snap,
            market_ctx=market_ctx,
            broker_mode=broker_mode,
            projected_leverage=projected_leverage,
            est_slippage_bps=est_slippage_bps,
        )
        return self._emit_and_cache(decision, req_digest)
