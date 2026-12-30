"""Universal Paper & Dry-Run Broker Adapter with realistic book simulation, fees, and Decimal precision."""

from __future__ import annotations

import math
import random
import threading
import time
import uuid
from decimal import Decimal
from typing import Any

from ..models.domain import (
    AccountSnapshot,
    AssetClass,
    BrokerError,
    BrokerErrorCode,
    BrokerMode,
    CanonicalSymbol,
    MarketContext,
    OrderAck,
    OrderRequest,
    OrderSide,
    OrderType,
    Position,
    utc_now_iso,
)
from .base import IBrokerAdapter, TokenBucketRateLimiter, quantize_step


DEFAULT_SYMBOLS: dict[str, CanonicalSymbol] = {
    "BTC-USD": CanonicalSymbol("BTC/USD", "BTC-USD", AssetClass.CRYPTO, Decimal("0.01"), Decimal("0.0001")),
    "ETH-USD": CanonicalSymbol("ETH/USD", "ETH-USD", AssetClass.CRYPTO, Decimal("0.01"), Decimal("0.001")),
    "SOL-USD": CanonicalSymbol("SOL/USD", "SOL-USD", AssetClass.CRYPTO, Decimal("0.01"), Decimal("0.01")),
    "AVAX-USD": CanonicalSymbol("AVAX/USD", "AVAX-USD", AssetClass.CRYPTO, Decimal("0.01"), Decimal("0.01")),
    "BNB-USD": CanonicalSymbol("BNB/USD", "BNB-USD", AssetClass.CRYPTO, Decimal("0.01"), Decimal("0.01")),
    "AAPL": CanonicalSymbol("AAPL", "AAPL", AssetClass.EQUITIES, Decimal("0.01"), Decimal("1")),
    "MSFT": CanonicalSymbol("MSFT", "MSFT", AssetClass.EQUITIES, Decimal("0.01"), Decimal("1")),
    "NVDA": CanonicalSymbol("NVDA", "NVDA", AssetClass.EQUITIES, Decimal("0.01"), Decimal("1")),
    "SPY": CanonicalSymbol("SPY", "SPY", AssetClass.EQUITIES, Decimal("0.01"), Decimal("1")),
    "EURUSD": CanonicalSymbol("EUR/USD", "EURUSD", AssetClass.EQUITIES, Decimal("0.0001"), Decimal("100")),
    "BTC-PERP": CanonicalSymbol("BTC-PERP", "BTC-PERP", AssetClass.DERIVATIVES, Decimal("0.1"), Decimal("0.001")),
    "ETH-PERP": CanonicalSymbol("ETH-PERP", "ETH-PERP", AssetClass.DERIVATIVES, Decimal("0.01"), Decimal("0.01")),
    "ES-FUT": CanonicalSymbol("ES", "ES-FUT", AssetClass.DERIVATIVES, Decimal("0.25"), Decimal("1")),
}

SEED_PRICES: dict[str, Decimal] = {
    "BTC-USD": Decimal("94250.00"),
    "ETH-USD": Decimal("3380.00"),
    "SOL-USD": Decimal("192.50"),
    "AVAX-USD": Decimal("38.40"),
    "BNB-USD": Decimal("685.00"),
    "AAPL": Decimal("232.40"),
    "MSFT": Decimal("438.10"),
    "NVDA": Decimal("138.75"),
    "SPY": Decimal("598.20"),
    "EURUSD": Decimal("1.0425"),
    "BTC-PERP": Decimal("94290.00"),
    "ETH-PERP": Decimal("3382.50"),
    "ES-FUT": Decimal("6025.50"),
}


class PaperBrokerAdapter(IBrokerAdapter):
    """Realistic multi-asset paper trading & dry-run simulator."""

    def __init__(
        self,
        broker_id: str = "paper-universal",
        mode: BrokerMode = BrokerMode.PAPER,
        initial_cash: Decimal = Decimal("100000.00"),
        fee_bps: Decimal = Decimal("6"),
    ) -> None:
        self.broker_id = broker_id
        self.mode = mode
        self.supported_asset_classes = {AssetClass.CRYPTO, AssetClass.EQUITIES, AssetClass.DERIVATIVES}
        self._connected = False
        self._lock = threading.RLock()
        self._rate_limiter = TokenBucketRateLimiter(rate_per_sec=25.0, capacity=50.0)
        self._cash = initial_cash
        self._initial_equity = initial_cash
        self._fee_rate = fee_bps / Decimal("10000")
        self._positions: dict[str, Position] = {}
        self._open_orders: dict[str, OrderAck] = {}
        self._prices: dict[str, Decimal] = dict(SEED_PRICES)
        self._tick_step = 0
        self._last_tick_ts = time.monotonic()

    def connect(self) -> None:
        self._connected = True
        self._last_tick_ts = time.monotonic()

    def disconnect(self) -> None:
        self._connected = False

    def health_check(self) -> dict[str, Any]:
        return {
            "broker_id": self.broker_id,
            "mode": self.mode.value,
            "ok": self._connected,
            "latency_ms": 12,
            "clock_skew_ms": 4,
        }

    def get_symbol_spec(self, symbol: str) -> CanonicalSymbol | None:
        return DEFAULT_SYMBOLS.get(symbol)

    def advance_market_ticks(self) -> dict[str, MarketContext]:
        """Advance simulated prices with deterministic+stochastic microstructure."""
        with self._lock:
            self._tick_step += 1
            self._last_tick_ts = time.monotonic()
            contexts: dict[str, MarketContext] = {}
            for sym, spec in DEFAULT_SYMBOLS.items():
                px = self._prices[sym]
                # Gentle mean-reverting + cyclical wave + small noise
                wave = math.sin(self._tick_step * 0.25 + hash(sym) % 7) * 0.0012
                jitter = random.uniform(-0.0015, 0.0015)
                delta = Decimal(str(round(1.0 + wave + jitter, 6)))
                new_px = quantize_step(max(spec.tick_size, px * delta), spec.tick_size)
                self._prices[sym] = new_px

                # Update mark prices on open positions
                if sym in self._positions:
                    pos = self._positions[sym]
                    upnl = (new_px - pos.avg_entry_price) * pos.quantity
                    self._positions[sym] = Position(
                        symbol=pos.symbol,
                        asset_class=pos.asset_class,
                        quantity=pos.quantity,
                        avg_entry_price=pos.avg_entry_price,
                        mark_price=new_px,
                        unrealized_pnl=upnl.quantize(Decimal("0.01")),
                        leverage=pos.leverage,
                    )
                contexts[sym] = self.get_market_context(sym)
            return contexts

    def get_market_context(self, symbol: str) -> MarketContext:
        with self._lock:
            spec = DEFAULT_SYMBOLS.get(symbol)
            if not spec:
                raise BrokerError(BrokerErrorCode.ORDER_REJECTED, f"Unknown symbol: {symbol}", False)
            mid = self._prices[symbol]
            half_spread = max(spec.tick_size, (mid * Decimal("0.0003")).quantize(spec.tick_size))
            bid = mid - half_spread
            ask = mid + half_spread
            depth = Decimal("25.0") if spec.asset_class == AssetClass.CRYPTO else Decimal("5000")
            age_ms = max(5, int((time.monotonic() - self._last_tick_ts) * 1000))
            return MarketContext(
                symbol=symbol,
                asset_class=spec.asset_class,
                bid=bid,
                ask=ask,
                last=mid,
                top_of_book_depth=depth,
                quote_age_ms=min(age_ms, 120),
                clock_skew_ms=4,
                is_session_open=True,
                timestamp_utc=utc_now_iso(),
            )

    def get_account_snapshot(self, account_id: str = "paper-main") -> AccountSnapshot:
        with self._lock:
            unrealized = sum((p.unrealized_pnl for p in self._positions.values()), Decimal("0"))
            gross_exposure = sum((abs(p.quantity) * p.mark_price for p in self._positions.values()), Decimal("0"))
            equity = (self._cash + unrealized).quantize(Decimal("0.01"))
            available_margin = max(Decimal("0"), (equity - gross_exposure * Decimal("0.25")).quantize(Decimal("0.01")))
            daily_pnl_pct = (
                ((equity - self._initial_equity) / self._initial_equity * Decimal("100")).quantize(Decimal("0.01"))
                if self._initial_equity > 0
                else Decimal("0")
            )
            margin_ratio = (
                (gross_exposure * Decimal("0.10") / equity).quantize(Decimal("0.0001"))
                if equity > 0
                else Decimal("1")
            )
            return AccountSnapshot(
                account_id=account_id,
                currency="USD",
                equity=equity,
                available_margin=available_margin,
                daily_pnl_pct=daily_pnl_pct,
                margin_ratio=margin_ratio,
                positions=dict(self._positions),
                timestamp_utc=utc_now_iso(),
                in_liquidation_watch=margin_ratio >= Decimal("0.75"),
            )

    def get_open_orders(self, symbol: str | None = None) -> list[OrderAck]:
        with self._lock:
            return list(self._open_orders.values())

    def place_order(self, req: OrderRequest, market_ctx: MarketContext) -> OrderAck:
        if not self._connected:
            raise BrokerError(BrokerErrorCode.TRANSPORT_TIMEOUT, "Adapter not connected", True)
        if not self._rate_limiter.acquire():
            raise BrokerError(BrokerErrorCode.RATE_LIMITED, "Adapter rate limit exceeded", True)

        spec = self.get_symbol_spec(req.symbol)
        if not spec:
            raise BrokerError(BrokerErrorCode.ORDER_REJECTED, f"Unsupported symbol {req.symbol}", False)

        qty = quantize_step(req.quantity, spec.lot_size)
        if qty <= 0:
            raise BrokerError(BrokerErrorCode.ORDER_REJECTED, "Quantity below lot size", False)

        if self.mode == BrokerMode.DRY_RUN:
            return OrderAck(
                client_order_id=req.idempotency_key,
                broker_order_id=f"dry-{uuid.uuid4().hex[:10]}",
                status="accepted",
                timestamp_utc=utc_now_iso(),
                fill_price=market_ctx.last,
                fee_paid=Decimal("0"),
                slippage_bps=Decimal("0"),
            )

        with self._lock:
            # Simulate realistic fill price with slight book impact
            base_px = market_ctx.ask if req.side == OrderSide.BUY else market_ctx.bid
            impact_factor = Decimal("1") + (
                (qty / market_ctx.top_of_book_depth) * Decimal("0.0005")
                * (Decimal("1") if req.side == OrderSide.BUY else Decimal("-1"))
            )
            impact_px = quantize_step(base_px * impact_factor, spec.tick_size)

            if req.order_type == OrderType.LIMIT and req.price is not None:
                limit_px = quantize_step(req.price, spec.tick_size)
                if req.side == OrderSide.BUY and limit_px < market_ctx.ask:
                    raise BrokerError(
                        BrokerErrorCode.ORDER_REJECTED,
                        f"Unmarketable BUY limit {limit_px} below current ask {market_ctx.ask}",
                        False,
                    )
                if req.side == OrderSide.SELL and limit_px > market_ctx.bid:
                    raise BrokerError(
                        BrokerErrorCode.ORDER_REJECTED,
                        f"Unmarketable SELL limit {limit_px} above current bid {market_ctx.bid}",
                        False,
                    )
                fill_px = min(impact_px, limit_px) if req.side == OrderSide.BUY else max(impact_px, limit_px)
            else:
                fill_px = impact_px

            notional = qty * fill_px
            fee = (notional * self._fee_rate).quantize(Decimal("0.0001"))

            signed_qty = qty if req.side == OrderSide.BUY else -qty
            existing = self._positions.get(req.symbol)
            curr_qty = existing.quantity if existing else Decimal("0")
            proj_qty = curr_qty + signed_qty

            # Enforce symmetric margin check aligned with RiskGate asset-class leverage limits
            max_lev = Decimal("5") if spec.asset_class == AssetClass.DERIVATIVES else Decimal("3")
            if abs(proj_qty) > abs(curr_qty):
                unrealized = sum((p.unrealized_pnl for p in self._positions.values()), Decimal("0"))
                equity = self._cash + unrealized
                other_exposure = sum(
                    (abs(p.quantity) * p.mark_price for sym, p in self._positions.items() if sym != req.symbol),
                    Decimal("0"),
                )
                projected_exposure = other_exposure + abs(proj_qty) * fill_px
                if equity <= 0 or projected_exposure + fee > equity * max_lev:
                    raise BrokerError(BrokerErrorCode.INSUFFICIENT_MARGIN, "Insufficient paper margin", False)

            if existing:
                new_qty = proj_qty
                if new_qty == 0:
                    realized = (fill_px - existing.avg_entry_price) * existing.quantity
                    self._cash += realized - fee
                    del self._positions[req.symbol]
                else:
                    if (existing.quantity > 0 and signed_qty > 0) or (existing.quantity < 0 and signed_qty < 0):
                        total_cost = existing.avg_entry_price * abs(existing.quantity) + fill_px * qty
                        new_avg = (total_cost / abs(new_qty)).quantize(spec.tick_size)
                    else:
                        closed_qty = min(abs(existing.quantity), qty)
                        sign = Decimal("1") if existing.quantity > 0 else Decimal("-1")
                        realized = (fill_px - existing.avg_entry_price) * closed_qty * sign
                        self._cash += realized
                        # Crossing zero establishes a fresh opposite-side position at fill_px
                        new_avg = fill_px if qty > abs(existing.quantity) else existing.avg_entry_price
                    self._cash -= fee
                    self._positions[req.symbol] = Position(
                        symbol=req.symbol,
                        asset_class=spec.asset_class,
                        quantity=new_qty,
                        avg_entry_price=new_avg,
                        mark_price=market_ctx.last,
                        unrealized_pnl=((market_ctx.last - new_avg) * new_qty).quantize(Decimal("0.01")),
                    )
            else:
                self._cash -= fee
                self._positions[req.symbol] = Position(
                    symbol=req.symbol,
                    asset_class=spec.asset_class,
                    quantity=signed_qty,
                    avg_entry_price=fill_px,
                    mark_price=market_ctx.last,
                    unrealized_pnl=((market_ctx.last - fill_px) * signed_qty).quantize(Decimal("0.01")),
                )

            ref_mid = (market_ctx.bid + market_ctx.ask) / Decimal("2")
            slip_bps = (abs(fill_px - ref_mid) / ref_mid * Decimal("10000")).quantize(Decimal("0.01"))
            return OrderAck(
                client_order_id=req.idempotency_key,
                broker_order_id=f"ppr-{uuid.uuid4().hex[:10]}",
                status="filled",
                timestamp_utc=utc_now_iso(),
                fill_price=fill_px,
                fee_paid=fee,
                slippage_bps=slip_bps,
            )

    def cancel_order(self, broker_order_id: str, idempotency_key: str) -> OrderAck:
        with self._lock:
            self._open_orders.pop(broker_order_id, None)
            return OrderAck(
                client_order_id=idempotency_key,
                broker_order_id=broker_order_id,
                status="pending_cancel",
                timestamp_utc=utc_now_iso(),
            )

    def cancel_all(self) -> int:
        with self._lock:
            count = len(self._open_orders)
            self._open_orders.clear()
            return count
