"""Isolated Bot Execution Worker & International Market/Macro Pipeline."""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections import deque
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from ..adapters.paper import PaperBrokerAdapter
from ..models.domain import (
    AssetClass,
    BrokerMode,
    OrderRequest,
    OrderSide,
    OrderType,
    utc_now_iso,
)
from ..storage.database import Database
from .risk_gate import RiskGate
from .strategies import evaluate_strategy

logger = logging.getLogger(__name__)


@dataclass
class ActiveBotConfig:
    strategy_id: str
    strategy_type: str
    symbol: str
    asset_class: AssetClass
    broker_id: str
    mode: BrokerMode
    order_size: Decimal
    fast_period: int = 5
    slow_period: int = 13
    rsi_oversold: int = 30
    rsi_overbought: int = 70
    running: bool = True
    last_signal: str = "HOLD"
    last_reason: str = "Initialized"
    ticks_processed: int = 0
    orders_submitted: int = 0
    updated_at_utc: str = field(default_factory=utc_now_iso)


MACRO_EVENTS: list[dict[str, str]] = [
    {"time_utc": "13:30Z", "region": "US", "event": "CPI Core MoM", "impact": "HIGH", "guard": "Spread/Slippage Tightened"},
    {"time_utc": "18:00Z", "region": "US", "event": "FOMC Rate Decision", "impact": "CRITICAL", "guard": "Auto Reduce-Only Optional"},
    {"time_utc": "07:00Z", "region": "EU", "event": "ECB Lagarde Speech", "impact": "MEDIUM", "guard": "Normal"},
    {"time_utc": "00:30Z", "region": "JP", "event": "BoJ Policy Minutes", "impact": "MEDIUM", "guard": "Normal"},
]


class BotOrchestrator:
    """Manages market tick streaming, price history, and isolated strategy workers."""

    def __init__(self, db: Database, risk_gate: RiskGate, adapter: PaperBrokerAdapter) -> None:
        self.db = db
        self.risk_gate = risk_gate
        self.adapter = adapter
        self.price_history: dict[str, deque[Decimal]] = {}
        self.bots: dict[str, ActiveBotConfig] = {}
        self._task: asyncio.Task | None = None
        self._stop_event = asyncio.Event()
        self.latest_ticks: dict[str, dict[str, Any]] = {}

    async def start(self) -> None:
        self.adapter.connect()
        # Seed initial history for immediate strategy readiness
        for _ in range(25):
            ctxs = self.adapter.advance_market_ticks()
            for sym, ctx in ctxs.items():
                hist = self.price_history.setdefault(sym, deque(maxlen=500))
                hist.append(ctx.last)
                self.latest_ticks[sym] = {
                    "symbol": sym,
                    "asset_class": ctx.asset_class.value,
                    "bid": str(ctx.bid),
                    "ask": str(ctx.ask),
                    "last": str(ctx.last),
                    "depth": str(ctx.top_of_book_depth),
                    "quote_age_ms": ctx.quote_age_ms,
                    "ts_utc": ctx.timestamp_utc,
                }
        self._stop_event.clear()
        self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        self._stop_event.set()
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self.adapter.disconnect()

    async def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                ctxs = self.adapter.advance_market_ticks()
                for sym, ctx in ctxs.items():
                    hist = self.price_history.setdefault(sym, deque(maxlen=500))
                    hist.append(ctx.last)
                    self.latest_ticks[sym] = {
                        "symbol": sym,
                        "asset_class": ctx.asset_class.value,
                        "bid": str(ctx.bid),
                        "ask": str(ctx.ask),
                        "last": str(ctx.last),
                        "depth": str(ctx.top_of_book_depth),
                        "quote_age_ms": ctx.quote_age_ms,
                        "ts_utc": ctx.timestamp_utc,
                    }

                for bot in list(self.bots.values()):
                    if not bot.running:
                        continue
                    try:
                        mctx = ctxs.get(bot.symbol)
                        if mctx is None:
                            bot.last_signal = "HOLD"
                            bot.last_reason = f"Unsupported symbol: {bot.symbol}"
                            bot.updated_at_utc = utc_now_iso()
                            continue

                        prices = list(self.price_history.get(bot.symbol, []))
                        sig = evaluate_strategy(
                            bot.strategy_type,
                            prices,
                            bot.fast_period,
                            bot.slow_period,
                            bot.rsi_oversold,
                            bot.rsi_overbought,
                        )
                        bot.ticks_processed += 1
                        bot.last_signal = sig.action
                        bot.last_reason = sig.reason
                        bot.updated_at_utc = utc_now_iso()

                        if sig.action in ("BUY", "SELL"):
                            side = OrderSide.BUY if sig.action == "BUY" else OrderSide.SELL
                            idem = f"bot-{bot.strategy_id}-{bot.ticks_processed}-{uuid.uuid4().hex[:8]}"
                            req = OrderRequest(
                                idempotency_key=idem,
                                strategy_id=bot.strategy_id,
                                symbol=bot.symbol,
                                side=side,
                                order_type=OrderType.MARKET,
                                quantity=bot.order_size,
                                max_slippage_bps=35,
                            )
                            with self.risk_gate._lock:
                                acct = self.adapter.get_account_snapshot("paper-main")
                                decision = self.risk_gate.evaluate(req, acct, mctx, bot.mode)
                                if decision["verdict"] == "ALLOW":
                                    ack = self.adapter.place_order(req, mctx)
                                    self.db.save_order(
                                        {
                                            "client_order_id": ack.client_order_id,
                                            "broker_order_id": ack.broker_order_id,
                                            "idempotency_key": req.idempotency_key,
                                            "account_id": acct.account_id,
                                            "strategy_id": bot.strategy_id,
                                            "broker_id": bot.broker_id,
                                            "symbol": bot.symbol,
                                            "side": side.value,
                                            "order_type": req.order_type.value,
                                            "quantity": str(req.quantity),
                                            "fill_price": str(ack.fill_price) if ack.fill_price else None,
                                            "fee_paid": str(ack.fee_paid) if ack.fee_paid else None,
                                            "status": ack.status,
                                            "mode": bot.mode.value,
                                        }
                                    )
                                    bot.orders_submitted += 1
                    except Exception as exc:
                        logger.warning("Isolated bot '%s' tick error: %s", bot.strategy_id, exc)
                        bot.last_reason = f"Tick error: {exc}"
                        bot.updated_at_utc = utc_now_iso()
            except Exception:
                logger.exception("Bot orchestrator market tick error")
            await asyncio.sleep(1.5)

    def start_bot(self, cfg: ActiveBotConfig) -> dict[str, Any]:
        self.bots[cfg.strategy_id] = cfg
        return self._serialize_bot(cfg)

    def stop_bot(self, strategy_id: str) -> dict[str, Any] | None:
        bot = self.bots.get(strategy_id)
        if not bot:
            return None
        bot.running = False
        bot.updated_at_utc = utc_now_iso()
        return self._serialize_bot(bot)

    def list_bots(self) -> list[dict[str, Any]]:
        return [self._serialize_bot(b) for b in self.bots.values()]

    @staticmethod
    def _serialize_bot(b: ActiveBotConfig) -> dict[str, Any]:
        return {
            "strategy_id": b.strategy_id,
            "strategy_type": b.strategy_type,
            "symbol": b.symbol,
            "asset_class": b.asset_class.value,
            "broker_id": b.broker_id,
            "mode": b.mode.value,
            "order_size": str(b.order_size),
            "running": b.running,
            "last_signal": b.last_signal,
            "last_reason": b.last_reason,
            "ticks_processed": b.ticks_processed,
            "orders_submitted": b.orders_submitted,
            "updated_at_utc": b.updated_at_utc,
        }
