"""Canonical domain models — Decimal precision only, UTC timestamps, typed errors."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from decimal import Decimal
from enum import Enum
from typing import Any


def utc_now_iso() -> str:
    """Return ISO-8601 UTC timestamp with Z suffix."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class AssetClass(str, Enum):
    EQUITIES = "equities"
    CRYPTO = "crypto"
    DERIVATIVES = "derivatives"


class OrderSide(str, Enum):
    BUY = "buy"
    SELL = "sell"


class OrderType(str, Enum):
    MARKET = "market"
    LIMIT = "limit"
    STOP = "stop"
    STOP_LIMIT = "stop_limit"


class TimeInForce(str, Enum):
    GTC = "GTC"
    IOC = "IOC"
    FOK = "FOK"
    DAY = "DAY"


class BrokerMode(str, Enum):
    DRY_RUN = "dry_run"
    PAPER = "paper"
    LIVE = "live"


class BrokerErrorCode(str, Enum):
    RATE_LIMITED = "RATE_LIMITED"
    AUTH_INVALID = "AUTH_INVALID"
    STALE_DATA = "STALE_DATA"
    INSUFFICIENT_MARGIN = "INSUFFICIENT_MARGIN"
    ORDER_REJECTED = "ORDER_REJECTED"
    TRANSPORT_TIMEOUT = "TRANSPORT_TIMEOUT"
    CLOCK_DRIFT = "CLOCK_DRIFT"


class RiskRejectCode(str, Enum):
    RG_KILL_SWITCH_ACTIVE = "RG_KILL_SWITCH_ACTIVE"
    RG_IDEMPOTENCY_CONFLICT = "RG_IDEMPOTENCY_CONFLICT"
    RG_CLOCK_DRIFT = "RG_CLOCK_DRIFT"
    RG_MARKET_CLOSED = "RG_MARKET_CLOSED"
    RG_STALE_MARKET_DATA = "RG_STALE_MARKET_DATA"
    RG_SYMBOL_NOT_ALLOWED = "RG_SYMBOL_NOT_ALLOWED"
    RG_DAILY_DRAWDOWN_BREACH = "RG_DAILY_DRAWDOWN_BREACH"
    RG_MAX_LEVERAGE_EXCEEDED = "RG_MAX_LEVERAGE_EXCEEDED"
    RG_NOTIONAL_LIMIT_EXCEEDED = "RG_NOTIONAL_LIMIT_EXCEEDED"
    RG_SLIPPAGE_TOO_HIGH = "RG_SLIPPAGE_TOO_HIGH"
    RG_MARGIN_RATIO_CRITICAL = "RG_MARGIN_RATIO_CRITICAL"
    RG_REDUCE_ONLY_VIOLATION = "RG_REDUCE_ONLY_VIOLATION"
    RG_BOOK_IMPACT_EXCEEDED = "RG_BOOK_IMPACT_EXCEEDED"
    RG_LIVE_MODE_DISABLED = "RG_LIVE_MODE_DISABLED"


class BrokerError(Exception):
    def __init__(
        self,
        code: BrokerErrorCode,
        message: str,
        retryable: bool,
        raw_payload: Any = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.retryable = retryable
        self.raw_payload = raw_payload


@dataclass(frozen=True)
class CanonicalSymbol:
    raw: str
    canonical: str
    asset_class: AssetClass
    tick_size: Decimal
    lot_size: Decimal


@dataclass(frozen=True)
class OrderRequest:
    idempotency_key: str
    strategy_id: str
    symbol: str
    side: OrderSide
    order_type: OrderType
    quantity: Decimal
    price: Decimal | None = None
    stop_price: Decimal | None = None
    time_in_force: TimeInForce = TimeInForce.GTC
    reduce_only: bool = False
    max_slippage_bps: int | None = None


@dataclass(frozen=True)
class OrderAck:
    client_order_id: str
    broker_order_id: str
    status: str  # accepted | filled | rejected | pending_cancel
    timestamp_utc: str
    fill_price: Decimal | None = None
    fee_paid: Decimal | None = None
    slippage_bps: Decimal | None = None
    reject_reason: str | None = None


@dataclass(frozen=True)
class Position:
    symbol: str
    asset_class: AssetClass
    quantity: Decimal  # >0 long, <0 short
    avg_entry_price: Decimal
    mark_price: Decimal
    unrealized_pnl: Decimal
    leverage: Decimal = Decimal("1")


@dataclass(frozen=True)
class AccountSnapshot:
    account_id: str
    currency: str
    equity: Decimal
    available_margin: Decimal
    daily_pnl_pct: Decimal
    margin_ratio: Decimal
    positions: dict[str, Position] = field(default_factory=dict)
    timestamp_utc: str = field(default_factory=utc_now_iso)
    in_liquidation_watch: bool = False


@dataclass(frozen=True)
class MarketContext:
    symbol: str
    asset_class: AssetClass
    bid: Decimal
    ask: Decimal
    last: Decimal
    top_of_book_depth: Decimal
    quote_age_ms: int
    clock_skew_ms: int
    is_session_open: bool = True
    timestamp_utc: str = field(default_factory=utc_now_iso)
