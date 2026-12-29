"""IBrokerAdapter contract, canonical symbol normalization, and token-bucket rate limiter."""

from __future__ import annotations

import threading
import time
from abc import ABC, abstractmethod
from decimal import Decimal, ROUND_DOWN
from typing import Any

from ..models.domain import (
    AccountSnapshot,
    AssetClass,
    BrokerMode,
    CanonicalSymbol,
    MarketContext,
    OrderAck,
    OrderRequest,
)


class TokenBucketRateLimiter:
    """Thread-safe token bucket to respect exchange/broker API rate limits."""

    def __init__(self, rate_per_sec: float, capacity: float) -> None:
        self.rate = rate_per_sec
        self.capacity = capacity
        self.tokens = capacity
        self.last_refill = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self, cost: float = 1.0) -> bool:
        with self._lock:
            now = time.monotonic()
            elapsed = now - self.last_refill
            self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
            self.last_refill = now
            if self.tokens >= cost:
                self.tokens -= cost
                return True
            return False


def quantize_step(value: Decimal, step: Decimal) -> Decimal:
    """Round value down to the nearest valid tick or lot step."""
    if step <= 0:
        return value
    return (value / step).to_integral_value(rounding=ROUND_DOWN) * step


class IBrokerAdapter(ABC):
    """Unified multi-broker adapter interface (REST / WebSocket / FIX)."""

    broker_id: str
    mode: BrokerMode
    supported_asset_classes: set[AssetClass]

    @abstractmethod
    def connect(self) -> None: ...

    @abstractmethod
    def disconnect(self) -> None: ...

    @abstractmethod
    def health_check(self) -> dict[str, Any]: ...

    @abstractmethod
    def get_account_snapshot(self, account_id: str = "paper-main") -> AccountSnapshot: ...

    @abstractmethod
    def get_market_context(self, symbol: str) -> MarketContext: ...

    @abstractmethod
    def get_open_orders(self, symbol: str | None = None) -> list[OrderAck]: ...

    @abstractmethod
    def place_order(self, req: OrderRequest, market_ctx: MarketContext) -> OrderAck: ...

    @abstractmethod
    def cancel_order(self, broker_order_id: str, idempotency_key: str) -> OrderAck: ...

    @abstractmethod
    def cancel_all(self) -> int: ...

    @abstractmethod
    def get_symbol_spec(self, symbol: str) -> CanonicalSymbol | None: ...
