"""Pydantic v2 API schemas with strict input validation."""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from .domain import AssetClass, BrokerMode, OrderSide, OrderType, TimeInForce


def _validate_decimal_bounds(
    v: str | Decimal,
    *,
    gt: Decimal | None = None,
    ge: Decimal | None = None,
    lt: Decimal | None = None,
    le: Decimal | None = None,
) -> str:
    try:
        d = Decimal(str(v))
    except (InvalidOperation, ValueError) as exc:
        raise ValueError("Invalid decimal number") from exc
    if not d.is_finite():
        raise ValueError("Decimal must be finite")
    if gt is not None and d <= gt:
        raise ValueError(f"Value must be > {gt}")
    if ge is not None and d < ge:
        raise ValueError(f"Value must be >= {ge}")
    if lt is not None and d >= lt:
        raise ValueError(f"Value must be < {lt}")
    if le is not None and d > le:
        raise ValueError(f"Value must be <= {le}")
    return str(d)


def _validate_positive_decimal(v: str | Decimal, allow_zero: bool = False) -> str:
    if allow_zero:
        return _validate_decimal_bounds(v, ge=Decimal("0"))
    return _validate_decimal_bounds(v, gt=Decimal("0"))


class LoginRequest(BaseModel):
    username: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=128)
    totp_code: str | None = Field(default=None, pattern=r"^\d{6}$")


class RegisterUserRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(min_length=10, max_length=128)
    role: Literal["admin", "trader", "auditor", "readonly"] = "trader"


class OrderSubmitRequest(BaseModel):
    idempotency_key: str = Field(min_length=8, max_length=128, pattern=r"^[a-zA-Z0-9_.:-]+$")
    account_id: str = Field(default="paper-main", min_length=2, max_length=64)
    strategy_id: str = Field(default="manual-ticket", min_length=2, max_length=64)
    broker_id: str = Field(default="paper-universal", min_length=2, max_length=64)
    symbol: str = Field(min_length=2, max_length=32, pattern=r"^[A-Z0-9/_-]+$")
    asset_class: AssetClass = AssetClass.CRYPTO
    side: OrderSide
    order_type: OrderType = OrderType.MARKET
    quantity: str
    price: str | None = None
    stop_price: str | None = None
    time_in_force: TimeInForce = TimeInForce.GTC
    reduce_only: bool = False
    max_slippage_bps: int | None = Field(default=35, ge=1, le=500)

    @field_validator("quantity")
    @classmethod
    def check_quantity(cls, v: str) -> str:
        return _validate_positive_decimal(v, allow_zero=False)

    @field_validator("price", "stop_price")
    @classmethod
    def check_optional_price(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return _validate_positive_decimal(v, allow_zero=False)

    @model_validator(mode="after")
    def check_order_type_prices(self) -> "OrderSubmitRequest":
        if self.order_type in (OrderType.LIMIT, OrderType.STOP_LIMIT) and self.price is None:
            raise ValueError(f"price is required for {self.order_type.value} orders")
        if self.order_type in (OrderType.STOP, OrderType.STOP_LIMIT) and self.stop_price is None:
            raise ValueError(f"stop_price is required for {self.order_type.value} orders")
        return self


class ConnectorCreateRequest(BaseModel):
    broker_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9_-]+$")
    label: str = Field(min_length=2, max_length=80)
    mode: BrokerMode = BrokerMode.PAPER
    api_key: str = Field(min_length=4, max_length=512)
    api_secret: str = Field(min_length=4, max_length=512)
    passphrase: str | None = Field(default=None, max_length=256)
    permissions: Literal["readonly", "trade"] = "readonly"


class KillSwitchRequest(BaseModel):
    scope: Literal["global", "account", "strategy"] = "global"
    target_id: str | None = Field(default=None, max_length=64)
    active: bool
    reason: str = Field(default="Operator emergency action", min_length=3, max_length=240)

    @model_validator(mode="after")
    def check_target_id(self) -> "KillSwitchRequest":
        if self.scope != "global" and (not self.target_id or not self.target_id.strip()):
            raise ValueError(f"target_id is required when scope='{self.scope}'")
        return self


class RiskPolicyUpdateRequest(BaseModel):
    asset_class: AssetClass
    max_quote_age_ms: int = Field(ge=100, le=60000)
    max_clock_skew_ms: int = Field(ge=50, le=10000)
    max_daily_loss_pct: str
    max_leverage: str
    max_order_notional: str
    max_slippage_bps: int = Field(ge=1, le=500)
    max_book_impact_ratio: str
    critical_margin_ratio: str
    force_reduce_only: bool = False

    @field_validator("max_daily_loss_pct")
    @classmethod
    def check_daily_loss_pct(cls, v: str) -> str:
        return _validate_decimal_bounds(v, ge=Decimal("-100"), le=Decimal("0"))

    @field_validator("max_leverage", "max_order_notional")
    @classmethod
    def check_positive_limits(cls, v: str) -> str:
        return _validate_positive_decimal(v, allow_zero=False)

    @field_validator("max_book_impact_ratio", "critical_margin_ratio")
    @classmethod
    def check_ratios(cls, v: str) -> str:
        return _validate_decimal_bounds(v, gt=Decimal("0"), le=Decimal("1"))


class StrategyRunRequest(BaseModel):
    strategy_id: str = Field(min_length=2, max_length=64)
    strategy_type: Literal["ema_cross", "rsi_reversion", "dca_guard", "adaptive_regime"] = "ema_cross"
    symbol: str = Field(default="BTC-USD", pattern=r"^[A-Z0-9/_-]+$")
    asset_class: AssetClass = AssetClass.CRYPTO
    broker_id: str = Field(default="paper-universal")
    mode: BrokerMode = BrokerMode.PAPER
    order_size: str = "0.05"
    fast_period: int = Field(default=5, ge=2, le=50)
    slow_period: int = Field(default=13, ge=4, le=200)
    rsi_oversold: int = Field(default=30, ge=5, le=45)
    rsi_overbought: int = Field(default=70, ge=55, le=95)

    @field_validator("order_size")
    @classmethod
    def check_order_size(cls, v: str) -> str:
        return _validate_positive_decimal(v, allow_zero=False)

    @model_validator(mode="after")
    def check_periods(self) -> "StrategyRunRequest":
        if self.fast_period >= self.slow_period:
            raise ValueError("fast_period must be strictly less than slow_period")
        if self.rsi_oversold >= self.rsi_overbought:
            raise ValueError("rsi_oversold must be strictly less than rsi_overbought")
        return self


class BacktestRequest(BaseModel):
    strategy_type: Literal["ema_cross", "rsi_reversion", "dca_guard", "adaptive_regime"] = "ema_cross"
    symbol: str = Field(default="BTC-USD", pattern=r"^[A-Z0-9/_-]+$")
    bars: int = Field(default=180, ge=30, le=2000)
    initial_capital: str = "10000"
    order_size: str = "0.1"
    fast_period: int = Field(default=5, ge=2, le=50)
    slow_period: int = Field(default=13, ge=4, le=200)

    @field_validator("initial_capital", "order_size")
    @classmethod
    def check_positive_fields(cls, v: str) -> str:
        return _validate_positive_decimal(v, allow_zero=False)

    @model_validator(mode="after")
    def check_periods(self) -> "BacktestRequest":
        if self.fast_period >= self.slow_period:
            raise ValueError("fast_period must be strictly less than slow_period")
        return self
