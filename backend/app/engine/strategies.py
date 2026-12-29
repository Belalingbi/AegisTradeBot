"""Universal Strategy Engine (EMA Cross, RSI Mean Reversion, DCA Guard) & Historical Backtester."""

from __future__ import annotations

import math
from dataclasses import dataclass
from decimal import Decimal
from typing import Literal

from ..models.domain import OrderSide


@dataclass(frozen=True)
class StrategySignal:
    action: Literal["BUY", "SELL", "HOLD"]
    reason: str
    indicator_snapshot: dict[str, str]


def compute_ema(values: list[Decimal], period: int) -> list[Decimal]:
    if not values:
        return []
    k = Decimal("2") / Decimal(period + 1)
    emas = [values[0]]
    for val in values[1:]:
        emas.append((val * k) + (emas[-1] * (Decimal("1") - k)))
    return emas


def compute_rsi(values: list[Decimal], period: int = 14) -> Decimal | None:
    if len(values) < period + 1:
        return None
    gains = Decimal("0")
    losses = Decimal("0")
    for i in range(-period, 0):
        diff = values[i] - values[i - 1]
        if diff >= 0:
            gains += diff
        else:
            losses += abs(diff)
    avg_gain = gains / Decimal(period)
    avg_loss = losses / Decimal(period)
    if avg_loss == 0:
        return Decimal("100")
    rs = avg_gain / avg_loss
    return (Decimal("100") - (Decimal("100") / (Decimal("1") + rs))).quantize(Decimal("0.01"))


def evaluate_strategy(
    strategy_type: str,
    prices: list[Decimal],
    fast_period: int = 5,
    slow_period: int = 13,
    rsi_oversold: int = 30,
    rsi_overbought: int = 70,
) -> StrategySignal:
    if len(prices) < max(slow_period + 2, 16):
        return StrategySignal("HOLD", "Warming up price history", {"bars": str(len(prices))})

    if strategy_type == "ema_cross":
        fast = compute_ema(prices, fast_period)
        slow = compute_ema(prices, slow_period)
        prev_diff = fast[-2] - slow[-2]
        curr_diff = fast[-1] - slow[-1]
        snap = {
            "ema_fast": str(fast[-1].quantize(Decimal("0.01"))),
            "ema_slow": str(slow[-1].quantize(Decimal("0.01"))),
        }
        if prev_diff <= 0 < curr_diff:
            return StrategySignal("BUY", "Bullish EMA crossover", snap)
        if prev_diff >= 0 > curr_diff:
            return StrategySignal("SELL", "Bearish EMA crossover", snap)
        return StrategySignal("HOLD", "No EMA crossover", snap)

    if strategy_type == "rsi_reversion":
        rsi = compute_rsi(prices, 14)
        snap = {"rsi_14": str(rsi)}
        if rsi is not None and rsi <= Decimal(rsi_oversold):
            return StrategySignal("BUY", f"RSI oversold ({rsi} <= {rsi_oversold})", snap)
        if rsi is not None and rsi >= Decimal(rsi_overbought):
            return StrategySignal("SELL", f"RSI overbought ({rsi} >= {rsi_overbought})", snap)
        return StrategySignal("HOLD", "RSI neutral", snap)

    if strategy_type == "dca_guard":
        sma = sum(prices[-slow_period:], Decimal("0")) / Decimal(slow_period)
        curr = prices[-1]
        discount_pct = ((sma - curr) / sma * Decimal("100")).quantize(Decimal("0.01"))
        snap = {"sma": str(sma.quantize(Decimal("0.01"))), "discount_pct": str(discount_pct)}
        if discount_pct >= Decimal("0.25"):
            return StrategySignal("BUY", f"DCA dip trigger ({discount_pct}% below SMA)", snap)
        return StrategySignal("HOLD", "Waiting for DCA dip", snap)

    return StrategySignal("HOLD", "Unknown strategy", {})


def generate_synthetic_bars(base_price: Decimal, bars: int) -> list[Decimal]:
    """Deterministic multi-regime price series for backtesting."""
    series: list[Decimal] = []
    px = float(base_price)
    for i in range(bars):
        regime = math.sin(i * 0.14) * 0.008 + math.cos(i * 0.05) * 0.005
        px = max(1.0, px * (1.0 + regime))
        series.append(Decimal(str(round(px, 4))))
    return series


def run_backtest(
    strategy_type: str,
    base_price: Decimal,
    bars: int,
    initial_capital: Decimal,
    order_size: Decimal,
    fast_period: int = 5,
    slow_period: int = 13,
) -> dict:
    """Run deterministic historical backtest with fee & drawdown accounting."""
    prices = generate_synthetic_bars(base_price, bars)
    cash = initial_capital
    pos = Decimal("0")
    fee_rate = Decimal("0.0006")
    trades: list[dict] = []
    equity_curve: list[dict] = []
    peak_equity = initial_capital
    max_drawdown_pct = Decimal("0")

    for idx in range(len(prices)):
        window = prices[: idx + 1]
        px = prices[idx]
        sig = evaluate_strategy(strategy_type, window, fast_period, slow_period)
        if sig.action == "BUY" and cash >= px * order_size:
            cost = px * order_size
            fee = cost * fee_rate
            cash -= cost + fee
            pos += order_size
            trades.append({"bar": idx, "side": OrderSide.BUY.value, "price": str(px), "qty": str(order_size)})
        elif sig.action == "SELL" and pos >= order_size:
            proceeds = px * order_size
            fee = proceeds * fee_rate
            cash += proceeds - fee
            pos -= order_size
            trades.append({"bar": idx, "side": OrderSide.SELL.value, "price": str(px), "qty": str(order_size)})

        equity = (cash + pos * px).quantize(Decimal("0.01"))
        if equity > peak_equity:
            peak_equity = equity
        dd = ((equity - peak_equity) / peak_equity * Decimal("100")).quantize(Decimal("0.01"))
        if dd < max_drawdown_pct:
            max_drawdown_pct = dd
        equity_curve.append({"bar": idx, "price": str(px), "equity": str(equity)})

    final_equity = Decimal(equity_curve[-1]["equity"])
    total_return_pct = ((final_equity - initial_capital) / initial_capital * Decimal("100")).quantize(Decimal("0.01"))
    return {
        "strategy_type": strategy_type,
        "bars": bars,
        "initial_capital": str(initial_capital),
        "final_equity": str(final_equity),
        "total_return_pct": str(total_return_pct),
        "max_drawdown_pct": str(max_drawdown_pct),
        "trade_count": len(trades),
        "trades": trades[-25:],
        "equity_curve": equity_curve[:: max(1, bars // 60)],
    }
