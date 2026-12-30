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
        return Decimal("50.00") if avg_gain == 0 else Decimal("100.00")
    rs = avg_gain / avg_loss
    return (Decimal("100") - (Decimal("100") / (Decimal("1") + rs))).quantize(Decimal("0.01"))


def compute_efficiency_ratio(values: list[Decimal], period: int = 10) -> Decimal:
    """Kaufman Efficiency Ratio in [0, 1]: high = directional trend, low = choppy range."""
    if len(values) < period + 1 or period <= 0:
        return Decimal("0")
    net_move = abs(values[-1] - values[-1 - period])
    total_path = sum(
        (abs(values[i] - values[i - 1]) for i in range(-period, 0)),
        Decimal("0"),
    )
    if total_path == 0:
        return Decimal("0")
    return (net_move / total_path).quantize(Decimal("0.0001"))


def compute_zscore(values: list[Decimal], period: int = 14) -> tuple[Decimal, Decimal]:
    """Return (z_score, realized_vol_pct) using exact Decimal arithmetic (no float)."""
    window = values[-period:]
    if len(window) < 2:
        return Decimal("0"), Decimal("0")
    n = Decimal(len(window))
    mean = sum(window, Decimal("0")) / n
    variance = sum(((x - mean) ** 2 for x in window), Decimal("0")) / n
    std = variance.sqrt() if variance > 0 else Decimal("0")
    if std == 0 or mean <= 0:
        return Decimal("0"), Decimal("0")
    z = ((window[-1] - mean) / std).quantize(Decimal("0.01"))
    vol_pct = ((std / mean) * Decimal("100")).quantize(Decimal("0.01"))
    return z, vol_pct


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
        if sma <= 0:
            return StrategySignal("HOLD", "Invalid SMA baseline", {"sma": str(sma)})
        curr = prices[-1]
        discount_pct = ((sma - curr) / sma * Decimal("100")).quantize(Decimal("0.01"))
        snap = {"sma": str(sma.quantize(Decimal("0.01"))), "discount_pct": str(discount_pct)}
        if discount_pct >= Decimal("0.25"):
            return StrategySignal("BUY", f"DCA dip trigger ({discount_pct}% below SMA)", snap)
        return StrategySignal("HOLD", "Waiting for DCA dip", snap)

    if strategy_type == "adaptive_regime":
        # Composable multi-regime fusion: Kaufman Efficiency Ratio gates Trend (EMA+RSI) vs Range (Z-Score+RSI)
        er = compute_efficiency_ratio(prices, min(slow_period, 12))
        z_score, vol_pct = compute_zscore(prices, slow_period)
        rsi = compute_rsi(prices, 14) or Decimal("50.00")
        fast = compute_ema(prices, fast_period)
        slow = compute_ema(prices, slow_period)
        regime = "TREND" if er >= Decimal("0.45") else "RANGE"
        # Efficiency- & inverse-volatility conviction factor bounded to [0.50, 1.00]
        raw_mult = (Decimal("0.45") + er * Decimal("0.60")) / (Decimal("1") + vol_pct / Decimal("10"))
        size_mult = min(Decimal("1.00"), max(Decimal("0.50"), raw_mult)).quantize(Decimal("0.01"))
        snap = {
            "regime": regime,
            "efficiency_ratio": str(er),
            "z_score": str(z_score),
            "vol_pct": str(vol_pct),
            "rsi_14": str(rsi),
            "size_multiplier": str(size_mult),
        }
        if regime == "TREND":
            prev_diff = fast[-2] - slow[-2]
            curr_diff = fast[-1] - slow[-1]
            if (prev_diff <= 0 < curr_diff or (curr_diff > 0 and z_score >= Decimal("0.75"))) and rsi < Decimal("76"):
                return StrategySignal("BUY", f"Trend breakout confirmed (ER={er}, RSI={rsi})", snap)
            if (prev_diff >= 0 > curr_diff or (curr_diff < 0 and z_score <= Decimal("-0.75"))) and rsi > Decimal("24"):
                return StrategySignal("SELL", f"Trend breakdown confirmed (ER={er}, RSI={rsi})", snap)
            return StrategySignal("HOLD", f"Trend regime neutral (ER={er})", snap)
        else:
            if z_score <= Decimal("-1.35") and rsi <= Decimal(rsi_oversold + 8):
                return StrategySignal("BUY", f"Range mean-reversion buy (Z={z_score}, RSI={rsi})", snap)
            if z_score >= Decimal("1.35") and rsi >= Decimal(rsi_overbought - 8):
                return StrategySignal("SELL", f"Range mean-reversion sell (Z={z_score}, RSI={rsi})", snap)
            return StrategySignal("HOLD", f"Range regime neutral (ER={er}, Z={z_score})", snap)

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
    """Run deterministic historical backtest with fee, drawdown, win-rate & Sharpe accounting."""
    prices = generate_synthetic_bars(base_price, bars)
    cash = initial_capital
    pos = Decimal("0")
    avg_cost = Decimal("0")
    fee_rate = Decimal("0.0006")
    trades: list[dict] = []
    equity_curve: list[dict] = []
    bar_returns: list[Decimal] = []
    prev_equity = initial_capital
    peak_equity = initial_capital
    max_drawdown_pct = Decimal("0")
    closed_trades = 0
    winning_trades = 0

    for idx in range(len(prices)):
        window = prices[: idx + 1]
        px = prices[idx]
        sig = evaluate_strategy(strategy_type, window, fast_period, slow_period)
        cost = px * order_size
        fee = cost * fee_rate
        if sig.action == "BUY" and cash >= cost + fee:
            total_cost = avg_cost * pos + cost + fee
            cash -= cost + fee
            pos += order_size
            avg_cost = (total_cost / pos) if pos > 0 else Decimal("0")
            trades.append({"bar": idx, "side": OrderSide.BUY.value, "price": str(px), "qty": str(order_size)})
        elif sig.action == "SELL" and pos >= order_size:
            net_proceeds = cost - fee
            realized_pnl = net_proceeds - (avg_cost * order_size)
            closed_trades += 1
            if realized_pnl > 0:
                winning_trades += 1
            cash += net_proceeds
            pos -= order_size
            if pos == 0:
                avg_cost = Decimal("0")
            trades.append({"bar": idx, "side": OrderSide.SELL.value, "price": str(px), "qty": str(order_size)})

        equity = (cash + pos * px).quantize(Decimal("0.01"))
        if prev_equity > 0:
            bar_returns.append((equity - prev_equity) / prev_equity)
        prev_equity = equity
        if equity > peak_equity:
            peak_equity = equity
        if peak_equity > 0:
            dd = ((equity - peak_equity) / peak_equity * Decimal("100")).quantize(Decimal("0.01"))
            if dd < max_drawdown_pct:
                max_drawdown_pct = dd
        equity_curve.append({"bar": idx, "price": str(px), "equity": str(equity)})

    final_equity = Decimal(equity_curve[-1]["equity"])
    total_return_pct = (
        ((final_equity - initial_capital) / initial_capital * Decimal("100")).quantize(Decimal("0.01"))
        if initial_capital > 0
        else Decimal("0.00")
    )
    win_rate_pct = (
        (Decimal(winning_trades) / Decimal(closed_trades) * Decimal("100")).quantize(Decimal("0.01"))
        if closed_trades > 0
        else Decimal("0.00")
    )
    sharpe_ratio = Decimal("0.00")
    if len(bar_returns) >= 2:
        n_ret = Decimal(len(bar_returns))
        mean_r = sum(bar_returns, Decimal("0")) / n_ret
        var_r = sum(((r - mean_r) ** 2 for r in bar_returns), Decimal("0")) / n_ret
        if var_r > 0:
            sharpe_ratio = ((mean_r / var_r.sqrt()) * Decimal("252").sqrt()).quantize(Decimal("0.01"))

    return {
        "strategy_type": strategy_type,
        "bars": bars,
        "initial_capital": str(initial_capital),
        "final_equity": str(final_equity),
        "total_return_pct": str(total_return_pct),
        "max_drawdown_pct": str(max_drawdown_pct),
        "win_rate_pct": str(win_rate_pct),
        "sharpe_ratio": str(sharpe_ratio),
        "trade_count": len(trades),
        "trades": trades[-25:],
        "equity_curve": equity_curve[:: max(1, bars // 60)],
    }
