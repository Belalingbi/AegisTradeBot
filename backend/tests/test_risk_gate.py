"""Tests for synchronous RiskGate, idempotency, kill-switch, drawdown, and WORM audit chain."""

from decimal import Decimal

from app.engine.risk_gate import RiskGate
from app.models.domain import (
    AccountSnapshot,
    AssetClass,
    BrokerMode,
    MarketContext,
    OrderRequest,
    OrderSide,
    OrderType,
    Position,
)
from app.storage.database import Database


def _make_ctx(
    symbol: str = "BTC-USD",
    asset_class: AssetClass = AssetClass.CRYPTO,
    quote_age_ms: int = 50,
    clock_skew_ms: int = 5,
    is_session_open: bool = True,
) -> MarketContext:
    return MarketContext(
        symbol=symbol,
        asset_class=asset_class,
        bid=Decimal("94000.00"),
        ask=Decimal("94020.00"),
        last=Decimal("94010.00"),
        top_of_book_depth=Decimal("20.0"),
        quote_age_ms=quote_age_ms,
        clock_skew_ms=clock_skew_ms,
        is_session_open=is_session_open,
    )


def _make_acct(daily_pnl_pct: str = "0.50", margin_ratio: str = "0.10") -> AccountSnapshot:
    return AccountSnapshot(
        account_id="acct-1",
        currency="USD",
        equity=Decimal("100000.00"),
        available_margin=Decimal("80000.00"),
        daily_pnl_pct=Decimal(daily_pnl_pct),
        margin_ratio=Decimal(margin_ratio),
        positions={
            "BTC-USD": Position(
                symbol="BTC-USD",
                asset_class=AssetClass.CRYPTO,
                quantity=Decimal("0.5"),
                avg_entry_price=Decimal("90000.00"),
                mark_price=Decimal("94010.00"),
                unrealized_pnl=Decimal("2005.00"),
            )
        },
    )


def test_risk_gate_allow_and_idempotency_replay() -> None:
    db = Database(":memory:")
    gate = RiskGate(db)
    req = OrderRequest(
        idempotency_key="idem-0001-allow",
        strategy_id="strat-ema",
        symbol="BTC-USD",
        side=OrderSide.BUY,
        order_type=OrderType.MARKET,
        quantity=Decimal("0.05"),
    )
    d1 = gate.evaluate(req, _make_acct(), _make_ctx(), BrokerMode.PAPER)
    assert d1["verdict"] == "ALLOW"
    assert d1["reject_code"] is None

    # Replay same key & payload -> REPLAY_CACHED
    d2 = gate.evaluate(req, _make_acct(), _make_ctx(), BrokerMode.PAPER)
    assert d2["verdict"] == "REPLAY_CACHED"

    # Different payload with same key -> RG_IDEMPOTENCY_CONFLICT
    req_conflict = OrderRequest(
        idempotency_key="idem-0001-allow",
        strategy_id="strat-ema",
        symbol="BTC-USD",
        side=OrderSide.SELL,
        order_type=OrderType.MARKET,
        quantity=Decimal("0.05"),
    )
    d3 = gate.evaluate(req_conflict, _make_acct(), _make_ctx(), BrokerMode.PAPER)
    assert d3["verdict"] == "REJECT"
    assert d3["reject_code"] == "RG_IDEMPOTENCY_CONFLICT"
    assert db.verify_audit_chain()["valid"] is True
    db.close()


def test_risk_gate_kill_switch_stale_data_and_drawdown() -> None:
    db = Database(":memory:")
    gate = RiskGate(db)

    # Stale data
    req = OrderRequest("idem-stale-01", "s1", "BTC-USD", OrderSide.BUY, OrderType.MARKET, Decimal("0.05"))
    d_stale = gate.evaluate(req, _make_acct(), _make_ctx(quote_age_ms=2500), BrokerMode.PAPER)
    assert d_stale["reject_code"] == "RG_STALE_MARKET_DATA"

    # Clock skew
    req2 = OrderRequest("idem-clock-01", "s1", "BTC-USD", OrderSide.BUY, OrderType.MARKET, Decimal("0.05"))
    d_clock = gate.evaluate(req2, _make_acct(), _make_ctx(clock_skew_ms=2000), BrokerMode.PAPER)
    assert d_clock["reject_code"] == "RG_CLOCK_DRIFT"

    # Daily drawdown breach triggers force_reduce_only
    req3 = OrderRequest("idem-dd-01", "s1", "BTC-USD", OrderSide.BUY, OrderType.MARKET, Decimal("0.05"))
    d_dd = gate.evaluate(req3, _make_acct(daily_pnl_pct="-4.5"), _make_ctx(), BrokerMode.PAPER)
    assert d_dd["reject_code"] == "RG_DAILY_DRAWDOWN_BREACH"
    assert gate.policies[AssetClass.CRYPTO].force_reduce_only is True

    # Next exposure-increasing order blocked by REDUCE_ONLY
    req4 = OrderRequest("idem-ro-01", "s1", "BTC-USD", OrderSide.BUY, OrderType.MARKET, Decimal("0.05"))
    d_ro = gate.evaluate(req4, _make_acct(daily_pnl_pct="-1.0"), _make_ctx(), BrokerMode.PAPER)
    assert d_ro["reject_code"] == "RG_REDUCE_ONLY_VIOLATION"

    # Kill-switch blocks everything
    gate.kill_switch.global_active = True
    req5 = OrderRequest("idem-ks-01", "s1", "BTC-USD", OrderSide.SELL, OrderType.MARKET, Decimal("0.05"), reduce_only=True)
    d_ks = gate.evaluate(req5, _make_acct(), _make_ctx(), BrokerMode.PAPER)
    assert d_ks["reject_code"] == "RG_KILL_SWITCH_ACTIVE"

    assert db.verify_audit_chain()["valid"] is True
    db.close()
