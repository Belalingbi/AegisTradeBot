"""Regression tests covering security, financial accounting, RiskGate, strategy, and API fixes."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal

import pyotp
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from starlette.websockets import WebSocketDisconnect

from app.adapters.paper import PaperBrokerAdapter
from app.config import Settings
from app.engine.bot_runner import ActiveBotConfig, BotOrchestrator
from app.engine.risk_gate import RiskGate
from app.engine.strategies import compute_efficiency_ratio, compute_rsi, evaluate_strategy, run_backtest
from app.main import create_app
from app.models.domain import (
    AccountSnapshot,
    AssetClass,
    BrokerError,
    BrokerErrorCode,
    BrokerMode,
    MarketContext,
    OrderRequest,
    OrderSide,
    OrderType,
    Position,
)
from app.storage.database import Database
from tests.test_risk_gate import _make_acct, _make_ctx


def _make_client(**overrides) -> TestClient:
    params = dict(
        env="dev",
        db_path=":memory:",
        master_key="test-master-key-for-ci-only-32bytes",
        jwt_secret="test-jwt-secret-for-ci-only-32bytes",
        bootstrap_admin_user="admin",
        bootstrap_admin_pass="TestAdmin!2026#",
        allow_live_trading=False,
    )
    params.update(overrides)
    return TestClient(create_app(Settings(**params)))


def _login_headers(client: TestClient, username: str = "admin", password: str = "TestAdmin!2026#") -> tuple[dict[str, str], str]:
    res = client.post("/api/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}, token


def test_prod_settings_reject_missing_and_placeholder_secrets() -> None:
    with pytest.raises(ValidationError):
        Settings(env="prod")

    with pytest.raises(ValidationError):
        Settings(
            env="prod",
            master_key="CHANGE_ME_GENERATE_64_HEX_CHARS_FOR_AES_256_GCM_ENVELOPE_KEY",
            jwt_secret="a" * 64,
            bootstrap_admin_pass="StrongCustomPass!2026#",
        )

    with pytest.raises(ValidationError):
        Settings(
            env="prod",
            master_key="a" * 64,
            jwt_secret="b" * 64,
            bootstrap_admin_pass="AegisAdmin!2026#",
        )

    ok = Settings(
        env="prod",
        master_key="a" * 64,
        jwt_secret="b" * 64,
        bootstrap_admin_pass="UltraStrongProdPass!99#",
    )
    assert ok.env == "prod"


def test_websocket_requires_valid_jwt_and_streams_when_authenticated() -> None:
    with _make_client() as client:
        # Unauthenticated / invalid token rejected with 1008
        with pytest.raises(WebSocketDisconnect) as exc_info:
            with client.websocket_connect("/ws/stream") as ws:
                ws.send_json({"type": "auth", "token": "invalid.jwt.token"})
                ws.receive_json()
        assert exc_info.value.code == 1008

        # Valid JWT receives telemetry frame
        _, token = _login_headers(client)
        with client.websocket_connect("/ws/stream") as ws:
            ws.send_json({"type": "auth", "token": token})
            frame = ws.receive_json()
            assert frame["type"] == "telemetry"
            assert "equity" in frame
            assert len(frame["ticks"]) >= 1


def test_mfa_lockout_and_no_silent_overwrite() -> None:
    with _make_client() as client:
        headers, _ = _login_headers(client)
        setup = client.post("/api/auth/mfa/setup", headers=headers)
        assert setup.status_code == 200
        secret = setup.json()["totp_secret"]

        # Re-enrolling MFA over an already-enabled account must be rejected (409)
        overwrite = client.post("/api/auth/mfa/setup", headers=headers)
        assert overwrite.status_code == 409

        # Repeated invalid TOTP codes must trigger brute-force lockout (423)
        for _ in range(5):
            bad = client.post(
                "/api/auth/login",
                json={"username": "admin", "password": "TestAdmin!2026#", "totp_code": "000000"},
            )
            assert bad.status_code == 401

        locked = client.post(
            "/api/auth/login",
            json={
                "username": "admin",
                "password": "TestAdmin!2026#",
                "totp_code": pyotp.TOTP(secret).now(),
            },
        )
        assert locked.status_code == 423


def test_paper_adapter_position_flip_accounting_and_symmetric_short_margin() -> None:
    adapter = PaperBrokerAdapter(initial_cash=Decimal("100000.00"), fee_bps=Decimal("6"))
    adapter.connect()

    # Open LONG 1.0 BTC @ 90,000
    ctx1 = MarketContext(
        symbol="BTC-USD",
        asset_class=AssetClass.CRYPTO,
        bid=Decimal("90000.00"),
        ask=Decimal("90000.00"),
        last=Decimal("90000.00"),
        top_of_book_depth=Decimal("1000"),
        quote_age_ms=10,
        clock_skew_ms=0,
    )
    buy_req = OrderRequest(
        idempotency_key="flip-buy-1",
        strategy_id="s1",
        symbol="BTC-USD",
        side=OrderSide.BUY,
        order_type=OrderType.LIMIT,
        quantity=Decimal("1.0"),
        price=Decimal("90000.00"),
    )
    ack1 = adapter.place_order(buy_req, ctx1)
    assert ack1.fill_price == Decimal("90000.00")

    # Flip LONG +1.0 -> SHORT -1.0 by selling 2.0 BTC @ 95,000
    ctx2 = MarketContext(
        symbol="BTC-USD",
        asset_class=AssetClass.CRYPTO,
        bid=Decimal("95000.00"),
        ask=Decimal("95000.00"),
        last=Decimal("95000.00"),
        top_of_book_depth=Decimal("1000"),
        quote_age_ms=10,
        clock_skew_ms=0,
    )
    sell_req = OrderRequest(
        idempotency_key="flip-sell-2",
        strategy_id="s1",
        symbol="BTC-USD",
        side=OrderSide.SELL,
        order_type=OrderType.LIMIT,
        quantity=Decimal("2.0"),
        price=Decimal("95000.00"),
    )
    ack2 = adapter.place_order(sell_req, ctx2)
    assert ack2.fill_price == Decimal("95000.00")

    snap = adapter.get_account_snapshot()
    pos = snap.positions["BTC-USD"]
    assert pos.quantity == Decimal("-1.0000")
    # Critical accounting check: new opposite-side position entry price MUST be fill_px (95,000), not stale 90,000
    assert pos.avg_entry_price == Decimal("95000.00")
    assert pos.unrealized_pnl == Decimal("0.00")
    # Equity = 100,000 + 5,000 realized - fees (54 + 114 = 168) = 104,832.00
    assert snap.equity == Decimal("104832.00")

    # Oversized short order must fail symmetric margin check
    huge_short = OrderRequest(
        idempotency_key="huge-short-1",
        strategy_id="s1",
        symbol="BTC-USD",
        side=OrderSide.SELL,
        order_type=OrderType.LIMIT,
        quantity=Decimal("10.0"),
        price=Decimal("95000.00"),
    )
    with pytest.raises(BrokerError) as err:
        adapter.place_order(huge_short, ctx2)
    assert err.value.code == BrokerErrorCode.INSUFFICIENT_MARGIN


def test_risk_gate_reduce_only_strict_unwind_and_net_leverage() -> None:
    db = Database(":memory:")
    gate = RiskGate(db)

    # 1. Spoofing reduce_only=True on an exposure-increasing BUY MUST be blocked
    spoof = OrderRequest(
        idempotency_key="idem-ro-spoof",
        strategy_id="s1",
        symbol="BTC-USD",
        side=OrderSide.BUY,
        order_type=OrderType.MARKET,
        quantity=Decimal("0.05"),
        reduce_only=True,
    )
    d_spoof = gate.evaluate(spoof, _make_acct(), _make_ctx(), BrokerMode.PAPER)
    assert d_spoof["verdict"] == "REJECT"
    assert d_spoof["reject_code"] == "RG_REDUCE_ONLY_VIOLATION"

    # 2. Flipping past zero (selling 1.0 when holding +0.5) under reduce_only MUST be blocked
    flip = OrderRequest(
        idempotency_key="idem-ro-flip",
        strategy_id="s1",
        symbol="BTC-USD",
        side=OrderSide.SELL,
        order_type=OrderType.MARKET,
        quantity=Decimal("1.0"),
        reduce_only=True,
    )
    d_flip = gate.evaluate(flip, _make_acct(), _make_ctx(), BrokerMode.PAPER)
    assert d_flip["verdict"] == "REJECT"
    assert d_flip["reject_code"] == "RG_REDUCE_ONLY_VIOLATION"

    # 3. During drawdown breach, strictly reducing the existing +0.5 long MUST be ALLOWED to unwind risk
    unwind = OrderRequest(
        idempotency_key="idem-dd-unwind",
        strategy_id="s1",
        symbol="BTC-USD",
        side=OrderSide.SELL,
        order_type=OrderType.MARKET,
        quantity=Decimal("0.25"),
        reduce_only=True,
    )
    d_unwind = gate.evaluate(unwind, _make_acct(daily_pnl_pct="-4.5", margin_ratio="0.90"), _make_ctx(), BrokerMode.PAPER)
    assert d_unwind["verdict"] == "ALLOW"
    assert gate.policies[AssetClass.CRYPTO].force_reduce_only is True

    # 4. Concurrent evaluation with the same idempotency_key allows AT MOST ONE execution
    gate2 = RiskGate(db)
    req_race = OrderRequest("idem-race-001", "s1", "BTC-USD", OrderSide.BUY, OrderType.MARKET, Decimal("0.05"))
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: gate2.evaluate(req_race, _make_acct(), _make_ctx(), BrokerMode.PAPER), range(8)))
    allow_count = sum(1 for r in results if r["verdict"] == "ALLOW")
    replay_count = sum(1 for r in results if r["verdict"] == "REPLAY_CACHED")
    assert allow_count == 1
    assert replay_count == 7
    assert db.verify_audit_chain()["valid"] is True
    db.close()


def test_worm_audit_detects_metadata_column_tampering() -> None:
    db = Database(":memory:")
    gate = RiskGate(db)
    req = OrderRequest("idem-meta-tamper", "s1", "BTC-USD", OrderSide.BUY, OrderType.MARKET, Decimal("0.05"))
    gate.evaluate(req, _make_acct(), _make_ctx(), BrokerMode.PAPER)
    assert db.verify_audit_chain()["valid"] is True

    db._conn.execute("UPDATE audit_chain SET broker_mode = 'live', strategy_id = 'forged' WHERE seq = 1")
    db._conn.commit()
    res = db.verify_audit_chain()
    assert res["valid"] is False
    assert res["reason"] == "event_hash tampered"
    db.close()


def test_strategies_flat_rsi_and_backtest_fee_solvency() -> None:
    flat_prices = [Decimal("100.00")] * 20
    assert compute_rsi(flat_prices, 14) == Decimal("50.00")

    # Backtest with tiny capital must never produce negative equity from unbudgeted buy fee
    res = run_backtest(
        strategy_type="dca_guard",
        base_price=Decimal("100.00"),
        bars=60,
        initial_capital=Decimal("100.00"),
        order_size=Decimal("1.0"),
    )
    assert Decimal(res["final_equity"]) >= Decimal("0")


def test_api_validation_middleware_headers_and_limit_bounds() -> None:
    with _make_client(rate_limit_per_min=50, max_request_bytes=2048) as client:
        headers, _ = _login_headers(client)

        # LIMIT order without price -> 422
        r_limit = client.post(
            "/api/orders",
            headers=headers,
            json={
                "idempotency_key": "no-price-limit-01",
                "symbol": "BTC-USD",
                "side": "buy",
                "order_type": "limit",
                "quantity": "0.01",
            },
        )
        assert r_limit.status_code == 422

        # Non-global kill-switch without target_id -> 422
        r_ks = client.post(
            "/api/risk/kill-switch",
            headers=headers,
            json={"scope": "strategy", "active": True, "reason": "test halt"},
        )
        assert r_ks.status_code == 422

        # Invalid decimals in policy update -> 422 (no 500 crash)
        r_pol = client.put(
            "/api/risk/policies",
            headers=headers,
            json={
                "asset_class": "crypto",
                "max_quote_age_ms": 500,
                "max_clock_skew_ms": 500,
                "max_daily_loss_pct": "not-a-number",
                "max_leverage": "3.0",
                "max_order_notional": "25000",
                "max_slippage_bps": 50,
                "max_book_impact_ratio": "0.10",
                "critical_margin_ratio": "0.80",
            },
        )
        assert r_pol.status_code == 422

        # Unknown symbol in backtest & strategy start -> 400 (no 500 crash or bot loop KeyError)
        r_bt = client.post(
            "/api/backtest",
            headers=headers,
            json={"strategy_type": "ema_cross", "symbol": "DOGE-USD", "bars": 60},
        )
        assert r_bt.status_code == 400

        r_strat = client.post(
            "/api/strategies/start",
            headers=headers,
            json={"strategy_id": "bad-sym", "symbol": "DOGE-USD", "order_size": "0.01"},
        )
        assert r_strat.status_code == 400

        # Negative query limit rejected (prevents SQLite LIMIT -1 dump)
        assert client.get("/api/orders?limit=-1", headers=headers).status_code == 422
        assert client.get("/api/audit?limit=-1", headers=headers).status_code == 422

        # Oversized payload returns 413 WITH security headers attached (LIFO middleware order)
        oversized = client.post(
            "/api/auth/login",
            content=b"{" + b"a" * 3000 + b"}",
            headers={"Content-Type": "application/json"},
        )
        assert oversized.status_code == 413
        assert oversized.headers.get("X-Frame-Options") == "DENY"
        assert oversized.headers.get("X-Content-Type-Options") == "nosniff"


def test_adaptive_regime_and_quant_backtest_metrics() -> None:
    # Monotonic trend -> ER == 1.0000 -> TREND regime
    trending = [Decimal("100") + Decimal(i) for i in range(25)]
    assert compute_efficiency_ratio(trending, 10) == Decimal("1.0000")
    sig_trend = evaluate_strategy("adaptive_regime", trending)
    assert sig_trend.indicator_snapshot["regime"] == "TREND"

    # Oscillating chop -> low ER -> RANGE regime
    choppy = [Decimal("100") + (Decimal("2") if i % 2 == 0 else Decimal("-2")) for i in range(25)]
    assert compute_efficiency_ratio(choppy, 10) < Decimal("0.20")
    sig_range = evaluate_strategy("adaptive_regime", choppy)
    assert sig_range.indicator_snapshot["regime"] == "RANGE"

    # End-to-end adaptive_regime backtest returns win_rate_pct & sharpe_ratio
    bt = run_backtest(
        strategy_type="adaptive_regime",
        base_price=Decimal("200.00"),
        bars=180,
        initial_capital=Decimal("10000"),
        order_size=Decimal("1.0"),
    )
    assert bt["strategy_type"] == "adaptive_regime"
    assert "win_rate_pct" in bt
    assert "sharpe_ratio" in bt
    assert bt["trade_count"] > 0


def test_justitia_tribunal_conditions() -> None:
    # Condition 1a: Lowball LIMIT SELL @ 0.01 cannot bypass RiskGate notional/leverage caps
    db = Database(":memory:")
    gate = RiskGate(db)
    lowball_sell = OrderRequest(
        idempotency_key="idem-lowball-limit",
        strategy_id="s1",
        symbol="BTC-USD",
        side=OrderSide.SELL,
        order_type=OrderType.LIMIT,
        quantity=Decimal("1.0"),
        price=Decimal("0.01"),
    )
    d_lowball = gate.evaluate(lowball_sell, _make_acct(), _make_ctx(), BrokerMode.PAPER)
    assert d_lowball["verdict"] == "REJECT"
    assert d_lowball["reject_code"] == "RG_NOTIONAL_LIMIT_EXCEEDED"
    db.close()

    # Condition 1b: Paper adapter rejects unmarketable LIMIT BUY @ 0.01 (no fabricated PnL)
    adapter = PaperBrokerAdapter()
    adapter.connect()
    ctx = adapter.get_market_context("BTC-USD")
    unmarketable_buy = OrderRequest(
        idempotency_key="idem-unmkt-buy",
        strategy_id="s1",
        symbol="BTC-USD",
        side=OrderSide.BUY,
        order_type=OrderType.LIMIT,
        quantity=Decimal("0.1"),
        price=Decimal("0.01"),
    )
    with pytest.raises(BrokerError) as err:
        adapter.place_order(unmarketable_buy, ctx)
    assert err.value.code == BrokerErrorCode.ORDER_REJECTED

    # Condition 2a: AEGIS_ALLOW_LIVE_TRADING=true under env='paper' still enforces strong non-default secrets
    with pytest.raises(ValidationError):
        Settings(env="paper", allow_live_trading=True)

    # Condition 2b: Arbitrary account_id cannot bypass account kill-switch on shared paper pool
    with _make_client() as client:
        headers, _ = _login_headers(client)
        ks = client.post(
            "/api/risk/kill-switch",
            headers=headers,
            json={"scope": "account", "target_id": "paper-main", "active": True, "reason": "Halt paper pool"},
        )
        assert ks.status_code == 200
        bypass_attempt = client.post(
            "/api/orders",
            headers=headers,
            json={
                "idempotency_key": "idem-acct-bypass-1",
                "account_id": "spoofed-account",
                "symbol": "BTC-USD",
                "side": "buy",
                "order_type": "market",
                "quantity": "0.01",
            },
        )
        assert bypass_attempt.status_code == 200
        assert bypass_attempt.json()["decision"]["reject_code"] == "RG_KILL_SWITCH_ACTIVE"

        # Root endpoint returns 200 (built SPA or helpful API status) instead of 404 Not Found
        root_res = client.get("/")
        assert root_res.status_code == 200


