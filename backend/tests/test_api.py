"""End-to-end API, RBAC, Security Headers, Backtest, and Connector Vault tests."""

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def _make_client() -> TestClient:
    settings = Settings(
        env="dev",
        db_path=":memory:",
        master_key="test-master-key-for-ci-only-32bytes",
        jwt_secret="test-jwt-secret-for-ci-only-32bytes",
        bootstrap_admin_user="admin",
        bootstrap_admin_pass="TestAdmin!2026#",
        allow_live_trading=False,
    )
    app = create_app(settings)
    return TestClient(app)


def test_security_headers_and_auth_rbac() -> None:
    with _make_client() as client:
        r = client.get("/api/health")
        assert r.status_code == 200
        assert r.headers["X-Frame-Options"] == "DENY"
        assert r.headers["X-Content-Type-Options"] == "nosniff"
        assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]

        # Unauthenticated access blocked
        assert client.get("/api/audit").status_code == 401

        # Login as admin
        login = client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "TestAdmin!2026#"},
        )
        assert login.status_code == 200
        token = login.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Store encrypted connector — secrets never returned
        c_res = client.post(
            "/api/connectors",
            headers=headers,
            json={
                "broker_id": "binance-paper",
                "label": "Binance Testnet",
                "mode": "paper",
                "api_key": "MY_SECRET_KEY_1234",
                "api_secret": "MY_SECRET_VALUE_5678",
                "permissions": "trade",
            },
        )
        assert c_res.status_code == 201
        listed = client.get("/api/connectors", headers=headers).json()["connectors"]
        assert len(listed) == 1
        assert "MY_SECRET_KEY_1234" not in str(listed)

        # Submit order through Risk Gate
        o_res = client.post(
            "/api/orders",
            headers=headers,
            json={
                "idempotency_key": "api-test-order-001",
                "symbol": "BTC-USD",
                "asset_class": "crypto",
                "side": "buy",
                "order_type": "market",
                "quantity": "0.02",
            },
        )
        assert o_res.status_code == 200
        body = o_res.json()
        assert body["decision"]["verdict"] == "ALLOW"
        assert body["order_ack"]["status"] == "filled"

        # Verify WORM audit chain
        v_res = client.get("/api/audit/verify", headers=headers).json()
        assert v_res["valid"] is True
        assert v_res["checked_events"] >= 1

        # Run backtest
        bt = client.post(
            "/api/backtest",
            headers=headers,
            json={"strategy_type": "ema_cross", "symbol": "BTC-USD", "bars": 90},
        )
        assert bt.status_code == 200
        assert bt.json()["bars"] == 90
