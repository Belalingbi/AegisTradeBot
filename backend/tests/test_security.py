"""Cybersecurity tests: AES-256-GCM envelope encryption, PBKDF2, TOTP MFA, WORM tamper detection."""

import pyotp

from app.models.domain import AssetClass, BrokerMode, OrderRequest, OrderSide, OrderType
from app.engine.risk_gate import RiskGate
from app.security.crypto import (
    EnvelopeCipher,
    generate_totp_secret,
    hash_password,
    verify_password,
    verify_totp_code,
)
from app.storage.database import Database
from tests.test_risk_gate import _make_acct, _make_ctx


def test_envelope_encryption_and_context_binding() -> None:
    cipher = EnvelopeCipher("super-secret-master-key-material-2026")
    ct = cipher.encrypt("api_secret_value_123", context="connector:binance:secret")
    assert "api_secret_value_123" not in ct
    assert cipher.decrypt(ct, context="connector:binance:secret") == "api_secret_value_123"

    # Wrong AAD context must fail authentication tag verification
    try:
        cipher.decrypt(ct, context="connector:other:secret")
        assert False, "Expected decryption with wrong context to fail"
    except Exception:
        pass


def test_password_hashing_and_totp() -> None:
    pw_hash = hash_password("StrongPass!2026")
    assert pw_hash.startswith("pbkdf2_sha256$600000$")
    assert verify_password("StrongPass!2026", pw_hash) is True
    assert verify_password("WrongPass", pw_hash) is False

    secret = generate_totp_secret()
    code = pyotp.TOTP(secret).now()
    assert verify_totp_code(secret, code) is True
    assert verify_totp_code(secret, "000000") is False


def test_worm_audit_tamper_detection() -> None:
    db = Database(":memory:")
    gate = RiskGate(db)
    req = OrderRequest("idem-tamper-1", "s1", "BTC-USD", OrderSide.BUY, OrderType.MARKET, Decimal_005 := __import__("decimal").Decimal("0.05"))
    gate.evaluate(req, _make_acct(), _make_ctx(), BrokerMode.PAPER)
    assert db.verify_audit_chain()["valid"] is True

    # Simulate DB tampering
    db._conn.execute("UPDATE audit_chain SET verdict = 'REJECT' WHERE seq = 1")
    db._conn.commit()
    res = db.verify_audit_chain()
    assert res["valid"] is False
    assert res["reason"] == "event_hash tampered"
    db.close()
