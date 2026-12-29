"""Cryptographic primitives: AES-256-GCM envelope encryption, PBKDF2-HMAC-SHA256, JWT, TOTP MFA."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
import pyotp
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PBKDF2_ITERATIONS = 600_000


def canonical_json(obj: Any) -> str:
    """Deterministic JSON serialization for cryptographic hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(data: str | bytes) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def hash_password(password: str) -> str:
    """Hash password with PBKDF2-HMAC-SHA256 (600k iterations) + 16-byte random salt."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def verify_password(password: str, stored: str) -> bool:
    """Constant-time password verification."""
    try:
        scheme, iter_s, salt_b64, dk_b64 = stored.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_s)
        salt = base64.b64decode(salt_b64)
        expected_dk = base64.b64decode(dk_b64)
        actual_dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual_dk, expected_dk)
    except Exception:
        return False


class EnvelopeCipher:
    """AES-256-GCM envelope encryption using HKDF-SHA256 per-record derived keys."""

    def __init__(self, master_key_material: str) -> None:
        self._ikm = hashlib.sha256(master_key_material.encode("utf-8")).digest()

    def _derive_dek(self, salt: bytes, context: bytes) -> bytes:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"aegistrade-envelope-v1:" + context,
        )
        return hkdf.derive(self._ikm)

    def encrypt(self, plaintext: str, context: str = "broker_secret") -> str:
        salt = os.urandom(16)
        nonce = os.urandom(12)
        dek = self._derive_dek(salt, context.encode("utf-8"))
        aesgcm = AESGCM(dek)
        ct = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), context.encode("utf-8"))
        blob = {
            "v": 1,
            "s": base64.b64encode(salt).decode(),
            "n": base64.b64encode(nonce).decode(),
            "c": base64.b64encode(ct).decode(),
        }
        return base64.urlsafe_b64encode(canonical_json(blob).encode("utf-8")).decode()

    def decrypt(self, token: str, context: str = "broker_secret") -> str:
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
        blob = json.loads(raw.decode("utf-8"))
        if blob.get("v") != 1:
            raise ValueError("Unsupported envelope version")
        salt = base64.b64decode(blob["s"])
        nonce = base64.b64decode(blob["n"])
        ct = base64.b64decode(blob["c"])
        dek = self._derive_dek(salt, context.encode("utf-8"))
        aesgcm = AESGCM(dek)
        pt = aesgcm.decrypt(nonce, ct, context.encode("utf-8"))
        return pt.decode("utf-8")


def create_access_token(
    subject: str,
    role: str,
    secret: str,
    algorithm: str = "HS256",
    ttl_minutes: int = 60,
) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=ttl_minutes)).timestamp()),
        "jti": secrets.token_hex(12),
    }
    return jwt.encode(payload, secret, algorithm=algorithm)


def decode_access_token(token: str, secret: str, algorithm: str = "HS256") -> dict[str, Any]:
    return jwt.decode(token, secret, algorithms=[algorithm])


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def verify_totp_code(secret: str, code: str) -> bool:
    totp = pyotp.TOTP(secret)
    return bool(totp.verify(code, valid_window=1))
