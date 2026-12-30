"""SQLite WAL storage with parameterized queries, encrypted connector vault, and hash-chained WORM audit."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any

from ..models.domain import utc_now_iso
from ..security.crypto import canonical_json, sha256_hex


class Database:
    """Thread-safe SQLite store with WAL mode and append-only audit chain."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    username TEXT PRIMARY KEY,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL,
                    totp_secret TEXT,
                    totp_enabled INTEGER NOT NULL DEFAULT 0,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until_ts REAL NOT NULL DEFAULT 0,
                    created_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS broker_connectors (
                    broker_id TEXT PRIMARY KEY,
                    label TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    permissions TEXT NOT NULL,
                    enc_api_key TEXT NOT NULL,
                    enc_api_secret TEXT NOT NULL,
                    enc_passphrase TEXT,
                    created_by TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS idempotency_cache (
                    idempotency_key TEXT PRIMARY KEY,
                    request_digest TEXT NOT NULL,
                    decision_json TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_chain (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    decision_id TEXT NOT NULL UNIQUE,
                    idempotency_key TEXT NOT NULL,
                    strategy_id TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    asset_class TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    reject_code TEXT,
                    reject_reason TEXT,
                    evaluated_at_utc TEXT NOT NULL,
                    order_request_digest TEXT NOT NULL,
                    broker_mode TEXT NOT NULL,
                    risk_snapshot_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS orders (
                    client_order_id TEXT PRIMARY KEY,
                    broker_order_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    strategy_id TEXT NOT NULL,
                    broker_id TEXT NOT NULL,
                    symbol TEXT NOT NULL,
                    side TEXT NOT NULL,
                    order_type TEXT NOT NULL,
                    quantity TEXT NOT NULL,
                    fill_price TEXT,
                    fee_paid TEXT,
                    status TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    # --- Users & Auth ---
    def get_user(self, username: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM users WHERE username = ?", (username,)
            ).fetchone()
            return dict(row) if row else None

    def count_users(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS cnt FROM users").fetchone()
            return int(row["cnt"])

    def create_user(
        self,
        username: str,
        password_hash: str,
        role: str,
        totp_secret: str | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO users (username, password_hash, role, totp_secret, totp_enabled, created_at_utc)
                VALUES (?, ?, ?, ?, 0, ?)
                """,
                (username, password_hash, role, totp_secret, utc_now_iso()),
            )
            self._conn.commit()

    def record_login_failure(self, username: str, lock_seconds: float = 300.0) -> None:
        import time

        with self._lock:
            user = self.get_user(username)
            if not user:
                return
            attempts = int(user["failed_attempts"]) + 1
            locked_until = time.time() + lock_seconds if attempts >= 5 else 0.0
            self._conn.execute(
                "UPDATE users SET failed_attempts = ?, locked_until_ts = ? WHERE username = ?",
                (attempts, locked_until, username),
            )
            self._conn.commit()

    def reset_login_failures(self, username: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until_ts = 0 WHERE username = ?",
                (username,),
            )
            self._conn.commit()

    def enable_totp(self, username: str, secret: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE users SET totp_secret = ?, totp_enabled = 1 WHERE username = ?",
                (secret, username),
            )
            self._conn.commit()

    # --- Encrypted Broker Connectors ---
    def save_connector(
        self,
        broker_id: str,
        label: str,
        mode: str,
        permissions: str,
        enc_api_key: str,
        enc_api_secret: str,
        enc_passphrase: str | None,
        created_by: str,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO broker_connectors (
                    broker_id, label, mode, permissions,
                    enc_api_key, enc_api_secret, enc_passphrase,
                    created_by, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(broker_id) DO UPDATE SET
                    label=excluded.label,
                    mode=excluded.mode,
                    permissions=excluded.permissions,
                    enc_api_key=excluded.enc_api_key,
                    enc_api_secret=excluded.enc_api_secret,
                    enc_passphrase=excluded.enc_passphrase
                """,
                (
                    broker_id,
                    label,
                    mode,
                    permissions,
                    enc_api_key,
                    enc_api_secret,
                    enc_passphrase,
                    created_by,
                    utc_now_iso(),
                ),
            )
            self._conn.commit()

    def list_connectors_public(self) -> list[dict[str, Any]]:
        """Never returns encrypted or raw secrets to API callers."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT broker_id, label, mode, permissions, created_by, created_at_utc
                FROM broker_connectors ORDER BY created_at_utc DESC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def get_connector_encrypted(self, broker_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM broker_connectors WHERE broker_id = ?", (broker_id,)
            ).fetchone()
            return dict(row) if row else None

    def delete_connector(self, broker_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM broker_connectors WHERE broker_id = ?", (broker_id,)
            )
            self._conn.commit()
            return cur.rowcount > 0

    # --- Idempotency ---
    def get_idempotency(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM idempotency_cache WHERE idempotency_key = ?", (key,)
            ).fetchone()
            return dict(row) if row else None

    def put_idempotency_if_absent(
        self, key: str, request_digest: str, decision: dict[str, Any]
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO idempotency_cache (
                    idempotency_key, request_digest, decision_json, created_at_utc
                ) VALUES (?, ?, ?, ?)
                """,
                (key, request_digest, canonical_json(decision), utc_now_iso()),
            )
            self._conn.commit()

    # --- Hash-Chained WORM Audit Log ---
    def append_audit_event(self, decision: dict[str, Any]) -> dict[str, Any]:
        """Serialize hash chain per account_id to prevent chain forks."""
        with self._lock:
            account_id = decision["account_id"]
            row = self._conn.execute(
                "SELECT event_hash FROM audit_chain WHERE account_id = ? ORDER BY seq DESC LIMIT 1",
                (account_id,),
            ).fetchone()
            prev_hash = row["event_hash"] if row else "GENESIS"

            audit_rec = decision["audit_record"]
            payload = canonical_json(
                {
                    "decision_id": decision["decision_id"],
                    "idempotency_key": decision["idempotency_key"],
                    "account_id": account_id,
                    "strategy_id": decision["strategy_id"],
                    "asset_class": decision["asset_class"],
                    "broker_mode": audit_rec["broker_mode"],
                    "verdict": decision["verdict"],
                    "reject_code": decision["reject_code"],
                    "evaluated_at_utc": decision["evaluated_at_utc"],
                    "order_request_digest": audit_rec["order_request_digest"],
                    "risk_snapshot": audit_rec["risk_snapshot"],
                    "prev_hash": prev_hash,
                }
            )
            event_hash = sha256_hex(payload)
            audit_rec["prev_hash"] = prev_hash
            audit_rec["event_hash"] = event_hash

            self._conn.execute(
                """
                INSERT INTO audit_chain (
                    decision_id, idempotency_key, strategy_id, account_id, asset_class,
                    verdict, reject_code, reject_reason, evaluated_at_utc,
                    order_request_digest, broker_mode, risk_snapshot_json,
                    prev_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision["decision_id"],
                    decision["idempotency_key"],
                    decision["strategy_id"],
                    account_id,
                    decision["asset_class"],
                    decision["verdict"],
                    decision["reject_code"],
                    decision["reject_reason"],
                    decision["evaluated_at_utc"],
                    audit_rec["order_request_digest"],
                    audit_rec["broker_mode"],
                    canonical_json(audit_rec["risk_snapshot"]),
                    prev_hash,
                    event_hash,
                ),
            )
            self._conn.commit()
            return decision

    def list_audit_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM audit_chain ORDER BY seq DESC LIMIT ?", (limit,)
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["risk_snapshot"] = json.loads(d.pop("risk_snapshot_json"))
                out.append(d)
            return out

    def verify_audit_chain(self, account_id: str | None = None) -> dict[str, Any]:
        """Verify cryptographic integrity of the entire WORM audit chain."""
        with self._lock:
            if account_id:
                rows = self._conn.execute(
                    "SELECT * FROM audit_chain WHERE account_id = ? ORDER BY seq ASC",
                    (account_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM audit_chain ORDER BY seq ASC"
                ).fetchall()

            last_hash_by_acct: dict[str, str] = {}
            checked = 0
            for r in rows:
                acct = r["account_id"]
                expected_prev = last_hash_by_acct.get(acct, "GENESIS")
                if r["prev_hash"] != expected_prev:
                    return {
                        "valid": False,
                        "checked_events": checked,
                        "broken_seq": r["seq"],
                        "reason": "prev_hash mismatch",
                    }
                payload = canonical_json(
                    {
                        "decision_id": r["decision_id"],
                        "idempotency_key": r["idempotency_key"],
                        "account_id": acct,
                        "strategy_id": r["strategy_id"],
                        "asset_class": r["asset_class"],
                        "broker_mode": r["broker_mode"],
                        "verdict": r["verdict"],
                        "reject_code": r["reject_code"],
                        "evaluated_at_utc": r["evaluated_at_utc"],
                        "order_request_digest": r["order_request_digest"],
                        "risk_snapshot": json.loads(r["risk_snapshot_json"]),
                        "prev_hash": r["prev_hash"],
                    }
                )
                expected_hash = sha256_hex(payload)
                if r["event_hash"] != expected_hash:
                    return {
                        "valid": False,
                        "checked_events": checked,
                        "broken_seq": r["seq"],
                        "reason": "event_hash tampered",
                    }
                last_hash_by_acct[acct] = r["event_hash"]
                checked += 1

            return {"valid": True, "checked_events": checked, "broken_seq": None, "reason": None}

    # --- Orders ---
    def save_order(self, order: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO orders (
                    client_order_id, broker_order_id, idempotency_key, account_id,
                    strategy_id, broker_id, symbol, side, order_type, quantity,
                    fill_price, fee_paid, status, mode, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    order["client_order_id"],
                    order["broker_order_id"],
                    order["idempotency_key"],
                    order["account_id"],
                    order["strategy_id"],
                    order["broker_id"],
                    order["symbol"],
                    order["side"],
                    order["order_type"],
                    order["quantity"],
                    order.get("fill_price"),
                    order.get("fee_paid"),
                    order["status"],
                    order["mode"],
                    order.get("created_at_utc", utc_now_iso()),
                ),
            )
            self._conn.commit()

    def list_orders(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM orders ORDER BY created_at_utc DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
