# Security Policy & Architecture — AegisTradeBot

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.x     | Yes       |

## Security Architecture (Defense-in-Depth)

AegisTradeBot is engineered with strict separation of concerns and cybersecurity hardening:

1. **Zero Client-Side Secrets**: Broker API keys and OAuth tokens are never transmitted to or stored in the browser. Credentials are encrypted at rest using **AES-256-GCM** envelope encryption (HKDF-SHA256 key derivation + per-record 96-bit nonce) and decrypted strictly in-memory inside the backend execution worker.
2. **Synchronous Pre-Trade Risk Gate**: Every order (manual or automated) must pass a 7-step synchronous Risk Gate before reaching any broker adapter:
   - Idempotency key & SHA-256 payload digest verification (anti-replay / anti-double-order)
   - Global, account, and strategy Kill-Switch
   - NTP clock-skew tolerance check
   - Market session & data freshness check (`STALE_DATA` rejection)
   - Symbol allowlist & `REDUCE_ONLY` enforcement
   - Daily drawdown breach auto-trigger (`CANCEL_ALL` + `REDUCE_ONLY`) & margin ratio guard
   - Notional cap, projected leverage cap, order-book impact cap, and slippage tolerance
3. **Tamper-Evident WORM Audit Chain**: Every `ALLOW` and `REJECT` decision is recorded in an append-only hash-chained ledger (`prev_hash` → `event_hash` via SHA-256 over canonical JSON). Any tampering breaks the chain and is detectable via `/api/audit/verify`.
4. **Authentication, RBAC & MFA**:
   - Password hashing via **PBKDF2-HMAC-SHA256** (600,000 iterations + per-user random salt)
   - Optional **TOTP MFA** (RFC 6238)
   - Role-Based Access Control: `admin`, `trader`, `auditor`, `readonly`
   - Brute-force lockout & sliding-window IP rate limiting
5. **HTTP & Transport Hardening**:
   - Strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, and `Strict-Transport-Security` headers
   - Strict CORS allowlist (no wildcard `*`)
   - Parameterized SQL queries only (SQLi prevention)
   - `Decimal` arithmetic everywhere for monetary quantities (no IEEE-754 `float` rounding bugs)

## Reporting a Vulnerability

If you discover a security vulnerability, please **do not** open a public GitHub issue. Contact the maintainer directly:

- **Belalingbi Steve** (CyberAnonymat Project)
- Email: `belalingbi@gmail.com` / `belalingbi@europe.com` / `cyberanonymat@gmail.com`
- GitHub: https://github.com/Belalingbi/

Please include a detailed description, reproduction steps, and potential impact. We aim to acknowledge reports within 48 hours.
