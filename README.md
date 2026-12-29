# AegisTradeBot — Universal Hardened Multi-Broker Trading Platform

<p align="center">
  <img src="assets/logo-1.jpg" alt="AegisTradeBot Logo" width="180" />
</p>

> **AegisTradeBot** is an open-source, security-hardened, universal multi-asset trading workspace and autonomous bot engine (**Crypto • Equities • Derivatives**) built with strict separation of concerns, a synchronous pre-trade **Risk Gate**, **AES-256-GCM** credential vaulting, and a **tamper-evident hash-chained WORM audit log**.

---

## ⚠️ Financial & Technical Risk Disclaimer

There is **no such thing as a 0% risk trading bot**. All automated trading remains exposed to market risk, slippage, latency, API outages, and regulatory changes.
- **Default Mode**: `PAPER` / `DRY_RUN` (`AEGIS_ALLOW_LIVE_TRADING=false`).
- **Pre-Trade Risk Gate**: Every manual and automated order must pass a 7-step synchronous validation before reaching any broker adapter.

---

## 🛡️ Cybersecurity & Defense-in-Depth Architecture

| Layer | Control Implemented |
| :--- | :--- |
| **Secrets & Vault** | **Zero client-side secrets**. Broker API keys are encrypted at rest via **AES-256-GCM** envelope encryption (HKDF-SHA256 + per-record 96-bit nonce) and decrypted only in-memory inside the backend worker. |
| **Authentication & MFA** | **PBKDF2-HMAC-SHA256** (600,000 iterations + per-user random salt), **TOTP MFA** (RFC 6238), short-lived JWT held strictly in browser memory (never `localStorage`), and brute-force account lockout. |
| **Authorization (RBAC)** | 4-tier Role-Based Access Control: `admin`, `trader`, `auditor`, `readonly`. |
| **HTTP & Network Hardening** | Strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `HSTS`, strict CORS allowlist, 1 MiB payload cap, and sliding-window IP rate limiting. |
| **Pre-Trade Risk Gate** | Synchronous 7-step check: Idempotency + SHA-256 digest → Kill-Switch → NTP Clock Skew → Market Window & Stale Data → Symbol Allowlist & `REDUCE_ONLY` → Daily Drawdown Breach & Margin Ratio → Notional, Leverage, Book Impact & Slippage. |
| **Tamper-Evident Audit** | Append-only WORM ledger with **SHA-256 hash chaining** (`prev_hash → event_hash`) serialized per `account_id` and verifiable via `/api/audit/verify`. |
| **Financial Precision** | `decimal.Decimal` arithmetic everywhere for prices, quantities, fees, and PnL (never IEEE-754 `float`). |

---

## 🏗️ Architecture

```
+-----------------------+       HTTPS / WSS       +-----------------------------------+
|   Frontend Web App    | <---------------------> | API Gateway & Auth (RBAC / MFA)   |
|  (React + TypeScript) |   (JWT in Memory Only)  | Security Headers + Rate Limiter   |
+-----------------------+                         +-----------------------------------+
                                                                    |
                                         +--------------------------+--------------------------+
                                         |                                                     |
                           +---------------------------+                         +---------------------------+
                           | Market & Macro Pipeline   |                         | Execution & Bot Engine    |
                           | (UTC / Decimal / Quotes)  |                         | (Isolated Strategy Loops) |
                           +---------------------------+                         +---------------------------+
                                         |                                                     |
                                         +--------------------------+--------------------------+
                                                                    |
                                                      +---------------------------+
                                                      |   Synchronous Risk Gate   |
                                                      |  + WORM Hash-Chain Audit  |
                                                      +---------------------------+
                                                                    |
                                                      +---------------------------+
                                                      |  IBrokerAdapter Layer     |
                                                      | Paper / Crypto / Equities |
                                                      +---------------------------+
```

---

## 🚀 Quick Start (Local)

### 1. Configure Environment
```bash
cp .env.example .env
# Edit .env and set strong random hex keys for AEGIS_MASTER_KEY and AEGIS_JWT_SECRET
```

### 2. Start Backend (FastAPI + Risk Gate + Bot Engine)
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate  |  Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### 3. Start Frontend (React + TypeScript + Vite)
```bash
cd frontend
npm install
npm run dev
```
Open **http://localhost:5173** and sign in with the bootstrap credentials from `.env` (default: `admin` / `AegisAdmin!2026#`), then immediately enable **TOTP MFA** in the top bar.

### 4. Run Tests & Security Scan
```bash
cd backend
pytest -v
bandit -r app -ll
```

---

## 📤 Export to GitHub

```bash
git add .
git commit -m "feat: initial hardened release of AegisTradeBot"
git branch -M main
git remote add origin https://github.com/Belalingbi/AegisTradeBot.git
git push -u origin main
```

---

## 👤 Author & Maintainer

**Belalingbi Steve** — *CyberAnonymat Project*
- GitHub: [https://github.com/Belalingbi/](https://github.com/Belalingbi/)
- Email: `belalingbi@gmail.com` | `belalingbi@europe.com` | `cyberanonymat@gmail.com`
- License: [MIT](LICENSE) — Security Policy: [SECURITY.md](SECURITY.md)
