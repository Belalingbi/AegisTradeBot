"""FastAPI Gateway: Auth/MFA/RBAC, Risk-Gated Orders, Encrypted Connector Vault, WORM Audit, Live WS."""

from __future__ import annotations

import asyncio
import time
from contextlib import asynccontextmanager
from decimal import Decimal
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware

from .adapters.paper import DEFAULT_SYMBOLS, PaperBrokerAdapter
from .config import Settings, get_settings
from .engine.bot_runner import MACRO_EVENTS, ActiveBotConfig, BotOrchestrator
from .engine.risk_gate import RiskGate
from .engine.strategies import run_backtest
from .models.domain import AssetClass, BrokerError, BrokerMode, OrderRequest, OrderType, utc_now_iso
from .models.schemas import (
    BacktestRequest,
    ConnectorCreateRequest,
    KillSwitchRequest,
    LoginRequest,
    OrderSubmitRequest,
    RegisterUserRequest,
    RiskPolicyUpdateRequest,
    StrategyRunRequest,
)
from .security.crypto import (
    EnvelopeCipher,
    create_access_token,
    generate_totp_secret,
    hash_password,
    verify_password,
    verify_totp_code,
)
from .security.middleware import RateLimitAndSizeMiddleware, SecurityHeadersMiddleware
from .security.rbac import AuthenticatedUser, get_current_user, require_permission
from .storage.database import Database


class AppState:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.db = Database(settings.db_path)
        self.cipher = EnvelopeCipher(settings.master_key)
        self.risk_gate = RiskGate(self.db, allow_live_trading=settings.allow_live_trading)
        self.adapter = PaperBrokerAdapter(
            broker_id="paper-universal",
            mode=BrokerMode(settings.default_mode),
        )
        self.orchestrator = BotOrchestrator(self.db, self.risk_gate, self.adapter)
        self._bootstrap_admin()

    def _bootstrap_admin(self) -> None:
        if self.db.count_users() == 0:
            self.db.create_user(
                username=self.settings.bootstrap_admin_user,
                password_hash=hash_password(self.settings.bootstrap_admin_pass),
                role="admin",
            )


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    settings = custom_settings or get_settings()
    state = AppState(settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await state.orchestrator.start()
        try:
            yield
        finally:
            await state.orchestrator.stop()
            state.db.close()

    app = FastAPI(
        title="AegisTradeBot API",
        description="Universal Multi-Broker Trading Bot with Defense-in-Depth Cybersecurity & Synchronous Risk Gate",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.core = state

    # Security middlewares (outermost first)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        RateLimitAndSizeMiddleware,
        max_requests_per_min=settings.rate_limit_per_min,
        max_bytes=settings.max_request_bytes,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list(),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    # --- Health & Security Posture ---
    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "env": settings.env,
            "default_mode": settings.default_mode,
            "live_trading_enabled": settings.allow_live_trading,
            "kill_switch_global": state.risk_gate.kill_switch.global_active,
            "adapter": state.adapter.health_check(),
            "timestamp_utc": utc_now_iso(),
        }

    # --- Authentication, RBAC & TOTP MFA ---
    @app.post("/api/auth/login")
    def login(body: LoginRequest) -> dict[str, Any]:
        user = state.db.get_user(body.username)
        if not user:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

        if float(user["locked_until_ts"]) > time.time():
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Account temporarily locked due to repeated failed attempts",
            )

        if not verify_password(body.password, user["password_hash"]):
            state.db.record_login_failure(body.username)
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

        if user["totp_enabled"]:
            if not body.totp_code or not verify_totp_code(user["totp_secret"], body.totp_code):
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Valid TOTP MFA code required")

        state.db.reset_login_failures(body.username)
        token = create_access_token(
            subject=user["username"],
            role=user["role"],
            secret=settings.jwt_secret,
            algorithm=settings.jwt_algorithm,
            ttl_minutes=settings.jwt_ttl_minutes,
        )
        return {
            "access_token": token,
            "token_type": "bearer",
            "username": user["username"],
            "role": user["role"],
            "totp_enabled": bool(user["totp_enabled"]),
        }

    @app.get("/api/auth/me")
    def me(user: AuthenticatedUser = Depends(get_current_user)) -> dict[str, Any]:
        rec = state.db.get_user(user.username)
        return {
            "username": user.username,
            "role": user.role,
            "totp_enabled": bool(rec["totp_enabled"]) if rec else False,
        }

    @app.post("/api/auth/mfa/setup")
    def setup_mfa(user: AuthenticatedUser = Depends(get_current_user)) -> dict[str, str]:
        secret = generate_totp_secret()
        state.db.enable_totp(user.username, secret)
        return {
            "username": user.username,
            "totp_secret": secret,
            "otpauth_uri": f"otpauth://totp/AegisTradeBot:{user.username}?secret={secret}&issuer=AegisTradeBot",
        }

    @app.post("/api/auth/users", status_code=201)
    def register_user(
        body: RegisterUserRequest,
        _admin: AuthenticatedUser = Depends(require_permission("write:users")),
    ) -> dict[str, str]:
        if state.db.get_user(body.username):
            raise HTTPException(status_code=409, detail="Username already exists")
        state.db.create_user(body.username, hash_password(body.password), body.role)
        return {"username": body.username, "role": body.role}

    # --- Market & Macro Pipeline ---
    @app.get("/api/market/snapshot")
    def market_snapshot(_user: AuthenticatedUser = Depends(require_permission("read:market"))) -> dict[str, Any]:
        return {
            "ticks": list(state.orchestrator.latest_ticks.values()),
            "symbols": [
                {
                    "canonical": s.canonical,
                    "asset_class": s.asset_class.value,
                    "tick_size": str(s.tick_size),
                    "lot_size": str(s.lot_size),
                }
                for s in DEFAULT_SYMBOLS.values()
            ],
            "macro_calendar": MACRO_EVENTS,
            "timestamp_utc": utc_now_iso(),
        }

    @app.get("/api/account/snapshot")
    def account_snapshot(_user: AuthenticatedUser = Depends(require_permission("read:market"))) -> dict[str, Any]:
        snap = state.adapter.get_account_snapshot("paper-main")
        return {
            "account_id": snap.account_id,
            "currency": snap.currency,
            "equity": str(snap.equity),
            "available_margin": str(snap.available_margin),
            "daily_pnl_pct": str(snap.daily_pnl_pct),
            "margin_ratio": str(snap.margin_ratio),
            "in_liquidation_watch": snap.in_liquidation_watch,
            "positions": [
                {
                    "symbol": p.symbol,
                    "asset_class": p.asset_class.value,
                    "quantity": str(p.quantity),
                    "avg_entry_price": str(p.avg_entry_price),
                    "mark_price": str(p.mark_price),
                    "unrealized_pnl": str(p.unrealized_pnl),
                }
                for p in snap.positions.values()
            ],
            "timestamp_utc": snap.timestamp_utc,
        }

    # --- Risk-Gated Order Execution ---
    @app.post("/api/orders")
    def submit_order(
        body: OrderSubmitRequest,
        _user: AuthenticatedUser = Depends(require_permission("write:order")),
    ) -> dict[str, Any]:
        try:
            mctx = state.adapter.get_market_context(body.symbol)
        except BrokerError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        req = OrderRequest(
            idempotency_key=body.idempotency_key,
            strategy_id=body.strategy_id,
            symbol=body.symbol,
            side=body.side,
            order_type=body.order_type,
            quantity=Decimal(body.quantity),
            price=Decimal(body.price) if body.price else None,
            stop_price=Decimal(body.stop_price) if body.stop_price else None,
            time_in_force=body.time_in_force,
            reduce_only=body.reduce_only,
            max_slippage_bps=body.max_slippage_bps,
        )
        acct = state.adapter.get_account_snapshot(body.account_id)
        decision = state.risk_gate.evaluate(req, acct, mctx, state.adapter.mode)

        ack_data: dict[str, Any] | None = None
        if decision["verdict"] == "ALLOW":
            try:
                ack = state.adapter.place_order(req, mctx)
                ack_data = {
                    "client_order_id": ack.client_order_id,
                    "broker_order_id": ack.broker_order_id,
                    "status": ack.status,
                    "fill_price": str(ack.fill_price) if ack.fill_price else None,
                    "fee_paid": str(ack.fee_paid) if ack.fee_paid else None,
                    "slippage_bps": str(ack.slippage_bps) if ack.slippage_bps else None,
                    "timestamp_utc": ack.timestamp_utc,
                }
                state.db.save_order(
                    {
                        "client_order_id": ack.client_order_id,
                        "broker_order_id": ack.broker_order_id,
                        "idempotency_key": req.idempotency_key,
                        "account_id": body.account_id,
                        "strategy_id": body.strategy_id,
                        "broker_id": body.broker_id,
                        "symbol": body.symbol,
                        "side": body.side.value,
                        "order_type": body.order_type.value,
                        "quantity": str(req.quantity),
                        "fill_price": ack_data["fill_price"],
                        "fee_paid": ack_data["fee_paid"],
                        "status": ack.status,
                        "mode": state.adapter.mode.value,
                    }
                )
            except BrokerError as exc:
                raise HTTPException(status_code=400, detail=f"{exc.code.value}: {exc}") from exc

        return {"decision": decision, "order_ack": ack_data}

    @app.get("/api/orders")
    def list_orders(
        limit: int = 50,
        _user: AuthenticatedUser = Depends(require_permission("read:market")),
    ) -> dict[str, Any]:
        return {"orders": state.db.list_orders(min(limit, 200))}

    # --- Kill-Switch & Risk Policies ---
    @app.post("/api/risk/kill-switch")
    def toggle_kill_switch(
        body: KillSwitchRequest,
        _user: AuthenticatedUser = Depends(require_permission("write:killswitch")),
    ) -> dict[str, Any]:
        ks = state.risk_gate.kill_switch
        if body.scope == "global":
            ks.global_active = body.active
            ks.reason = body.reason
            if body.active:
                state.adapter.cancel_all()
                for b in state.orchestrator.bots.values():
                    b.running = False
        elif body.scope == "account" and body.target_id:
            if body.active:
                ks.accounts.add(body.target_id)
            else:
                ks.accounts.discard(body.target_id)
        elif body.scope == "strategy" and body.target_id:
            if body.active:
                ks.strategies.add(body.target_id)
            else:
                ks.strategies.discard(body.target_id)
        return {
            "global_active": ks.global_active,
            "accounts": sorted(ks.accounts),
            "strategies": sorted(ks.strategies),
            "reason": ks.reason,
        }

    @app.get("/api/risk/policies")
    def get_policies(_user: AuthenticatedUser = Depends(require_permission("read:market"))) -> dict[str, Any]:
        return {
            "kill_switch": {
                "global_active": state.risk_gate.kill_switch.global_active,
                "reason": state.risk_gate.kill_switch.reason,
            },
            "policies": {
                k.value: {
                    "max_quote_age_ms": p.max_quote_age_ms,
                    "max_clock_skew_ms": p.max_clock_skew_ms,
                    "max_daily_loss_pct": str(p.max_daily_loss_pct),
                    "max_leverage": str(p.max_leverage),
                    "max_order_notional": str(p.max_order_notional),
                    "max_slippage_bps": p.max_slippage_bps,
                    "max_book_impact_ratio": str(p.max_book_impact_ratio),
                    "critical_margin_ratio": str(p.critical_margin_ratio),
                    "force_reduce_only": p.force_reduce_only,
                    "allowed_symbols": sorted(p.allowed_symbols),
                }
                for k, p in state.risk_gate.policies.items()
            },
        }

    @app.put("/api/risk/policies")
    def update_policy(
        body: RiskPolicyUpdateRequest,
        _user: AuthenticatedUser = Depends(require_permission("write:policy")),
    ) -> dict[str, str]:
        p = state.risk_gate.policies[body.asset_class]
        p.max_quote_age_ms = body.max_quote_age_ms
        p.max_clock_skew_ms = body.max_clock_skew_ms
        p.max_daily_loss_pct = Decimal(body.max_daily_loss_pct)
        p.max_leverage = Decimal(body.max_leverage)
        p.max_order_notional = Decimal(body.max_order_notional)
        p.max_slippage_bps = body.max_slippage_bps
        p.max_book_impact_ratio = Decimal(body.max_book_impact_ratio)
        p.critical_margin_ratio = Decimal(body.critical_margin_ratio)
        p.force_reduce_only = body.force_reduce_only
        return {"status": "updated", "asset_class": body.asset_class.value}

    # --- Encrypted Broker Connector Vault ---
    @app.get("/api/connectors")
    def list_connectors(_user: AuthenticatedUser = Depends(require_permission("read:market"))) -> dict[str, Any]:
        return {"connectors": state.db.list_connectors_public()}

    @app.post("/api/connectors", status_code=201)
    def save_connector(
        body: ConnectorCreateRequest,
        user: AuthenticatedUser = Depends(require_permission("write:connector")),
    ) -> dict[str, str]:
        if body.mode == BrokerMode.LIVE and not settings.allow_live_trading:
            raise HTTPException(
                status_code=403,
                detail="Live connectors disabled unless AEGIS_ALLOW_LIVE_TRADING=true",
            )
        enc_key = state.cipher.encrypt(body.api_key, context=f"connector:{body.broker_id}:key")
        enc_sec = state.cipher.encrypt(body.api_secret, context=f"connector:{body.broker_id}:secret")
        enc_pass = (
            state.cipher.encrypt(body.passphrase, context=f"connector:{body.broker_id}:pass")
            if body.passphrase
            else None
        )
        state.db.save_connector(
            broker_id=body.broker_id,
            label=body.label,
            mode=body.mode.value,
            permissions=body.permissions,
            enc_api_key=enc_key,
            enc_api_secret=enc_sec,
            enc_passphrase=enc_pass,
            created_by=user.username,
        )
        return {"status": "encrypted_and_stored", "broker_id": body.broker_id}

    @app.delete("/api/connectors/{broker_id}")
    def delete_connector(
        broker_id: str,
        _user: AuthenticatedUser = Depends(require_permission("write:connector")),
    ) -> dict[str, bool]:
        return {"deleted": state.db.delete_connector(broker_id)}

    # --- Strategies & Backtesting ---
    @app.get("/api/strategies")
    def list_strategies(_user: AuthenticatedUser = Depends(require_permission("read:market"))) -> dict[str, Any]:
        return {"bots": state.orchestrator.list_bots()}

    @app.post("/api/strategies/start")
    def start_strategy(
        body: StrategyRunRequest,
        _user: AuthenticatedUser = Depends(require_permission("write:strategy")),
    ) -> dict[str, Any]:
        cfg = ActiveBotConfig(
            strategy_id=body.strategy_id,
            strategy_type=body.strategy_type,
            symbol=body.symbol,
            asset_class=body.asset_class,
            broker_id=body.broker_id,
            mode=body.mode,
            order_size=Decimal(body.order_size),
            fast_period=body.fast_period,
            slow_period=body.slow_period,
            rsi_oversold=body.rsi_oversold,
            rsi_overbought=body.rsi_overbought,
        )
        return {"bot": state.orchestrator.start_bot(cfg)}

    @app.post("/api/strategies/{strategy_id}/stop")
    def stop_strategy(
        strategy_id: str,
        _user: AuthenticatedUser = Depends(require_permission("write:strategy")),
    ) -> dict[str, Any]:
        res = state.orchestrator.stop_bot(strategy_id)
        if not res:
            raise HTTPException(status_code=404, detail="Strategy not found")
        return {"bot": res}

    @app.post("/api/backtest")
    def backtest(
        body: BacktestRequest,
        _user: AuthenticatedUser = Depends(require_permission("read:market")),
    ) -> dict[str, Any]:
        ctx = state.adapter.get_market_context(body.symbol)
        return run_backtest(
            strategy_type=body.strategy_type,
            base_price=ctx.last,
            bars=body.bars,
            initial_capital=Decimal(body.initial_capital),
            order_size=Decimal(body.order_size),
            fast_period=body.fast_period,
            slow_period=body.slow_period,
        )

    # --- WORM Hash-Chained Audit Log ---
    @app.get("/api/audit")
    def list_audit(
        limit: int = 100,
        _user: AuthenticatedUser = Depends(require_permission("read:audit")),
    ) -> dict[str, Any]:
        return {"events": state.db.list_audit_events(min(limit, 500))}

    @app.get("/api/audit/verify")
    def verify_audit(_user: AuthenticatedUser = Depends(require_permission("read:audit"))) -> dict[str, Any]:
        return state.db.verify_audit_chain()

    # --- Live Market & Bot WebSocket ---
    @app.websocket("/ws/stream")
    async def ws_stream(websocket: WebSocket) -> None:
        await websocket.accept()
        try:
            while True:
                acct = state.adapter.get_account_snapshot("paper-main")
                await websocket.send_json(
                    {
                        "type": "telemetry",
                        "ticks": list(state.orchestrator.latest_ticks.values()),
                        "equity": str(acct.equity),
                        "daily_pnl_pct": str(acct.daily_pnl_pct),
                        "kill_switch": state.risk_gate.kill_switch.global_active,
                        "bots": state.orchestrator.list_bots(),
                        "ts_utc": utc_now_iso(),
                    }
                )
                await asyncio.sleep(1.5)
        except WebSocketDisconnect:
            return

    return app


app = create_app()
