import React, { useEffect, useState, useCallback } from "react";
import {
  ShieldAlert,
  ShieldCheck,
  Activity,
  Lock,
  Play,
  Square,
  RefreshCw,
  KeyRound,
  Terminal,
  LogOut,
  CheckCircle2,
  AlertTriangle,
} from "lucide-react";
import { apiFetch, getAuthToken, setAuthToken } from "./api/client";
import type {
  AccountSnapshotView,
  AssetClass,
  MarketTick,
  OrderAck,
  OrderSide,
  OrderType,
  RiskGateDecision,
} from "./types/broker";

interface AuthUser {
  username: string;
  role: string;
  totp_enabled: boolean;
}

interface MacroEvent {
  time_utc: string;
  region: string;
  event: string;
  impact: string;
  guard: string;
}

interface BotInfo {
  strategy_id: string;
  strategy_type: string;
  symbol: string;
  asset_class: string;
  mode: string;
  order_size: string;
  running: boolean;
  last_signal: string;
  last_reason: string;
  ticks_processed: number;
  orders_submitted: number;
}

interface AuditEvent {
  seq: number;
  decision_id: string;
  idempotency_key: string;
  strategy_id: string;
  account_id: string;
  asset_class: string;
  verdict: string;
  reject_code: string | null;
  reject_reason: string | null;
  evaluated_at_utc: string;
  prev_hash: string;
  event_hash: string;
}

interface ConnectorPublic {
  broker_id: string;
  label: string;
  mode: string;
  permissions: string;
  created_by: string;
  created_at_utc: string;
}

interface BacktestResult {
  strategy_type: string;
  bars: number;
  initial_capital: string;
  final_equity: string;
  total_return_pct: string;
  max_drawdown_pct: string;
  win_rate_pct?: string;
  sharpe_ratio?: string;
  trade_count: number;
}

type StrategyType = "ema_cross" | "rsi_reversion" | "dca_guard" | "adaptive_regime";

export default function App() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);
  const [mfaSetupUri, setMfaSetupUri] = useState<string | null>(null);
  const [workspaceError, setWorkspaceError] = useState<string | null>(null);
  const [tradingMode, setTradingMode] = useState<string>("paper");

  const [ticks, setTicks] = useState<MarketTick[]>([]);
  const [macro, setMacro] = useState<MacroEvent[]>([]);
  const [account, setAccount] = useState<AccountSnapshotView | null>(null);
  const [killSwitch, setKillSwitch] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [bots, setBots] = useState<BotInfo[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEvent[]>([]);
  const [auditValid, setAuditValid] = useState<{ valid: boolean; checked_events: number } | null>(null);
  const [connectors, setConnectors] = useState<ConnectorPublic[]>([]);

  // Order ticket state
  const [selectedSymbol, setSelectedSymbol] = useState("BTC-USD");
  const [selectedAssetClass, setSelectedAssetClass] = useState<AssetClass>("crypto");
  const [orderSide, setOrderSide] = useState<OrderSide>("buy");
  const [orderType, setOrderType] = useState<OrderType>("market");
  const [orderQty, setOrderQty] = useState("0.05");
  const [limitPrice, setLimitPrice] = useState("");
  const [lastOrderResult, setLastOrderResult] = useState<{
    decision: RiskGateDecision;
    order_ack: OrderAck | null;
  } | null>(null);
  const [orderError, setOrderError] = useState<string | null>(null);

  // Strategy & Backtest state
  const [stratType, setStratType] = useState<StrategyType>("ema_cross");
  const [stratSize, setStratSize] = useState("0.02");
  const [backtestRes, setBacktestRes] = useState<BacktestResult | null>(null);

  // Connector Vault state
  const [connBrokerId, setConnBrokerId] = useState("binance-testnet");
  const [connLabel, setConnLabel] = useState("Binance Spot Testnet");
  const [connKey, setConnKey] = useState("");
  const [connSecret, setConnSecret] = useState("");
  const [connMsg, setConnMsg] = useState<{ text: string; isError: boolean } | null>(null);

  const canReadAudit = user ? user.role !== "readonly" : false;

  const loadWorkspace = useCallback(async () => {
    try {
      const [health, mkt, acct, pol, bts, conns] = await Promise.all([
        apiFetch<{ default_mode: string }>("/api/health"),
        apiFetch<{ ticks: MarketTick[]; macro_calendar: MacroEvent[] }>("/api/market/snapshot"),
        apiFetch<AccountSnapshotView>("/api/account/snapshot"),
        apiFetch<{ kill_switch: { global_active: boolean } }>("/api/risk/policies"),
        apiFetch<{ bots: BotInfo[] }>("/api/strategies"),
        apiFetch<{ connectors: ConnectorPublic[] }>("/api/connectors"),
      ]);
      setTradingMode(health.default_mode);
      setTicks(mkt.ticks);
      setMacro(mkt.macro_calendar);
      setAccount(acct);
      setKillSwitch(pol.kill_switch.global_active);
      setBots(bts.bots);
      setConnectors(conns.connectors);
      if (canReadAudit) {
        const aud = await apiFetch<{ events: AuditEvent[] }>("/api/audit?limit=25");
        setAuditEvents(aud.events);
      } else {
        setAuditEvents([]);
      }
      setWorkspaceError(null);
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : "Failed to refresh workspace");
    }
  }, [canReadAudit]);

  useEffect(() => {
    if (!user) return;
    loadWorkspace();

    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/stream`);
    ws.onopen = () => {
      const token = getAuthToken();
      if (token) {
        ws.send(JSON.stringify({ type: "auth", token }));
        setWsConnected(true);
      }
    };
    ws.onclose = () => setWsConnected(false);
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        if (msg.type === "telemetry") {
          setTicks(msg.ticks);
          setKillSwitch(Boolean(msg.kill_switch));
          setBots(msg.bots || []);
          if (msg.equity !== undefined && msg.daily_pnl_pct !== undefined) {
            setAccount((prev) =>
              prev ? { ...prev, equity: String(msg.equity), daily_pnl_pct: String(msg.daily_pnl_pct) } : prev
            );
          }
        }
      } catch {
        // ignore malformed telemetry frames
      }
    };
    const timer = setInterval(loadWorkspace, 4500);
    return () => {
      clearInterval(timer);
      ws.close();
    };
  }, [user, loadWorkspace]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    try {
      const res = await apiFetch<{
        access_token: string;
        username: string;
        role: string;
        totp_enabled: boolean;
      }>("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          username,
          password,
          totp_code: totpCode.trim() ? totpCode.trim() : null,
        }),
      });
      setAuthToken(res.access_token);
      setPassword("");
      setTotpCode("");
      setUser({ username: res.username, role: res.role, totp_enabled: res.totp_enabled });
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Login failed");
    }
  };

  const handleLogout = () => {
    setAuthToken(null);
    setUser(null);
    setMfaSetupUri(null);
    setWorkspaceError(null);
  };

  const handleSetupMfa = async () => {
    try {
      const res = await apiFetch<{ otpauth_uri: string }>("/api/auth/mfa/setup", { method: "POST" });
      setMfaSetupUri(res.otpauth_uri);
      if (user) setUser({ ...user, totp_enabled: true });
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : "MFA setup error");
    }
  };

  const handleToggleKillSwitch = async () => {
    try {
      setWorkspaceError(null);
      const next = !killSwitch;
      const res = await apiFetch<{ global_active: boolean }>("/api/risk/kill-switch", {
        method: "POST",
        body: JSON.stringify({
          scope: "global",
          active: next,
          reason: next ? "Operator emergency halt from workspace" : "Operator resumed trading",
        }),
      });
      setKillSwitch(res.global_active);
      loadWorkspace();
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : "Failed to toggle kill-switch");
    }
  };

  const handlePlaceOrder = async (e: React.FormEvent) => {
    e.preventDefault();
    setOrderError(null);
    try {
      const idem = `ui-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
      const res = await apiFetch<{ decision: RiskGateDecision; order_ack: OrderAck | null }>(
        "/api/orders",
        {
          method: "POST",
          body: JSON.stringify({
            idempotency_key: idem,
            account_id: "paper-main",
            strategy_id: "manual-ticket",
            broker_id: "paper-universal",
            symbol: selectedSymbol,
            asset_class: selectedAssetClass,
            side: orderSide,
            order_type: orderType,
            quantity: orderQty,
            price: orderType === "limit" && limitPrice ? limitPrice : null,
          }),
        }
      );
      setLastOrderResult(res);
      loadWorkspace();
    } catch (err) {
      setOrderError(err instanceof Error ? err.message : "Order failed");
    }
  };

  const handleStartBot = async () => {
    try {
      setWorkspaceError(null);
      await apiFetch("/api/strategies/start", {
        method: "POST",
        body: JSON.stringify({
          strategy_id: `${stratType}-${selectedSymbol.toLowerCase()}`,
          strategy_type: stratType,
          symbol: selectedSymbol,
          asset_class: selectedAssetClass,
          broker_id: "paper-universal",
          mode: "paper",
          order_size: stratSize,
        }),
      });
      loadWorkspace();
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : "Failed to start bot");
    }
  };

  const handleStopBot = async (id: string) => {
    try {
      setWorkspaceError(null);
      await apiFetch(`/api/strategies/${id}/stop`, { method: "POST" });
      loadWorkspace();
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : "Failed to stop bot");
    }
  };

  const handleRunBacktest = async () => {
    try {
      setWorkspaceError(null);
      const res = await apiFetch<BacktestResult>("/api/backtest", {
        method: "POST",
        body: JSON.stringify({
          strategy_type: stratType,
          symbol: selectedSymbol,
          bars: 180,
          initial_capital: "10000",
          order_size: stratSize,
        }),
      });
      setBacktestRes(res);
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : "Backtest failed");
    }
  };

  const handleVerifyAudit = async () => {
    try {
      setWorkspaceError(null);
      const res = await apiFetch<{ valid: boolean; checked_events: number }>("/api/audit/verify");
      setAuditValid(res);
    } catch (err) {
      setWorkspaceError(err instanceof Error ? err.message : "Audit verification failed");
    }
  };

  const handleSaveConnector = async (e: React.FormEvent) => {
    e.preventDefault();
    setConnMsg(null);
    try {
      await apiFetch("/api/connectors", {
        method: "POST",
        body: JSON.stringify({
          broker_id: connBrokerId,
          label: connLabel,
          mode: "paper",
          api_key: connKey,
          api_secret: connSecret,
          permissions: "trade",
        }),
      });
      setConnKey("");
      setConnSecret("");
      setConnMsg({ text: "Encrypted with AES-256-GCM & stored in backend vault.", isError: false });
      loadWorkspace();
    } catch (err) {
      setConnMsg({
        text: err instanceof Error ? err.message : "Failed to save connector",
        isError: true,
      });
    }
  };

  if (!user) {
    return (
      <div className="login-wrapper">
        <form className="login-card" onSubmit={handleLogin}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <ShieldCheck size={28} color="#38bdf8" />
            <div>
              <h2 style={{ fontSize: 18, fontWeight: 700 }}>AegisTradeBot</h2>
              <p style={{ color: "var(--text-muted)", fontSize: 12 }}>
                Hardened Universal Multi-Broker Trading Workspace
              </p>
            </div>
          </div>

          <div>
            <label className="label">Username</label>
            <input
              className="input"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
            />
          </div>
          <div>
            <label className="label">Password</label>
            <input
              className="input"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
          </div>
          <div>
            <label className="label">TOTP MFA Code (if enabled)</label>
            <input
              className="input"
              placeholder="6-digit code"
              value={totpCode}
              onChange={(e) => setTotpCode(e.target.value)}
            />
          </div>
          {authError && (
            <div className="badge badge-red" style={{ borderRadius: 6, padding: "8px 10px" }}>
              {authError}
            </div>
          )}
          <button type="submit" className="btn btn-primary" style={{ padding: "10px 14px" }}>
            <Lock size={14} /> Authenticate (JWT in Memory)
          </button>
          <p style={{ fontSize: 11, color: "var(--text-muted)", textAlign: "center" }}>
            Zero client-side API secrets • AES-256-GCM Vault • Synchronous Risk Gate
          </p>
        </form>
      </div>
    );
  }

  return (
    <div className="app-shell">
      {/* Top Security & Control Bar */}
      <header className="topbar">
        <div className="brand">
          <ShieldCheck size={22} color="#38bdf8" />
          <span>AegisTradeBot</span>
          <span className="badge badge-blue">{tradingMode.toUpperCase()} MODE</span>
          <span className={`badge ${wsConnected ? "badge-green" : "badge-amber"}`}>
            <Activity size={11} /> {wsConnected ? "WS LIVE" : "POLLING"}
          </span>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <span className="badge">
            {user.username} ({user.role.toUpperCase()})
          </span>
          {!user.totp_enabled && (
            <button className="btn" onClick={handleSetupMfa}>
              <KeyRound size={13} /> Enable TOTP MFA
            </button>
          )}
          <button
            className={`btn ${killSwitch ? "btn-green" : "btn-red"}`}
            onClick={handleToggleKillSwitch}
          >
            <ShieldAlert size={14} />
            {killSwitch ? "RESUME (KILL-SWITCH ON)" : "EMERGENCY KILL-SWITCH"}
          </button>
          <button className="btn" onClick={handleLogout} title="Logout">
            <LogOut size={14} />
          </button>
        </div>
      </header>

      {workspaceError && (
        <div className="risk-banner" style={{ background: "rgba(239,68,68,0.14)", color: "#fecaca" }}>
          {workspaceError}
        </div>
      )}

      {mfaSetupUri && (
        <div className="risk-banner" style={{ background: "rgba(56,189,248,0.12)", color: "#bae6fd" }}>
          TOTP MFA Enabled! Add this URI to your Authenticator app:{" "}
          <span className="mono">{mfaSetupUri}</span>
        </div>
      )}

      {/* Main 3-Column Universal Workspace */}
      <main className="grid-workspace">
        {/* Column 1: Multi-Asset Market Feed & International Macro Calendar */}
        <section className="panel">
          <div className="panel-header">
            <span>Multi-Asset Market Feed (UTC / Decimal)</span>
            <span className="badge badge-green">{ticks.length} INSTRUMENTS</span>
          </div>
          <div className="panel-body">
            <table className="table">
              <thead>
                <tr>
                  <th>Symbol</th>
                  <th>Class</th>
                  <th>Bid</th>
                  <th>Ask</th>
                  <th>Age</th>
                </tr>
              </thead>
              <tbody>
                {ticks.map((t) => (
                  <tr
                    key={t.symbol}
                    style={{ cursor: "pointer" }}
                    onClick={() => {
                      setSelectedSymbol(t.symbol);
                      setSelectedAssetClass(t.asset_class);
                    }}
                  >
                    <td style={{ fontWeight: 700, color: selectedSymbol === t.symbol ? "var(--accent)" : undefined }}>
                      {t.symbol}
                    </td>
                    <td style={{ color: "var(--text-muted)" }}>{t.asset_class}</td>
                    <td className="mono">{t.bid}</td>
                    <td className="mono">{t.ask}</td>
                    <td className="mono" style={{ color: "var(--green)" }}>
                      {t.quote_age_ms}ms
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>

            <div>
              <div style={{ fontWeight: 600, marginBottom: 6, fontSize: 12 }}>
                International Macro & Volatility Guards
              </div>
              <table className="table">
                <thead>
                  <tr>
                    <th>UTC</th>
                    <th>Reg</th>
                    <th>Event</th>
                    <th>Impact</th>
                  </tr>
                </thead>
                <tbody>
                  {macro.map((m, i) => (
                    <tr key={i}>
                      <td className="mono">{m.time_utc}</td>
                      <td>{m.region}</td>
                      <td>{m.event}</td>
                      <td>
                        <span className={`badge ${m.impact === "CRITICAL" ? "badge-red" : "badge-amber"}`}>
                          {m.impact}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        {/* Column 2: Account KPIs, Risk-Gated Order Ticket & Strategy Lab */}
        <section className="panel">
          <div className="panel-header">
            <span>Execution & Strategy Engine</span>
            <span className="badge badge-blue">PRE-TRADE RISK GATE</span>
          </div>
          <div className="panel-body">
            {account && (
              <div className="kpi-row">
                <div className="kpi-card">
                  <div className="kpi-label">Equity (USD)</div>
                  <div className="kpi-val">${account.equity}</div>
                </div>
                <div className="kpi-card">
                  <div className="kpi-label">Daily PnL</div>
                  <div
                    className="kpi-val"
                    style={{ color: Number(account.daily_pnl_pct) >= 0 ? "var(--green)" : "var(--red)" }}
                  >
                    {account.daily_pnl_pct}%
                  </div>
                </div>
                <div className="kpi-card">
                  <div className="kpi-label">Margin Ratio</div>
                  <div className="kpi-val">{account.margin_ratio}</div>
                </div>
              </div>
            )}

            {/* Manual Order Ticket */}
            <form onSubmit={handlePlaceOrder} style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <div style={{ fontWeight: 600, fontSize: 12 }}>Risk-Gated Order Ticket</div>
              <div className="form-grid">
                <div>
                  <label className="label">Symbol</label>
                  <input className="input" value={selectedSymbol} readOnly />
                </div>
                <div>
                  <label className="label">Asset Class</label>
                  <input className="input" value={selectedAssetClass} readOnly />
                </div>
                <div>
                  <label className="label">Side</label>
                  <select
                    className="select"
                    value={orderSide}
                    onChange={(e) => setOrderSide(e.target.value as OrderSide)}
                  >
                    <option value="buy">BUY</option>
                    <option value="sell">SELL</option>
                  </select>
                </div>
                <div>
                  <label className="label">Order Type</label>
                  <select
                    className="select"
                    value={orderType}
                    onChange={(e) => setOrderType(e.target.value as OrderType)}
                  >
                    <option value="market">MARKET</option>
                    <option value="limit">LIMIT</option>
                  </select>
                </div>
                <div>
                  <label className="label">Quantity (Decimal)</label>
                  <input
                    className="input"
                    value={orderQty}
                    onChange={(e) => setOrderQty(e.target.value)}
                    required
                  />
                </div>
                {orderType === "limit" && (
                  <div>
                    <label className="label">Limit Price</label>
                    <input
                      className="input"
                      value={limitPrice}
                      onChange={(e) => setLimitPrice(e.target.value)}
                      required
                    />
                  </div>
                )}
              </div>
              <button
                type="submit"
                className={`btn ${orderSide === "buy" ? "btn-green" : "btn-red"}`}
              >
                Submit {orderSide.toUpperCase()} {selectedSymbol} through Risk Gate
              </button>
              {orderError && <div className="badge badge-red">{orderError}</div>}
              {lastOrderResult && (
                <div
                  style={{
                    background: "#0b101b",
                    border: "1px solid var(--border)",
                    borderRadius: 6,
                    padding: 8,
                    fontSize: 11,
                  }}
                >
                  <div>
                    Verdict:{" "}
                    <strong
                      style={{
                        color: lastOrderResult.decision.verdict === "ALLOW" ? "var(--green)" : "var(--red)",
                      }}
                    >
                      {lastOrderResult.decision.verdict}
                    </strong>{" "}
                    {lastOrderResult.decision.reject_code && `(${lastOrderResult.decision.reject_code})`}
                  </div>
                  {lastOrderResult.order_ack && (
                    <div className="mono" style={{ color: "var(--text-muted)" }}>
                      Fill: {lastOrderResult.order_ack.fill_price} | Fee: {lastOrderResult.order_ack.fee_paid} | Slip:{" "}
                      {lastOrderResult.order_ack.slippage_bps} bps
                    </div>
                  )}
                  <div className="mono" style={{ color: "var(--text-muted)", wordBreak: "break-all" }}>
                    Hash: {lastOrderResult.decision.audit_record.event_hash.slice(0, 28)}...
                  </div>
                </div>
              )}
            </form>

            {/* Autonomous Strategy & Backtest Lab */}
            <div style={{ borderTop: "1px solid var(--border)", paddingTop: 10, display: "flex", flexDirection: "column", gap: 8 }}>
              <div style={{ fontWeight: 600, fontSize: 12 }}>Autonomous Bot & Backtest Lab</div>
              <div className="form-grid">
                <div>
                  <label className="label">Strategy</label>
                  <select
                    className="select"
                    value={stratType}
                    onChange={(e) => setStratType(e.target.value as StrategyType)}
                  >
                    <option value="ema_cross">EMA Crossover</option>
                    <option value="rsi_reversion">RSI Mean Reversion</option>
                    <option value="dca_guard">DCA Dip Guard</option>
                    <option value="adaptive_regime">Adaptive Regime (ER + Z-Score)</option>
                  </select>
                </div>
                <div>
                  <label className="label">Order Size</label>
                  <input className="input" value={stratSize} onChange={(e) => setStratSize(e.target.value)} />
                </div>
              </div>
              <div style={{ display: "flex", gap: 8 }}>
                <button className="btn btn-primary" style={{ flex: 1 }} onClick={handleStartBot}>
                  <Play size={13} /> Start Paper Bot
                </button>
                <button className="btn" style={{ flex: 1 }} onClick={handleRunBacktest}>
                  <Terminal size={13} /> Run Backtest (180 Bars)
                </button>
              </div>

              {backtestRes && (
                <div className="kpi-card" style={{ fontSize: 11.5 }}>
                  <div>
                    Backtest <strong>{backtestRes.strategy_type}</strong>: Return{" "}
                    <strong style={{ color: Number(backtestRes.total_return_pct) >= 0 ? "var(--green)" : "var(--red)" }}>
                      {backtestRes.total_return_pct}%
                    </strong>{" "}
                    | Max DD: {backtestRes.max_drawdown_pct}% | Trades: {backtestRes.trade_count}
                    {backtestRes.win_rate_pct !== undefined && ` | Win: ${backtestRes.win_rate_pct}%`}
                    {backtestRes.sharpe_ratio !== undefined && ` | Sharpe: ${backtestRes.sharpe_ratio}`}
                  </div>
                </div>
              )}

              {bots.map((b) => (
                <div
                  key={b.strategy_id}
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    background: "#0b101b",
                    border: "1px solid var(--border)",
                    borderRadius: 6,
                    padding: "6px 8px",
                    fontSize: 11,
                  }}
                >
                  <div>
                    <strong>{b.strategy_id}</strong> ({b.last_signal}) — {b.orders_submitted} orders
                  </div>
                  {b.running && (
                    <button className="btn btn-red" style={{ padding: "3px 8px" }} onClick={() => handleStopBot(b.strategy_id)}>
                      <Square size={11} /> Stop
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Column 3: Cybersecurity Vault & Tamper-Evident WORM Audit Chain */}
        <section className="panel">
          <div className="panel-header">
            <span>Cybersecurity Vault & WORM Audit</span>
            <button className="btn" style={{ padding: "3px 8px" }} onClick={handleVerifyAudit}>
              <RefreshCw size={12} /> Verify Hash Chain
            </button>
          </div>
          <div className="panel-body">
            {auditValid && (
              <div className={`badge ${auditValid.valid ? "badge-green" : "badge-red"}`} style={{ padding: "7px 10px" }}>
                {auditValid.valid ? <CheckCircle2 size={14} /> : <AlertTriangle size={14} />}
                {auditValid.valid
                  ? `WORM Audit Chain INTACT (${auditValid.checked_events} events verified)`
                  : "TAMPER DETECTED IN AUDIT CHAIN!"}
              </div>
            )}

            {/* Encrypted Connector Vault */}
            <form onSubmit={handleSaveConnector} style={{ display: "flex", flexDirection: "column", gap: 7 }}>
              <div style={{ fontWeight: 600, fontSize: 12 }}>
                Encrypted Broker Connector Vault (AES-256-GCM)
              </div>
              <div className="form-grid">
                <input
                  className="input"
                  placeholder="broker-id"
                  value={connBrokerId}
                  onChange={(e) => setConnBrokerId(e.target.value)}
                  required
                />
                <input
                  className="input"
                  placeholder="Label"
                  value={connLabel}
                  onChange={(e) => setConnLabel(e.target.value)}
                  required
                />
                <input
                  className="input"
                  type="password"
                  placeholder="API Key (encrypted at rest)"
                  value={connKey}
                  onChange={(e) => setConnKey(e.target.value)}
                  required
                />
                <input
                  className="input"
                  type="password"
                  placeholder="API Secret (never sent back)"
                  value={connSecret}
                  onChange={(e) => setConnSecret(e.target.value)}
                  required
                />
              </div>
              <button type="submit" className="btn btn-primary">
                <Lock size={13} /> Encrypt & Store Credentials
              </button>
              {connMsg && (
                <div style={{ fontSize: 11, color: connMsg.isError ? "var(--red)" : "var(--green)" }}>
                  {connMsg.text}
                </div>
              )}
              {connectors.length > 0 && (
                <div style={{ fontSize: 11, color: "var(--text-muted)" }}>
                  Stored Vault Connectors:{" "}
                  {connectors.map((c) => (
                    <span key={c.broker_id} className="badge" style={{ marginRight: 4 }}>
                      {c.broker_id} ({c.permissions})
                    </span>
                  ))}
                </div>
              )}
            </form>

            {/* Hash-Chained Audit Log */}
            <div>
              <div style={{ fontWeight: 600, fontSize: 12, marginBottom: 6 }}>
                Append-Only Risk Gate Audit Ledger
              </div>
              <table className="table">
                <thead>
                  <tr>
                    <th>Seq</th>
                    <th>Verdict</th>
                    <th>Strategy</th>
                    <th>Hash</th>
                  </tr>
                </thead>
                <tbody>
                  {auditEvents.map((ev) => (
                    <tr key={ev.decision_id}>
                      <td className="mono">#{ev.seq}</td>
                      <td>
                        <span className={`badge ${ev.verdict === "ALLOW" ? "badge-green" : "badge-red"}`}>
                          {ev.verdict}
                        </span>
                      </td>
                      <td>{ev.strategy_id}</td>
                      <td className="mono" title={ev.event_hash}>
                        {ev.event_hash.slice(0, 12)}…
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      </main>

      <footer className="risk-banner">
        <strong>Risk Disclosure:</strong> Algorithmic trading involves market, slippage, latency, and API risks. No 0%
        risk bot exists. Default mode is PAPER/DRY-RUN. Powered by Belalingbi Steve (CyberAnonymat Project) •
        github.com/Belalingbi
      </footer>
    </div>
  );
}
