export type AssetClass = "equities" | "crypto" | "derivatives";
export type OrderSide = "buy" | "sell";
export type OrderType = "market" | "limit" | "stop" | "stop_limit";
export type TimeInForce = "GTC" | "IOC" | "FOK" | "DAY";
export type BrokerMode = "dry_run" | "paper" | "live";

export interface CanonicalSymbol {
  raw: string;
  canonical: string;
  assetClass: AssetClass;
  tickSize: string;
  lotSize: string;
}

export interface OrderRequest {
  idempotencyKey: string;
  strategyId: string;
  symbol: string;
  side: OrderSide;
  type: OrderType;
  quantity: string;
  price?: string;
  stopPrice?: string;
  timeInForce: TimeInForce;
  reduceOnly?: boolean;
  maxSlippageBps?: number;
}

export interface OrderAck {
  client_order_id: string;
  broker_order_id: string;
  status: "accepted" | "filled" | "rejected" | "pending_cancel";
  timestamp_utc: string;
  fill_price?: string | null;
  fee_paid?: string | null;
  slippage_bps?: string | null;
  reject_reason?: string | null;
}

export interface RiskGateDecision {
  decision_id: string;
  idempotency_key: string;
  strategy_id: string;
  account_id: string;
  asset_class: AssetClass;
  verdict: "ALLOW" | "REJECT" | "REPLAY_CACHED";
  reject_code: string | null;
  reject_reason: string | null;
  evaluated_at_utc: string;
  audit_record: {
    event_hash: string;
    prev_hash: string;
    order_request_digest: string;
    broker_mode: BrokerMode;
    risk_snapshot: {
      equity: string;
      daily_pnl_pct: string;
      projected_leverage: string;
      market_data_age_ms: number;
      clock_skew_ms: number;
      estimated_slippage_bps: number;
    };
  };
}

export interface MarketTick {
  symbol: string;
  asset_class: AssetClass;
  bid: string;
  ask: string;
  last: string;
  depth: string;
  quote_age_ms: number;
  ts_utc: string;
}

export interface PositionView {
  symbol: string;
  asset_class: AssetClass;
  quantity: string;
  avg_entry_price: string;
  mark_price: string;
  unrealized_pnl: string;
}

export interface AccountSnapshotView {
  account_id: string;
  currency: string;
  equity: string;
  available_margin: string;
  daily_pnl_pct: string;
  margin_ratio: string;
  in_liquidation_watch: boolean;
  positions: PositionView[];
  timestamp_utc: string;
}
