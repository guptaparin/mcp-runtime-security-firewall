/** Shapes returned by the daemon's admin API. */
export type Json = unknown;

export type Thresholds = { high: number; medium: number; description: number };

export type WireEvent = {
  id: number;
  seq: number | null;
  ts: number;
  server: string;
  session: string;
  kind: string;
  tool: string | null;
  action: "allow" | "block";
  decision: "allow" | "block" | "redact";
  reason: string;
  latency_ms: number;
  layers: Record<string, unknown>;
  ml_score: number | null;
  thresholds: Thresholds | null;
  raw: Json;
  forwarded: Json;
  wire: Json | null;
  redacted: Json;
};

export type Status = {
  model: string | null;
  policy_digest: string;
  receipts: number;
  thresholds: Thresholds;
};

export type ToolPin = {
  server_id: string;
  server: string;
  tool: string;
  hash: string;
  current_hash: string;
  definition: Json;
  current_definition: Json;
  status: "approved" | "pending" | "quarantined" | "revoked";
  reason: string;
  updated: number;
};

export type Approval = {
  id: string;
  session: string;
  server: string;
  tool: string;
  arguments: Json | null;
  reason: string;
  ts: number | null;
};

export type ChainReport = { ok: boolean; count: number; problems: string[] };

export type PolicyDoc = { text: string; digest: string; active_digest: string; path: string; error: string };
