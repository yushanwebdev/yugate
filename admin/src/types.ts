// Shapes returned by the admin API (see crates/core/src/admin*.rs).

export type Status = "pending" | "unauthorized" | "active" | "suspended";

export interface Pin {
  resource: string;
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  registration_endpoint: string | null;
  scopes: string[];
}

export interface Connection {
  id: string;
  alias: string;
  url: string;
  trust: "trusted" | "untrusted";
  ttl_ms: number;
  status: Status;
  auth: "none" | "static" | "dcr" | "cimd";
  scopes: string[];
  pin: Pin | null;
  client_id: string | null;
  needs_reauth: boolean;
  private_source: boolean;
  typed_confirmation_required: string | null;
}

export interface ToolSnapshot {
  hash: string;
  name: string;
  definition: Record<string, unknown>;
  approved: boolean;
  replaces: string | null;
}

export interface Constraint {
  pointer: string;
  rule: string;
  [k: string]: unknown;
}

export interface ToolBinding {
  name: string;
  hash: string;
  constraints: Constraint[];
}

export interface ConnBinding {
  connection_id: string;
  tools: ToolBinding[];
}

export interface ProfileVersion {
  name: string;
  version: number;
  description: string;
  active: boolean;
  bindings: ConnBinding[];
}

export interface DcrClient {
  client_id: string;
  client_name: string;
  redirect_uris: string[];
  approved: boolean;
}

export interface Grant {
  id: string;
  client_id: string;
  profile: string;
  version: number;
  created_at: number;
  last_used_at: number;
  status: "active" | "revoked";
}

export interface AuditRow {
  id: number;
  call_id: string;
  phase: "intent" | "result";
  at_ms: number;
  grant_id: string;
  client_id: string;
  profile: string;
  profile_version: number;
  tool: string;
  connection_id: string | null;
  args_bytes: number;
  outcome: unknown;
  result_bytes: number | null;
}
