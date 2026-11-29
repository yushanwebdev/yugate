// Small helpers shared by the spike. Nothing here is production code.

export interface Env {
  STATE: DurableObjectNamespace;
  PUBLIC_ORIGIN: string;
  REQUIRE_ACCESS: string;
  SPIKE_KEY: string;
  EXPORT_TOKEN: string;
}

export const MODERN = "2026-07-28";
export const LEGACY_SUPPORTED = ["2025-11-25", "2025-06-18", "2025-03-26"];
export const ACCESS_TOKEN_TTL_S = 300; // 5 minutes so refreshes happen without waiting
export const CODE_TTL_S = 60;
export const PENDING_TTL_S = 600;
export const CIMD_MAX_BYTES = 5 * 1024;
export const RECORD_BODY_MAX = 64 * 1024;

export function randomToken(bytes = 32): string {
  const b = new Uint8Array(bytes);
  crypto.getRandomValues(b);
  return b64url(b);
}

export function b64url(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64(b: Uint8Array): string {
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}

export function unb64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function sha256b64url(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return b64url(new Uint8Array(d));
}

export function now(): number {
  return Date.now();
}

export function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...headers },
  });
}

export function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/** AES-GCM with the spike-only key. Output: enc:v1:<iv b64>:<ct b64>. */
export class Sealer {
  private key: Promise<CryptoKey>;
  constructor(rawB64: string) {
    const raw = unb64(rawB64);
    if (raw.length !== 32) throw new Error("SPIKE_KEY must be 32 bytes, base64");
    this.key = crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt"]);
  }
  async seal(plain: string): Promise<string> {
    const iv = new Uint8Array(12);
    crypto.getRandomValues(iv);
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      await this.key,
      new TextEncoder().encode(plain),
    );
    return `enc:v1:${b64(iv)}:${b64(new Uint8Array(ct))}`;
  }
}

/** Decode a JWT payload without verifying it (Access enforces at the edge). */
export function peekJwt(jwt: string | null): Record<string, unknown> | null {
  if (!jwt) return null;
  const part = jwt.split(".")[1];
  if (!part) return null;
  try {
    const pad = part.replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(new TextDecoder().decode(unb64(pad + "===".slice((pad.length + 3) % 4))));
  } catch {
    return null;
  }
}

/** Decode the MCP Base64 header sentinel (=?base64?...?=). */
export function decodeSentinel(v: string): string {
  const m = /^=\?base64\?([A-Za-z0-9+/=]*)\?=$/.exec(v);
  if (!m) return v;
  return new TextDecoder().decode(unb64(m[1] ?? ""));
}
