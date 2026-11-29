// The three MCP endpoints:
//   /mcp         dual-era: initialize means legacy, per-request _meta means modern
//   /mcp-modern  2026-07-28 only
//   /mcp-legacy  2025-11-25 and earlier only (stateless: no session ids)
// Nothing here mints a session id on either era.

import type { GrantContext, Notes, SpikeState } from "./state";
import { DOTTED_NAME, findTool, listTools, mcpHeaderParams } from "./tools";
import { LEGACY_SUPPORTED, MODERN, decodeSentinel, json, sleep } from "./util";

export type McpPath = "/mcp" | "/mcp-modern" | "/mcp-legacy";
type Era = "modern" | "legacy";

const SERVER_INFO = { name: "yugate-spike1-recorder", version: "0.0.0" };
const INSTRUCTIONS = "Spike recorder. Tools exist only to observe client behaviour.";
const META_VERSION = "io.modelcontextprotocol/protocolVersion";

interface RpcRequest {
  jsonrpc?: unknown;
  id?: string | number | null;
  method?: unknown;
  params?: Record<string, unknown>;
}

function rpcError(id: RpcRequest["id"], code: number, message: string, status: number, data?: unknown, headers: Record<string, string> = {}) {
  return json({ jsonrpc: "2.0", ...(id === undefined ? {} : { id }), error: { code, message, ...(data === undefined ? {} : { data }) } }, status, headers);
}

function rpcResult(id: RpcRequest["id"], result: unknown) {
  return json({ jsonrpc: "2.0", id, result });
}

export async function handleMcp(req: Request, path: McpPath, notes: Notes, st: SpikeState): Promise<Response> {
  const h = (k: string) => req.headers.get(k);
  const mcpParams: Record<string, string> = {};
  for (const [k, v] of req.headers) if (k.startsWith("mcp-param-")) mcpParams[k] = v;
  notes.mcp = {
    path,
    protocol_version_header: h("mcp-protocol-version"),
    mcp_method: h("mcp-method"),
    mcp_name: h("mcp-name"),
    mcp_params: mcpParams,
    session_id: h("mcp-session-id"),
    last_event_id: h("last-event-id"),
    accept: h("accept"),
    origin: h("origin"),
  };

  if (req.method === "GET" || req.method === "DELETE") {
    notes.mcp_get_or_delete = req.method;
    return json({ error: "method_not_allowed" }, 405, { allow: "POST" });
  }
  if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405, { allow: "POST" });

  const grant = await st.grantFromBearer(req, notes);
  if (!grant) {
    const origin = st.origin;
    const err = notes.bearer === "expired" || notes.bearer === "unknown" || notes.bearer === "revoked" ? ', error="invalid_token"' : "";
    return json({ error: "unauthorized" }, 401, {
      "www-authenticate": `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource${path}", scope="mcp"${err}`,
    });
  }
  if (grant.resource && grant.resource !== `${st.origin}${path}`) {
    notes.audience_mismatch = { token_resource: grant.resource, endpoint: path };
  }

  let msg: RpcRequest;
  try {
    const parsed = (await req.json()) as unknown;
    if (Array.isArray(parsed)) {
      notes.batch = true;
      return rpcError(undefined, -32600, "Batches are not supported", 400);
    }
    msg = parsed as RpcRequest;
  } catch {
    return rpcError(undefined, -32700, "Parse error", 400);
  }
  const method = typeof msg.method === "string" ? msg.method : "";
  const meta = (msg.params?._meta ?? {}) as Record<string, unknown>;
  const metaVersion = typeof meta[META_VERSION] === "string" ? (meta[META_VERSION] as string) : null;
  const isNotification = msg.id === undefined;
  notes.rpc = { method, id: msg.id ?? null, notification: isNotification, meta_version: metaVersion };
  notes.client_info =
    meta["io.modelcontextprotocol/clientInfo"] ?? (method === "initialize" ? msg.params?.clientInfo : undefined) ?? null;
  if (method === "initialize") notes.initialize_params = msg.params ?? null;

  // ---- choose the era
  let era: Era;
  if (path === "/mcp-modern") era = "modern";
  else if (path === "/mcp-legacy") {
    if (method !== "initialize" && metaVersion) {
      // A legacy-only server does not understand per-request _meta. Answer
      // the way a modern client's fallback expects: 400 without a modern error.
      notes.legacy_endpoint_rejected_modern = true;
      return rpcError(msg.id ?? undefined, -32600, "Bad Request: this server requires initialize", 400);
    }
    era = "legacy";
  } else era = method === "initialize" || !metaVersion ? "legacy" : "modern";
  notes.era = era;

  if (isNotification) return new Response(null, { status: 202 });

  return era === "modern" ? modern(req, msg, method, metaVersion, notes, st, grant, path) : legacy(req, msg, method, notes, st, grant, path);
}

// ------------------------------------------------------------ modern era

async function modern(
  req: Request,
  msg: RpcRequest,
  method: string,
  metaVersion: string | null,
  notes: Notes,
  st: SpikeState,
  grant: GrantContext,
  path: McpPath,
): Promise<Response> {
  const id = msg.id ?? null;
  const headerVersion = req.headers.get("mcp-protocol-version");
  const headerMethod = req.headers.get("mcp-method");
  const mismatch = (why: string) => {
    notes.header_mismatch = why;
    return rpcError(id, -32020, `Header mismatch: ${why}`, 400);
  };

  if (!headerVersion) return mismatch("MCP-Protocol-Version header missing");
  if (!headerMethod) return mismatch("Mcp-Method header missing");
  if (metaVersion !== headerVersion) return mismatch(`MCP-Protocol-Version '${headerVersion}' does not match _meta '${metaVersion}'`);
  if (headerVersion !== MODERN) {
    notes.unsupported_version = headerVersion;
    return rpcError(id, -32022, "Unsupported protocol version", 400, { requested: headerVersion, supported: [MODERN] });
  }
  if (headerMethod !== method) return mismatch(`Mcp-Method '${headerMethod}' does not match body '${method}'`);

  const complete = (r: Record<string, unknown>) => rpcResult(id, { resultType: "complete", ...r });

  switch (method) {
    case "server/discover":
      return complete({
        supportedVersions: [MODERN],
        capabilities: { tools: {} },
        _meta: { "io.modelcontextprotocol/serverInfo": SERVER_INFO },
        instructions: INSTRUCTIONS,
        ttlMs: 60_000,
        cacheScope: "private",
      });
    case "ping":
      return complete({});
    case "tools/list":
      notes.tools_listed = listTools(grant.bigList).length;
      return complete({ tools: listTools(grant.bigList), ttlMs: 60_000, cacheScope: "private" });
    case "tools/call": {
      const name = String(msg.params?.name ?? "");
      const headerName = req.headers.get("mcp-name");
      if (!headerName) return mismatch("Mcp-Name header missing");
      if (decodeSentinel(headerName) !== name) return mismatch(`Mcp-Name does not match params.name`);
      const tool = findTool(name, grant.bigList);
      if (tool) {
        const args = (msg.params?.arguments ?? {}) as Record<string, unknown>;
        for (const [hdr, propPath] of mcpHeaderParams(tool)) {
          let v: unknown = args;
          for (const k of propPath) v = v && typeof v === "object" ? (v as Record<string, unknown>)[k] : undefined;
          const sent = req.headers.get(`mcp-param-${hdr.toLowerCase()}`);
          if (v === undefined || v === null) continue;
          if (sent === null) return mismatch(`Mcp-Param-${hdr} missing`);
          if (decodeSentinel(sent) !== String(v)) return mismatch(`Mcp-Param-${hdr} does not match body`);
        }
      }
      return callTool(req, msg, name, "modern", notes, st, grant, path);
    }
    default:
      notes.unknown_method = method;
      return rpcError(id, -32601, "Method not found", 404);
  }
}

// ------------------------------------------------------------ legacy era

async function legacy(
  req: Request,
  msg: RpcRequest,
  method: string,
  notes: Notes,
  st: SpikeState,
  grant: GrantContext,
  path: McpPath,
): Promise<Response> {
  const id = msg.id ?? null;
  // Missing header means 2025-03-26 (Streamable HTTP allows this).
  notes.legacy_version = req.headers.get("mcp-protocol-version") ?? "2025-03-26 (assumed)";
  switch (method) {
    case "initialize": {
      const requested = String(msg.params?.protocolVersion ?? "");
      const negotiated = LEGACY_SUPPORTED.includes(requested) ? requested : LEGACY_SUPPORTED[0]!;
      notes.negotiated = { requested, negotiated };
      // No Mcp-Session-Id: the legacy path is stateless.
      return rpcResult(id, {
        protocolVersion: negotiated,
        capabilities: { tools: { listChanged: false } },
        serverInfo: SERVER_INFO,
        instructions: INSTRUCTIONS,
      });
    }
    case "ping":
      return rpcResult(id, {});
    case "tools/list":
      notes.tools_listed = listTools(grant.bigList).length;
      return rpcResult(id, { tools: listTools(grant.bigList) });
    case "tools/call":
      return callTool(req, msg, String(msg.params?.name ?? ""), "legacy", notes, st, grant, path);
    default:
      notes.unknown_method = method;
      return rpcError(id, -32601, "Method not found", 200);
  }
}

// --------------------------------------------------------------- tools

async function callTool(
  req: Request,
  msg: RpcRequest,
  name: string,
  era: Era,
  notes: Notes,
  st: SpikeState,
  grant: GrantContext,
  path: McpPath,
): Promise<Response> {
  const id = msg.id ?? null;
  const args = (msg.params?.arguments ?? {}) as Record<string, unknown>;
  notes.tool = name;
  const text = (t: string, isError = false) =>
    rpcResult(id, { ...(era === "modern" ? { resultType: "complete" } : {}), content: [{ type: "text", text: t }], ...(isError ? { isError } : {}) });

  if (!findTool(name, grant.bigList)) return rpcError(id, -32602, `Unknown tool: ${name}`, era === "modern" ? 400 : 200);

  switch (name) {
    case "echo":
      return text(String(args.text ?? ""));
    case "toggle_big_list": {
      const on = args.on === true;
      st.setBigList(grant.familyId, on);
      return text(`Big tool list is now ${on ? "on" : "off"}. List tools again to see the change.`);
    }
    case "needs_scope": {
      const origin = st.origin;
      notes.insufficient_scope_sent = true;
      return rpcError(id, -32600, "insufficient_scope", 403, undefined, {
        "www-authenticate": `Bearer error="insufficient_scope", scope="mcp mcp:extra", resource_metadata="${origin}/.well-known/oauth-protected-resource${path}"`,
      });
    }
    case "header_echo":
      notes.header_echo_param = req.headers.get("mcp-param-region");
      return text(`region=${String(args.region ?? "")}`);
    case DOTTED_NAME:
      return text("The dotted tool was called. Note how the client displayed its name.");
    case "slow_progress":
      return slowProgress(req, msg, args, era, notes, st);
    default:
      return text("Filler tool called. It does nothing.");
  }
}

function slowProgress(req: Request, msg: RpcRequest, args: Record<string, unknown>, era: Era, notes: Notes, st: SpikeState): Response | Promise<Response> {
  const steps = clamp(Number(args.steps ?? 5), 1, 20);
  const delay = clamp(Number(args.delay_ms ?? 1000), 0, 5000);
  const meta = (msg.params?._meta ?? {}) as Record<string, unknown>;
  const progressToken = meta.progressToken as string | number | undefined;
  const id = msg.id ?? null;
  const final = { jsonrpc: "2.0", id, result: { ...(era === "modern" ? { resultType: "complete" } : {}), content: [{ type: "text", text: `Finished ${steps} steps.` }] } };
  const wantsSse = (req.headers.get("accept") ?? "").includes("text/event-stream");
  notes.slow_progress = { steps, delay, progress_token: progressToken ?? null, sse: wantsSse };

  if (!wantsSse) {
    return sleep(steps * delay).then(() => json(final));
  }

  const { readable, writable } = new TransformStream<Uint8Array, Uint8Array>();
  const writer = writable.getWriter();
  const enc = new TextEncoder();
  const started = Date.now();
  const outcome: Record<string, unknown> = { family_id: null, steps, events: 0 };
  const send = async (obj: unknown) => {
    await writer.write(enc.encode(`event: message\ndata: ${JSON.stringify(obj)}\n\n`));
    outcome.events = Number(outcome.events) + 1;
  };
  (async () => {
    try {
      for (let i = 1; i <= steps; i++) {
        await sleep(delay);
        if (progressToken !== undefined) {
          await send({ jsonrpc: "2.0", method: "notifications/progress", params: { progressToken, progress: i, total: steps, message: `step ${i}/${steps}` } });
        } else {
          await writer.write(enc.encode(":\n\n")); // keep-alive comment, so aborts are detected
        }
      }
      await send(final);
      await writer.close();
      outcome.result = "completed";
    } catch (e) {
      outcome.result = "aborted";
      outcome.error = String(e);
    }
    outcome.ms = Date.now() - started;
    await st.recordOutcome("sse_outcome", { ...outcome, client_id: notes.client_id, rpc_id: id });
  })();

  return new Response(readable, {
    headers: { "content-type": "text/event-stream", "cache-control": "no-store", "x-accel-buffering": "no" },
  });
}

function clamp(n: number, lo: number, hi: number): number {
  return Number.isFinite(n) ? Math.min(hi, Math.max(lo, Math.trunc(n))) : lo;
}
