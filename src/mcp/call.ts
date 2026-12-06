/**
 * `tools/call` (criteria 8 and 9): the harness's tool name is looked up in its profile's tool lists;
 * the call goes to that connection with that connection's own credential, built from scratch, and
 * only if the authorization point still allows it when the request is about to be sent.
 */
import { ProtocolError, ProtocolErrorCode } from "@modelcontextprotocol/server";
import { forms, redact } from "../connections/redact";
import { EgressError } from "../egress/error";
import { logError } from "../log/logger";
import { findTool, type CatalogDeps } from "./catalog";
import { Unavailable } from "./credentials";
import { errorResult, forwardResult } from "./result";
import { dropClient, clientFor, Refused, scopes, type Scope } from "./upstream";

type Json = Record<string, unknown>;

/** What the handler knows about the request being served. */
export interface RequestScope {
  grantId: string;
  profileId: string;
  /** The harness's own token: never sent anywhere, and a call that carries it is refused. */
  bearer: string;
  upstreamMs: { value: number };
  /** For the metadata log. */
  outcome: { code?: string; connection?: string; nameLength?: number };
}

interface CallContext {
  mcpReq: { signal: AbortSignal; notify(notification: unknown): Promise<void> };
}

const CALL_TIMEOUT_MS = 300_000;

/** True when the arguments, serialised, hold the harness's token in any form criterion 9 names. */
export function carriesToken(args: unknown, bearer: string): boolean {
  if (args === undefined || bearer === "") return false;
  const text = JSON.stringify(args) ?? "";
  // The secret part alone is enough to refuse: it is what makes the token a credential.
  const secret = bearer.split(":")[2] ?? bearer;
  return [...forms(bearer), ...forms(secret)].some((form) => text.includes(form));
}

const refusal = () => new ProtocolError(ProtocolErrorCode.InvalidParams, "Unknown tool");

export async function callTool(
  deps: CatalogDeps,
  scope: RequestScope,
  params: { name: string; arguments?: Json; _meta?: Json },
  ctx: CallContext,
): Promise<Json> {
  const { outcome } = scope;
  outcome.nameLength = params.name.length;
  // Before anything else, so nothing of it is looked up, sent or recorded.
  if (carriesToken(params.arguments, scope.bearer)) {
    outcome.code = "bearer_in_arguments";
    return errorResult("The arguments contain this gateway's own access token. The call was not made.");
  }
  const ran = await deps.state.calls.run(() => dispatch(deps, scope, params, ctx));
  if (ran === null) {
    outcome.code = "busy";
    return errorResult("The gateway is busy with other tool calls. Try again shortly.");
  }
  return ran;
}

async function dispatch(
  deps: CatalogDeps,
  scope: RequestScope,
  params: { name: string; arguments?: Json; _meta?: Json },
  ctx: CallContext,
): Promise<Json> {
  const { outcome } = scope;
  const found = await findTool(deps, scope.profileId, params.name);
  if (!found) {
    outcome.code = "unknown_tool";
    throw refusal();
  }
  const { connection, upstreamName } = found;
  outcome.connection = connection.label;

  let acquired;
  try {
    acquired = await deps.state.credentials.acquire({ sql: deps.storage.sql, keks: deps.keks }, connection, ctx.mcpReq.signal);
  } catch (error) {
    if (error instanceof Unavailable) {
      outcome.code = error.reason;
      return errorResult(error.message);
    }
    throw error;
  }

  const call: Scope = {
    kind: "call",
    connection,
    acquired,
    principal: { grantId: scope.grantId, profileId: scope.profileId },
    refused: false,
    upstreamMs: scope.upstreamMs,
  };
  const harnessToken = params._meta?.progressToken;
  const pending: Promise<unknown>[] = [];
  try {
    const result = await scopes.run(call, async () => {
      const client = await clientFor(deps, connection);
      return client.request(
        { method: "tools/call", params: { name: upstreamName, arguments: params.arguments ?? {} } },
        {
          signal: ctx.mcpReq.signal,
          timeout: CALL_TIMEOUT_MS,
          // This invocation's own upstream progress token: the SDK mints one per request.
          onprogress: (progress: { progress: number; total?: number; message?: string }) => {
            if (typeof harnessToken !== "string" && typeof harnessToken !== "number") return;
            const clean = redact(progress, call.acquired.secrets);
            pending.push(
              ctx.mcpReq
                .notify({
                  method: "notifications/progress",
                  params: { progressToken: harnessToken, progress: clean.progress, total: clean.total, message: clean.message },
                })
                .catch(() => {}),
            );
          },
        } as never,
      );
    });
    await Promise.all(pending);
    if ((result as Json | null)?.resultType === "input_required") {
      outcome.code = "upstream_input";
      return errorResult(`Connection ${connection.label} asked for input, which this gateway does not pass on. The call was not completed.`);
    }
    outcome.code = "ok";
    return forwardResult(result, call.acquired.secrets);
  } catch (error) {
    await Promise.allSettled(pending);
    if (call.refused || error instanceof Refused) {
      outcome.code = "refused";
      throw refusal();
    }
    // The sign-in ended while the call was made (the upstream refused its refresh token).
    const unavailable = call.unavailable ?? (error instanceof Unavailable ? error : undefined);
    if (unavailable) {
      outcome.code = unavailable.reason;
      return errorResult(unavailable.message);
    }
    if (isProtocolError(error) && error.code === ProtocolErrorCode.MissingRequiredClientCapability) {
      // The upstream wants to ask the harness something (elicitation, sampling, roots): not passed on.
      outcome.code = "upstream_input";
      return errorResult(`Connection ${connection.label} asked for input, which this gateway does not pass on. The call was not completed.`);
    }
    if (isProtocolError(error)) {
      outcome.code = "upstream_error";
      const clean = redact({ message: error.message, data: error.data }, call.acquired.secrets);
      throw new ProtocolError(error.code, String(clean.message), clean.data);
    }
    const egress = call.egress ?? (error instanceof EgressError ? error : undefined);
    logError(error, { code: "call_failed" });
    dropClient(deps, connection);
    outcome.code = egress ? `egress_${egress.code}`.replace(/[^a-z0-9_]/g, "_") : "upstream_failed";
    return errorResult(`Connection ${connection.label} did not answer: ${egress ? egress.code : "the request failed"}.`);
  }
}

function isProtocolError(error: unknown): error is { code: number; message: string; data?: unknown } {
  return error instanceof Error && typeof (error as { code?: unknown }).code === "number" && error.name === "ProtocolError";
}
