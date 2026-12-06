// A gateway whose upstreams are OAuth fakes, and an owner who signs connections in through the real
// routes: admin ticket, passkey on the ticket page, upstream authorization, callback (plan step 8).
import { createAdminSession } from "../../src/admin/session";
import { addMember, profileId } from "../../src/profiles/store";
import { SESSION_COOKIE } from "../../src/passkeys/session";
import { ISSUER } from "../helpers";
import { withGateway, type Gw } from "../mcp/helpers";
import { FakeOAuth } from "./oauth-upstream";

let current: Gw | null = null;
/** Rows of the gateway `withOAuth` is running (one at a time per file). */
export const rows = <T extends Record<string, SqlStorageValue> = Record<string, SqlStorageValue>>(query: string, ...args: unknown[]): T[] => {
  if (!current) throw new Error("rows outside withOAuth");
  return current.rows<T>(query, ...args);
};
export const FLOW_COOKIE = "__Host-yg_f";
export const PRE = { id: "pre-registered-client", secret: "pre-registered-secret-canary" };

export interface Ctx {
  gw: Gw;
  oauth: FakeOAuth;
  /** The admin API with a live admin session. */
  admin(path: string, body?: unknown, bearer?: string | null): Promise<{ status: number; body: Record<string, any>; headers: Headers }>; // eslint-disable-line @typescript-eslint/no-explicit-any
  /**
   * Adds an OAuth connection and puts it in its profiles at once, as an owner who has confirmed it would.
   * The admin API itself saves an OAuth connection in no profile (`ctx.admin("/admin/connections", ...)`).
   */
  add(label: string, extra?: Record<string, unknown>, url?: string): Promise<{ id: string; status: number; body: Record<string, any> }>; // eslint-disable-line @typescript-eslint/no-explicit-any
  /** The single-use link `yugate connection signin <label>` prints. */
  ticket(label: string): Promise<string>;
  /** The ticket page's passkey step: the upstream authorization URL the browser is sent to. */
  begin(ticketUrl: string): Promise<{ status: number; redirectTo?: URL; cookie?: string; body: Record<string, any> }>; // eslint-disable-line @typescript-eslint/no-explicit-any
  /** The upstream approves as `account`; the browser's callback request goes to the gateway. */
  finish(redirectTo: URL, account: string, options?: { cookies?: boolean; path?: string; edit?: (url: URL) => void }): Promise<Response>;
  /** The whole sign-in as `account`. */
  signIn(label: string, account: string): Promise<Response>;
  connection(label: string): Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
  flows(): Array<Record<string, any>>; // eslint-disable-line @typescript-eslint/no-explicit-any
}

export function withOAuth<T>(fn: (ctx: Ctx) => Promise<T>, options: { origin?: string } = {}): Promise<T> {
  return withGateway(async (gw) => {
    current = gw;
    const { owner } = gw;
    const oauth = new FakeOAuth(options.origin);
    const host = new URL(oauth.origin).hostname;
    const prior = owner.instance.mcp.transport;
    const mine = (input: RequestInfo | URL, init?: RequestInit) => oauth.fetch(input, init);
    owner.instance.mcp.transport = (destination, kind) => {
      const url = "origin" in destination ? destination.origin : destination.url;
      return new URL(url).hostname === host ? mine : prior(destination, kind);
    };
    owner.instance.mcp.anonymous = mine as typeof fetch;
    const session = await createAdminSession(owner.state.storage.sql);
    const admin: Ctx["admin"] = async (path, body, bearer = session) => {
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (bearer !== null) headers.Authorization = `Bearer ${bearer}`;
      const response = await owner.instance.fetch(
        new Request(ISSUER + path, { method: body === undefined ? "GET" : "POST", headers, body: body === undefined ? undefined : JSON.stringify(body) }),
      );
      return { status: response.status, body: (await response.json().catch(() => ({}))) as Record<string, any>, headers: response.headers }; // eslint-disable-line @typescript-eslint/no-explicit-any
    };
    const connection = (label: string) => gw.rows("SELECT * FROM connections WHERE label = ?", label)[0] as Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
    const ctx: Ctx = {
      gw, oauth, admin, connection,
      flows: () => gw.rows("SELECT * FROM upstream_flows ORDER BY rowid") as Array<Record<string, any>>, // eslint-disable-line @typescript-eslint/no-explicit-any
      async add(label, extra = {}, url = oauth.resource) {
        const answer = await admin("/admin/connections", { label, url, auth: "oauth", ...extra });
        const id = (connection(label)?.id as string) ?? "";
        if (answer.status === 201) {
          // As if confirmed: the connection is no longer pending, so the profiles may take it.
          owner.state.storage.sql.exec("UPDATE connections SET pending_profiles = NULL WHERE id = ?", id);
          for (const name of (extra.profiles as string[] | undefined) ?? ["default"]) {
            const profile = profileId(owner.state.storage.sql, name);
            if (profile !== null) addMember(owner.state.storage.sql, profile, id);
          }
        }
        return { id, status: answer.status, body: answer.body };
      },
      async ticket(label) {
        const answer = await admin("/admin/connections/signin", { label });
        if (answer.status !== 200) throw new Error(`signin ticket: ${answer.status} ${JSON.stringify(answer.body)}`);
        return answer.body.url as string;
      },
      async begin(ticketUrl) {
        const ticket = new URL(ticketUrl).searchParams.get("ticket") as string;
        const challenge = await owner.post("/connections/signin/challenge", { ticket });
        if (challenge.status !== 200) return { status: challenge.status, body: (await challenge.json().catch(() => ({}))) as Record<string, any> }; // eslint-disable-line @typescript-eslint/no-explicit-any
        const { challenge: value } = await challenge.json<{ challenge: string }>();
        const start = await owner.post("/connections/signin/start", { ticket, response: await owner.key.assert(value) });
        const body = (await start.json().catch(() => ({}))) as Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
        return {
          status: start.status, body,
          redirectTo: typeof body.redirectTo === "string" ? new URL(body.redirectTo) : undefined,
          cookie: owner.cookies.get(FLOW_COOKIE),
        };
      },
      async finish(redirectTo, account, { cookies = true, path, edit } = {}) {
        const back = await oauth.authorize(redirectTo, account);
        edit?.(back);
        return owner.get(path ?? back.pathname + back.search, { cookies });
      },
      async signIn(label, account) {
        const started = await ctx.begin(await ctx.ticket(label));
        if (!started.redirectTo) throw new Error(`begin: ${started.status} ${JSON.stringify(started.body)}`);
        return ctx.finish(started.redirectTo, account);
      },
    };
    void SESSION_COOKIE;
    return fn(ctx);
  });
}
