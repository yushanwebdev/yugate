// Plan step 4 (criteria 3, 4, 10 authorization cases): what needs no network or browser.
// Client ID Metadata Documents and the browser are checked in test/e2e/authorize/run.mjs.
import { describe, expect, it, vi } from "vitest";
import { KeyedLock, Slots } from "../../src/authorize/concurrency";
import type { AuthorizeState } from "../../src/authorize/state";
import { SqliteKV } from "../../src/db/oauth-kv";
import { egressConfig } from "../../src/egress/config";
import { createProfile, profileId } from "../../src/profiles/store";
import { ISSUER } from "../helpers";
import {
  REDIRECT, VERIFIER, approve, asOwner, authorizePath, challengeFor, mcpStatus, openConsent, redeem, rows, seedProfiles,
} from "./helpers";

/** The object's in-memory authorization budgets (private to the class). */
const authorizeState = (owner: Parameters<typeof rows>[0]) => (owner.instance as unknown as { authorize: AuthorizeState }).authorize;

const refusedPage = async (response: Response) => {
  expect(response.status).toBe(400);
  expect(response.headers.get("Location")).toBeNull();
};
const grants = (owner: Parameters<typeof rows>[0]) =>
  rows<{ grant_id: string; profile_id: string; revoked_at: number | null }>(
    owner, "SELECT * FROM grant_meta ORDER BY created_at, rowid",
  );

describe("/authorize", () => {
  it("[authz-anonymous] shows sign-in to a browser without a session, and makes no outbound request", async () => {
    await asOwner(async (owner) => {
      const spy = vi.spyOn(globalThis, "fetch");
      const response = await owner.get(await authorizePath("https://cimd.test/slow.json"), { cookies: false });
      expect(response.status).toBe(200);
      expect(await response.text()).toContain('id="authorize-signin"');
      expect(response.headers.getSetCookie()).toEqual([]);
      expect(spy).not.toHaveBeenCalled();
      spy.mockRestore();
      expect(rows(owner, "SELECT * FROM consents")).toEqual([]);
    });
  });

  it("[authz-syntax] answers 400, never a redirect, to a malformed request, signed in or not", async () => {
    await asOwner(async (owner) => {
      const client = await owner.register();
      const bad: Record<string, string>[] = [
        { response_type: "token" },
        { client_id: "" },
        { redirect_uri: "" },
        { redirect_uri: "http://evil.test/callback" },
        { redirect_uri: "javascript:alert(1)" },
        { redirect_uri: `${REDIRECT}#fragment` },
        { code_challenge: "" },
        { code_challenge_method: "plain" },
      ];
      for (const extra of bad) {
        for (const cookies of [true, false]) {
          await refusedPage(await owner.get(await authorizePath(client, extra), { cookies }));
        }
      }
    });
  });

  it("[authz-redirect-mismatch] answers 400 to an unregistered redirect URI, client or resource", async () => {
    await asOwner(async (owner) => {
      const client = await owner.register("A", ["https://app.test/callback"]);
      await refusedPage(await owner.get(await authorizePath(client)));
      await refusedPage(await owner.get(await authorizePath(client, { redirect_uri: "https://app.test/other" })));
      await refusedPage(await owner.get(await authorizePath("unknown-client")));
      const other = await owner.register();
      await refusedPage(await owner.get(await authorizePath(other, { resource: "https://other.test/mcp" })));
      expect(rows(owner, "SELECT * FROM consents")).toEqual([]);
    });
  });

  it("[authz-consent-page] shows the harness as escaped text, with default selected and no framing", async () => {
    await asOwner(async (owner) => {
      seedProfiles(owner, ["work", "personal"]);
      const client = await owner.register('<img src=x onerror="alert(1)">‮Claude');
      const { html, response } = await openConsent(owner, client, { scope: "mcp profile:personal", profile: "personal" });
      expect(html).not.toContain("<img");
      expect(html).toContain("&#60;img src=x onerror=&#34;alert(1)&#34;&#62;");
      expect(html).not.toContain("‮");
      expect(html).toContain("self-declared");
      expect(html).toContain("Dynamic Client Registration");
      expect(html).toContain(client);
      expect(html).toContain(REDIRECT);
      expect([...html.matchAll(/<option value="([^"]+)"( selected)?>([^<]+)</g)].map((m) => [m[3], !!m[2]])).toEqual([
        ["default", true], ["personal", false], ["work", false],
      ]);
      expect(response.headers.get("Content-Security-Policy")).toContain("frame-ancestors 'none'");
      expect(response.headers.get("Content-Security-Policy")).toContain("default-src 'none'");
      expect(response.headers.get("X-Frame-Options")).toBe("DENY");
      expect(response.headers.get("Cache-Control")).toBe("no-store");
      expect(response.headers.getSetCookie().join()).toContain("__Host-oauth-consent");
    });
  });

  it("[authz-real-profiles] offers and grants a profile made by the admin area", async () => {
    await asOwner(async (owner) => {
      const { sql } = owner.state.storage;
      createProfile(sql, "work");
      const { handle, html } = await openConsent(owner, await owner.register());
      const work = profileId(sql, "work") as string;
      expect(html).toContain('<option value="default" selected>default</option>');
      expect(html).toContain(`<option value="${work}">work</option>`);
      expect((await approve(owner, { handle, profile: work })).status).toBe(200);
      expect(grants(owner).map((g) => g.profile_id)).toEqual([work]);
    });
  });

  it("[authz-approve] grants the picked profile, scope mcp, and records it in grant_meta", async () => {
    await asOwner(async (owner) => {
      seedProfiles(owner, ["work"]);
      const client = await owner.register("Legacy harness");
      const { handle } = await openConsent(owner, client, { scope: "mcp profile:default" });
      const response = await approve(owner, { handle, profile: "id-work" });
      expect(response.status).toBe(200);
      const { redirectTo } = await response.json<{ redirectTo: string }>();
      const redirect = new URL(redirectTo);
      expect(redirect.origin + redirect.pathname).toBe(REDIRECT);
      expect(redirect.searchParams.get("state")).toBe("st");
      expect(redirect.searchParams.get("iss")).toBe(ISSUER);
      const [row] = rows<Record<string, SqlStorageValue>>(owner, "SELECT * FROM grant_meta");
      expect(row).toMatchObject({
        grant_id: redirect.searchParams.get("code")?.split(":")[1], client_id: client, profile_id: "id-work",
        client_name: "Legacy harness", redirect_uri: REDIRECT, registration: "dcr", revoked_at: null,
      });
      const stored = JSON.parse(
        rows<{ v: string }>(owner, "SELECT v FROM oauth_kv WHERE k = ?", `grant:owner:${row?.grant_id as string}`)[0]?.v ?? "",
      ) as { metadata: unknown; scope: unknown };
      expect(stored.metadata).toEqual({ grantRef: row?.grant_ref });
      expect(stored.scope).toEqual(["mcp"]);
      const tokens = await redeem(owner, client, redirectTo);
      expect(tokens.scope).toBe("mcp");
      expect(await mcpStatus(owner, tokens.access_token)).toBe(200);
      // No admin session, and no new browser session either.
      expect(rows(owner, "SELECT name FROM sqlite_master WHERE name = 'admin_sessions'").length
        ? rows(owner, "SELECT * FROM admin_sessions") : []).toEqual([]);
      expect(rows(owner, "SELECT * FROM browser_sessions")).toHaveLength(1);
    });
  });

  it("[authz-code] refuses a code without its verifier, and a second redemption revokes the first", async () => {
    await asOwner(async (owner) => {
      const client = await owner.register();
      const { handle } = await openConsent(owner, client);
      const { redirectTo } = await (await approve(owner, { handle })).json<{ redirectTo: string }>();
      const code = new URL(redirectTo).searchParams.get("code") as string;
      const exchange = async (verifier: string) => {
        const response = await owner.instance.fetch(
          new Request(`${ISSUER}/token`, {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
              grant_type: "authorization_code", code, client_id: client, redirect_uri: REDIRECT,
              ...(verifier ? { code_verifier: verifier } : {}),
            }).toString(),
          }),
        );
        return { status: response.status, body: await response.json<{ error?: string; access_token?: string }>() };
      };
      for (const wrong of ["", "w".repeat(64)]) {
        expect((await exchange(wrong)).status).toBe(400);
      }
      const first = await exchange(VERIFIER);
      expect(first.status).toBe(200);
      expect(await mcpStatus(owner, first.body.access_token ?? "")).toBe(200);
      expect(await exchange(VERIFIER)).toMatchObject({ status: 400, body: { error: "invalid_grant" } });
      expect(await mcpStatus(owner, first.body.access_token ?? "")).toBe(401);
    });
  });

  it("[authz-binding] refuses an assertion made for another consent, profile or revocation choice", async () => {
    await asOwner(async (owner) => {
      seedProfiles(owner, ["work"]);
      const client = await owner.register();
      const first = await approve(owner, { handle: (await openConsent(owner, client)).handle });
      expect(first.status).toBe(200);
      const [old] = grants(owner);
      const a = (await openConsent(owner, client)).handle;
      const b = (await openConsent(owner, client)).handle;
      const refused = async (choice: Parameters<typeof approve>[1], signed: string) => {
        const response = await approve(owner, choice, signed);
        expect(response.status).toBe(400);
      };
      // Cross-tab: the challenge of tab A posted for tab B, with and without a challenge of B's own.
      await refused({ handle: b }, await challengeFor(owner, { handle: a }));
      const forA = await challengeFor(owner, { handle: a });
      await challengeFor(owner, { handle: b });
      await refused({ handle: b }, forA);
      await refused({ handle: a, profile: "id-work" }, await challengeFor(owner, { handle: a }));
      await refused({ handle: a, revoke: [old?.grant_id ?? ""] }, await challengeFor(owner, { handle: a }));
      await refused({ handle: a }, await challengeFor(owner, { handle: a, revoke: [old?.grant_id ?? ""] }));
      // One use: a second answer to a spent challenge is refused.
      const spent = await challengeFor(owner, { handle: a });
      await refused({ handle: a, profile: "id-work" }, spent);
      await refused({ handle: a }, spent);
      expect(grants(owner)).toHaveLength(1);
      // The refusals left both consents usable.
      expect((await approve(owner, { handle: a })).status).toBe(200);
    });
  });

  it("[authz-choice] refuses a profile or grant to revoke that was never offered", async () => {
    await asOwner(async (owner) => {
      const other = await owner.register("Other");
      await approve(owner, { handle: (await openConsent(owner, other)).handle });
      const [foreign] = grants(owner);
      const { handle } = await openConsent(owner, await owner.register());
      for (const choice of [{ profile: "nope", revoke: [] }, { profile: "default", revoke: [foreign?.grant_id] }]) {
        expect((await owner.post("/authorize/challenge", { handle, ...choice })).status).toBe(400);
      }
      expect((await owner.post("/authorize/challenge", { handle: "x", profile: "default", revoke: [] })).status).toBe(400);
    });
  });

  it("[authz-post-origin] refuses a challenge or approval from another origin, session or browser", async () => {
    await asOwner(async (owner) => {
      const { handle } = await openConsent(owner, await owner.register());
      const signed = await challengeFor(owner, { handle });
      const foreign: Record<string, string>[] = [
        { Origin: "https://evil.test" },
        { Origin: "" },
        { "Sec-Fetch-Site": "same-site" },
        { "Sec-Fetch-Site": "cross-site" },
      ];
      for (const headers of foreign) {
        expect((await approve(owner, { handle }, signed, headers)).status).toBe(403);
        expect((await owner.post("/authorize/challenge", { handle, profile: "default", revoke: [] }, headers)).status).toBe(403);
      }
      for (const path of ["/authorize/challenge", "/authorize/approve"]) {
        expect((await owner.post(path, { handle, profile: "default", revoke: [] }, { Cookie: "" })).status).toBe(401);
      }
      // Another browser of the owner's: a session, but not the cookie that binds the consent.
      const session = `__Host-yg_b=${owner.session}`;
      expect((await approve(owner, { handle }, undefined, { Cookie: session })).status).toBe(400);
      expect(rows(owner, "SELECT * FROM grant_meta")).toEqual([]);
    });
  });

  it("[authz-once] completes one consent once, also when two approvals arrive together", async () => {
    await asOwner(async (owner) => {
      const { handle } = await openConsent(owner, await owner.register());
      const challenge = await challengeFor(owner, { handle });
      const answers = await Promise.all([approve(owner, { handle }, challenge), approve(owner, { handle }, challenge)]);
      expect(answers.map((r) => r.status).sort()).toEqual([200, 400]);
      expect((await owner.post("/authorize/challenge", { handle, profile: "default", revoke: [] })).status).toBe(400);
      expect(rows(owner, "SELECT * FROM grant_meta")).toHaveLength(1);
    });
  });

  it("[authz-race] issues one grant when a second challenge is approved while the first completes", async () => {
    await asOwner(async (owner) => {
      const { handle } = await openConsent(owner, await owner.register());
      const original = Reflect.get(SqliteKV.prototype, "get") as SqliteKV["get"];
      let second: Promise<Response> | undefined;
      // The library reads, then deletes, its consent transaction: start the other approval between.
      const spy = vi.spyOn(SqliteKV.prototype, "get").mockImplementation(async function (this: SqliteKV, key, options) {
        const found = await original.call(this, key, options);
        if (key.startsWith("transaction:") && !second) {
          second = approve(owner, { handle });
          await new Promise((resolve) => setTimeout(resolve, 200));
        }
        return found;
      });
      const first = await approve(owner, { handle });
      const answers = [first.status, (await (second as Promise<Response>)).status];
      spy.mockRestore();
      expect(answers).toEqual([200, 400]);
      expect(rows(owner, "SELECT * FROM grant_meta")).toHaveLength(1);
    });
  });

  it("[authz-regrant] offers to revoke the client's other grants and kills the chosen ones first", async () => {
    await asOwner(async (owner) => {
      const client = await owner.register();
      const tokens = [];
      for (let i = 0; i < 2; i++) {
        const { handle } = await openConsent(owner, client);
        const { redirectTo } = await (await approve(owner, { handle })).json<{ redirectTo: string }>();
        tokens.push(await redeem(owner, client, redirectTo));
      }
      const [one, two] = grants(owner);
      const { handle, html } = await openConsent(owner, client);
      // Dynamic Client Registration: one client ID is one installation, so both are ticked.
      for (const grant of [one, two]) {
        expect(html).toContain(`name="revoke" value="${grant?.grant_id}" checked`);
      }
      expect((await approve(owner, { handle, revoke: [one?.grant_id ?? ""] })).status).toBe(200);
      // Before the new code is redeemed, the revoked grant's token is dead and the other lives.
      expect(await mcpStatus(owner, tokens[0]?.access_token ?? "")).toBe(401);
      expect(await mcpStatus(owner, tokens[1]?.access_token ?? "")).toBe(200);
      const after = grants(owner);
      expect(after.map((g) => g.revoked_at !== null)).toEqual([true, false, false]);
      expect((await openConsent(owner, client)).html).not.toContain(`value="${one?.grant_id}"`);
    });
  });

  it("[authz-revoke-marker] marks a revoked grant even when the library's cleanup fails", async () => {
    await asOwner(async (owner) => {
      const client = await owner.register();
      await approve(owner, { handle: (await openConsent(owner, client)).handle });
      const [old] = grants(owner);
      const { handle } = await openConsent(owner, client);
      owner.state.storage.sql.exec(
        `CREATE TRIGGER broken BEFORE DELETE ON oauth_kv WHEN old.k = 'grant:owner:${old?.grant_id}'
         BEGIN SELECT RAISE(ABORT, 'broken'); END`,
      );
      expect((await approve(owner, { handle, revoke: [old?.grant_id ?? ""] })).status).toBe(200);
      const [row] = rows<{ revoked_at: number | null; cleanup_done_at: number | null }>(
        owner, "SELECT * FROM grant_meta WHERE grant_id = ?", old?.grant_id,
      );
      expect(row?.revoked_at).not.toBeNull();
      expect(row?.cleanup_done_at).toBeNull();
    });
  });
});

describe("/register", () => {
  const register = (owner: Parameters<Parameters<typeof asOwner>[0]>[0], ip: string) =>
    owner.instance.fetch(
      new Request(`${ISSUER}/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "CF-Connecting-IP": ip },
        body: JSON.stringify({ client_name: "x", redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" }),
      }),
    );
  const clients = (owner: Parameters<typeof rows>[0]) =>
    rows<{ n: number }>(owner, "SELECT count(*) AS n FROM oauth_kv WHERE k LIKE 'client:%'")[0]?.n;

  it("[authz-register-limit] limits registrations per client IP without writing for a refused one", async () => {
    await asOwner(async (owner) => {
      for (let i = 0; i < 30; i++) expect((await register(owner, "198.51.100.1")).status).toBe(201);
      const refused = await register(owner, "198.51.100.1");
      expect(refused.status).toBe(429);
      expect(Number(refused.headers.get("Retry-After"))).toBeGreaterThan(0);
      expect(clients(owner)).toBe(30);
      expect((await register(owner, "198.51.100.2")).status).toBe(201);
    });
  });

  it("[authz-register-cap] holds at most 100 unapproved clients, dropping day-old ones", async () => {
    await asOwner(async (owner) => {
      const approved = await owner.register();
      await approve(owner, { handle: (await openConsent(owner, approved)).handle });
      for (let i = 0; i < 100; i++) expect((await register(owner, `198.51.100.${i}`)).status).toBe(201);
      const refused = await register(owner, "203.0.113.1");
      expect(refused.status).toBe(429);
      expect(refused.headers.get("Retry-After")).not.toBeNull();
      expect(clients(owner)).toBe(101);
      owner.state.storage.sql.exec(
        "UPDATE oauth_kv SET v = json_set(v, '$.registrationDate', 1) WHERE k LIKE 'client:%'",
      );
      expect((await register(owner, "203.0.113.1")).status).toBe(201);
      // The approved client stays, with the new one.
      expect(clients(owner)).toBe(2);
      expect(rows(owner, "SELECT 1 FROM oauth_kv WHERE k = ?", `client:${approved}`)).toHaveLength(1);
    });
  });
});

describe("authorization concurrency", () => {
  it("[authz-lock] queues one key at a time and gives up after the wait limit", async () => {
    const lock = new KeyedLock(20);
    let release = () => {};
    const held = lock.run("a", () => new Promise<string>((resolve) => (release = () => resolve("first"))));
    expect(await lock.run("b", async () => "other key")).toBe("other key");
    expect(await lock.run("a", async () => "second")).toBeNull();
    const queued = lock.run("a", async () => "third");
    release();
    expect(await held).toBe("first");
    expect(await queued).toBe("third");
  });

  it("[authz-slots] runs at most the budgeted number at once and refuses the rest", async () => {
    const slots = new Slots(4);
    const releases: (() => void)[] = [];
    const running = Array.from({ length: 4 }, () => slots.run(() => new Promise<void>((r) => releases.push(r))));
    expect(await slots.run(async () => "fifth")).toBeNull();
    releases.forEach((release) => release());
    await Promise.all(running);
    expect(await slots.run(async () => "fifth")).toBe("fifth");
  });

  it("[authz-approval-budget] approves an open CIMD consent with every metadata slot busy, and refuses with a 503 when its own are busy (the retry asks for a fresh challenge)", async () => {
    await asOwner(async (owner) => {
      const client = "https://cimd.test/budget.json";
      const document = { client_id: client, client_name: "Budget harness", redirect_uris: [REDIRECT], token_endpoint_auth_method: "none" };
      vi.spyOn(globalThis, "fetch").mockImplementation(async () => Response.json(document, { headers: { "Cache-Control": "no-store" } }));
      try {
        const { handle } = await openConsent(owner, client);
        const hold = (slots: Slots) => Array.from({ length: 4 }, () => slots.run(() => new Promise<void>((r) => releases.push(r))));
        const releases: (() => void)[] = [];
        const lookups = hold(authorizeState(owner).cimd);
        expect(await authorizeState(owner).cimd.run(async () => "fifth")).toBeNull();
        // Anonymous lookups fill their budget: the owner's approval has its own.
        const before = grants(owner).length;
        const approvals = hold(authorizeState(owner).approvals);
        const refused = await approve(owner, { handle });
        expect([refused.status, refused.headers.get("Retry-After") !== null]).toEqual([503, true]);
        expect(grants(owner)).toHaveLength(before);
        releases.splice(4).forEach((release) => release());
        await Promise.all(approvals);
        const done = await approve(owner, { handle });
        expect([done.status, grants(owner).length]).toEqual([200, before + 1]);
        releases.forEach((release) => release());
        await Promise.all(lookups);
      } finally {
        vi.restoreAllMocks();
      }
    });
  });

  it("[authz-cimd-classifier] gives a client id the library reads as a metadata URL a slot, whatever the case of its scheme", async () => {
    await asOwner(async (owner) => {
      const spy = vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response("slow", { status: 404 }));
      try {
        const releases: (() => void)[] = [];
        const held = Array.from({ length: 4 }, () => authorizeState(owner).cimd.run(() => new Promise<void>((r) => releases.push(r))));
        for (const client of ["HTTPS://cimd.test/budget.json", "Https://cimd.test/budget.json"]) {
          const response = await owner.get(await authorizePath(client));
          expect([client, response.status, response.headers.get("Retry-After") !== null]).toEqual([client, 503, true]);
        }
        expect(spy).not.toHaveBeenCalled();
        releases.forEach((release) => release());
        await Promise.all(held);
      } finally {
        vi.restoreAllMocks();
      }
    });
  });

  it("[authz-dev-localhost] honours the local-run settings with a localhost issuer", () => {
    const env = {
      YUGATE_DEV_ORIGINS: '{"https://cimd.test":"http://127.0.0.1:9101"}',
      YUGATE_DEV_DOH_URL: "http://127.0.0.1:9100/dns-query",
    };
    expect(egressConfig(env, new URL("http://localhost:8787"))?.devOrigins.size).toBe(1);
  });
});
