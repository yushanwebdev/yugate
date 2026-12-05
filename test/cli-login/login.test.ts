// Plan step 5, ADR-0002: the loopback sign-in's gateway half. The passkey ceremony itself runs in
// test/e2e/cli/run.mjs; here a code is issued directly, as a verified ceremony would.
import { describe, expect, it } from "vitest";
import { issueCode } from "../../src/cli-login/store";
import { createSession, sha256Hex } from "../../src/passkeys/session";
import type { Gateway } from "../../src/gateway";
import { ISSUER, inGateway } from "../helpers";

const VERIFIER = "v".repeat(43);
const s256 = async (verifier: string) => {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)));
  return btoa(String.fromCharCode(...digest)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
};

const owner = <T>(fn: (instance: Gateway, sql: SqlStorage) => Promise<T>) =>
  inGateway(crypto.randomUUID(), (instance, state) => fn(instance, state.storage.sql));

const get = (instance: Gateway, path: string) => instance.fetch(new Request(ISSUER + path));
const post = (instance: Gateway, path: string, body: unknown, headers: Record<string, string> = {}) =>
  instance.fetch(
    new Request(ISSUER + path, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify(body),
    }),
  );

const params = async (over: Record<string, string | undefined> = {}) => {
  const all: Record<string, string | undefined> = {
    port: "51234", code_challenge: await s256(VERIFIER), code_challenge_method: "S256", state: "s".repeat(43), ...over,
  };
  return Object.fromEntries(Object.entries(all).filter(([, v]) => v !== undefined)) as Record<string, string>;
};

/** A code as /cli/login/verify issues it after the passkey check at `at`. */
async function code(sql: SqlStorage, at = Date.now()) {
  const browser = await createSession(sql);
  return issueCode(sql, {
    codeChallenge: await s256(VERIFIER),
    port: 51234,
    state: "s".repeat(43),
    browserSessionHash: await sha256Hex(browser),
  }, at);
}

async function redeem(instance: Gateway, body: unknown) {
  const response = await post(instance, "/cli/token", body);
  return { response, body: (await response.json()) as { error?: string; session?: string } };
}
const admin = async (instance: Gateway, session: string) =>
  (await instance.fetch(new Request(`${ISSUER}/admin/profiles`, { headers: { Authorization: `Bearer ${session}` } })))
    .status;

describe("command-line sign-in", () => {
  it("[cli-port] takes a port only as 4 or 5 digits from 1024 to 65535", async () => {
    await owner(async (instance, sql) => {
      for (const port of ["80@evil.test", "0", "65536", "abc", "80", "1023", "99999", "01024", "051234", "5123.0",
        "+5123", " 5123", "5123 ", "0x1400", "5123:80", "5123/x", "5123#", ""]) {
        const page = await get(instance, `/cli/login?${new URLSearchParams(await params({ port }))}`);
        expect([port, page.status]).toEqual([port, 400]);
        const options = await post(instance, "/cli/login/options", await params({ port }), { Origin: ISSUER });
        expect([port, options.status]).toEqual([port, 400]);
      }
      const twice = `${new URLSearchParams(await params())}&port=2000`;
      expect((await get(instance, `/cli/login?${twice}`)).status).toBe(400);
      expect(sql.exec("SELECT * FROM challenges").toArray()).toEqual([]);
      for (const port of ["1024", "65535"]) {
        expect((await get(instance, `/cli/login?${new URLSearchParams(await params({ port }))}`)).status).toBe(200);
      }
    });
  });

  it("[cli-s256] requires PKCE S256 with a well-formed challenge and state", async () => {
    await owner(async (instance) => {
      const bad = [
        { code_challenge_method: "plain" }, { code_challenge_method: undefined }, { code_challenge_method: "s256" },
        { code_challenge: undefined }, { code_challenge: "short" }, { state: undefined }, { state: '"><script>' },
      ];
      for (const over of bad) {
        const query = new URLSearchParams(await params(over));
        expect([over, (await get(instance, `/cli/login?${query}`)).status]).toEqual([over, 400]);
        const options = await post(instance, "/cli/login/options", await params(over), { Origin: ISSUER });
        expect([over, options.status]).toEqual([over, 400]);
      }
    });
  });

  it("[cli-page] shows 127.0.0.1 and the port, unframeable, no-store and no-referrer", async () => {
    await owner(async (instance) => {
      const page = await get(instance, `/cli/login?${new URLSearchParams(await params())}`);
      expect(page.status).toBe(200);
      expect(await page.text()).toContain("127.0.0.1:51234");
      expect(page.headers.get("Cache-Control")).toBe("no-store");
      expect(page.headers.get("Referrer-Policy")).toBe("no-referrer");
      expect(page.headers.get("Content-Security-Policy")).toContain("frame-ancestors 'none'");
    });
  });

  it("[cli-post-origin] refuses the ceremony's POSTs from another origin or none", async () => {
    await owner(async (instance, sql) => {
      for (const path of ["/cli/login/options", "/cli/login/verify"]) {
        expect([path, (await post(instance, path, await params())).status]).toEqual([path, 403]);
        const cross = { Origin: ISSUER, "Sec-Fetch-Site": "cross-site" };
        expect([path, (await post(instance, path, await params(), cross)).status]).toEqual([path, 403]);
      }
      expect(sql.exec("SELECT * FROM challenges").toArray()).toEqual([]);
    });
  });

  it("[cli-redeem] exchanges the code and verifier once for an admin session, stored hashed", async () => {
    await owner(async (instance, sql) => {
      const at = Date.now() - 30_000;
      const { response, body } = await redeem(instance, { code: await code(sql, at), code_verifier: VERIFIER });
      expect(response.status).toBe(200);
      expect(response.headers.get("Cache-Control")).toBe("no-store");
      expect(response.headers.get("Referrer-Policy")).toBe("no-referrer");
      expect(await admin(instance, body.session as string)).toBe(200);
      const [row] = sql.exec<{ token_hash: string; auth_at: number }>("SELECT * FROM admin_sessions").toArray();
      expect(row).toMatchObject({ token_hash: await sha256Hex(body.session as string), auth_at: at });
    });
  });

  it("[cli-verifier] refuses a wrong or missing verifier, and the code is then spent", async () => {
    await owner(async (instance, sql) => {
      for (const verifier of ["w".repeat(43), undefined, ""]) {
        const issued = await code(sql);
        const wrong = await redeem(instance, { code: issued, code_verifier: verifier });
        expect([verifier, wrong.response.status, wrong.body.error]).toEqual([verifier, 400, "invalid_grant"]);
        const right = await redeem(instance, { code: issued, code_verifier: VERIFIER });
        expect(right.response.status).toBe(400);
      }
      expect(sql.exec("SELECT * FROM admin_sessions").toArray()).toEqual([]);
    });
  });

  it("[cli-expired] refuses a code after 60 seconds, and one whose browser session is gone", async () => {
    await owner(async (instance, sql) => {
      const old = await redeem(instance, { code: await code(sql, Date.now() - 60_000), code_verifier: VERIFIER });
      expect([old.response.status, old.body.error]).toEqual([400, "invalid_grant"]);
      const orphan = await code(sql);
      sql.exec("DELETE FROM browser_sessions");
      expect((await redeem(instance, { code: orphan, code_verifier: VERIFIER })).response.status).toBe(400);
      expect((await redeem(instance, { code: "c".repeat(43), code_verifier: VERIFIER })).response.status).toBe(400);
      expect(sql.exec("SELECT * FROM admin_sessions").toArray()).toEqual([]);
    });
  });

  it("[cli-reuse] a replayed code revokes the session it issued, also after it expired", async () => {
    await owner(async (instance, sql) => {
      const other = (await redeem(instance, { code: await code(sql), code_verifier: VERIFIER })).body.session as string;
      for (const wait of [0, 61_000]) {
        const issued = await code(sql);
        const session = (await redeem(instance, { code: issued, code_verifier: VERIFIER })).body.session as string;
        expect(await admin(instance, session)).toBe(200);
        sql.exec("UPDATE cli_logins SET expires_at = expires_at - ?", wait);
        await code(sql); // issuing another code sweeps old rows, never a spent one still in use
        const again = await redeem(instance, { code: issued, code_verifier: VERIFIER });
        expect([again.response.status, again.body.error]).toEqual([400, "invalid_grant"]);
        expect(await admin(instance, session)).toBe(401);
      }
      expect(await admin(instance, other)).toBe(200);
    });
  });
});
