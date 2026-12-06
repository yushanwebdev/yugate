// Plan step 3: the parts of owner sign-in a browser cannot reach (clocks, storage, raw requests).
// The WebAuthn ceremonies are checked in test/e2e/passkeys/run.mjs.
import { describe, expect, it, vi } from "vitest";
import { SetupLimiter } from "../../src/passkeys/limit";
import { createSession, SESSION_COOKIE } from "../../src/passkeys/session";
import { completeSetup } from "../../src/passkeys/store";
import type { Gateway } from "../../src/gateway";
import { ISSUER, inGateway } from "../helpers";

const SECRET = "s".repeat(43);
const MINUTE = 60_000;
const passkey = (id: string) => ({ id, publicKey: new Uint8Array([1]), counter: 0, transports: [], backedUp: false });

/** A fresh object, with or without the setup secret. */
function owner<T>(secret: string | undefined, fn: (instance: Gateway, state: DurableObjectState) => Promise<T>) {
  return inGateway(crypto.randomUUID(), (instance, state) => {
    const holder = instance as unknown as { env: Env };
    holder.env = { ...holder.env, YUGATE_SETUP_SECRET: secret } as Env;
    return fn(instance, state);
  });
}
type Env = import("../../src/env").Env;

const post = (instance: Gateway, path: string, body: unknown, headers: Record<string, string> = {}) =>
  instance.fetch(
    new Request(ISSUER + path, {
      method: "POST",
      headers: { Origin: ISSUER, "Content-Type": "application/json", ...headers },
      body: JSON.stringify(body),
    }),
  );
const get = (instance: Gateway, path: string, headers: Record<string, string> = {}) =>
  instance.fetch(new Request(ISSUER + path, { headers }));
const count = (state: DurableObjectState, table: string) =>
  state.storage.sql.exec<{ n: number }>(`SELECT count(*) AS n FROM ${table}`).one().n;

const base64url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const utf8 = (text: string) => new TextEncoder().encode(text);

/** A "none" attestation as an authenticator for `gate.test` would send it, with a made-up key. */
async function registration(challenge: string) {
  const id = crypto.getRandomValues(new Uint8Array(16));
  const point = () => crypto.getRandomValues(new Uint8Array(32));
  const rpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", utf8("gate.test")));
  const coseKey = [0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32, ...point(), 0x22, 0x58, 32, ...point()];
  // Flags: user present, user verified, attested credential data.
  const authData = [...rpIdHash, 0x45, 0, 0, 0, 0, ...new Uint8Array(16), 0, id.length, ...id, ...coseKey];
  const text = (value: string) => [0x60 + value.length, ...utf8(value)];
  const attestation = [0xa3, ...text("fmt"), ...text("none"), ...text("attStmt"), 0xa0];
  attestation.push(...text("authData"), 0x58, authData.length, ...authData);
  return {
    id: base64url(id),
    rawId: base64url(id),
    type: "public-key",
    clientExtensionResults: {},
    response: {
      clientDataJSON: base64url(utf8(JSON.stringify({ type: "webauthn.create", challenge, origin: ISSUER }))),
      attestationObject: base64url(new Uint8Array(attestation)),
    },
  };
}

describe("passkeys", () => {
  it("[passkey-limit] allows 5 setup tries per IP in 15 minutes and 100 an hour overall", () => {
    const limiter = new SetupLimiter();
    for (let i = 0; i < 5; i++) expect(limiter.take("a", i)).toBe(0);
    expect(limiter.take("a", 5)).toBe(15 * 60);
    expect(limiter.take("b", 5)).toBe(0);
    expect(limiter.take("a", 15 * MINUTE)).toBe(0);

    const global = new SetupLimiter();
    for (let i = 0; i < 100; i++) expect(global.take(`ip${i}`, 0)).toBe(0);
    expect(global.take("fresh", 0)).toBe(60 * 60);
    expect(global.take("fresh", 60 * MINUTE)).toBe(0);
  });

  it("[passkey-setup-txn] stores only the first of two setup completions", async () => {
    await owner(SECRET, async (_instance, state) => {
      expect(completeSetup(state.storage, passkey("one"))).toBe(true);
      expect(completeSetup(state.storage, passkey("two"))).toBe(false);
      expect(count(state, "passkeys")).toBe(1);
    });
  });

  it("[passkey-setup-race] stores one passkey when two completions run at once", async () => {
    await owner(SECRET, async (instance, state) => {
      const pending = [];
      for (let i = 0; i < 2; i++) {
        const options = await post(instance, "/setup/options", { secret: SECRET });
        const { challenge } = (await options.json()) as { challenge: string };
        const cookie = options.headers.get("Set-Cookie")?.split(";")[0] as string;
        pending.push({ cookie, body: await registration(challenge) });
      }
      // Hold both inside verification, at its hash of the RP ID, so both passed the first check.
      const digest = crypto.subtle.digest.bind(crypto.subtle);
      const both = Promise.withResolvers<void>();
      let inside = 0;
      const spy = vi.spyOn(crypto.subtle, "digest").mockImplementation(async (algorithm, data) => {
        if (new TextDecoder().decode(data) === "gate.test") {
          if (++inside === 2) both.resolve();
          await both.promise;
        }
        return digest(algorithm, data);
      });
      const answers = await Promise.all(
        pending.map(({ cookie, body }) => post(instance, "/setup/verify", body, { Cookie: cookie })),
      );
      spy.mockRestore();
      expect(inside).toBe(2);
      expect(answers.map((a) => a.status).sort()).toEqual([200, 410]);
      expect(count(state, "passkeys")).toBe(1);
    });
  });

  it("[passkey-setup-gone] answers 503 without a secret, and 410 for good once set up, also after a restore", async () => {
    await owner(undefined, async (instance) => {
      expect((await get(instance, "/setup")).status).toBe(503);
      expect((await post(instance, "/setup/options", { secret: "" })).status).toBe(503);
      expect((await post(instance, "/setup/verify", {})).status).toBe(503);
    });
    for (const gone of ["DELETE FROM passkeys", "DELETE FROM setup"]) {
      // Either the consumed marker or a stored passkey alone keeps setup closed.
      await owner(SECRET, async (instance, state) => {
        completeSetup(state.storage, passkey("one"));
        state.storage.sql.exec(gone);
        expect([gone, (await get(instance, "/setup")).status]).toEqual([gone, 410]);
        expect((await post(instance, "/setup/options", { secret: SECRET })).status).toBe(410);
        expect((await post(instance, "/setup/verify", {})).status).toBe(410);
      });
    }
  });

  it("[passkey-setup-secret] takes the secret from the POST body only", async () => {
    await owner(SECRET, async (instance, state) => {
      expect((await get(instance, "/setup")).status).toBe(200);
      expect((await post(instance, `/setup/options?secret=${SECRET}`, {})).status).toBe(403);
      expect((await post(instance, "/setup/options", { secret: `${SECRET}x` })).status).toBe(403);
      expect(count(state, "challenges")).toBe(0);
      const response = await post(instance, "/setup/options", { secret: SECRET });
      expect(response.status).toBe(200);
      expect(response.headers.get("Set-Cookie")).toMatch(
        /^__Host-yg_p=[\w-]{43}; Path=\/; Secure; HttpOnly; SameSite=Strict; Max-Age=300$/,
      );
      expect(await response.json()).toMatchObject({
        rp: { id: "gate.test" },
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
      });
    });
  });

  it("[passkey-post-origin] refuses a POST without the issuer's Origin, or with another Sec-Fetch-Site", async () => {
    await owner(SECRET, async (instance, state) => {
      const body = { secret: SECRET };
      for (const path of ["/setup/options", "/setup/verify", "/login/options", "/login/verify", "/passkeys/options", "/passkeys/verify"]) {
        const bare = await instance.fetch(new Request(ISSUER + path, { method: "POST", body: JSON.stringify(body) }));
        expect([path, bare.status]).toEqual([path, 403]);
        for (const site of ["cross-site", "same-site", "none"]) {
          const response = await post(instance, path, body, { "Sec-Fetch-Site": site });
          expect([path, site, response.status]).toEqual([path, site, 403]);
        }
      }
      expect(count(state, "challenges")).toBe(0);
      expect((await post(instance, "/setup/options", body, { "Sec-Fetch-Site": "same-origin" })).status).toBe(200);
    });
  });

  it("[passkey-headers] serves pages and scripts same-origin, unframeable and uncached", async () => {
    await owner(SECRET, async (instance) => {
      for (const path of ["/setup", "/login", "/assets/webauthn.js", "/assets/passkeys.js"]) {
        const response = await get(instance, path);
        expect([path, response.status]).toEqual([path, 200]);
        const csp = response.headers.get("Content-Security-Policy");
        expect(csp).toBe(
          "default-src 'none'; script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        );
        expect(response.headers.get("X-Frame-Options")).toBe("DENY");
        expect(response.headers.get("Cache-Control")).toBe("no-store");
        expect(response.headers.get("X-Content-Type-Options")).toBe("nosniff");
      }
      const html = await (await get(instance, "/setup")).text();
      expect(html).toContain('<script src="/assets/webauthn.js"></script>');
      expect(html).not.toMatch(/<script>|https?:\/\//);
      expect(await (await get(instance, "/assets/webauthn.js")).text()).toContain("SimpleWebAuthnBrowser");
    });
  });

  it("[passkey-add-fresh] adds a passkey only within 5 minutes of a sign-in", async () => {
    await owner(SECRET, async (instance, state) => {
      completeSetup(state.storage, passkey("one"));
      const cookie = async (signedInAgo: number) => ({
        Cookie: `${SESSION_COOKIE}=${await createSession(state.storage.sql, Date.now() - signedInAgo)}`,
      });
      const ask = async (path: string, headers: Record<string, string>) => {
        const response = await post(instance, path, {}, headers);
        return [response.status, ((await response.json()) as { error?: string }).error];
      };
      for (const path of ["/passkeys/options", "/passkeys/verify"]) {
        expect(await ask(path, {})).toEqual([401, "sign_in_required"]);
        expect(await ask(path, { Cookie: `${SESSION_COOKIE}=${"x".repeat(43)}` })).toEqual([401, "sign_in_required"]);
        expect(await ask(path, await cookie(5 * MINUTE + 1000))).toEqual([403, "recent_sign_in_required"]);
      }
      expect((await ask("/passkeys/options", await cookie(4 * MINUTE)))[0]).toBe(200);
    });
  });

  it("[passkey-session-idle] ends a browser session after 15 idle minutes", async () => {
    await owner(SECRET, async (instance, state) => {
      completeSetup(state.storage, passkey("one"));
      const sql = state.storage.sql;
      const page = async (token: string) => (await get(instance, "/passkeys", { Cookie: `${SESSION_COOKIE}=${token}` })).status;
      const token = await createSession(sql, Date.now() - 14 * MINUTE);
      expect(await page(token)).toBe(200);
      // The request above restarted the 15 minutes.
      const left = sql.exec<{ ms: number }>("SELECT expires_at - ? AS ms FROM browser_sessions", Date.now()).one().ms;
      expect(left).toBeGreaterThan(14 * MINUTE);
      expect(await page(await createSession(sql, Date.now() - 15 * MINUTE - 1000))).toBe(303);
    });
  });

  it("[passkey-session-absolute] ends a browser session 12 hours after sign-in, however busy", async () => {
    await owner(SECRET, async (instance, state) => {
      completeSetup(state.storage, passkey("one"));
      const sql = state.storage.sql;
      const page = async (age: number) => {
        // Created `age` ago and used ever since, so only the absolute limit can end it.
        const token = await createSession(sql, Date.now() - age);
        sql.exec("UPDATE browser_sessions SET expires_at = ? WHERE created_at <= ?", Date.now() + MINUTE, Date.now() - age);
        const status = (await get(instance, "/passkeys", { Cookie: `${SESSION_COOKIE}=${token}` })).status;
        const [row] = sql
          .exec<{ ends: number }>("SELECT expires_at - created_at AS ends FROM browser_sessions WHERE created_at <= ?", Date.now() - age)
          .toArray();
        sql.exec("DELETE FROM browser_sessions");
        return { status, ends: row?.ends };
      };
      expect(await page(12 * 60 * MINUTE - MINUTE)).toEqual({ status: 200, ends: 12 * 60 * MINUTE });
      expect((await page(12 * 60 * MINUTE + 1000)).status).toBe(303);
    });
  });
});
