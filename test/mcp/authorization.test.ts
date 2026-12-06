import { describe, expect, it } from "vitest";
import { storedCredentials, type CredentialProvider } from "../../src/mcp/credentials";
import { markRevoked } from "../../src/grants/revoke";
import { fakeNet, PUBLIC } from "../egress/stubs";
import { withGateway, type Gw, type Harness } from "./helpers";
import type { FakeUpstream } from "./upstream";

/**
 * Sends through the real egress guard over an in-test network. `armed` makes the next DNS answer for
 * the upstream wait: the interval in which the guard has checked nothing yet and sent nothing.
 */
function guarded(gw: Gw, label: string, upstream: FakeUpstream) {
  let release = () => {};
  let reach = () => {};
  const reached = new Promise<void>((resolve) => (reach = resolve));
  const open = new Promise<void>((resolve) => (release = resolve));
  let armed = false;
  const host = `${label}.test`;
  const net = fakeNet(
    {
      [host]: async () => {
        if (armed) {
          armed = false;
          reach();
          await open;
        }
        return Response.json({ Status: 0, TC: false, Answer: [{ name: host, type: 1, TTL: 60, data: PUBLIC }] });
      },
    },
    { [`https://${host}`]: (request) => upstream.fetch(request) },
  );
  gw.owner.instance.mcp.transport = (destination, kind, beforeSend) => net.guard().credentialed(destination, kind, beforeSend);
  return { reached, release: () => release(), arm: () => void (armed = true) };
}

/** Holds every credential read until released, as a refresh in flight would. */
function held(gw: Gw) {
  const state = gw.owner.instance.mcp;
  const inner = state.credentials;
  let release = () => {};
  let reach = () => {};
  const reached = new Promise<void>((resolve) => (reach = resolve));
  const open = new Promise<void>((resolve) => (release = resolve));
  const provider: CredentialProvider = {
    async acquire(deps, connection, signal) {
      const acquired = await inner.acquire(deps, connection, signal);
      reach();
      await open;
      return acquired;
    },
  };
  state.credentials = provider;
  return { reached, release: () => release(), restore: () => void (state.credentials = inner) };
}

async function scenario(gw: Gw) {
  const { upstream, id } = await gw.connect("keyfix");
  const harness: Harness = await gw.grant();
  const session = await gw.session(harness, "2025-11-25");
  await session.list();
  return { upstream, id, harness, session };
}

describe("the authorization point, immediately before dispatch (criteria 9, 10; R-G7)", () => {
  it("[mcp-barrier-removed] a call waiting for its credential is refused, with no upstream request, when the connection leaves the profile", async () => {
    await withGateway(async (gw) => {
      const { upstream, session } = await scenario(gw);
      const calls = upstream.of("tools/call").length;
      const hold = held(gw);
      const pending = session.call("keyfix__whoami");
      await hold.reached;
      gw.owner.state.storage.sql.exec("DELETE FROM profile_connections WHERE profile_id = 'default'");
      hold.release();
      const { result, error } = await pending;
      expect(result).toBeUndefined();
      expect(error?.code).toBe(-32602);
      expect(upstream.of("tools/call").length).toBe(calls);
    });
  });

  it("[mcp-barrier-revoked] a call waiting for its credential is refused when its grant is revoked meanwhile", async () => {
    await withGateway(async (gw) => {
      const { upstream, harness, session } = await scenario(gw);
      const calls = upstream.of("tools/call").length;
      const hold = held(gw);
      const pending = session.call("keyfix__whoami");
      await hold.reached;
      markRevoked(gw.owner.state.storage.sql, harness.grantId, "owner");
      hold.release();
      expect((await pending).error?.code).toBe(-32602);
      expect(upstream.of("tools/call").length).toBe(calls);
    });
  });

  it("[mcp-barrier-generation] a call waiting for its credential is refused when the connection was signed in again meanwhile", async () => {
    await withGateway(async (gw) => {
      const { upstream, id, session } = await scenario(gw);
      const calls = upstream.of("tools/call").length;
      const hold = held(gw);
      const pending = session.call("keyfix__whoami");
      await hold.reached;
      gw.owner.state.storage.sql.exec("UPDATE connections SET generation = generation + 1 WHERE id = ?", id);
      hold.release();
      expect((await pending).error?.code).toBe(-32602);
      expect(upstream.of("tools/call").length).toBe(calls);
      hold.restore();
      // The next call reads the new generation and works.
      expect((await session.call("keyfix__whoami")).result?.isError).toBeUndefined();
    });
  });

  it("[mcp-barrier-guard-removed] a call held in the egress guard's DNS step is refused, with zero bytes sent, when the connection leaves the profile", async () => {
    await withGateway(async (gw) => {
      const { upstream, session } = await scenario(gw);
      const net = guarded(gw, "keyfix", upstream);
      const calls = upstream.of("tools/call").length;
      net.arm();
      const pending = session.call("keyfix__whoami");
      await net.reached;
      gw.owner.state.storage.sql.exec("DELETE FROM profile_connections WHERE profile_id = 'default'");
      net.release();
      const { result, error } = await pending;
      expect(result).toBeUndefined();
      expect(error?.code).toBe(-32602);
      expect(upstream.of("tools/call").length).toBe(calls);
    });
  });

  it("[mcp-barrier-guard-revoked] a call held in the egress guard's DNS step is refused, with zero bytes sent, when its grant is revoked", async () => {
    await withGateway(async (gw) => {
      const { upstream, harness, session } = await scenario(gw);
      const net = guarded(gw, "keyfix", upstream);
      const calls = upstream.of("tools/call").length;
      net.arm();
      const pending = session.call("keyfix__whoami");
      await net.reached;
      markRevoked(gw.owner.state.storage.sql, harness.grantId, "owner");
      net.release();
      expect((await pending).error?.code).toBe(-32602);
      expect(upstream.of("tools/call").length).toBe(calls);
    });
  });

  it("[mcp-barrier-guard-allowed] a call held in the egress guard's DNS step goes through when nothing changed", async () => {
    await withGateway(async (gw) => {
      const { upstream, session } = await scenario(gw);
      const net = guarded(gw, "keyfix", upstream);
      net.arm();
      const pending = session.call("keyfix__whoami");
      await net.reached;
      net.release();
      expect((await pending).result?.isError).toBeUndefined();
      expect(upstream.of("tools/call").length).toBe(1);
    });
  });

  it("[mcp-inflight-finishes] a call already sent upstream finishes when its connection leaves the profile", async () => {
    await withGateway(async (gw) => {
      const { upstream, session } = await scenario(gw);
      const gate = upstream.gate("inflight");
      const pending = session.call("keyfix__slow", { tag: "late", steps: 2, barrier: "inflight" });
      await gate.reached;
      gw.owner.state.storage.sql.exec("DELETE FROM profile_connections WHERE profile_id = 'default'");
      gate.release();
      const { result, error } = await pending;
      expect(error).toBeUndefined();
      expect(result?.structuredContent).toEqual({ account: "keyfix", tag: "late" });
    });
  });

  it("[mcp-revoked-next] the very next request after a revoke is refused, whatever the library still holds", async () => {
    await withGateway(async (gw) => {
      const { harness, session } = await scenario(gw);
      expect((await session.call("keyfix__whoami")).result).toBeDefined();
      markRevoked(gw.owner.state.storage.sql, harness.grantId, "owner");
      expect((await harness.rpc("tools/call", { name: "keyfix__whoami", arguments: {} })).status).toBe(401);
      expect((await harness.rpc("tools/list")).status).toBe(401);
    });
  });

  it("[mcp-credential-interface] the call path reads a credential only through the provider, so refresh can sit behind it", async () => {
    await withGateway(async (gw) => {
      const { upstream, session } = await scenario(gw);
      let asked = 0;
      gw.owner.instance.mcp.credentials = {
        async acquire(deps, connection, signal) {
          asked++;
          const real = await storedCredentials.acquire(deps, connection, signal);
          return { ...real, headers: { Authorization: `Bearer ${upstream.key}` } };
        },
      };
      expect((await session.call("keyfix__whoami")).result?.isError).toBeUndefined();
      expect(asked).toBeGreaterThan(0);
    });
  });
});
