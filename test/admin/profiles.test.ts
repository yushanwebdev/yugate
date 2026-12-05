// Plan step 5, criteria 6 and 7: profiles, connection records and label rules through the admin API.
import { describe, expect, it } from "vitest";
import { fresh, keyed } from "./helpers";

type Profiles = { profiles: { name: string; connections: string[] }[] };
const profiles = (body: unknown) => Object.fromEntries((body as Profiles).profiles.map((p) => [p.name, p.connections]));

describe("profiles and connections", () => {
  it("[profile-default] always has a default profile, and creates others once", async () => {
    await fresh(async (admin) => {
      expect(profiles((await admin("/admin/profiles")).body)).toEqual({ default: [] });
      expect((await admin("/admin/profiles", { name: "work" })).status).toBe(201);
      expect((await admin("/admin/profiles", { name: "work" })).body.error).toBe("profile_exists");
      expect((await admin("/admin/profiles", { name: "default" })).body.error).toBe("profile_exists");
      expect((await admin("/admin/profiles", { name: "No Good" })).body.error).toBe("invalid_name");
      expect(profiles((await admin("/admin/profiles")).body)).toEqual({ default: [], work: [] });
    });
  });

  it("[profile-membership] joins default or the named profiles; one connection can be in several", async () => {
    await fresh(async (admin) => {
      await admin("/admin/profiles", { name: "work" });
      await admin("/admin/profiles", { name: "personal" });
      expect((await admin("/admin/connections", keyed("lone"))).status).toBe(201);
      expect((await admin("/admin/connections", keyed("both", { profiles: ["work", "personal"] }))).status).toBe(201);
      expect(profiles((await admin("/admin/profiles")).body)).toEqual({
        default: ["lone"], personal: ["both"], work: ["both"],
      });
      expect((await admin("/admin/profiles/add", { profile: "work", connection: "lone" })).status).toBe(200);
      expect((await admin("/admin/profiles/remove", { profile: "personal", connection: "both" })).status).toBe(200);
      expect(profiles((await admin("/admin/profiles")).body)).toEqual({
        default: ["lone"], personal: [], work: ["both", "lone"],
      });
      const unknown = [
        ["/admin/profiles/add", { profile: "nope", connection: "lone" }, "unknown_profile"],
        ["/admin/profiles/add", { profile: "work", connection: "nope" }, "unknown_connection"],
        ["/admin/profiles/remove", { profile: "personal", connection: "both" }, "not_in_profile"],
        ["/admin/connections", keyed("third", { profiles: ["nope"] }), "unknown_profile"],
      ] as const;
      for (const [path, body, error] of unknown) {
        const response = await admin(path, body);
        expect([response.status, response.body.error]).toEqual([404, error]);
      }
    });
  });

  it("[connection-label] takes 1 to 16 lowercase letters, digits and single inner hyphens, once", async () => {
    await fresh(async (admin) => {
      for (const label of ["a", "9", "a-b-c", "github-work", "a".repeat(16)]) {
        expect([label, (await admin("/admin/connections", keyed(label))).status]).toEqual([label, 201]);
      }
      for (const label of ["", "a".repeat(17), "-a", "a-", "a--b", "A", "gitHub", "a_b", "a.b", "a b", "é", "a\n"]) {
        for (const path of ["/admin/connections", "/admin/connections/preview"]) {
          const response = await admin(path, keyed(label));
          expect([label, response.status, response.body.error]).toEqual([label, 400, "invalid_label"]);
        }
      }
      const again = await admin("/admin/connections", keyed("a"));
      expect([again.status, again.body.error]).toEqual([409, "label_exists"]);
    });
  });

  it("[connection-input] refuses an upstream URL that is not plain https on 443, and a malformed key", async () => {
    await fresh(async (admin, _instance, state) => {
      for (const url of [
        "http://up.example.com/mcp", "https://up.example.com:8443/mcp", "https://u:p@up.example.com/mcp",
        "https://127.0.0.1/mcp", "https://[::1]/mcp", "https://localhost/mcp", "https://gate.test/mcp",
        "https://up.example.com/mcp#x", "up.example.com", 5,
      ]) {
        const response = await admin("/admin/connections", keyed("up", { url }));
        expect([url, response.status, response.body.error]).toEqual([url, 400, "invalid_url"]);
      }
      for (const input of [{ apiKey: "" }, { apiKey: "two\nlines" }, { apiKey: undefined }]) {
        expect((await admin("/admin/connections", keyed("up", input))).body.error).toBe("invalid_api_key");
      }
      expect((await admin("/admin/connections", keyed("up", { auth: "oauth" }))).body.error).toBe("unsupported_auth");
      expect(state.storage.sql.exec("SELECT * FROM connections").toArray()).toEqual([]);
    });
  });

  it("[connection-list] lists a connection with its profiles and never its credential", async () => {
    await fresh(async (admin, _instance, state) => {
      await admin("/admin/connections", keyed("keyed"));
      await admin("/admin/connections", { label: "open", url: "https://up.example.com/mcp", auth: "none" });
      const response = await admin("/admin/connections");
      expect(response.body.connections).toEqual([
        { label: "keyed", url: "https://up.example.com/mcp", auth: "api_key", status: "ready", profiles: ["default"] },
        { label: "open", url: "https://up.example.com/mcp", auth: "none", status: "ready", profiles: ["default"] },
      ]);
      expect(JSON.stringify(response.body)).not.toContain("canary");
      expect(response.headers.get("Cache-Control")).toBe("no-store");
      const stored = state.storage.sql.exec("SELECT * FROM credentials").toArray();
      expect(stored.map((r) => [r.kind, r.kek_id])).toEqual([["api_key", "k1"]]);
    });
  });
});
