// Plan step 5, ADR-0004: the stored records, and a missing key-encryption key.
import { describe, expect, it } from "vitest";
import { KekMissing } from "../../src/crypto/envelope";
import { putCredential, readCredential } from "../../src/connections/credentials";
import { fresh, KEK, keyed } from "../admin/helpers";

const KEKS = { YUGATE_KEK_K1: KEK };
const idOf = (sql: SqlStorage, label: string) =>
  sql.exec<{ id: string }>("SELECT id FROM connections WHERE label = ?", label).one().id;

describe("stored credentials", () => {
  it("[crypto-record-copied] a whole record copied to another connection does not open", async () => {
    await fresh(async (admin, _instance, state) => {
      await admin("/admin/connections", keyed("one"));
      await admin("/admin/connections", keyed("two"));
      const sql = state.storage.sql;
      const [one, two] = [idOf(sql, "one"), idOf(sql, "two")];
      expect(await readCredential(sql, KEKS, one, "api_key")).toBe("canary-one");
      sql.exec("DELETE FROM credentials WHERE connection_id = ?", two);
      sql.exec(
        "INSERT INTO credentials SELECT ?, kind, generation, kek_id, dek_iv, wrapped_dek, iv, ciphertext, expires_at, updated_at FROM credentials WHERE connection_id = ?",
        two,
        one,
      );
      await expect(readCredential(sql, KEKS, two, "api_key")).rejects.toThrow("decrypt_failed");
    });
  });

  it("[crypto-client-secret-survives] replacing one credential leaves the connection's others", async () => {
    await fresh(async (admin, _instance, state) => {
      await admin("/admin/connections", keyed("one"));
      const sql = state.storage.sql;
      const id = idOf(sql, "one");
      await putCredential(sql, KEKS, id, "client_secret", "the-client-secret");
      await putCredential(sql, KEKS, id, "access_token", "first");
      await putCredential(sql, KEKS, id, "access_token", "second");
      expect(await readCredential(sql, KEKS, id, "client_secret")).toBe("the-client-secret");
      expect(await readCredential(sql, KEKS, id, "access_token")).toBe("second");
      expect(await readCredential(sql, KEKS, id, "refresh_token")).toBeNull();
    });
  });

  it("[crypto-kek-closed] without the KEK nothing is saved, and a saved connection fails closed naming k1", async () => {
    await fresh(
      async (admin, _instance, state) => {
        const refused = await admin("/admin/connections", keyed("one"));
        expect([refused.status, refused.body]).toEqual([503, { error: "kek_missing", kekId: "k1" }]);
        expect(state.storage.sql.exec("SELECT * FROM connections").toArray()).toEqual([]);
      },
      { YUGATE_KEK_K1: undefined },
    );
    await fresh(async (admin, instance, state) => {
      await admin("/admin/connections", keyed("one"));
      const holder = instance as unknown as { env: Env };
      holder.env = { ...holder.env, YUGATE_KEK_K1: undefined } as Env;
      const [listed] = (await admin("/admin/connections")).body.connections as Record<string, unknown>[];
      expect(listed).toMatchObject({ label: "one", status: "key_missing", missingKek: "k1" });
      const error = await readCredential(state.storage.sql, {}, idOf(state.storage.sql, "one"), "api_key").then(
        () => null,
        (e: unknown) => e,
      );
      expect(error).toBeInstanceOf(KekMissing);
      expect((error as KekMissing).kekId).toBe("k1");
    });
  });
});
type Env = import("../../src/env").Env;
