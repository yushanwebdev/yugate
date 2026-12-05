// Plan step 5, ADR-0004: one record per credential, a data key of its own, AAD on immutable IDs.
import { describe, expect, it } from "vitest";
import { KekMissing, open, rewrap, seal } from "../../src/crypto/envelope";

const key = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
const keks = { YUGATE_KEK_K1: key(), YUGATE_KEK_K2: key() };
const SECRET = 'canary-key+/="\\abc';
const sealed = () => seal(keks, "k1", "conn-a", "api_key", SECRET);

describe("envelope", () => {
  it("[crypto-roundtrip] seals with a fresh data key and IVs, and opens again", async () => {
    const [one, two] = [await sealed(), await sealed()];
    expect(await open(keks, "conn-a", "api_key", one)).toBe(SECRET);
    for (const field of ["dekIv", "wrappedDek", "iv", "ciphertext"] as const) expect(one[field]).not.toEqual(two[field]);
    expect([one.kekId, one.iv.length, one.dekIv.length, one.wrappedDek.length]).toEqual(["k1", 12, 12, 48]);
    expect(new TextDecoder().decode(one.ciphertext)).not.toContain("canary");
  });

  it("[crypto-aad] binds the ciphertext to yugate/cred/v1 and the data key to yugate/dek/v1", async () => {
    const record = await sealed();
    const aes = (raw: BufferSource) => crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]);
    const decrypt = async (raw: BufferSource, iv: Uint8Array<ArrayBuffer>, data: Uint8Array<ArrayBuffer>, aad: string) =>
      crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: new TextEncoder().encode(aad) }, await aes(raw), data);
    const kek = Uint8Array.from(atob(keks.YUGATE_KEK_K1), (c) => c.charCodeAt(0));
    const dek = await decrypt(kek, record.dekIv, record.wrappedDek, "yugate/dek/v1:conn-a:k1");
    expect(dek.byteLength).toBe(32);
    const plaintext = await decrypt(dek, record.iv, record.ciphertext, "yugate/cred/v1:conn-a:api_key");
    expect(new TextDecoder().decode(plaintext)).toBe(SECRET);
  });

  it("[crypto-rewrap] rewraps k1 to k2 without touching the ciphertext, which still opens", async () => {
    const before = await sealed();
    const after = await rewrap(keks, "conn-a", before, "k2");
    expect(after.kekId).toBe("k2");
    expect([after.iv, after.ciphertext]).toEqual([before.iv, before.ciphertext]);
    expect(after.wrappedDek).not.toEqual(before.wrappedDek);
    expect(await open({ YUGATE_KEK_K2: keks.YUGATE_KEK_K2 }, "conn-a", "api_key", after)).toBe(SECRET);
  });

  it("[crypto-kek-label] refuses a record whose KEK label was swapped", async () => {
    const record = await sealed();
    await expect(open(keks, "conn-a", "api_key", { ...record, kekId: "k2" })).rejects.toThrow("decrypt_failed");
    // The same key under another label is refused too: the label itself is authenticated.
    const twin = { ...keks, YUGATE_KEK_K2: keks.YUGATE_KEK_K1 };
    await expect(open(twin, "conn-a", "api_key", { ...record, kekId: "k2" })).rejects.toThrow("decrypt_failed");
  });

  it("[crypto-moved] refuses a ciphertext or a whole record moved to another connection or kind", async () => {
    const record = await sealed();
    const other = await seal(keks, "k1", "conn-b", "api_key", "other");
    const moved = { ...other, iv: record.iv, ciphertext: record.ciphertext };
    await expect(open(keks, "conn-b", "api_key", moved)).rejects.toThrow("decrypt_failed");
    await expect(open(keks, "conn-b", "api_key", record)).rejects.toThrow("decrypt_failed");
    await expect(open(keks, "conn-a", "client_secret", record)).rejects.toThrow("decrypt_failed");
  });

  it("[crypto-kek-missing] fails closed, naming the key ID, without falling back to another key", async () => {
    const record = await sealed();
    const only2 = { YUGATE_KEK_K2: keks.YUGATE_KEK_K2 };
    for (const attempt of [
      open(only2, "conn-a", "api_key", record),
      rewrap(only2, "conn-a", record, "k2"),
      seal(only2, "k1", "conn-a", "api_key", SECRET),
      seal({ YUGATE_KEK_K1: btoa("too short") }, "k1", "conn-a", "api_key", SECRET),
    ]) {
      const error = await attempt.then(() => null, (e: unknown) => e);
      expect(error).toBeInstanceOf(KekMissing);
      expect((error as KekMissing).kekId).toBe("k1");
    }
  });
});
