// Follow-up of Plan step 9: one place derives subkeys from the key-encryption key.
import { describe, expect, it } from "vitest";
import { deriveSubkey } from "../../src/crypto/subkey";

const key = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
const keks = { YUGATE_KEK_K1: key() };
const sealWith = async (subkey: CryptoKey) =>
  new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: new Uint8Array(12) }, subkey, new TextEncoder().encode("probe")));
const same = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((v, i) => v === b[i]);

describe("deriveSubkey", () => {
  it("[subkey-deterministic] the same key-encryption key and info give the same key", async () => {
    const [one, two] = [await deriveSubkey(keks, "yugate/test/v1"), await deriveSubkey(keks, "yugate/test/v1")];
    expect(one && two).toBeTruthy();
    expect(same(await sealWith(one as CryptoKey), await sealWith(two as CryptoKey))).toBe(true);
  });

  it("[subkey-distinct] another info, or another key-encryption key, gives another key", async () => {
    const base = await sealWith((await deriveSubkey(keks, "yugate/test/v1")) as CryptoKey);
    const other = await sealWith((await deriveSubkey(keks, "yugate/test/v2")) as CryptoKey);
    const rekeyed = await sealWith((await deriveSubkey({ YUGATE_KEK_K1: key() }, "yugate/test/v1")) as CryptoKey);
    expect(same(base, other)).toBe(false);
    expect(same(base, rekeyed)).toBe(false);
  });

  it("[subkey-no-kek] without a current key-encryption key there is no subkey, and it is never extractable", async () => {
    expect(await deriveSubkey({}, "yugate/test/v1")).toBeNull();
    expect(await deriveSubkey({ YUGATE_KEK_K1: "short" }, "yugate/test/v1")).toBeNull();
    expect(((await deriveSubkey(keks, "yugate/test/v1")) as CryptoKey).extractable).toBe(false);
  });
});
