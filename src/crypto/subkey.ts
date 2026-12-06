/**
 * Subkeys derived from the current key-encryption key (HKDF-SHA-256), one per purpose, never stored.
 * `info` names the purpose and its version (`yugate/<purpose>/v1`), so two purposes never share a key.
 */
import { CURRENT_KEK_ID, hasKek, type KekSource } from "./envelope";

const fromBase64 = (text: string) => Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));

/** An AES-GCM key for `info`, or null when there is no usable current key-encryption key. */
export async function deriveSubkey(keks: KekSource, info: string): Promise<CryptoKey | null> {
  if (!hasKek(keks, CURRENT_KEK_ID)) return null;
  const secret = (keks as Record<string, string>)[`YUGATE_KEK_${CURRENT_KEK_ID.toUpperCase()}`] as string;
  const base = await crypto.subtle.importKey("raw", fromBase64(secret.replace(/=+$/, "")), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode(info) },
    base,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}
