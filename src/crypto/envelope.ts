/**
 * Envelope encryption of connection credentials (ADR-0004). Each credential has a data key of its
 * own; the key-encryption key (Workers secret `YUGATE_KEK_<ID>`) wraps only that data key, so
 * rotation never touches a ciphertext. The AAD holds only identifiers that never change.
 */
export type CredentialKind = "access_token" | "refresh_token" | "client_secret" | "api_key";
/** What may be sealed: a credential row, or the PKCE verifier of a sign-in in progress (never a row). */
export type SealKind = CredentialKind | "pkce_verifier";

/** The KEK new records are sealed under. */
export const CURRENT_KEK_ID = "k1";

export interface Sealed {
  kekId: string;
  dekIv: Uint8Array<ArrayBuffer>;
  wrappedDek: Uint8Array<ArrayBuffer>;
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: Uint8Array<ArrayBuffer>;
}

/** The KEK a record names is not configured (or is not 32 bytes). Never answered with another key. */
export class KekMissing extends Error {
  override name = "KekMissing";
  constructor(readonly kekId: string) {
    super("kek_missing");
  }
}

/** The environment, from which `YUGATE_KEK_<ID>` secrets are read. */
export type KekSource = object;

const utf8 = (text: string) => new TextEncoder().encode(text);
const credentialAad = (connectionId: string, kind: SealKind) => utf8(`yugate/cred/v1:${connectionId}:${kind}`);
const dekAad = (connectionId: string, kekId: string) => utf8(`yugate/dek/v1:${connectionId}:${kekId}`);

const importAes = (raw: BufferSource) =>
  crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);

function kekSecret(keks: KekSource, kekId: string): string | null {
  const secret = (keks as Record<string, unknown>)[`YUGATE_KEK_${kekId.toUpperCase()}`];
  // base64 or base64url of exactly 32 bytes.
  return typeof secret === "string" && /^[A-Za-z0-9+/_-]{43}=?$/.test(secret) ? secret : null;
}

export const hasKek = (keks: KekSource, kekId: string): boolean => kekSecret(keks, kekId) !== null;

async function kek(keks: KekSource, kekId: string): Promise<CryptoKey> {
  const secret = kekSecret(keks, kekId);
  if (secret === null) throw new KekMissing(kekId);
  const raw = Uint8Array.from(atob(secret.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
  return importAes(raw);
}

async function encrypt(key: CryptoKey, data: BufferSource, additionalData: BufferSource) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, data));
  return { iv, ciphertext };
}

async function decrypt(key: CryptoKey, iv: BufferSource, data: BufferSource, additionalData: BufferSource) {
  try {
    return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData }, key, data));
  } catch {
    throw new Error("decrypt_failed");
  }
}

async function wrap(keks: KekSource, kekId: string, connectionId: string, dek: Uint8Array<ArrayBuffer>) {
  const wrapped = await encrypt(await kek(keks, kekId), dek, dekAad(connectionId, kekId));
  return { kekId, dekIv: wrapped.iv, wrappedDek: wrapped.ciphertext };
}

const unwrap = async (keks: KekSource, connectionId: string, sealed: Sealed) =>
  decrypt(await kek(keks, sealed.kekId), sealed.dekIv, sealed.wrappedDek, dekAad(connectionId, sealed.kekId));

export async function seal(
  keks: KekSource,
  kekId: string,
  connectionId: string,
  kind: SealKind,
  plaintext: string,
): Promise<Sealed> {
  const dek = crypto.getRandomValues(new Uint8Array(32));
  const wrapped = await wrap(keks, kekId, connectionId, dek);
  const { iv, ciphertext } = await encrypt(await importAes(dek), utf8(plaintext), credentialAad(connectionId, kind));
  return { ...wrapped, iv, ciphertext };
}

export async function open(keks: KekSource, connectionId: string, kind: SealKind, sealed: Sealed): Promise<string> {
  const dek = await importAes(await unwrap(keks, connectionId, sealed));
  return new TextDecoder().decode(await decrypt(dek, sealed.iv, sealed.ciphertext, credentialAad(connectionId, kind)));
}

/** The same record with its data key wrapped by another KEK; `iv` and `ciphertext` are untouched. */
export async function rewrap(keks: KekSource, connectionId: string, sealed: Sealed, newKekId: string): Promise<Sealed> {
  const dek = await unwrap(keks, connectionId, sealed);
  return { ...sealed, ...(await wrap(keks, newKekId, connectionId, dek)) };
}
