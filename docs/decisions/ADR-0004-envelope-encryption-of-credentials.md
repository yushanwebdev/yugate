---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0004: Connection credentials use envelope encryption, one record per credential, AAD on immutable IDs

## Context

yugate holds upstream OAuth access and refresh tokens, client secrets and API keys. 003 must
rotate the encryption key and restore encrypted backups without reconnecting anything. Workers
secrets are the only key store available (hardware-backed storage is out of scope in 003).

This ADR's first version put the key-encryption key ID into the credential's AES-GCM AAD and
wrapped data keys with AES-KW. Both red teams (2026-12-06) showed the flaw: rotation rewraps the
data key under a new KEK ID, the AAD then changes, and every credential fails to decrypt; AES-KW
takes no AAD, so the KEK ID was never authenticated anyway. One encrypted blob per connection also
let a token refresh overwrite a stored client secret. A prototype (001 P7) confirmed the
replacement below.

## Decision

- Each credential is its own row, keyed by connection ID and kind (`access_token`,
  `refresh_token`, `client_secret`, `api_key`), with its own random 256-bit data key, encrypted
  with AES-256-GCM, a fresh 96-bit IV and AAD `yugate/cred/v1:<connection id>:<kind>`. The AAD
  holds only identifiers that never change.
- The data key is wrapped with AES-256-GCM (fresh IV) by the key-encryption key (KEK) held as a
  Workers secret `YUGATE_KEK_<ID>` (first ID `k1`), with AAD `yugate/dek/v1:<connection id>:<kek id>`.
  Each row stores `kek_id`, `dek_iv`, `wrapped_dek`, `iv`, `ciphertext`.
- Rotation (003) unwraps each data key with the old KEK and rewraps it with the new one; it never
  touches `iv` or `ciphertext`. A row whose KEK is not configured fails that connection closed,
  naming the key ID; it never falls back to another key. A KEK is retired only when no row names
  it, and a restore needs every KEK its rows name.
- Decryption happens only in the Durable Object, only for the connection being called, and the
  plaintext is never logged or returned.

## Why not the obvious alternative

- **One key encrypting every row directly:** rotation would re-encrypt every credential and,
  without a key ID, a half-finished rotation cannot tell which key a row needs.
- **KEK ID inside the credential's AAD:** rotation would break every ciphertext (see Context).
- **AES-KW for wrapping:** cannot authenticate the KEK ID or the connection the data key belongs to.
- **No AAD:** a ciphertext copied from `github-work` into `github-personal`'s row would decrypt
  and silently swap accounts.
- **One blob per connection:** a refresh rewriting the blob can drop the client secret.
- **Deriving per-row keys from the KEK with HKDF:** works, but rotation then still touches every
  ciphertext; wrapping keeps rotation to rewrapping 32-byte keys.

## Consequences

Losing the KEK loses every credential (the owner reconnects). A Cloudflare account takeover
exposes the KEK; that residual risk is why the account needs a hardware key or passkey (001
Needs). After a KEK is exposed, rotating it is not enough: the upstream credentials themselves
must be replaced. Tests (001 step 5): rewrap k1 → k2 with ciphertext unchanged; a swapped KEK-ID
label, a ciphertext copied to another connection and a whole record copied to another connection
each fail; a missing KEK fails closed; a client secret survives a token refresh. 003 adds rotation
tests across an interrupted rotation.
