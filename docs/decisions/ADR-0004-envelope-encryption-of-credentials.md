---
status: active # active | superseded
date: 2026-12-06
superseded_by: # ADR-NNNN, when superseded
---

# ADR-0004: Connection credentials use envelope encryption with key IDs and row-bound AAD

## Context

yugate holds upstream OAuth tokens, client secrets and API keys. 003 must rotate the encryption
key and restore encrypted backups without reconnecting anything. Workers secrets are the only key
store available (hardware-backed storage is out of scope in 003).

## Decision

- Each credential gets its own random 256-bit data key; the credential is encrypted with
  AES-256-GCM, a fresh 96-bit IV, and AAD `yugate/cred/v1:<connection id>:<label>:<kek id>`.
- The data key is wrapped with AES-KW by a key-encryption key (KEK) held as a Workers secret
  `YUGATE_KEK_<ID>` (first ID `k1`); each row stores `kek_id`, `wrapped_dek`, `iv`, `ciphertext`.
- Decryption happens only in the Durable Object, only for the connection being called, and the
  plaintext is never logged or returned.

## Why not the obvious alternative

- **One key encrypting every row directly:** rotation would re-encrypt every credential and,
  without a key ID, a half-finished rotation cannot tell which key a row needs.
- **No AAD:** a ciphertext copied from `github-work` into `github-personal`'s row would decrypt
  and silently swap accounts.
- **Deriving per-row keys from the KEK with HKDF:** works, but rotation then still touches every
  ciphertext; wrapping keeps rotation to rewrapping 32-byte keys.

## Consequences

Losing the KEK loses every credential (the owner reconnects). A Cloudflare account takeover
exposes the KEK; that residual risk is why the account needs a hardware key or passkey (001
Needs). Test: a ciphertext copied to another row fails to decrypt (001 step 5); 003 adds rotation
tests.
