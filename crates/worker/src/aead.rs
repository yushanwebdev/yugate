//! AES-256-GCM for the envelope format (C30), keyed by key id from the
//! `UPSTREAM_KEYS` secret: `{"active":"k1","keys":{"k1":"<base64url, 32 bytes>"}}`.
//! The cipher is the RustCrypto implementation compiled into the Worker, so
//! the core's synchronous `Aead` trait needs no Web Crypto round trips.

use std::collections::BTreeMap;

use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead as _, Payload},
};
use yugate_core::{
    b64,
    envelope::{Aead, AeadError, NONCE_LEN},
};

pub struct Keys {
    pub active: String,
    keys: BTreeMap<String, Aes256Gcm>,
}

impl Keys {
    pub fn parse(raw: &str) -> Option<Self> {
        let v: serde_json::Value = serde_json::from_str(raw).ok()?;
        let active = v["active"].as_str()?.to_owned();
        let mut keys = BTreeMap::new();
        for (id, k) in v["keys"].as_object()? {
            let bytes: [u8; 32] = b64::decode(k.as_str()?)?.try_into().ok()?;
            keys.insert(id.clone(), Aes256Gcm::new(&bytes.into()));
        }
        keys.contains_key(&active).then_some(Self { active, keys })
    }
}

impl Aead for Keys {
    fn seal(
        &self,
        key_id: &str,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, AeadError> {
        self.keys
            .get(key_id)
            .ok_or(AeadError)?
            .encrypt(
                nonce.into(),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| AeadError)
    }

    fn open(
        &self,
        key_id: &str,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, AeadError> {
        self.keys
            .get(key_id)
            .ok_or(AeadError)?
            .decrypt(
                nonce.into(),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| AeadError)
    }
}
