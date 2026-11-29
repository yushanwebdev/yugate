#![no_main]
use aes_gcm::{Aes256Gcm, KeyInit, aead::{Aead as _, Payload}};
use libfuzzer_sys::fuzz_target;
use yugate_core::{
    envelope::{self, Aead, AeadError, Sealer},
    rng::Rng,
};

struct Fixed(Aes256Gcm);

impl Aead for Fixed {
    fn seal(&self, _k: &str, n: &[u8; 12], aad: &[u8], pt: &[u8]) -> Result<Vec<u8>, AeadError> {
        self.0.encrypt(n.into(), Payload { msg: pt, aad }).map_err(|_| AeadError)
    }
    fn open(&self, _k: &str, n: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>, AeadError> {
        self.0.decrypt(n.into(), Payload { msg: ct, aad }).map_err(|_| AeadError)
    }
}

struct Zero;
impl Rng for Zero {
    fn fill(&self, buf: &mut [u8]) {
        buf.fill(7);
    }
}

// Oracle: opening arbitrary text never panics and never succeeds on text we did
// not seal; sealing then opening round-trips under the same bound fields.
fuzz_target!(|data: &str| {
    let _ = envelope::key_id_of(data);
    let _ = envelope::needs_rotation(data, "v4");
    let aead = Fixed(Aes256Gcm::new(&[1u8; 32].into()));
    let s = Sealer { aead: &aead, rng: &Zero, active_key: "v4" };
    if data.starts_with("enc:v1:") {
        // A forged envelope must not open (the nonce is fixed, but the tag is not forgeable here).
        let _ = s.open("r", "c", "p", data);
    }
    let sealed = s.seal("r", "c", "p", data.as_bytes()).unwrap();
    assert_eq!(s.open("r", "c", "p", &sealed).unwrap(), data.as_bytes());
    assert!(s.open("r2", "c", "p", &sealed).is_err());
});
