//! Randomness, time and RSA signature verification from the Workers runtime.
//! Reflection keeps this independent of web-sys feature flags.

use std::cell::RefCell;

use worker::{
    Date,
    js_sys::{Array, Function, JSON, Object, Reflect, Uint8Array},
    wasm_bindgen::{JsCast, JsValue},
    wasm_bindgen_futures::JsFuture,
};
use yugate_core::{
    clock::{Clock, UnixMillis},
    rng::Rng,
};

pub struct SysClock;

impl Clock for SysClock {
    fn now(&self) -> UnixMillis {
        UnixMillis(Date::now().as_millis())
    }
}

pub struct WebRng;

impl Rng for WebRng {
    fn fill(&self, buf: &mut [u8]) {
        // getRandomValues allows at most 65536 bytes per call; we ask for far less.
        for chunk in buf.chunks_mut(65_536) {
            let arr = Uint8Array::new_with_length(chunk.len() as u32);
            let crypto = Reflect::get(&worker::js_sys::global(), &"crypto".into())
                .expect("crypto exists in Workers");
            let f: Function = Reflect::get(&crypto, &"getRandomValues".into())
                .expect("getRandomValues exists")
                .unchecked_into();
            f.call1(&crypto, &arr).expect("getRandomValues succeeds");
            arr.copy_to(chunk);
        }
    }
}

fn subtle() -> Result<Object, JsValue> {
    let crypto = Reflect::get(&worker::js_sys::global(), &"crypto".into())?;
    Ok(Reflect::get(&crypto, &"subtle".into())?.unchecked_into())
}

thread_local! {
    /// Imported keys by `kid`, so repeated verifies skip `importKey`.
    static KEYS: RefCell<Vec<(String, JsValue)>> = const { RefCell::new(Vec::new()) };
}

/// Verify an RS256 signature with the JWK `jwk` (identified by `kid` for caching).
pub async fn rs256_verify(
    kid: &str,
    jwk: &serde_json::Value,
    data: &[u8],
    sig: &[u8],
) -> Result<bool, JsValue> {
    let subtle = subtle()?;
    let algo = JSON::parse(r#"{"name":"RSASSA-PKCS1-v1_5","hash":"SHA-256"}"#)?;
    let cached = KEYS.with(|k| {
        k.borrow()
            .iter()
            .find(|(id, _)| id == kid)
            .map(|(_, v)| v.clone())
    });
    let key = match cached {
        Some(k) => k,
        None => {
            let jwk_js = JSON::parse(&jwk.to_string())?;
            let import: Function = Reflect::get(&subtle, &"importKey".into())?.unchecked_into();
            let usages = Array::of1(&"verify".into());
            let p = import.call5(
                &subtle,
                &"jwk".into(),
                &jwk_js,
                &algo,
                &false.into(),
                &usages,
            )?;
            let k = JsFuture::from(worker::js_sys::Promise::from(p)).await?;
            KEYS.with(|c| {
                let mut c = c.borrow_mut();
                c.retain(|(id, _)| id != kid);
                c.push((kid.to_owned(), k.clone()));
                if c.len() > 8 {
                    c.remove(0);
                }
            });
            k
        }
    };
    let verify: Function = Reflect::get(&subtle, &"verify".into())?.unchecked_into();
    let p = verify.call4(
        &subtle,
        &algo,
        &key,
        &Uint8Array::from(sig),
        &Uint8Array::from(data),
    )?;
    let ok = JsFuture::from(worker::js_sys::Promise::from(p)).await?;
    Ok(ok.as_bool().unwrap_or(false))
}

/// Forget cached keys (after the certificate set changes).
pub fn clear_key_cache() {
    KEYS.with(|k| k.borrow_mut().clear());
}
