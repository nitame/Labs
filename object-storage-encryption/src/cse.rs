//! Client-side envelope encryption. Pure crypto, no network: read this file first.
//!
//!   object --AES-256-GCM(DEK, nonce, aad = "bucket/key")--> ciphertext   (the object body)
//!   DEK    --AES key wrap (RFC 3394) with KEK------------> wrapped DEK   (object metadata)
//!
//! The storage server only ever sees ciphertext, a wrapped DEK and the *name* of the KEK.
//! The KEK stays in ./keys on the client.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use aes_kw::{AesKw, aes::Aes256};
use anyhow::{Context, Result, anyhow};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use std::collections::HashMap;

pub type Key = [u8; 32];

/// What we store next to the ciphertext (as `x-amz-meta-*` headers).
pub struct Envelope {
    pub kek_name: String,
    pub nonce: [u8; 12],
    pub wrapped_dek: Vec<u8>, // 32-byte DEK + 8-byte integrity check = 40 bytes
}

impl Envelope {
    pub fn to_metadata(&self) -> HashMap<String, String> {
        HashMap::from([
            ("cse-alg".into(), "AES-256-GCM".into()),
            ("cse-kek".into(), self.kek_name.clone()),
            ("cse-nonce".into(), B64.encode(self.nonce)),
            ("cse-wrapped-dek".into(), B64.encode(&self.wrapped_dek)),
        ])
    }

    pub fn from_metadata(m: &HashMap<String, String>) -> Result<Self> {
        let get = |k: &str| {
            m.get(k)
                .with_context(|| format!("metadata `{k}` missing: not a CSE object?"))
        };
        Ok(Self {
            kek_name: get("cse-kek")?.clone(),
            nonce: B64
                .decode(get("cse-nonce")?)?
                .try_into()
                .map_err(|_| anyhow!("bad nonce"))?,
            wrapped_dek: B64.decode(get("cse-wrapped-dek")?)?,
        })
    }
}

/// The location is authenticated but not encrypted: a ciphertext copied to another key will not open.
pub fn aad(bucket: &str, key: &str) -> Vec<u8> {
    format!("{bucket}/{key}").into_bytes()
}

pub fn random_key() -> Key {
    rand::random()
}

/// TODO(step 2): wrap the 32-byte `dek` with the `kek` using AES key wrap (RFC 3394):
/// `AesKw::<Aes256>::new(..).wrap_key(dek, &mut buf)` with a 40-byte buffer (DEK + 8-byte check).
fn wrap(kek: &Key, dek: &Key) -> Result<Vec<u8>> {
    todo!("step 2: wrap the DEK")
}

/// TODO(step 2): the inverse of `wrap`. A wrong KEK must give the error
/// "cannot unwrap the DEK: wrong or missing KEK".
fn unwrap(kek: &Key, wrapped: &[u8]) -> Result<Key> {
    todo!("step 2: unwrap the DEK")
}

/// Encrypt with a fresh DEK and nonce (never reuse a nonce under the same key).
///
/// TODO(step 2): generate a fresh DEK (`random_key()`) and a random 12-byte nonce, encrypt
/// `plaintext` with AES-256-GCM (`Aes256Gcm::new(&dek.into()).encrypt(&nonce.into(), Payload { msg, aad })`),
/// wrap the DEK with the KEK, and return the ciphertext with an `Envelope` (KEK name, nonce, wrapped DEK).
pub fn seal(
    kek_name: &str,
    kek: &Key,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Envelope)> {
    todo!("step 2: seal")
}

/// Fails if the ciphertext, the nonce, the wrapped DEK or the location were tampered with.
///
/// TODO(step 2): unwrap the DEK, then decrypt with AES-256-GCM using the envelope's nonce and the
/// same AAD as in `seal`. On failure return "authentication failed: data tampered with, or copied to another key".
pub fn open(kek: &Key, aad: &[u8], env: &Envelope, ciphertext: &[u8]) -> Result<Vec<u8>> {
    todo!("step 2: open")
}

/// KEK rotation: only the 40-byte wrapped DEK changes, the ciphertext is untouched.
///
/// TODO(step 3): unwrap the DEK with `old_kek`, wrap it again with `new_kek`, and return an
/// Envelope with the new KEK name, the SAME nonce and the new wrapped DEK.
pub fn rewrap(old_kek: &Key, new_name: &str, new_kek: &Key, env: &Envelope) -> Result<Envelope> {
    todo!("step 3: re-wrap the DEK under the new KEK")
}
