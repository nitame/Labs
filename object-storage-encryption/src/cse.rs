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

fn wrap(kek: &Key, dek: &Key) -> Result<Vec<u8>> {
    let mut buf = [0u8; 40];
    let out = AesKw::<Aes256>::new(&(*kek).into())
        .wrap_key(dek, &mut buf)
        .map_err(|e| anyhow!("wrap: {e:?}"))?;
    Ok(out.to_vec())
}

fn unwrap(kek: &Key, wrapped: &[u8]) -> Result<Key> {
    let mut buf = [0u8; 32];
    let out = AesKw::<Aes256>::new(&(*kek).into())
        .unwrap_key(wrapped, &mut buf)
        .map_err(|_| anyhow!("cannot unwrap the DEK: wrong or missing KEK"))?;
    Ok(out.try_into()?)
}

/// Encrypt with a fresh DEK and nonce (never reuse a nonce under the same key).
pub fn seal(
    kek_name: &str,
    kek: &Key,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Envelope)> {
    let dek = random_key();
    let nonce: [u8; 12] = rand::random();
    let ciphertext = Aes256Gcm::new(&dek.into())
        .encrypt(
            &nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow!("encrypt failed"))?;
    let envelope = Envelope {
        kek_name: kek_name.into(),
        nonce,
        wrapped_dek: wrap(kek, &dek)?,
    };
    Ok((ciphertext, envelope))
}

/// Fails if the ciphertext, the nonce, the wrapped DEK or the location were tampered with.
pub fn open(kek: &Key, aad: &[u8], env: &Envelope, ciphertext: &[u8]) -> Result<Vec<u8>> {
    let dek = unwrap(kek, &env.wrapped_dek)?;
    Aes256Gcm::new(&dek.into())
        .decrypt(
            &env.nonce.into(),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow!("authentication failed: data tampered with, or copied to another key"))
}

/// KEK rotation: only the 40-byte wrapped DEK changes, the ciphertext is untouched.
pub fn rewrap(old_kek: &Key, new_name: &str, new_kek: &Key, env: &Envelope) -> Result<Envelope> {
    let dek = unwrap(old_kek, &env.wrapped_dek)?;
    Ok(Envelope {
        kek_name: new_name.into(),
        nonce: env.nonce,
        wrapped_dek: wrap(new_kek, &dek)?,
    })
}
