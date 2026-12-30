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
///
/// TODO(step 3): unwrap the DEK with `old_kek`, wrap it again with `new_kek`, and return an
/// Envelope with the new KEK name, the SAME nonce and the new wrapped DEK.
pub fn rewrap(old_kek: &Key, new_name: &str, new_kek: &Key, env: &Envelope) -> Result<Envelope> {
    todo!("step 3: re-wrap the DEK under the new KEK")
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEK_NAME: &str = "cse-kek-v1";

    fn sealed(plaintext: &[u8]) -> (Key, Vec<u8>, Vec<u8>, Envelope) {
        let kek = random_key();
        let aad = aad("lab", "cse/card.txt");
        let (ct, env) = seal(KEK_NAME, &kek, &aad, plaintext).unwrap();
        (kek, aad, ct, env)
    }

    #[test]
    fn round_trip() {
        let (kek, aad, ct, env) = sealed(b"4111 1111 1111 1111");
        assert_eq!(open(&kek, &aad, &env, &ct).unwrap(), b"4111 1111 1111 1111");
    }

    #[test]
    fn ciphertext_hides_plaintext_and_carries_gcm_tag() {
        let (_, _, ct, env) = sealed(b"4111 1111 1111 1111");
        assert_eq!(ct.len(), 19 + 16, "ciphertext = plaintext + 16-byte GCM tag");
        assert!(!ct.windows(4).any(|w| w == b"4111"));
        assert_eq!(env.kek_name, KEK_NAME);
        assert_eq!(env.wrapped_dek.len(), 40, "32-byte DEK + 8-byte key-wrap check");
    }

    #[test]
    fn fresh_dek_and_nonce_per_object() {
        let kek = random_key();
        let aad = aad("lab", "k");
        let (c1, e1) = seal(KEK_NAME, &kek, &aad, b"same").unwrap();
        let (c2, e2) = seal(KEK_NAME, &kek, &aad, b"same").unwrap();
        assert_ne!(e1.nonce, e2.nonce);
        assert_ne!(e1.wrapped_dek, e2.wrapped_dek);
        assert_ne!(c1, c2);
    }

    #[test]
    fn wrong_kek_is_refused() {
        let (_, aad, ct, env) = sealed(b"secret");
        assert!(open(&random_key(), &aad, &env, &ct).is_err());
    }

    #[test]
    fn moved_ciphertext_is_refused() {
        let (kek, _, ct, env) = sealed(b"secret");
        assert!(open(&kek, &aad("lab", "cse/moved.txt"), &env, &ct).is_err());
    }

    #[test]
    fn tampering_is_detected() {
        let (kek, aad, mut ct, mut env) = sealed(b"secret");
        ct[0] ^= 1;
        assert!(open(&kek, &aad, &env, &ct).is_err(), "ciphertext");
        ct[0] ^= 1;
        env.nonce[0] ^= 1;
        assert!(open(&kek, &aad, &env, &ct).is_err(), "nonce");
        env.nonce[0] ^= 1;
        env.wrapped_dek[0] ^= 1;
        assert!(open(&kek, &aad, &env, &ct).is_err(), "wrapped DEK");
    }

    #[test]
    fn metadata_round_trip() {
        let (_, _, _, env) = sealed(b"x");
        let back = Envelope::from_metadata(&env.to_metadata()).unwrap();
        assert_eq!((back.kek_name, back.nonce, back.wrapped_dek), (env.kek_name, env.nonce, env.wrapped_dek));
    }

    #[test]
    fn rewrap_changes_only_the_wrapped_dek() {
        let (old, aad, ct, env) = sealed(b"secret");
        let new = random_key();
        let re = rewrap(&old, "cse-kek-v2", &new, &env).unwrap();
        assert_eq!(re.kek_name, "cse-kek-v2");
        assert_eq!(re.nonce, env.nonce);
        assert_ne!(re.wrapped_dek, env.wrapped_dek);
        assert_eq!(open(&new, &aad, &re, &ct).unwrap(), b"secret", "ciphertext untouched, new KEK opens it");
        assert!(open(&old, &aad, &re, &ct).is_err(), "old KEK no longer opens it");
    }

    #[test]
    fn rewrap_with_wrong_old_kek_fails() {
        let (_, _, _, env) = sealed(b"secret");
        assert!(rewrap(&random_key(), "cse-kek-v2", &random_key(), &env).is_err());
    }
}
