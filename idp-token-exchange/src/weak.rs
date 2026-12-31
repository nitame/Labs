//! The BROKEN way: every service mints and trusts its own tokens, with no IdP.
//!
//! All three services share one hard-coded HMAC secret. Anyone who gets a token signed with it
//! is believed, whatever the token says, wherever it is presented, forever.

use crate::claims::Claims;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};

/// Hard-coded in the three services (and in git).
const SHARED_SECRET: &[u8] = b"changeme";

pub fn mint(claims: &Claims) -> String {
    encode(&Header::new(Algorithm::HS256), claims, &EncodingKey::from_secret(SHARED_SECRET))
        .expect("HS256 signing cannot fail")
}

/// Only the signature is checked: no expiry, no issuer, no audience.
pub fn verify(token: &str) -> Result<Claims, jsonwebtoken::errors::Error> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    validation.validate_aud = false;
    decode::<Claims>(token, &DecodingKey::from_secret(SHARED_SECRET), &validation).map(|t| t.claims)
}
