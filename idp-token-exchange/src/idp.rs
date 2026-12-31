//! The RIGHT way: tokens come from the identity provider (Rauthy) and nobody else mints them.
//!
//! - `Verifier`: what a service does with a token it receives (check it, never trust it).
//! - `client_credentials` / `token_exchange`: what a service does to get a token it needs.

use crate::claims::Claims;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use serde::Deserialize;

const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";

/// Checks the tokens one service receives. `audience` is the name of THIS service.
pub struct Verifier {
    issuer: String,
    audience: String,
    jwks_url: String,
    http: reqwest::Client,
}

impl Verifier {
    /// `idp` is the issuer URL without trailing slash: `http://localhost:8080/auth/v1`.
    pub fn new(idp: &str, audience: &str) -> Self {
        Self {
            issuer: format!("{idp}/"), // Rauthy puts the trailing slash in `iss`
            audience: audience.into(),
            jwks_url: format!("{idp}/oidc/certs"),
            http: reqwest::Client::new(),
        }
    }

    /// The IdP's public keys. Fetched on every call to keep the lab simple; a real service caches
    /// them and refreshes when it meets an unknown `kid`.
    async fn jwks(&self) -> Result<JwkSet, String> {
        let reply = self.http.get(&self.jwks_url).send().await.map_err(|e| format!("IdP unreachable: {e}"))?;
        reply.json::<JwkSet>().await.map_err(|e| format!("bad JWKS: {e}"))
    }

    /// Returns the claims of a token that the IdP signed, for THIS service, and that is still valid.
    ///
    /// TODO(step 1):
    ///   1. read the header (`decode_header`); refuse any `alg` but RS256 (this is what rejects the
    ///      HS256 tokens signed with the shared secret) and a missing `kid`;
    ///   2. pick the key with that `kid` in `self.jwks()` and build a `DecodingKey::from_jwk`;
    ///   3. build a `Validation::new(Algorithm::RS256)` with the issuer (`set_issuer`), THIS service as the
    ///      audience (`set_audience`), `exp`, `iss` and `aud` required (`set_required_spec_claims`) and `nbf` checked;
    ///   4. `decode::<Claims>` and return the claims; map every error to a short message.
    pub async fn verify(&self, token: &str) -> Result<Claims, String> {
        let header = decode_header(token).map_err(|e| format!("not a JWT: {e}"))?;
        if header.alg != Algorithm::RS256 {
            return Err(format!("algorithm {:?} refused, the IdP signs with RS256", header.alg));
        }
        let kid = header.kid.ok_or("token has no kid")?;
        let jwks = self.jwks().await?;
        let jwk = jwks.find(&kid).ok_or("unknown signing key: not issued by our IdP")?;
        let key = DecodingKey::from_jwk(jwk).map_err(|e| format!("bad key: {e}"))?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[&self.issuer]);
        validation.set_audience(&[&self.audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        validation.validate_nbf = true;
        decode::<Claims>(token, &key, &validation).map(|t| t.claims).map_err(|e| e.to_string())
    }
}

#[derive(Deserialize)]
struct TokenReply {
    access_token: Option<String>,
    message: Option<String>,
    error: Option<String>,
}

async fn token_request(http: &reqwest::Client, idp: &str, form: &[(&str, &str)]) -> Result<String, String> {
    let reply = http.post(format!("{idp}/oidc/token")).form(form).send().await.map_err(|e| format!("IdP unreachable: {e}"))?;
    let body: TokenReply = reply.json().await.map_err(|e| format!("bad reply from the IdP: {e}"))?;
    body.access_token.ok_or_else(|| format!("IdP refused: {} {}", body.error.unwrap_or_default(), body.message.unwrap_or_default()))
}

/// A token for the service itself, with no user: used for background work.
/// `resource` is the audience wanted (it must be in the client's `allowed_resources`).
///
/// TODO(step 2): POST to `{idp}/oidc/token` with `grant_type=client_credentials`, `client_id`,
/// `client_secret` (in the body: this IdP rejects HTTP basic auth here) and `resource`. Use `token_request`.
pub async fn client_credentials(http: &reqwest::Client, idp: &str, client_id: &str, secret: &str, resource: &str) -> Result<String, String> {
    token_request(
        http,
        idp,
        &[("grant_type", "client_credentials"), ("client_id", client_id), ("client_secret", secret), ("resource", resource)],
    )
    .await
}

/// RFC 8693: trade the token of a user for a token aimed at `audience`, for the same user.
/// The IdP checks that the client is confidential and may ask for this audience, and it can only
/// narrow `scope`, never widen it.
///
/// TODO(step 2): POST to `{idp}/oidc/token` with `grant_type` = the exchange URN, `client_id`,
/// `client_secret`, `subject_token`, `subject_token_type` = the access-token URN, `audience`
/// and, when given, `scope`.
pub async fn token_exchange(
    http: &reqwest::Client,
    idp: &str,
    client_id: &str,
    secret: &str,
    subject_token: &str,
    audience: &str,
    scope: Option<&str>,
) -> Result<String, String> {
    let mut form = vec![
        ("grant_type", EXCHANGE),
        ("client_id", client_id),
        ("client_secret", secret),
        ("subject_token", subject_token),
        ("subject_token_type", ACCESS_TOKEN),
        ("audience", audience),
    ];
    if let Some(scope) = scope {
        form.push(("scope", scope));
    }
    token_request(http, idp, &form).await
}
