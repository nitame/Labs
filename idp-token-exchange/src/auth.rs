//! How a service decides who is calling: `--auth weak` (home-made tokens) or `--auth idp` (Rauthy).

use crate::{claims::Claims, http::{bearer, env_or, error}, idp::Verifier, weak};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;

pub enum Auth {
    Weak,
    Idp(Verifier),
}

impl Auth {
    /// `audience` is the name of the calling service as the IdP knows it.
    pub fn from_args(audience: &str) -> Self {
        let args: Vec<String> = std::env::args().collect();
        match args.iter().position(|a| a == "--auth").and_then(|i| args.get(i + 1)).map(String::as_str) {
            None | Some("weak") => Auth::Weak,
            Some("idp") => Auth::Idp(Verifier::new(&idp_url(), audience)),
            Some(other) => panic!("--auth weak|idp, not `{other}`"),
        }
    }

    pub fn is_idp(&self) -> bool {
        matches!(self, Auth::Idp(_))
    }

    pub fn label(&self) -> &'static str {
        match self {
            Auth::Weak => "auth: weak, shared secret",
            Auth::Idp(_) => "auth: IdP tokens (Rauthy)",
        }
    }

    /// The claims of the bearer token, or the 401 to send back.
    pub async fn authenticate(&self, headers: &HeaderMap) -> Result<Claims, Response> {
        let token = bearer(headers).ok_or_else(|| error(StatusCode::UNAUTHORIZED, "missing bearer token"))?;
        match self {
            Auth::Weak => weak::verify(token).map_err(|_| error(StatusCode::UNAUTHORIZED, "invalid token")),
            Auth::Idp(v) => v.verify(token).await.map_err(|e| error(StatusCode::UNAUTHORIZED, &e)),
        }
    }
}

pub fn idp_url() -> String {
    env_or("IDP", "http://localhost:8080/auth/v1")
}
