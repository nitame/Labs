use serde::{Deserialize, Serialize};

/// What the services read from a token, whoever signed it. The IdP's tokens carry more claims
/// (`iss`, `aud`, `azp`...): they are checked at verification time, then ignored here.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Claims {
    /// Absent in client-credentials tokens: no user is involved.
    #[serde(default)]
    pub sub: String,
    /// Space-separated, as in OAuth 2: `"products:read users:read"`.
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub roles: Vec<String>,
    /// Expiry (seconds since epoch). The weak services mint tokens without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exp: Option<u64>,
}

impl Claims {
    pub fn has_scope(&self, scope: &str) -> bool {
        self.scope.split_whitespace().any(|s| s == scope)
    }

    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }
}
