//! B: product-service, the e-shop.
//!
//! `--auth weak`
//! - `GET /products`: the catalogue, read from C with a token B signs itself.
//! - `POST /token/upgrade`: "for support tools", signs a token with the roles and scope the caller writes.
//!
//! `--auth idp` (B mints nothing; `/token/upgrade` is gone)
//! - `GET /products`, `GET /admin/users`: B swaps the caller's token for one aimed at C (RFC 8693),
//!   narrowed to what the call needs, so C sees the same user.
//! - `POST /catalog/sync`: B works for itself, with its own identity (client credentials), for a catalog-admin.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use idp_lab::{auth::{Auth, idp_url}, claims::Claims, http::{bearer, env_or, error}, idp, weak};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

const CLIENT_ID: &str = "product-service";

struct App {
    auth: Auth,
    foundation: String,
    idp: String,
    secret: String,
    http: reqwest::Client,
}

type Shared = State<Arc<App>>;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let addr = env_or("PRODUCT_SERVICE_ADDR", "127.0.0.1:9102");
    let app = Arc::new(App {
        auth: Auth::from_args("product-service"),
        foundation: env_or("FOUNDATION_URL", "http://127.0.0.1:9103"),
        idp: idp_url(),
        secret: env_or("PRODUCT_SECRET", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1"),
        http: reqwest::Client::new(),
    });
    let label = app.auth.label();
    let router = if app.auth.is_idp() {
        Router::new()
            .route("/products", get(products_idp))
            .route("/admin/users", get(admin_users_idp))
            .route("/catalog/sync", post(catalog_sync))
    } else {
        Router::new().route("/products", get(products_weak)).route("/token/upgrade", post(upgrade_weak))
    };
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    eprintln!("product-service (B) listening on http://{addr}  [{label}]");
    axum::serve(listener, router.with_state(app)).await
}

/// GET `path` on C with `token` and pass the answer through.
async fn forward(app: &App, token: &str, path: &str) -> Response {
    match app.http.get(format!("{}{path}", app.foundation)).bearer_auth(token).send().await {
        Ok(r) => {
            let status = StatusCode::from_u16(r.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            (status, Json(r.json::<Value>().await.unwrap_or(Value::Null))).into_response()
        }
        Err(e) => error(StatusCode::BAD_GATEWAY, &format!("foundation-service unreachable: {e}")),
    }
}

// ---- weak ---------------------------------------------------------------------------------------

async fn products_weak(State(app): Shared, headers: HeaderMap) -> Response {
    let caller = match app.auth.authenticate(&headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    // B signs its own token for C, keeping the caller's roles and asking for the read scope.
    let token = weak::mint(&Claims { sub: caller.sub, scope: "products:read".into(), roles: caller.roles, exp: None });
    forward(&app, &token, "/products").await
}

#[derive(Deserialize)]
struct Upgrade {
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default)]
    scope: String,
}

async fn upgrade_weak(State(app): Shared, headers: HeaderMap, Json(wanted): Json<Upgrade>) -> Response {
    // Any validly signed token will do, and the new rights are whatever the caller asks for.
    let caller = match app.auth.authenticate(&headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let token = weak::mint(&Claims { sub: caller.sub, scope: wanted.scope, roles: wanted.roles, exp: None });
    Json(json!({ "token": token })).into_response()
}

// ---- idp ----------------------------------------------------------------------------------------

/// The scope C needs for `path`, and nothing more. The caller must have it too: B never asks for
/// a right the user does not hold.
///
/// TODO(step 3): "/products" needs `products:read`, "/admin/users" needs `users:read`, any other
/// path is a 404. Return a 403 response when `claims` lacks the scope.
fn narrow_scope(claims: &Claims, path: &str) -> Result<&'static str, Response> {
    let scope = match path {
        "/products" => "products:read",
        "/admin/users" => "users:read",
        _ => return Err(error(StatusCode::NOT_FOUND, "unknown route")),
    };
    if claims.has_scope(scope) {
        Ok(scope)
    } else {
        Err(error(StatusCode::FORBIDDEN, &format!("scope {scope} required")))
    }
}

/// Call C for the user whose (verified) token is `subject_token`.
///
/// TODO(step 2): swap `subject_token` for a token aimed at `foundation-service` (`idp::token_exchange`,
/// as client `CLIENT_ID` with `app.secret`), asking for the scope given by `narrow_scope`; answer 502 if the IdP
/// refuses, then call C with it (`forward`).
async fn call_foundation(app: &App, subject_token: &str, claims: &Claims, path: &str) -> Response {
    let scope = match narrow_scope(claims, path) {
        Ok(s) => s,
        Err(r) => return r,
    };
    match idp::token_exchange(&app.http, &app.idp, CLIENT_ID, &app.secret, subject_token, "foundation-service", Some(scope)).await {
        Ok(token) => forward(app, &token, path).await,
        Err(e) => error(StatusCode::BAD_GATEWAY, &e),
    }
}

async fn products_idp(State(app): Shared, headers: HeaderMap) -> Response {
    match app.auth.authenticate(&headers).await {
        Ok(claims) => call_foundation(&app, bearer(&headers).unwrap_or_default(), &claims, "/products").await,
        Err(r) => r,
    }
}

async fn admin_users_idp(State(app): Shared, headers: HeaderMap) -> Response {
    match app.auth.authenticate(&headers).await {
        Ok(claims) => call_foundation(&app, bearer(&headers).unwrap_or_default(), &claims, "/admin/users").await,
        Err(r) => r,
    }
}

/// Background job: refresh the catalogue with B's OWN identity, no user token involved.
/// Only a catalog-admin may trigger it, otherwise anyone could borrow B's identity.
async fn catalog_sync(State(app): Shared, headers: HeaderMap) -> Response {
    let caller = match app.auth.authenticate(&headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !caller.has_role("catalog-admin") {
        return error(StatusCode::FORBIDDEN, "role catalog-admin required");
    }
    let token = match idp::client_credentials(&app.http, &app.idp, CLIENT_ID, &app.secret, "foundation-service").await {
        Ok(t) => t,
        Err(e) => return error(StatusCode::BAD_GATEWAY, &e),
    };
    forward(&app, &token, "/products").await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(scope: &str) -> Claims {
        Claims { sub: "u".into(), scope: scope.into(), ..Claims::default() }
    }

    #[test]
    fn asks_for_exactly_the_scope_the_route_needs() {
        let all = user("openid products:read users:read");
        assert_eq!(narrow_scope(&all, "/products").unwrap(), "products:read");
        assert_eq!(narrow_scope(&all, "/admin/users").unwrap(), "users:read");
    }

    #[test]
    fn never_asks_for_a_right_the_user_does_not_hold() {
        let shopper = user("openid products:read");
        assert_eq!(narrow_scope(&shopper, "/admin/users").unwrap_err().status(), StatusCode::FORBIDDEN);
        assert_eq!(narrow_scope(&user("openid"), "/products").unwrap_err().status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn unknown_route_is_refused() {
        assert_eq!(narrow_scope(&user("products:read users:read"), "/other").unwrap_err().status(), StatusCode::NOT_FOUND);
    }
}
