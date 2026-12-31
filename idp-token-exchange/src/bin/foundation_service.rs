//! C: foundation-service. Holds the data of every product and every customer.
//!
//! - `GET /products`: needs the scope `products:read`.
//! - `GET /admin/users`: needs the role `catalog-admin` and the scope `users:read`. Personal data of all customers.
//!
//! `--auth weak`: C believes any token signed with the shared secret, so it is only as safe as the
//! weakest service that can mint one. `--auth idp`: only tokens the IdP issued for `foundation-service`.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use idp_lab::{auth::Auth, data, http::{env_or, error}};
use std::sync::Arc;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let addr = env_or("FOUNDATION_SERVICE_ADDR", "127.0.0.1:9103");
    let auth = Arc::new(Auth::from_args("foundation-service"));
    let label = auth.label();
    let app = Router::new().route("/products", get(products)).route("/admin/users", get(admin_users)).with_state(auth);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    eprintln!("foundation-service (C) listening on http://{addr}  [{label}]");
    axum::serve(listener, app).await
}

async fn products(State(auth): State<Arc<Auth>>, headers: HeaderMap) -> Response {
    let claims = match auth.authenticate(&headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !claims.has_scope("products:read") {
        return error(StatusCode::FORBIDDEN, "scope products:read required");
    }
    Json(data::products()).into_response()
}

async fn admin_users(State(auth): State<Arc<Auth>>, headers: HeaderMap) -> Response {
    let claims = match auth.authenticate(&headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !claims.has_role("catalog-admin") || !claims.has_scope("users:read") {
        return error(StatusCode::FORBIDDEN, "role catalog-admin and scope users:read required");
    }
    Json(data::users()).into_response()
}
