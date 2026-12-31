//! A: user-service. Account confirmation.
//!
//! `GET /user/{id}/account/confirm` is meant to be called from the link in the confirmation e-mail.
//!
//! - `--auth weak`: the service signs a token for whoever asks. Nothing proves the caller owns the account.
//! - `--auth idp`: the caller must already hold an IdP token for THIS service (audience `user-service`,
//!   scope `account:confirm`) of the very user being confirmed. A mints nothing.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use idp_lab::{auth::Auth, claims::Claims, http::{env_or, error}, weak};
use serde_json::json;
use std::sync::Arc;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let addr = env_or("USER_SERVICE_ADDR", "127.0.0.1:9101");
    let auth = Arc::new(Auth::from_args("user-service"));
    let label = auth.label();
    let app = Router::new().route("/user/{id}/account/confirm", get(confirm)).with_state(auth);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    eprintln!("user-service (A) listening on http://{addr}  [{label}]");
    axum::serve(listener, app).await
}

async fn confirm(State(auth): State<Arc<Auth>>, Path(id): Path<String>, headers: HeaderMap) -> Response {
    if !auth.is_idp() {
        // No login, no one-time code, no expiry, no scope.
        let token = weak::mint(&Claims { sub: id.clone(), ..Claims::default() });
        return Json(json!({ "confirmed": id, "token": token })).into_response();
    }
    let claims = match auth.authenticate(&headers).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    if !claims.has_scope("account:confirm") {
        return error(StatusCode::FORBIDDEN, "scope account:confirm required");
    }
    if claims.sub != id {
        return error(StatusCode::FORBIDDEN, "this token is not for that user");
    }
    Json(json!({ "confirmed": id })).into_response()
}
