//! `lab login`: sign a user in with the authorization code flow + PKCE, step by step.
//!
//!   lab login [--client cli|user-portal] [--scope "openid products:read"]
//!
//! The steps go to stderr; the access token is the only thing printed on stdout, so you can write
//! `TOKEN=$(lab login)` and decode it with `jwt <<< "$TOKEN"`.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{env, process::exit};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const REDIRECT: &str = "http://127.0.0.1:8765/callback";

fn arg(name: &str) -> Option<String> {
    let args: Vec<String> = env::args().collect();
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

#[tokio::main]
async fn main() {
    if env::args().nth(1).as_deref() != Some("login") {
        eprintln!("usage: lab login [--client cli|user-portal] [--scope \"openid products:read\"]");
        exit(2);
    }
    let idp = env::var("IDP").unwrap_or_else(|_| "http://localhost:8080/auth/v1".into());
    let client = arg("--client").unwrap_or_else(|| "cli".into());
    let scope = arg("--scope").unwrap_or_else(|| "openid products:read users:read".into());

    // 1. PKCE: a random secret (verifier) that stays here, and its SHA-256 (challenge) that goes in the URL.
    let verifier = B64URL.encode(rand::random::<[u8; 32]>());
    let challenge = B64URL.encode(Sha256::digest(verifier.as_bytes()));
    let state = B64URL.encode(rand::random::<[u8; 12]>());
    eprintln!("1. code_verifier  {verifier}   (kept secret, never leaves this process before step 4)");
    eprintln!("   code_challenge {challenge}   (S256 of the verifier, sent in the URL)");

    let url = format!(
        "{idp}/oidc/authorize?client_id={client}&redirect_uri={}&response_type=code&scope={}&code_challenge={challenge}&code_challenge_method=S256&state={state}",
        encode(REDIRECT),
        encode(&scope)
    );
    let listener = TcpListener::bind("127.0.0.1:8765").await.expect("port 8765 is busy");
    eprintln!("2. open this URL in a browser and sign in (alice@shop.test / AlicePassw0rd-lab, carol@shop.test / CarolPassw0rd-lab):\n\n   {url}\n");

    // 3. The browser comes back to our redirect URI with `?code=...`.
    let (mut socket, _) = listener.accept().await.expect("accept");
    let mut buf = vec![0u8; 8192];
    let n = socket.read(&mut buf).await.expect("read");
    let request = String::from_utf8_lossy(&buf[..n]).to_string();
    let target = request.split_whitespace().nth(1).unwrap_or_default().to_string();
    let _ = socket.write_all(b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\nconnection: close\r\n\r\nSigned in. You can close this tab.").await;
    let query = target.split_once('?').map(|(_, q)| q).unwrap_or_default();
    let param = |k: &str| query.split('&').find_map(|p| p.strip_prefix(&format!("{k}=")));
    let (Some(code), Some(got_state)) = (param("code"), param("state")) else {
        eprintln!("no code in the redirect: {target}");
        exit(1);
    };
    if got_state != state {
        eprintln!("state mismatch: the redirect was not triggered by our request");
        exit(1);
    }
    eprintln!("3. redirect       {target}");

    // 4. Redeem the code with the verifier: only the process that started the flow can do it.
    let reply: Value = reqwest::Client::new()
        .post(format!("{idp}/oidc/token"))
        .form(&[("grant_type", "authorization_code"), ("client_id", &client), ("code", code), ("code_verifier", &verifier), ("redirect_uri", REDIRECT)])
        .send()
        .await
        .expect("IdP unreachable")
        .json()
        .await
        .expect("bad reply");
    match reply["access_token"].as_str() {
        Some(token) => {
            eprintln!("4. token issued   scope: {}", reply["scope"].as_str().unwrap_or_default());
            println!("{token}");
        }
        None => {
            eprintln!("4. the IdP refused: {reply}");
            exit(1);
        }
    }
}
