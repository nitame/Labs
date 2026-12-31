//! `spy`: a tiny logging TCP proxy in front of one service, to see what travels between a caller and it.
//!
//!   caller --> 127.0.0.1:9201 (spy) --> 127.0.0.1:9101 (user-service)
//!
//! It forwards every byte untouched. For each HTTP request it prints the request line and the
//! Authorization header, with the payload of the bearer token decoded; for each response, the status
//! and the start of the body. Plain HTTP, so everything is readable: that is what anyone on the path sees.
//!
//!   SPY_LISTEN=127.0.0.1:9202 SPY_UPSTREAM=127.0.0.1:9102 spy     # in front of product-service

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use std::env;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const METHODS: [&[u8]; 6] = [b"GET ", b"PUT ", b"HEAD ", b"POST ", b"DELETE ", b"HTTP/1."];

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let listen = env::var("SPY_LISTEN").unwrap_or_else(|_| "127.0.0.1:9201".into());
    let upstream = env::var("SPY_UPSTREAM").unwrap_or_else(|_| "127.0.0.1:9101".into());
    let listener = TcpListener::bind(&listen).await?;
    eprintln!("spy: {listen} -> {upstream}  (point your requests at http://{listen})");

    loop {
        let (client, _) = listener.accept().await?;
        let server = TcpStream::connect(&upstream).await?;
        let (cr, cw) = client.into_split();
        let (sr, sw) = server.into_split();
        tokio::spawn(pipe(cr, sw, ">>> caller -> service"));
        tokio::spawn(pipe(sr, cw, "<<< service -> caller"));
    }
}

async fn pipe(mut from: impl AsyncReadExt + Unpin, mut to: impl AsyncWriteExt + Unpin, label: &'static str) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if METHODS.iter().any(|m| buf[..n].starts_with(m)) {
            print_message(label, &buf[..n]);
        }
        if to.write_all(&buf[..n]).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}

fn print_message(label: &str, chunk: &[u8]) {
    let text = String::from_utf8_lossy(chunk);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    println!("\n{label}");
    for (i, line) in head.lines().enumerate() {
        if i == 0 {
            println!("  {line}");
        } else if let Some(token) = line.to_ascii_lowercase().strip_prefix("authorization: bearer ").map(|_| &line[22..]) {
            println!("  authorization: Bearer {}...   <== token, usable by anyone who reads this", &token[..token.len().min(24)]);
            if let Some(payload) = token.split('.').nth(1).and_then(|p| B64URL.decode(p).ok()) {
                println!("    payload: {}", String::from_utf8_lossy(&payload));
            }
        }
    }
    if !body.is_empty() {
        println!("  [body] {}{}", body.chars().take(160).collect::<String>().replace('\n', " "), if body.len() > 160 { "..." } else { "" });
    }
}
