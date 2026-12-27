//! `spy`: a tiny logging TCP proxy between the S3 client and the server.
//!
//!   client --> 127.0.0.1:9001 (spy) --> 127.0.0.1:9000 (RustFS)
//!
//! It forwards every byte untouched and prints what it sees: the HTTP request line and headers,
//! the first bytes of the body, and the same for the response. We use plain HTTP in this lab,
//! so everything is readable: that is exactly what an eavesdropper on the network would see
//! (with TLS, all of this would be opaque). Look for the lines marked `<== KEY`.

use std::env;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const METHODS: [&[u8]; 6] = [b"GET ", b"PUT ", b"HEAD ", b"POST ", b"DELETE ", b"HTTP/1."];
/// Headers worth pointing at: they carry (or describe) key material.
const SECRET_HEADERS: [&str; 2] = ["x-amz-server-side-encryption-customer-key:", "x-amz-copy-source-server-side-encryption-customer-key:"];
/// Other headers we print (all the rest, like Host or User-Agent, is noise for this lab).
const INTERESTING_HEADERS: [&str; 2] = ["x-amz-server-side-encryption", "x-amz-meta-cse-"];

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let listen = env::var("SPY_LISTEN").unwrap_or_else(|_| "127.0.0.1:9001".into());
    let upstream = env::var("SPY_UPSTREAM").unwrap_or_else(|_| "127.0.0.1:9000".into());
    let listener = TcpListener::bind(&listen).await?;
    eprintln!("spy: {listen} -> {upstream}  (point AWS_ENDPOINT_URL at http://{listen})");

    loop {
        let (client, _) = listener.accept().await?;
        let server = TcpStream::connect(&upstream).await?;
        let (cr, cw) = client.into_split();
        let (sr, sw) = server.into_split();
        tokio::spawn(pipe(cr, sw, ">>> client -> server"));
        tokio::spawn(pipe(sr, cw, "<<< server -> client"));
    }
}

/// Copy bytes from `from` to `to`, printing HTTP messages on the way.
async fn pipe(mut from: impl AsyncReadExt + Unpin, mut to: impl AsyncWriteExt + Unpin, label: &'static str) {
    let mut buf = vec![0u8; 64 * 1024];
    let mut body_pending = false; // the last thing we printed was a header block: show the start of the body once
    loop {
        let n = match from.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let chunk = &buf[..n];
        if METHODS.iter().any(|m| chunk.starts_with(m)) {
            let split = chunk.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4).unwrap_or(n);
            print_headers(label, &chunk[..split]);
            body_pending = true;
            if split < n {
                print_body(&chunk[split..]);
                body_pending = false;
            }
        } else if body_pending {
            print_body(chunk);
            body_pending = false;
        }
        if to.write_all(chunk).await.is_err() {
            break;
        }
    }
    let _ = to.shutdown().await;
}

fn print_headers(label: &str, head: &[u8]) {
    let text = String::from_utf8_lossy(head);
    println!("\n{label}");
    for (i, line) in text.lines().filter(|l| !l.is_empty()).enumerate() {
        let lower = line.to_ascii_lowercase();
        if i == 0 {
            println!("  {line}");
        } else if SECRET_HEADERS.iter().any(|h| lower.starts_with(h)) {
            println!("  {line}   <== KEY (base64), in clear on the wire");
        } else if lower.starts_with("authorization:") {
            // credentials are signed, not sent: show the shape only
            println!("  {}...", &line[..line.len().min(60)]);
        } else if INTERESTING_HEADERS.iter().any(|h| lower.starts_with(h)) {
            println!("  {line}");
        }
    }
}

fn print_body(body: &[u8]) {
    let shown = &body[..body.len().min(64)];
    let more = if body.len() > shown.len() { "..." } else { "" };
    println!("  [body, {} bytes in this packet] {}{more}", body.len(), shown.escape_ascii());
}
