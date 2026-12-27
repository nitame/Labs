//! Lab client: the same object uploaded plain, with SSE-S3, with SSE-C, and with client-side encryption.

mod cse;

use anyhow::{Context, Result};
use aws_config::BehaviorVersion;
use aws_sdk_s3::{
    Client,
    config::{Builder, RequestChecksumCalculation, ResponseChecksumValidation},
    primitives::ByteStream,
    types::{MetadataDirective, ServerSideEncryption},
};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use clap::Parser;
use md5::{Digest, Md5};
use std::{env, fs, io::Write, path::{Path, PathBuf}};

#[derive(Parser)]
#[command(about = "Encryption at rest vs client-side encryption on object storage")]
enum Cmd {
    /// Upload a file. Default: no encryption.
    Put {
        file: PathBuf,
        key: String,
        /// Ask the server to encrypt with its own key (SSE-S3)
        #[arg(long, conflicts_with = "sse_c")]
        sse_s3: bool,
        /// Ask the server to encrypt with THIS 32-byte key file, sent with the request (SSE-C)
        #[arg(long)]
        sse_c: Option<PathBuf>,
    },
    /// Download an object to stdout.
    Get {
        key: String,
        /// 32-byte key file, required for SSE-C objects
        #[arg(long)]
        sse_c: Option<PathBuf>,
    },
    /// Create the next client-side key encryption key (KEK) in $LAB_KEYS
    CseKeygen,
    /// Encrypt locally, then upload ciphertext
    CsePut { file: PathBuf, key: String },
    /// Download ciphertext, decrypt locally, print to stdout
    CseGet { key: String },
    /// Re-wrap every data key under --prefix with the newest KEK
    CseRewrap {
        #[arg(long, default_value = "cse/")]
        prefix: String,
    },
}

fn bucket() -> String {
    env::var("BUCKET").unwrap_or_else(|_| "lab".into())
}

/// Endpoint and credentials come from the environment (scripts/env.sh).
async fn client() -> Client {
    let shared = aws_config::defaults(BehaviorVersion::latest()).load().await;
    let conf = Builder::from(&shared)
        .force_path_style(true)
        .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
        .response_checksum_validation(ResponseChecksumValidation::WhenRequired)
        .build();
    Client::from_conf(conf)
}

/// SSE-C headers: algorithm, the key itself, and its MD5 (lets the server detect a corrupted key).
fn sse_c_headers(path: &Path) -> Result<(String, String)> {
    let key = read_key(path)?;
    Ok((B64.encode(key), B64.encode(Md5::digest(key))))
}

fn keys_dir() -> PathBuf {
    env::var("LAB_KEYS").map(PathBuf::from).unwrap_or_else(|_| "keys".into())
}

fn read_key(path: &Path) -> Result<cse::Key> {
    fs::read(path)
        .with_context(|| format!("reading {}", path.display()))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("{} must be exactly 32 bytes", path.display()))
}

/// `cse-kek-v1`, `cse-kek-v2`, ... sorted by version number.
fn kek_names() -> Result<Vec<String>> {
    let mut names: Vec<(u32, String)> = fs::read_dir(keys_dir())?
        .filter_map(|e| e.ok()?.path().file_stem()?.to_str().map(String::from))
        .filter_map(|n| Some((n.strip_prefix("cse-kek-v")?.parse().ok()?, n)))
        .collect();
    names.sort();
    Ok(names.into_iter().map(|(_, n)| n).collect())
}

fn load_kek(name: &str) -> Result<cse::Key> {
    read_key(&keys_dir().join(format!("{name}.bin")))
}

fn newest_kek() -> Result<(String, cse::Key)> {
    let name = kek_names().unwrap_or_default().pop().context("no KEK yet: run `lab cse-keygen`")?;
    let kek = load_kek(&name)?;
    Ok((name, kek))
}

#[tokio::main]
async fn main() -> Result<()> {
    let s3 = client().await;
    let bucket = bucket();

    match Cmd::parse() {
        Cmd::Put { file, key, sse_s3, sse_c } => {
            let mut req = s3.put_object().bucket(&bucket).key(&key).body(ByteStream::from_path(&file).await?);
            if sse_s3 {
                req = req.server_side_encryption(ServerSideEncryption::Aes256);
            }
            if let Some(path) = sse_c {
                // The key travels in a request header.
                let (k, md5) = sse_c_headers(&path)?;
                req = req.sse_customer_algorithm("AES256").sse_customer_key(k).sse_customer_key_md5(md5);
            }
            req.send().await?;
            println!("put s3://{bucket}/{key}");
        }

        Cmd::Get { key, sse_c } => {
            let mut req = s3.get_object().bucket(&bucket).key(&key);
            if let Some(path) = sse_c {
                let (k, md5) = sse_c_headers(&path)?;
                req = req.sse_customer_algorithm("AES256").sse_customer_key(k).sse_customer_key_md5(md5);
            }
            let body = req.send().await?.body.collect().await?.into_bytes();
            std::io::stdout().write_all(&body)?;
        }

        Cmd::CseKeygen => {
            fs::create_dir_all(keys_dir())?;
            let n = kek_names().unwrap_or_default().len() + 1;
            let path = keys_dir().join(format!("cse-kek-v{n}.bin"));
            fs::write(&path, cse::random_key())?;
            println!("created {}", path.display());
        }

        Cmd::CsePut { file, key } => {
            let (kek_name, kek) = newest_kek()?;
            let plaintext = fs::read(&file)?;
            let (ciphertext, envelope) = cse::seal(&kek_name, &kek, &cse::aad(&bucket, &key), &plaintext)?;
            s3.put_object()
                .bucket(&bucket)
                .key(&key)
                .body(ByteStream::from(ciphertext.clone()))
                .set_metadata(Some(envelope.to_metadata()))
                .send()
                .await?;
            println!("put s3://{bucket}/{key}: {} B plaintext -> {} B ciphertext, KEK {kek_name}", plaintext.len(), ciphertext.len());
        }

        Cmd::CseGet { key } => {
            let obj = s3.get_object().bucket(&bucket).key(&key).send().await?;
            let envelope = cse::Envelope::from_metadata(&obj.metadata().cloned().unwrap_or_default())?;
            let ciphertext = obj.body.collect().await?.into_bytes();
            let plaintext = cse::open(&load_kek(&envelope.kek_name)?, &cse::aad(&bucket, &key), &envelope, &ciphertext)?;
            std::io::stdout().write_all(&plaintext)?;
        }

        Cmd::CseRewrap { prefix } => {
            let (new_name, new_kek) = newest_kek()?;
            let mut pages = s3.list_objects_v2().bucket(&bucket).prefix(&prefix).into_paginator().send();
            while let Some(page) = pages.next().await {
                for key in page?.contents().iter().filter_map(|o| o.key()) {
                    let head = s3.head_object().bucket(&bucket).key(key).send().await?;
                    let envelope = cse::Envelope::from_metadata(&head.metadata().cloned().unwrap_or_default())?;
                    if envelope.kek_name == new_name {
                        continue;
                    }
                    let rewrapped = cse::rewrap(&load_kek(&envelope.kek_name)?, &new_name, &new_kek, &envelope)?;
                    // Server-side copy onto itself with new metadata: the ciphertext never leaves the server.
                    s3.copy_object()
                        .bucket(&bucket)
                        .key(key)
                        .copy_source(format!("{bucket}/{key}"))
                        .metadata_directive(MetadataDirective::Replace)
                        .set_metadata(Some(rewrapped.to_metadata()))
                        .send()
                        .await?;
                    println!("rewrapped {key} -> {new_name}");
                }
            }
        }
    }
    Ok(())
}
