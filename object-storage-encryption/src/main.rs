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
            // TODO(step 3): create $LAB_KEYS (`keys_dir()`) if needed, then write a fresh
            // `cse::random_key()` to `cse-kek-v{N}.bin` where N = number of existing KEKs + 1
            // (see `kek_names()`). Print `created <path>`.
            todo!("step 3: cse-keygen")
        }

        Cmd::CsePut { file, key } => {
            // TODO(step 3): take the newest KEK (`newest_kek()`), read `file`, encrypt it with
            // `cse::seal` using `cse::aad(&bucket, &key)`, then `put_object` the CIPHERTEXT as
            // body and the envelope (`envelope.to_metadata()`, via `set_metadata`) as metadata.
            // Print `put s3://bucket/key: N B plaintext -> M B ciphertext, KEK name`.
            todo!("step 3: cse-put")
        }

        Cmd::CseGet { key } => {
            // TODO(step 3): `get_object`, rebuild the envelope with `cse::Envelope::from_metadata`,
            // load the KEK it names (`load_kek`), `cse::open` the body with the same AAD as in
            // cse-put, and write the plaintext to stdout.
            todo!("step 3: cse-get")
        }

        Cmd::CseRewrap { prefix } => {
            // TODO(step 3): for every object under `prefix` (`list_objects_v2` + paginator):
            //   1. `head_object`, rebuild the envelope from its metadata;
            //   2. skip it if it already uses the newest KEK (`newest_kek()`);
            //   3. `cse::rewrap` it with the old KEK (`load_kek`) and the newest one;
            //   4. `copy_object` the object ONTO ITSELF (copy_source = "bucket/key") with
            //      `MetadataDirective::Replace` and the new metadata: the ciphertext never
            //      leaves the server;
            //   5. print `rewrapped <key> -> <new kek name>`.
            todo!("step 3: cse-rewrap")
        }
    }
    Ok(())
}
