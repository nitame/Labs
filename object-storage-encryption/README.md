# Encryption at rest vs client-side encryption on object storage

45-minute hands-on. You upload the same secret four ways and, each time, look at it from three seats:
**the client**, **the storage server's disk** (a stolen disk or backup), and **the storage operator** (someone allowed to call the S3 API on the server).

| Part | Mode | Time |
|---|---|---|
| 0 | Setup | 5 min |
| 1 | No encryption (baseline) | 5 min |
| 2 | SSE-S3: server-side, server-managed key | 7 min |
| 3 | SSE-C: server-side, key supplied by the client per request, **and watching it on the wire** | 10 min |
| 4 | Client-side envelope encryption (AES-256-GCM + key wrap) | 12 min |
| 5 | Key rotation and comparison | 6 min |

Everything runs on your laptop, no Docker, no cloud account, no KMS. All keys are generated locally in `./keys`; we pretend they live in a safe, backed-up place.

### Coding steps (git tags and branches)

`main` holds the finished lab. To write the code yourself, start from a step: each one is the lab with some function bodies replaced by `todo!()`, everything else already working. A step exists as a **tag** (a fixed starting point) and as a **branch** (the same commit, where you can commit your work).

| Step | Parts | Tag | Branch | You implement |
|---|---|---|---|---|
| 1 | 1, 2, 3 | `object-storage-encryption/step-1-server-side` | `object-storage-encryption/step-1` | `sse_c_headers`, `Cmd::Put`, `Cmd::Get` in `src/main.rs` |
| 2 | 4 (first half) | `object-storage-encryption/step-2-client-crypto` | `object-storage-encryption/step-2` | `wrap`, `unwrap`, `seal`, `open` in `src/cse.rs`; check with `cargo test` |
| 3 | 4 (second half), 5 | `object-storage-encryption/step-3-cse-and-rotation` | `object-storage-encryption/step-3` | `cse::rewrap`, `CseKeygen`, `CsePut`, `CseGet`, `CseRewrap` |

Work on a branch of your own, started from the step's tag:

```sh
git switch -c my-lab object-storage-encryption/step-1-server-side
grep -rn 'todo!' src    # your blanks
```

Or just look at a step without changing anything: `git switch --detach <tag>`.

Steps are cumulative: step 2 already contains the solution of step 1, and step 3 the solutions of steps 1 and 2. Do the steps in order, reading the matching README parts as you go. When you finish a step, move on by switching to the next tag (stash or commit your work first), or compare yours with the solution: `git diff main -- src`.

Reference pages, open them whenever a word or a command is unfamiliar:
- [docs/glossary.md](docs/glossary.md): SSE, CSE, KEK, DEK, AAD, GCM, nonce...
- [docs/how-object-storage-works.md](docs/how-object-storage-works.md): buckets and keys, and why `plain.txt` is a directory containing `xl.meta` on disk.
- [docs/shell-cheatsheet.md](docs/shell-cheatsheet.md): `grep -rao`, `wc -l`, `xxd`, `jq`...

> **Server:** [RustFS](https://github.com/rustfs/rustfs), an S3-compatible object store written in Rust (S3 API on `127.0.0.1:9000`). MinIO is no longer packaged in nixpkgs (removed, abandoned upstream).
> **Client:** `lab`, a small Rust program in `src/main.rs` using the official `aws-sdk-s3` crate for the S3 calls, and `src/cse.rs` with RustCrypto (`aes-gcm`, `aes-kw`) for client-side encryption. The `aws` CLI is used only as a "third party" to look at what the server returns.
> **Wire tap:** `spy` (`src/bin/spy.rs`), a 90-line proxy that prints the HTTP traffic between `lab` and the server.
> **Not covered:** SSE-KMS (needs a KMS), TLS. We talk plain HTTP on loopback only. Real S3 *rejects* SSE-C over plain HTTP, RustFS only warns by default (`RUSTFS_SSE_C_REQUIRE_TLS`); never do this over a network.
> **Maturity:** RustFS is young (1.0.x). Fine for a lab, check its S3 compatibility matrix before a real deployment.

## Part 0: Setup

Prerequisite: [Nix](https://nixos.org/download) with flakes enabled (`experimental-features = nix-command flakes`).

You will use three terminals, each one inside `nix develop` (a shell that has `rustfs`, `aws`, `cargo`, `openssl`, `jq`... without installing them system-wide):

| Terminal | Role | Prints |
|---|---|---|
| **A** | the object storage server | a short banner, then **nothing** |
| **B** | you, the client | the results of your commands |
| **C** | the server's log, filtered | one line per interesting server decision |

**Terminal A**: the server.

```sh
cd object-storage-encryption
nix develop            # first time: downloads tools, takes a few minutes
scripts/start-server.sh
```

The server prints a banner and then stays silent: this is normal, not a hang. It writes its log to `logs/rustfs.log` (JSON, one object per line, `debug` level) instead of the terminal. The script also generated the **server's** master key (`keys/server-master.b64`) and passed it to the server through the environment (`RUSTFS_SSE_S3_MASTER_KEY`). The server uses it to wrap the per-object keys of SSE-S3. It is the server's secret, not ours. Read `scripts/start-server.sh`, it is commented.

**Terminal C**: the server log, filtered to encryption events. Start it now and keep it visible next to terminal B.

```sh
cd object-storage-encryption
nix develop
scripts/server-log.sh       # `tail -F` on logs/rustfs.log + a jq filter; -a replays the whole file first
```

Lines appear when you run `lab` commands in terminal B. To see *everything* the server logs: `less logs/rustfs.log` (noisy).

**Terminal B**: you, the client.

```sh
cd object-storage-encryption
nix develop
source scripts/env.sh   # credentials, endpoint, $BUCKET=lab, and `lab` on your PATH
mkdir -p work           # scratch directory for our secrets

cargo build -q          # compiles `lab` and `spy` into target/; first build takes a few minutes
aws s3 mb s3://$BUCKET  # mb = make bucket
aws s3 ls               # shows the bucket "lab"

# Four secrets, each with a recognisable marker. `echo "text" > file` writes the text to the file.
for m in PLAIN SSES3 SSEC CSE; do
  echo "MARKER-$m card number 4111 1111 1111 1111" > work/$m.txt
done
```

The server keeps object bytes under `data/`. `scripts/disk-check.sh` greps that directory for each marker: it plays "someone walked out with the disk". It does not talk to the server, only reads files. Open it, every option is explained in comments.

```sh
scripts/disk-check.sh
```

Nothing uploaded yet, so: all four `not found on disk`. Re-run it after every part.

## Part 1: No encryption (baseline)

```sh
lab put work/PLAIN.txt plain.txt      # lab put <local file> <object key>
lab get plain.txt                     # prints the object
scripts/disk-check.sh
```

`PLAIN` is **readable on disk** (and stays so for the rest of the lab: we never delete it). Find the bytes yourself:

```sh
ls -R data/lab                                  # data/lab/plain.txt is a DIRECTORY holding xl.meta
grep -rao 'MARKER-PLAIN[^"]*' data
```

- `-r` look in every file under `data`, `-a` treat the binary files as text, `-o` print only the matching part instead of a screenful of binary around it. The pattern is the marker followed by anything that is not a `"`.
- Why a directory with `xl.meta` inside? See [how object storage works](docs/how-object-storage-works.md).

Takeaway: object storage stores what you give it. Disk theft, a leaked backup or a snapshot shared by mistake exposes everything.

## Part 2: SSE-S3 (server-side, server-managed keys)

The client asks the server to encrypt: in `src/main.rs`, `put --sse-s3` only adds `.server_side_encryption(ServerSideEncryption::Aes256)` to the request. The server generates a data key (DEK) per object, encrypts the object, and wraps the DEK with its master key (the one from `keys/server-master.b64`).

```sh
lab put work/SSES3.txt sses3.txt --sse-s3
aws s3api head-object --bucket $BUCKET --key sses3.txt | jq '{ServerSideEncryption}'
scripts/disk-check.sh
```

`SSES3` is **not found on disk**. Look at terminal C: the server says which key it uses and encrypts the block (`encrypt block header ... plaintext_len=N ciphertext_len=N+16`: the 16 extra bytes are the GCM authentication tag).

What did the server keep next to the ciphertext?

```sh
strings -a data/lab/sses3.txt/xl.meta | grep -i encryption    # strings -a: printable text inside a binary file
```

You see the algorithm, the IV (nonce), the key id and the **wrapped** data key. Not the master key.

Now read it back, with no key and no special flag:

```sh
lab get sses3.txt
```

It works transparently (terminal C shows `decrypt`): the server decrypts for any caller that is *authorized by the S3 API*.

What this protects, and what it does not:

| Threat | Protected? |
|---|---|
| Stolen disk / backup of `data/` | yes |
| Someone with API credentials | **no**: the server decrypts for them |
| The storage operator (holds the master key, runs the server) | **no** |

Check the last line: the master key sits next to the server process: whoever runs it can read it.

```sh
cat keys/server-master.b64
```

Real S3 does the same thing with a key AWS manages; that is why SSE-S3 is "free" and on by default there. It is encryption at rest, not confidentiality from the provider.

## Part 3: SSE-C (server-side, customer-provided key)

You generate and hold the key. You send it with every request; the server uses it to encrypt or decrypt, then discards it. The server does not store the key.

```sh
openssl rand 32 > keys/ssec.key        # 32 random bytes = a 256-bit AES key

lab put work/SSEC.txt ssec.txt --sse-c keys/ssec.key

scripts/disk-check.sh                  # SSEC: not found on disk
```

Now try to read it three ways:

```sh
# 1. no key: refused
lab get ssec.txt

# 2. wrong key: refused
openssl rand 32 > work/wrong.key
lab get ssec.txt --sse-c work/wrong.key

# 3. right key: works
lab get ssec.txt --sse-c keys/ssec.key
```

Better than SSE-S3: API credentials alone are useless. The question is what the key does on its way to the server.

### Watch the key cross the wire

Open **terminal D** (also `nix develop`) and start the wire tap:

```sh
cd object-storage-encryption
nix develop
source scripts/env.sh
spy              # listens on 127.0.0.1:9001, forwards to the server on 9000, prints every request
```

In **terminal B**, send the same requests *through* the spy by pointing the client at it for one command (`VAR=value cmd` sets a variable for that command only):

```sh
AWS_ENDPOINT_URL=$SPY_URL lab get ssec.txt --sse-c keys/ssec.key
base64 < keys/ssec.key      # your key, as text
```

Terminal D shows the request. Find the line `x-amz-server-side-encryption-customer-key: ...   <== KEY`. It is the base64 of `keys/ssec.key`: **the key itself, in clear, in a header of every request**, with the plaintext coming back in the response body. Anyone on the path (a proxy, a load balancer, a sniffer, a log of HTTP headers) gets key and data. With HTTPS this is hidden from the network, but the server (and anything terminating TLS in front of it) still sees the key: look at terminal C, where RustFS even warns `SSE-C requests are arriving without TLS`.

Compare with SSE-S3 through the same tap:

```sh
AWS_ENDPOINT_URL=$SPY_URL lab get sses3.txt
```

No key anywhere: the server needs none from you. Its key never crosses the network, it is already there.

Summary: the plaintext **and the key** travel to the server on every request (the key as a header, which is why real S3 insists on HTTPS), and the server process does the cryptography. A compromised or curious server can capture the key and decrypt. You also manage every key yourself (one per object or prefix), and rotating means re-copying each object under a new key.

## Part 4: Client-side encryption (envelope encryption)

The server never sees plaintext or keys. We encrypt before upload. `src/cse.rs` is the whole scheme (pure crypto, about 90 lines, no network): read it. `src/main.rs` only moves the bytes.

```
object --AES-256-GCM(DEK, nonce, aad="bucket/key")--> ciphertext  (object body)
DEK    --AES key wrap(KEK)---------------------------> wrapped DEK (object metadata)
```

- A fresh random **DEK** (data encryption key) per object: one leaked DEK exposes one object.
- The **KEK** (key encryption key, `keys/cse-kek-vN.bin`) wraps DEKs and never leaves the client.
- **GCM** gives integrity as well as confidentiality: tampering is detected on decrypt.
- **AAD** (additional authenticated data) = `bucket/key` pins the ciphertext to its location.

All acronyms are in the [glossary](docs/glossary.md).

```sh
lab cse-keygen                              # keys/cse-kek-v1.bin
lab cse-put work/CSE.txt cse/card.txt
```

What the server stores:

```sh
aws s3 cp s3://$BUCKET/cse/card.txt - | xxd | head   # `-` = write to the terminal; xxd = hex dump: random-looking bytes
aws s3api head-object --bucket $BUCKET --key cse/card.txt | jq .Metadata
scripts/disk-check.sh                                # CSE: not found on disk
```

The wrapped DEK is public by design: without the KEK it is just 40 random-looking bytes. Read it back:

```sh
lab cse-get cse/card.txt
```

Now the same tap as in Part 3. Upload again through the spy and compare what an eavesdropper (or the operator) sees:

```sh
AWS_ENDPOINT_URL=$SPY_URL lab cse-put work/CSE.txt cse/card2.txt
```

Terminal D shows the `x-amz-meta-cse-*` headers (nonce, wrapped DEK, KEK *name*) and a body of random bytes. No plaintext, no DEK, no KEK. Terminal C shows an ordinary `PutObject` with no `encrypt` line and no key selection: **for the server nothing was encrypted**, and it cannot tell this object from random data.

An attack that fails: move the ciphertext to another key, keeping its metadata. The AAD no longer matches, so GCM refuses to decrypt.

```sh
aws s3 cp s3://$BUCKET/cse/card.txt s3://$BUCKET/cse/moved.txt --metadata-directive COPY
lab cse-get cse/moved.txt                   # authentication failed
```

The operator has everything the server has (data, metadata, `server-master.b64`, the log) but not `keys/cse-kek-*.bin`, so there is nothing on the server side that decrypts `cse/card.txt`.

Trade-offs you now feel: server-side features that need to read the data (range reads on plaintext, server-side search or transforms, a console preview) no longer work, and you own key management, which is the hard part of the whole system. Our lab code also encrypts a whole object in memory; production clients use chunked/streaming schemes (e.g. the AWS Encryption SDK, Tink, age, or the `rclone crypt` backend).

## Part 5: Key rotation and comparison

Rotate the KEK: create a new one, re-wrap every DEK. The ciphertext in the bucket is not rewritten.

```sh
aws s3api head-object --bucket $BUCKET --key cse/card.txt | jq -r '.Metadata."cse-kek"'   # cse-kek-v1
lab cse-keygen                                                                            # v2
lab cse-rewrap
aws s3api head-object --bucket $BUCKET --key cse/card.txt | jq -r '.Metadata."cse-kek"'   # cse-kek-v2

# the old KEK is no longer needed: retire it
rm keys/cse-kek-v1.bin
lab cse-get cse/card.txt
```

Because only 40 bytes of wrapped key change, rotating a KEK for a petabyte bucket is a metadata operation. (Rotating a *DEK* means re-encrypting the data.) SSE-S3 rotation is the server's business: with the single master key used here RustFS cannot rotate at all (its docs say objects written this way "can never be rotated"; changing the key makes them unreadable), a KMS backend would be needed; SSE-C rotation means re-copying every object with a new key.

### Who can read what

| | Plain | SSE-S3 | SSE-C | Client-side |
|---|---|---|---|---|
| Stolen disk / backup | reads all | no | no | no |
| Holder of API credentials | reads all | **reads all** | no (needs key) | no (gets ciphertext) |
| Server operator / compromised server | reads all | **reads all** | **can capture key in flight** | no |
| Eavesdropper on the wire (no TLS) | reads all | reads all | reads data **and key** | no |
| Key lives | none | server | you, sent every request | you, never sent |
| Server features on content | yes | yes | yes | none |
| Effort on you | none | one flag | key per request | a crypto library + key management |

Rule of thumb: SSE-S3 for "encrypt everything by default", SSE-KMS when you need audit and separation of duties, client-side when the provider or the operator must not be able to read the data.

## Reset / cleanup

Stop the processes: `Ctrl+C` in terminals A, C and D.

Delete what the lab created (data, keys, logs, scratch files), from the lab directory:

```sh
rm -rf data keys logs work
```

Delete the compiled Rust code. `cargo clean` removes `target/`, which is the biggest folder (build artifacts of `aws-sdk-s3` and friends, around a gigabyte or more); `rm -rf target` does the same.

```sh
cargo clean            # inside nix develop
# or, equivalently, from anywhere:
rm -rf target
```

Free the tools that Nix downloaded (optional, shared with every other Nix project on the machine, they will be downloaded again next time):

```sh
nix-collect-garbage    # removes store paths no environment uses; add -d to also drop old generations
```
