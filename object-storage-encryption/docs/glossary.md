# Glossary

## Where encryption happens

| Term | Meaning |
|---|---|
| **Encryption at rest** | Data is encrypted while stored on disk. Says nothing about *who holds the key*. |
| **Encryption in transit** | Data is encrypted on the network (TLS/HTTPS). Not used in this lab: we use plain HTTP on loopback so that you can read the traffic. |
| **SSE** (server-side encryption) | The **server** encrypts what it receives and decrypts what it sends. The client only sends a flag or a key. |
| **SSE-S3** | SSE where the server owns the key (`x-amz-server-side-encryption: AES256`). |
| **SSE-C** | SSE where the **C**ustomer supplies the key with every request. The server does not store it. |
| **SSE-KMS** | SSE where keys live in a Key Management Service. Not covered in this lab. |
| **CSE** (client-side encryption) | The client encrypts before upload; the server only ever stores ciphertext. |
| **KMS** (key management service) | A service that stores master keys, wraps/unwraps data keys on request, logs every use, enforces who may use which key. |

## Keys

| Term | Meaning |
|---|---|
| **DEK** (data encryption key) | The key that encrypts the actual data. Random, one per object, so a leak exposes one object. |
| **KEK** (key encryption key) | A key whose only job is to encrypt other keys (DEKs). Few and long-lived. In CSE: `keys/cse-kek-vN.bin`. |
| **Master key** | The server's KEK in SSE-S3 (`keys/server-master.b64`). |
| **Wrapped DEK** | A DEK encrypted by a KEK. It can be stored next to the data safely: useless without the KEK. |
| **Envelope encryption** | Data encrypted by a DEK, DEK wrapped by a KEK, wrapped DEK stored with the data. Benefit: rotating the KEK re-wraps 40 bytes per object instead of re-encrypting the data. |
| **Key rotation** | Replacing a key by a new one. Rotating a KEK = re-wrap every DEK. Rotating a DEK = re-encrypt the data. |

## Cryptography

| Term | Meaning |
|---|---|
| **AES-256** | Block cipher with a 256-bit (32-byte) key. |
| **GCM** (Galois/Counter Mode) | A mode of AES that is **authenticated**: it produces ciphertext *and* a 16-byte tag. Decryption fails if anything was modified. |
| **AEAD** | "Authenticated encryption with associated data": the family GCM belongs to. Confidentiality + integrity in one operation. |
| **Auth tag** | The 16 bytes GCM appends to the ciphertext. That is why 15 bytes of plaintext become 31 bytes of ciphertext. |
| **Nonce** / **IV** | A number used once per encryption with a given key (12 bytes for GCM). Reusing a nonce under the same key breaks GCM. We draw a random one per object. Stored in the clear, it is not secret. |
| **AAD** (additional authenticated data) | Data that is **authenticated but not encrypted**. We use `bucket/key`, so a ciphertext copied to another key fails to decrypt. |
| **AES-KW** (AES key wrap, RFC 3394) | A mode of AES designed to encrypt keys. 32-byte key in, 40 bytes out (8 bytes of integrity check added). |
| **Plaintext / ciphertext** | Readable data / encrypted data. |
| **Base64** | Text encoding of bytes (`openssl rand 32` is binary, `base64` of it is 44 printable characters). HTTP headers carry keys in base64. |
| **MD5** (of the SSE-C key) | Sent with the key so the server can detect a corrupted or wrong key. A checksum, not a security feature. |
| **TLS / HTTPS** | Encryption of the network connection. Real S3 refuses SSE-C without it. |

## Object storage

| Term | Meaning |
|---|---|
| **Bucket / key / object** | See [how-object-storage-works.md](how-object-storage-works.md). |
| **S3 API** | The HTTP API of Amazon S3, implemented by many servers (RustFS, Garage, SeaweedFS...). |
| **SigV4** | How requests are signed with your secret key without sending it. |
| **ETag** | Identifier of an object's content (often an MD5 of it). |
| **`xl.meta`** | RustFS's per-object metadata file; small objects' data is inlined in it. |
| **Erasure coding** | Splitting data into data + parity shards over several drives to survive drive failures. |
| **Bit rot** | Silent corruption of stored bits; storage servers keep checksums to detect it. |
