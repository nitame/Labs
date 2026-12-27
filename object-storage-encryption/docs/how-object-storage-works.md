# How object storage works (and what is on the server's disk)

Read this before Part 1, or whenever you wonder "why is the file there?". Every claim marked *(observed)* was checked on this lab's RustFS 1.0.7.

## 1. Objects, buckets, keys

A file system has directories, files, and in-place edits. An object store has:

- **bucket**: a flat container (`lab`).
- **key**: a string naming an object inside a bucket (`plain.txt`, `cse/card.txt`). The `/` in `cse/card.txt` is **just a character**. Tools show it as a folder, the store does not know about folders.
- **object**: bytes + metadata (content type, `x-amz-meta-*` user metadata, ETag...). Objects are written whole and replaced whole: no "append to line 3". To change one byte you upload a new version of the object.
- **HTTP API** (S3): `PUT /lab/plain.txt` stores, `GET /lab/plain.txt` reads, `HEAD` reads metadata only, `GET /lab?list-type=2` lists. Every request is signed (SigV4) with the access key; the secret key never travels.

`lab put work/PLAIN.txt plain.txt` is one `PUT /lab/plain.txt`. You can watch it with `spy` (Part 3).

## 2. What RustFS writes on disk

RustFS keeps objects in a MinIO-style layout. After `lab put work/PLAIN.txt plain.txt`:

```
data/
  .rustfs.sys/          server internals: config, IAM, usage statistics
  lab/                  one directory per bucket
    plain.txt/          one DIRECTORY per object key (not a file!)
      xl.meta           metadata + (for small objects) the data itself
```

*(observed)* `data/lab/plain.txt` is a directory holding a single file, `xl.meta` (a few hundred bytes for a 15-byte object).

### What is `xl.meta`?

A small binary file. It starts with the magic bytes `XL2 ` and continues with a compact binary encoding (MessagePack) of the object description: version id, size, modification time, user metadata, content type, ETag, erasure-coding layout, checksum algorithm... You can see field names inside it:

```sh
xxd data/lab/plain.txt/xl.meta | head -5      # hex dump: starts with 584c 3220 = "XL2 "
strings -a data/lab/plain.txt/xl.meta | head  # printable fragments (field names, content-type...)
```

### Why is the *content* inside `xl.meta`?

Small objects are **inlined**: the data is appended to the metadata file, so one object costs one file and one disk read. *(observed)*: the marker text sits at the end of `xl.meta` (try `strings -a data/lab/plain.txt/xl.meta | tail -3`). We did not check the exact size threshold for RustFS.

A bigger object is not inlined. *(observed)* with a 1 MiB object:

```
data/lab/big.txt/
  xl.meta                                   483 bytes, metadata only
  c67ecbdb-48c7-406c-bf6a-e3d9008777b4/     a directory per data version (uuid)
    part.1                                  1048608 bytes
```

`part.1` is 32 bytes larger than the 1048576 bytes uploaded. That is consistent with an integrity checksum stored next to the data (the metadata names a checksum algorithm, `CSumAlgo`, to detect bit rot), but we did not decode the file to confirm it.

### Why `grep -rao` and not just `grep`?

Because the files are binary:

| Command | What happens |
|---|---|
| `grep MARKER-PLAIN data/lab/plain.txt/xl.meta` | prints `Binary file ... matches`: when grep sees non-text bytes it refuses to print lines. |
| `grep -a MARKER-PLAIN ...` | `-a` = treat the file as text. It now prints the whole matching "line", which for a binary file is a screenful of garbage around the match. |
| `grep -ao 'MARKER-PLAIN[^"]*' ...` | `-o` = print **only the matching part**. The pattern is the marker followed by any characters that are not a `"`: it stops at the newline that ends our text. |
| `grep -rao '...' data` | `-r` = recurse into the directory, since we do not know which file holds the object. |

And `-l` (used by `scripts/disk-check.sh`) prints only file names.

### Why is the data not "one file per object" with our file name?

Because on a real deployment the object is **split across several drives** with erasure coding: `K` data shards + `M` parity shards, so that any `M` drives can die without losing data, and each drive holds an `xl.meta` plus its shard. The layout above is that design, running with a **single drive**: no parity (the server logs `automatic storage class has no parity`, `drives_per_set: 1`; the metadata has `EcM=1`, `EcN=0`). That is fine for a lab and exactly why the data is readable in one place.

## 3. What encryption changes on disk

*(observed)* For an SSE-S3 object, `xl.meta` still exists but the payload is ciphertext, and the metadata gains the information the server needs to decrypt it later:

```sh
strings -a data/lab/sses3.txt/xl.meta | grep -i encryption
# x-rustfs-encryption-algorithm   which cipher
# x-rustfs-encryption-iv          the nonce
# x-rustfs-encryption-key         the data key, WRAPPED with the server master key
# x-rustfs-encryption-key-id      which master key wrapped it
```

For an SSE-C object the server stores the IV and an **MD5 of your key** (to say "wrong key" later) but not the key itself (`x-amz-server-side-encryption-customer-key-md5`). For a client-side encrypted object the server has no idea: it sees an opaque body and some `x-amz-meta-cse-*` metadata you chose to add.

So "the disk holds the plaintext" is a property of *what you asked the server to do*, not of object storage itself.

## 4. Why `data/` is not the only place to look

A real attacker model has three seats, used throughout the lab:

1. **The disk / backup thief**: reads `data/`. Defeated by any encryption.
2. **The API user**: has credentials, calls GET. Defeated only if the server cannot decrypt for them (SSE-C, client-side).
3. **The operator**: runs the server process and can read its memory, environment and logs. Defeated only by client-side encryption.
