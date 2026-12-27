# Labs

Small, self-contained hands-on labs. Each folder is one lab with its own README, runnable on a laptop.

| Lab | What you learn | Stack |
|---|---|---|
| [object-storage-encryption](object-storage-encryption/) | How encryption at rest (SSE-S3, SSE-C) and client-side envelope encryption work on object storage, and what each one protects against. You watch the keys cross the wire and read the server's disk and logs. | Rust, [RustFS](https://github.com/rustfs/rustfs), Nix |

## Using a lab

Most labs use [Nix](https://nixos.org/download) (flakes enabled) for their tools. Open the lab's folder and follow its README:

```sh
cd object-storage-encryption
nix develop
```

## License

[MIT](LICENSE). The credentials and keys in the labs are throwaway values for local use only.
