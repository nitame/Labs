# Labs

Small, self-contained hands-on labs. Each folder is one lab with its own README, runnable on a laptop.

| Lab | What you learn | Stack |
|---|---|---|
| [object-storage-encryption](object-storage-encryption/) | How encryption at rest (SSE-S3, SSE-C) and client-side envelope encryption work on object storage, and what each one protects against. You watch the keys cross the wire and read the server's disk and logs. | Rust, [RustFS](https://github.com/rustfs/rustfs), Nix |
| [idp-token-exchange](idp-token-exchange/) | How an identity provider checks identity and permissions between services: break three services that mint their own tokens, then fix them with audiences, scopes and RFC 8693 token exchange. Authorization code + PKCE, client credentials, confused deputy. | Rust, [Rauthy](https://github.com/sebadob/rauthy), Nix |

## Using a lab

Most labs use [Nix](https://nixos.org/download) (flakes enabled) for their tools. Open the lab's folder and follow its README:

```sh
cd object-storage-encryption
nix develop
```

## Following a lab step by step

Labs that ask you to write code have git tags marking each step, named `<lab>/step-N-<name>` (with a branch `<lab>/step-N` at the same commit). `main` always holds the complete solution. See the lab's README, section "Coding steps".

```sh
git tag -l 'object-storage-encryption/*'
git switch -c my-lab object-storage-encryption/step-1-server-side
```

## License

[MIT](LICENSE). The credentials and keys in the labs are throwaway values for local use only.
