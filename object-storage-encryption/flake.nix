{
  description = "Hands-on: encryption at rest and client-side encryption with object storage (Rust)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs = { nixpkgs, ... }:
    let
      systems = [ "aarch64-darwin" "x86_64-darwin" "aarch64-linux" "x86_64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (s: f nixpkgs.legacyPackages.${s});
    in {
      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.rustfs      # S3-compatible server written in Rust: SSE-S3 and SSE-C
            pkgs.awscli2     # a "third party" S3 client, to look at what the server sees
            pkgs.cargo
            pkgs.rustc
            pkgs.openssl
            pkgs.jq
          ];
        };
      });
    };
}
