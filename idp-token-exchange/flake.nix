{
  description = "Hands-on: how an identity provider (Rauthy) checks identity and permissions between services (Rust)";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs = { nixpkgs, ... }:
    let
      systems = [ "aarch64-darwin" "x86_64-darwin" "aarch64-linux" "x86_64-linux" ];
      forAll = f: nixpkgs.lib.genAttrs systems (s: f nixpkgs.legacyPackages.${s});
    in {
      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          packages = [
            pkgs.rauthy      # the identity provider: OIDC / OAuth 2, token exchange (RFC 8693)
            pkgs.cargo
            pkgs.rustc
            pkgs.curl
            pkgs.jq
            pkgs.openssl
          ];
        };
      });
    };
}
