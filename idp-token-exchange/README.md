# How an identity provider checks identity and permissions between services

About 60 minutes, for people who know HTTP and JSON and have met OAuth 2 before. You attack three
services that make their own tokens, then fix them by letting an identity provider (IdP) do it:
**scopes**, **audiences** and **token exchange** instead of services that trust each other.

```
attacker --1--> A user-service     GET /user/{id}/account/confirm   hands out a token, no questions asked
attacker --2--> B product-service  POST /token/upgrade              re-mints a token with the rights you ask for
attacker --3--> C foundation-service GET /admin/users                personal data of every customer
```

| Part | What | Time |
|---|---|---|
| 0 | Setup | 8 min |
| 1 | Break it: the attack, with `curl` only | 10 min |
| 2 | Meet the IdP: discovery, keys, client credentials, login with PKCE | 12 min |
| 3 | Fix it, step by step (code) | 25 min |
| 4 | Compare and harden | 5 min |

Reference pages: [docs/glossary.md](docs/glossary.md) (aud, scope, JWKS, PKCE, exchange...), [docs/jwt-cheatsheet.md](docs/jwt-cheatsheet.md) (decode, curl).

> **IdP:** [Rauthy](https://github.com/sebadob/rauthy), an OIDC/OAuth 2 server written in Rust, packaged in nixpkgs. It supports RFC 8693 token exchange. No Docker, no cloud account.
> **Services:** three small `axum` programs in `src/bin/`, one binary each. Each runs with `--auth weak` (home-made tokens) or `--auth idp` (Rauthy tokens).
> **Tools:** `lab login` signs a user in (authorization code + PKCE) and explains each step; `spy` prints what crosses the wire.
> **Not covered:** TLS (plain HTTP on loopback only), refresh tokens, delegation with the `act` claim, token revocation, mTLS. Never run this setup on a network.

## Part 0: Setup

Prerequisite: [Nix](https://nixos.org/download) with flakes. Four terminals, each inside `nix develop` from this folder.

| Terminal | Role |
|---|---|
| **A** | the IdP (`scripts/start-idp.sh`): prints a banner, then nothing (log in `idp/rauthy.log`) |
| **B** | you: `curl`, `lab`, scripts |
| **C** | the three services |
| **D** | `spy`, from Part 1 |

```sh
# Terminal A
cd idp-token-exchange && nix develop
scripts/start-idp.sh              # first start loads idp/bootstrap/*.json (users, roles, scopes, clients)

# Terminal B
cd idp-token-exchange && nix develop
source scripts/env.sh             # endpoints, throwaway client secrets, `jwt` and `jwth` helpers
scripts/provision.sh              # waits for the IdP, then sets allowed_resources and default_aud on the clients
cargo build -q                    # first build takes a few minutes
```

Read `idp/config.toml` and `idp/bootstrap/*.json`: they are the whole IdP setup. Users: `alice@shop.test` (role `shopper`) and `carol@shop.test` (role `catalog-admin`); passwords are in `idp/bootstrap/users.json`.

Clients: `user-portal` and `cli` are *public* (users sign in through them); `product-service` and `user-service` are *confidential* (they hold a secret).

## Part 1: Break it

**Terminal C**: the three services, the way they are written first (`--auth weak`, the default).

```sh
cd idp-token-exchange && nix develop
cargo build -q
for s in user_service product_service foundation_service; do target/debug/$s & done
```

**Terminal D**: a wire tap in front of A.

```sh
cd idp-token-exchange && nix develop
target/debug/spy                  # 127.0.0.1:9201 -> 127.0.0.1:9101, prints every request
```

**Terminal B**: first by hand, as an attacker with no credential.

```sh
curl -s $USER_SVC/user/$ALICE_ID/account/confirm | jq          # a token for Alice, for the asking
TOKEN_A=$(curl -s $USER_SVC/user/$ALICE_ID/account/confirm | jq -r .token)
jwt <<< "$TOKEN_A"; jwth <<< "$TOKEN_A"                         # no exp, no scope, HS256
curl -s -H "Authorization: Bearer $TOKEN_A" $FOUNDATION_SVC/admin/users    # 403: A's token has no rights
```

Then the whole chain: `scripts/attack.sh` (read it: it is the same `curl`s). B re-signs `TOKEN_A` with `role=catalog-admin`, and C hands over every customer's data.

Point the first request at the spy (`$SPY_LISTEN_A` instead of `$USER_SVC`) and look at terminal D: the token is in clear, for anyone on the path.

What is wrong? Write down at least:

- A signs a token for **anyone who knows an id** (no proof of ownership), with **no `exp`**, **no scope**.
- The three services share one hard-coded HMAC secret (`src/weak.rs`): whoever mints a valid token is believed **everywhere**. You can forge one yourself with `openssl`.
- B signs whatever **roles and scope the caller writes**.
- C only checks the signature: not who the token is for (`aud`), not what it is for (`scope`) beyond a string, not who issued it (`iss`).

Stop the services (`kill %1 %2 %3` in terminal C).

## Part 2: Meet the IdP

```sh
curl -s $IDP/.well-known/openid-configuration | jq '{issuer, token_endpoint, jwks_uri, grant_types_supported}'
curl -s $IDP/oidc/certs | jq '.keys[] | {kty, alg, kid}'        # the public keys: this is all a service needs to verify a token
```

**A service's own token** (client credentials, no user):

```sh
TOKEN=$(curl -s -d grant_type=client_credentials -d client_id=product-service \
        -d client_secret=$PRODUCT_SECRET -d resource=foundation-service $IDP/oidc/token | jq -r .access_token)
jwt <<< "$TOKEN"; jwth <<< "$TOKEN"       # sub: none, aud: ..., azp: product-service, alg RS256 + kid
```

**A user's token** (authorization code + PKCE, in a browser). `lab login` explains each step:

```sh
TOKEN_CAROL=$(lab login)                  # open the printed URL, sign in as carol@shop.test
jwt <<< "$TOKEN_CAROL"
```

Compare `aud`, `azp`, `scope` and `roles` of the two tokens. Do it again with `--client user-portal --scope "openid account:confirm"`. The `aud` of a user's token is set by the client (`default_aud`), which is why `cli` tokens are for B and `user-portal` tokens are for A.

**Token exchange**, by hand: B trades Carol's token for one aimed at C.

```sh
curl -s $IDP/oidc/token -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d client_id=product-service -d client_secret=$PRODUCT_SECRET \
  -d subject_token=$TOKEN_CAROL -d subject_token_type=urn:ietf:params:oauth:token-type:access_token \
  -d audience=foundation-service -d scope=products:read | jq -r .access_token | jwt
```

Same `sub` and `roles`, new `aud`, narrower `scope`. Try `-d scope="products:read orders:write"`: the IdP refuses, an exchange never widens a scope.

## Part 3: Fix it

You start from a git tag (see [Coding steps](#coding-steps-git-tags-and-branches)). After each step, restart the services with `--auth idp` and run `scripts/proofs.sh`: it prints one PASS or FAIL per attack (forged tokens, wrong audience, direct IdP abuse, the legitimate path). Everything is PASS on `main`.

```sh
for s in user_service product_service foundation_service; do target/debug/$s --auth idp & done
scripts/proofs.sh
```

| Step | You write | Result |
|---|---|---|
| 1 | `Verifier::verify` in `src/idp.rs`: signature via the JWKS, `iss`, `aud`, `exp`, `nbf` | The three services only accept IdP tokens aimed at them. A forged HS256 token, or a token for another service, gets a 401. A mints nothing. |
| 2 | `client_credentials`, `token_exchange` in `src/idp.rs` and `call_foundation` in `src/bin/product_service.rs` | B calls C for the user (exchange) and for itself (client credentials). `/token/upgrade` is gone. |
| 3 | `narrow_scope` and its use in `call_foundation` (`src/bin/product_service.rs`) | B asks for exactly the scope the call needs, and only if the user holds it. Check with `cargo test`. |

Questions to answer with `scripts/proofs.sh` and `curl`:

1. Why can the attacker not call the IdP's exchange endpoint with a stolen token? (section 4 of the script)
2. The IdP accepts an exchange of Alice's `user-portal` token (made for A) by `product-service`. What stops the attacker from using that on B? (section 5)
3. `/catalog/sync` runs with B's own identity. Why does it still require a `catalog-admin` caller?
4. What would break if B forwarded the user's token to C instead of exchanging it?

## Part 4: Compare and harden

| | Weak (Part 1) | IdP (Part 3) |
|---|---|---|
| Who mints tokens | A, B and C | the IdP only |
| Signature | shared HMAC secret in every service | IdP's private key; services hold only the public JWKS |
| Who a token is for | nobody checks | `aud` must be the service |
| What it may do | whatever the caller writes | `scope` and `roles` from the IdP, narrowed on each exchange |
| Service to service | B forges a token | client credentials / token exchange, with B's secret |
| Stolen token | works everywhere, forever | one service, 5 minutes |

The confirm endpoint is also a design problem: "I know the user id" proves nothing. Beyond not minting tokens
in A, harden it: send a one-time code to the e-mail address or phone (OTP) and check it before confirming;
make it single use, short-lived (minutes) and rate-limited per user and per IP; bind it to the user and the purpose
(`account:confirm`) and keep the token it leads to as narrow as that purpose. Impersonation vs delegation
(the `act` claim of RFC 8693: "B acting for Alice") is the next step when C must tell Alice from B acting for her.

## Coding steps (git tags and branches)

`main` holds the finished lab. Each step is the lab with function bodies replaced by `todo!()`, everything else working. A step exists as a **tag** (a fixed starting point) and as a **branch** (the same commit).

| Step | Tag | Branch |
|---|---|---|
| 1 | `idp-token-exchange/step-1-verify` | `idp-token-exchange/step-1` |
| 2 | `idp-token-exchange/step-2-exchange` | `idp-token-exchange/step-2` |
| 3 | `idp-token-exchange/step-3-narrow-scope` | `idp-token-exchange/step-3` |

```sh
git switch -c my-lab idp-token-exchange/step-1-verify
grep -rn 'todo!' src        # your blanks
```

Steps are cumulative. Compare with the solution: `git diff main -- src`.

## Reset / cleanup

`Ctrl+C` in terminals A and D, `kill %1 %2 %3` in C. Back to the initial users and clients: `scripts/start-idp.sh --reset` then `scripts/provision.sh`. Delete everything the lab created: `rm -rf idp/data idp/rauthy.log target`.
