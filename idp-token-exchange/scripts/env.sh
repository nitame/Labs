# source scripts/env.sh : endpoints, throwaway client secrets and a few helpers for terminal B.
export IDP=http://localhost:8080/auth/v1          # issuer of every token
export USER_SVC=http://127.0.0.1:9101             # A: user-service
export PRODUCT_SVC=http://127.0.0.1:9102          # B: product-service
export FOUNDATION_SVC=http://127.0.0.1:9103       # C: foundation-service
export ALICE_ID=alice0000000000000000042                 # her user id (the "sub" of her tokens)
export SPY_LISTEN_A=127.0.0.1:9201                # spy in front of A (see src/bin/spy.rs)

# Secrets of the confidential clients (idp/bootstrap/clients.json). Only the services would know them.
export PRODUCT_SECRET=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1
export USER_SECRET=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb2

# API key used by provision.sh (idp/config.toml, [bootstrap])
export IDP_ADMIN_KEY='API-Key lab$labLabLabLabLabLabLabLabLabLabLabLabLabLabLabLabLabLabLabLabLabLabLabLabLab12'

# jwt < token : print the payload of a JWT (the middle part, base64url-encoded JSON). No verification!
jwt() {
  local p
  p=$(cut -d. -f2 | tr '_-' '/+')
  while [ $(( ${#p} % 4 )) -ne 0 ]; do p="$p="; done
  printf '%s' "$p" | base64 -d | jq -c .
}

# jwth < token : print the header (alg, kid, typ)
jwth() {
  local p
  p=$(cut -d. -f1 | tr '_-' '/+')
  while [ $(( ${#p} % 4 )) -ne 0 ]; do p="$p="; done
  printf '%s' "$p" | base64 -d | jq -c .
}
