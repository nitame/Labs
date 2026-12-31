#!/usr/bin/env bash
# Part 3: the proofs that the fix works. Run it with the three services started with `--auth idp`.
#   scripts/proofs.sh
# Each line is PASS when the HTTP status (or the IdP answer) is the expected one. Read the commands:
# they are plain curl.
set -uo pipefail
source "$(dirname "$0")/env.sh"

PASS=0; FAIL=0
check() { # check "<what it proves>" <expected> <got>
  if [ "$2" = "$3" ]; then printf '  \033[32mPASS\033[0m %s (%s)\n' "$1" "$3"; PASS=$((PASS+1)); else printf '  \033[31mFAIL\033[0m %s: expected %s, got %s\n' "$1" "$2" "$3"; FAIL=$((FAIL+1)); fi
}
status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
section() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

# Tokens a user gets by signing in. (Part 2 does it in a browser with `lab login`; the password grant is a shortcut for scripts.)
user_token() { curl -s -d grant_type=password -d client_id="$1" -d username="$2" -d password="$3" "$IDP/oidc/token" | jq -r .access_token; }
ALICE=$(user_token cli alice@shop.test AlicePassw0rd-lab)
CAROL=$(user_token cli carol@shop.test CarolPassw0rd-lab)
ALICE_PORTAL=$(user_token user-portal alice@shop.test AlicePassw0rd-lab)
[ -n "$ALICE" ] && [ "$ALICE" != null ] || { echo "cannot get a token: is Rauthy running and provisioned?" >&2; exit 1; }

section "1. Tokens signed by the services themselves (the Part 1 attack) are worthless"
H=$(printf '{"alg":"HS256","typ":"JWT"}' | b64url)
P=$(printf '{"sub":"evil","scope":"products:read users:read account:confirm","roles":["catalog-admin"]}' | b64url)
S=$(printf '%s.%s' "$H" "$P" | openssl dgst -sha256 -hmac changeme -binary | b64url)
FORGED="$H.$P.$S"
check "forged HS256 token refused by A" 401 "$(status -H "Authorization: Bearer $FORGED" "$USER_SVC/user/$ALICE_ID/account/confirm")"
check "forged HS256 token refused by B" 401 "$(status -H "Authorization: Bearer $FORGED" "$PRODUCT_SVC/products")"
check "forged HS256 token refused by C" 401 "$(status -H "Authorization: Bearer $FORGED" "$FOUNDATION_SVC/admin/users")"
check "A mints nothing without a token"  401 "$(status "$USER_SVC/user/$ALICE_ID/account/confirm")"
check "B no longer has a token upgrade endpoint" 404 "$(status -X POST -H "Authorization: Bearer $ALICE" -H 'content-type: application/json' -d '{"roles":["catalog-admin"]}' "$PRODUCT_SVC/token/upgrade")"

section "2. A token is only good for the service it was issued for (aud)"
check "token for A (user-portal) refused by B"  401 "$(status -H "Authorization: Bearer $ALICE_PORTAL" "$PRODUCT_SVC/products")"
check "token for A (user-portal) refused by C"  401 "$(status -H "Authorization: Bearer $ALICE_PORTAL" "$FOUNDATION_SVC/products")"
check "token for B (cli) refused by A"          401 "$(status -H "Authorization: Bearer $ALICE" "$USER_SVC/user/$ALICE_ID/account/confirm")"
check "token for B (cli) refused by C"          401 "$(status -H "Authorization: Bearer $ALICE" "$FOUNDATION_SVC/products")"

section "3. The legitimate path: user token -> B -> exchange -> C"
check "alice reads the catalogue through B"       200 "$(status -H "Authorization: Bearer $ALICE" "$PRODUCT_SVC/products")"
check "alice confirms her own account on A"       200 "$(status -H "Authorization: Bearer $ALICE_PORTAL" "$USER_SVC/user/$ALICE_ID/account/confirm")"
check "alice cannot confirm somebody else's"      403 "$(status -H "Authorization: Bearer $ALICE_PORTAL" "$USER_SVC/user/$(echo "$ALICE_ID" | sed 's/42$/43/')/account/confirm")"
check "alice is not a catalog-admin: no user data" 403 "$(status -H "Authorization: Bearer $ALICE" "$PRODUCT_SVC/admin/users")"
check "carol (catalog-admin) reads user data"     200 "$(status -H "Authorization: Bearer $CAROL" "$PRODUCT_SVC/admin/users")"
check "background sync with B's own identity"     200 "$(status -X POST -H "Authorization: Bearer $CAROL" "$PRODUCT_SVC/catalog/sync")"
check "...but not for a plain shopper"            403 "$(status -X POST -H "Authorization: Bearer $ALICE" "$PRODUCT_SVC/catalog/sync")"

section "4. The attacker goes to the IdP directly"
EXCHANGE=(-d grant_type=urn:ietf:params:oauth:grant-type:token-exchange -d subject_token_type=urn:ietf:params:oauth:token-type:access_token -d audience=foundation-service)
reply() { curl -s "$@" "$IDP/oidc/token" | jq -r '.error // "token issued"'; }
check "exchange with a stolen token only (no client authentication)" "NotFound" "$(reply "${EXCHANGE[@]}" -d subject_token="$ALICE")"
check "exchange claiming to be product-service, without its secret"  "BadRequest" "$(reply "${EXCHANGE[@]}" -d client_id=product-service -d subject_token="$ALICE")"
check "exchange as a public client (cli)"                             "BadRequest" "$(reply "${EXCHANGE[@]}" -d client_id=cli -d subject_token="$ALICE")"
check "exchange with a forged token (even with the secret)"           "invalid_grant" "$(reply "${EXCHANGE[@]}" -d client_id=product-service -d client_secret="$PRODUCT_SECRET" -d subject_token="$FORGED")"
check "widening the scope: users:read that alice's portal token never had" "BadRequest" "$(reply "${EXCHANGE[@]}" -d client_id=product-service -d client_secret="$PRODUCT_SECRET" -d subject_token="$ALICE_PORTAL" -d scope=users:read)"
check "audience not allowed for product-service (user-service)"       "invalid_target" "$(curl -s "$IDP/oidc/token" -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange -d subject_token_type=urn:ietf:params:oauth:token-type:access_token -d client_id=product-service -d client_secret="$PRODUCT_SECRET" -d subject_token="$ALICE" -d audience=user-service | jq -r .error)"

section "5. Confused deputy: the IdP does not check WHO the subject token was for"
echo "  The IdP lets product-service exchange alice's user-portal token (issued for user-service):"
curl -s "$IDP/oidc/token" "${EXCHANGE[@]}" -d client_id=product-service -d client_secret="$PRODUCT_SECRET" -d subject_token="$ALICE_PORTAL" | jq -r .access_token | jwt
echo "  Only B's own check of aud (step 1) and its narrowed scope request (step 3) stop that token from being accepted at B."

printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
