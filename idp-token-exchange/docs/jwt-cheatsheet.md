# Cheat sheet

`source scripts/env.sh` gives you two helpers (they only decode, they verify nothing):

```sh
jwt  <<< "$TOKEN"     # the payload: iss, aud, sub, scope, roles, exp...
jwth <<< "$TOKEN"     # the header: alg, kid
```

| You want | Command |
|---|---|
| The IdP's endpoints | `curl -s $IDP/.well-known/openid-configuration \| jq` |
| The IdP's public keys | `curl -s $IDP/oidc/certs \| jq` |
| A service's token | `curl -s -d grant_type=client_credentials -d client_id=product-service -d client_secret=$PRODUCT_SECRET -d resource=foundation-service $IDP/oidc/token \| jq -r .access_token` |
| Call with a token | `curl -s -H "Authorization: Bearer $TOKEN" $PRODUCT_SVC/products` |
| Only the status code | `curl -s -o /dev/null -w '%{http_code}\n' ...` |
| Expiry as a date | `jwt <<< "$TOKEN" \| jq '.exp \| todate'` |

HTTP status: `401` = who are you? (no or invalid token), `403` = I know who you are, you may not.
