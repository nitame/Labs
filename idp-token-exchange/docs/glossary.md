# Glossary

| Word | Meaning in this lab |
|---|---|
| **IdP** | Identity provider: the one service that authenticates users and services and issues tokens (here Rauthy). |
| **OIDC / OAuth 2** | The protocols. OAuth 2 issues *access tokens* (what you may do), OIDC adds *who you are* (ID token). |
| **JWT** | The token format: `header.payload.signature`, each part base64url. The payload holds *claims*. |
| **JWKS** | The IdP's public keys (`/oidc/certs`). A service checks a token's signature with them, no call per request. |
| **`iss`** | Issuer: who signed the token. A service must expect exactly one issuer. |
| **`aud`** | Audience: which service(s) the token is for. A service must refuse tokens not aimed at it. |
| **`sub`** | Subject: the user the token is about (absent for a service's own token). |
| **`azp`** | Authorized party: the client the token was issued to. |
| **`scope`** | What the token may do (`products:read`). Space-separated. |
| **`roles`** | What the user is (`catalog-admin`). A Rauthy claim. |
| **`exp` / `nbf`** | Expiry / not-before. A token without `exp` lives forever. |
| **Client** | An application registered at the IdP. *Public*: cannot keep a secret (a CLI, a browser app). *Confidential*: has a secret (a backend). |
| **Authorization code + PKCE** | Browser login for users: the app gets a one-time code, redeems it with a secret (*verifier*) only it knows. |
| **Client credentials** | A service gets a token for itself, no user. |
| **Token exchange (RFC 8693)** | A service trades a user's token for a new one aimed at another service, for the same user, never with more scope. |
| **Confused deputy** | A service with its own broad rights that acts for a caller without checking what the caller may do. |
