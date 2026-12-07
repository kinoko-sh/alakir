# Slice 04 — Upstream OIDC (Discovery, PKCE & JWKS Verification)

## Goals
Support standard upstream OIDC providers (Google, GitLab, Okta, Authentik, etc.) with hardened SSRF/DNS-rebinding protection, strict ID token verification, and zero unauthenticated email auto-linking.

## Deliverables
- **Hardened OIDC HTTP Client (`crates/alakir/src/auth/oidc.rs`):**
  - Requires `https://` for `issuer`, `authorization_endpoint`, `token_endpoint`, and `jwks_uri`.
  - Disables HTTP redirects completely.
  - Uses a **pinned-IP DNS connector**: resolves DNS once, fails CLOSED on DNS error, rejects loopback/RFC1918/link-local/`169.254.0.0/16`/CGNAT `100.64.0.0/10`/ULA `fc00::/7`/unspecified, and dials the validated `SocketAddr` directly with TLS SNI set to the original hostname (eliminating DNS rebinding TOCTOU).
  - Bounded 5s timeout, 256 KiB response body cap, dedicated concurrency semaphore, single-flight coalescing per `(realm, provider)`, and 60s minimum cooldown on unknown-`kid` JWKS refetches (prevents ingress connection starvation).
- **ID Token Verification (`ring`):**
  - Strict `alg` allowlist: `RS256` (>= 2048-bit RSA via `RsaPublicKeyComponents`), `ES256` (`ECDSA_P256_SHA256_FIXED`), `EdDSA` (`ED25519`), cross-checked against JWK `kty`/`crv`/`use`.
  - Strict claims: `iss == configured_issuer`, `aud` contains `client_id` (and if `aud.len() > 1`, `azp == client_id`), `exp > now`, `iat <= now + 60`, exact constant-time `nonce` match from `__Host-alakir_tx`.
- **OIDC Flow (`/__alakir_auth/oidc/<provider>/{start,callback}`):**
  - `GET /start`: mints `state`, `nonce`, PKCE `code_verifier` (`S256`) inside AES-GCM `__Host-alakir_tx` cookie (zero DB writes, immune to Login CSRF), redirects to `authorization_endpoint`.
  - `GET /callback`: verifies `__Host-alakir_tx` `state` + `nonce`, exchanges `code` + `code_verifier` using `client_secret` resolved strictly from realm-scoped `ClusterState.secrets` (`auth/<realm>/*`), verifies ID token.
  - **No unauthenticated email auto-linking:** looks up `(realm, provider, sub)` in `auth_identities`. Creates/links a user ONLY on: (a) an explicit invite token matching canonical lowercase `email` + `email_verified === true`, (b) `SignupPolicy::Open` / matching `Domains([...])` with `email_verified === true` when no conflicting user exists, or (c) an already-authenticated user explicitly linking the provider.

## Verification
- Unit tests for pinned-IP SSRF rejection (private/loopback/IMDS/CGNAT/ULA), RS256/ES256/EdDSA JWS verification, `alg: none` & key-confusion rejection, `aud`/`azp`/`nonce`/`iss` mismatch rejection, and email auto-linking ATO rejection.
- Local mock-OIDC E2E test exercising full PKCE + JWKS + invite + `Domains` + `Open` flows.
