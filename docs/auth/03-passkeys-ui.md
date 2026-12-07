# Slice 03 — Passkeys (WebAuthn ES256 / Ed25519) & Minimal Login UI

## Goals
Implement a clean, zero-new-dependency WebAuthn Passkey verifier (`ciborium` + `ring`), registration/login endpoints, and a minimal first-party `/__alakir_auth/login` + invite onboarding UI.

## Deliverables
- **Pure WebAuthn Verifier (`crates/alakir/src/auth/webauthn.rs`):**
  - Supports `attestation: "none"` with COSE algorithms `-7` (ES256 P-256 via `ring::signature::ECDSA_P256_SHA256_ASN1`) and `-8` (Ed25519 via `ring::signature::ED25519`).
  - Hardened CBOR/COSE parsing: 16 KiB input cap, bounded nesting depth, duplicate COSE map key rejection, exact 32-byte coordinate length validation (`0x04 || x || y` for P-256).
  - Strict `clientDataJSON` verification: `type` (`webauthn.create` / `webauthn.get`), exact `origin == https://<host>`, `crossOrigin != Some(true)`, constant-time `challenge` match.
  - Strict `authenticatorData` verification: `len >= 37`, `rpIdHash == SHA-256(rp_id)`, `UP` (`0x01`) always required, `UV` (`0x04`) required when configured (mandatory on `_cluster`), `AT` (`0x40`) required on registration.
  - WebAuthn Level 3 §7.2 `sign_count` rule: allows synced passkeys (`stored == 0 && new == 0`), enforces `new > stored` whenever `new != 0 || stored != 0`, and rejects cloned downgrade (`stored > 0 && new == 0`).
- **Passkey Endpoints (`crates/alakir/src/auth/gateway.rs`):**
  - Stateless `__Host-alakir_tx` AES-GCM challenge cookie bound to `(realm, host, kind, user_id_or_invite, challenge, exp)` — zero unauthenticated writes to Mini-Neon and immune to Login CSRF.
  - `POST /__alakir_auth/passkey/register/{start,finish}` (allowed for authenticated users adding a passkey, OR valid invite token, OR `Open` signup).
  - `POST /__alakir_auth/passkey/login/{start,finish}` (discoverable resident key flow; requires exact `Origin` + `Sec-Fetch-Site: same-origin`).
- **Built-in Minimal Login & Invite UI (`crates/alakir/src/auth/ui.rs`):**
  - Clean, CSP-locked (`default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'`), `Cache-Control: no-store`, `Referrer-Policy: no-referrer` HTML + tiny inline-free JS bundle at `/__alakir_auth/login` and `/__alakir_auth/assets/auth.js`.
  - Renders enabled methods for the host's realm (Passkey sign-in button, OIDC provider buttons, invite passkey enrollment).

## Verification
- Pure PBTs & unit tests with real WebAuthn P-256 & Ed25519 fixtures: valid registration/assertion, synced `sign_count == 0`, monotonic `sign_count` increment, cloned `sign_count` rollback rejection, wrong `origin`/`rpIdHash`/`type`/`crossOrigin`, missing `UV` on `_cluster`, duplicate COSE keys, CBOR oversize rejection.
- Full E2E test: invite -> passkey register -> login -> authenticated request -> `sign_count` update -> replay rejection.
