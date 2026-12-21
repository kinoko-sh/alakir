---
title: Identity & Edge Auth
description: Built-in Zero-Trust Edge Auth with Passkeys (WebAuthn), upstream OIDC, and trusted edge identity headers for both /ui and deployed apps.
---

Alakir ships first-class **Identity & Zero-Trust Edge Auth** built directly into the single binary. A single primitive — **`AuthRealmSpec`** — secures both the cluster control plane (`_cluster`) and any Service or Worker you deploy.

## How it works

1. **One realm primitive (`_cluster` + app realms):** `_cluster` gates `/`, `/ui`, `/ui/*`, and cookie-authenticated `/v1/*` on `system/control_host`. App realms (e.g. `my-app`) are declared in `flake.nix` (`auth_realms`) and bound to service/worker routes via `route.auth`.
2. **Local microsecond verification at the edge:** Every Edge Ingress node derives a per-realm HMAC-SHA256 signing key via HKDF from the cluster's `secret.key` (`alakir-auth-hs256-v1:{realm}:{key_ver}`). On every request, ingress verifies `__Host-alakir_at` locally in memory with **zero DB round-trips**, checks `revocation_epoch`, strips all client-supplied `x-alakir-auth-*` (and underscore variants) plus `__Host-alakir_*` cookies, and injects verified identity headers before forwarding upstream.
3. **Hidden `_auth` Mini-Neon database:** Creating your first realm auto-bootstraps an internal Mini-Neon database named `_auth` (`pg_port = 0`, no `pgwire` TCP port or `.alakir` VIP). User workloads, `ALAKIR_SOCK`, `DoRuntime`, and `/v1/databases/_auth` are unconditionally denied access to `_auth` and to `db/_auth/*` / `auth/_cluster/*` secrets.
4. **Zero unauthenticated DB writes:** Ephemeral WebAuthn and OIDC challenges live strictly in AES-256-GCM encrypted `__Host-alakir_tx` cookies (`5m` TTL). `GET /__alakir_auth/invite` is strictly read-only (prefetch-safe); only same-origin `POST` consumes an invite atomically (`DELETE ... RETURNING`).

## Built-in UI vs Admin CLI

- **End-user Login, Passkey & Invite UI (built in):** Every protected host automatically serves a CSP-locked UI at `/__alakir_auth/login` and `/__alakir_auth/invite?token=...` with Passkey registration/sign-in and any configured OIDC providers.
- **Admin UI (`/system/auth` in `/ui`):** Create/edit realms, toggle `_cluster` `/ui` enforcement, mint & copy one-time invite URLs, edit user roles, disable/enable users, rotate signing keys, and trigger `revoke-all` — plus signed-in user badge, Sign In / Sign Out, and automatic 5-minute silent cookie refresh in the web console. Everything is also scriptable via `alakir auth ...`, `/v1/auth/*`, and declarative `flake.nix`.

---

## Locking down `/ui` (`_cluster` realm)

:::tip[Break-glass safety]
Your static `ALAKIR_TOKEN` bearer token **always continues to work on `/v1/*`**, even after `_cluster` enforcement is enabled. You can never lock yourself out of the CLI or Control API.
:::

Verify every Ready cluster node advertises `_feature_auth_v1 = "true"` (Alakir fails closed and rejects realm creation during a mixed-version rolling upgrade until all nodes support auth v1), then bootstrap `_cluster` with a Passkey:

```bash
export ALAKIR_TOKEN="<your-cluster-api-token>"
API="https://alakir.example.com"

# 1. Create the `_cluster` realm without gating `/ui` yet (auto-bootstraps `_auth` DB)
alakir auth realm-upsert _cluster --signup invite --api "$API"

# 2. Mint a one-time admin invite URL for yourself
alakir auth invite \
  --realm _cluster \
  --email ops@example.com \
  --roles admin \
  --host alakir.example.com \
  --api "$API"
```

3. **Open the printed `https://alakir.example.com/__alakir_auth/invite?token=...` link** in your browser and register a Passkey (Touch ID, 1Password, YubiKey, etc.).
4. **Confirm your session** by visiting `https://alakir.example.com/__alakir_auth/me` — it should return your email and `["admin"]`.
5. **Flip `--enforce-ui` on** to require `_cluster` authentication on `/`, `/ui`, `/ui/*`, and enable CSRF-hardened cookie auth on `/v1/*`:

```bash
alakir auth realm-upsert _cluster --signup invite --enforce-ui --api "$API"
```

When `enforce_ui = true`:
- Unauthenticated browser requests to `/`, `/ui`, or `/ui/*` redirect (`302`) to `/__alakir_auth/login` (and HTTP redirects `308` → HTTPS).
- Unauthenticated API requests to `/v1/*` return `401`.
- Authenticated `/ui` requests authenticate against `/v1/*` via the `__Host-alakir_at` cookie (`5m` TTL, silently refreshed via `__Host-alakir_rt`) with strict same-origin CSRF checks (`Origin`, `Sec-Fetch-Site: same-origin`, and `X-Alakir-Csrf: 1` or `Content-Type: application/json`).

---

## Protecting an app in `flake.nix`

Declare realms under `auth_realms` using `lib.mkAuthRealm` and attach `auth` to any Service or Worker route:

```nix
let
  lib = alakir.lib.alakir;
in
lib.mkApp {
  app = "my-app";

  auth_realms.my-app = lib.mkAuthRealm {
    # "invite_only" | { kind = "domains"; domains = [ "example.com" ]; } | { kind = "open"; }
    signup = { kind = "domains"; domains = [ "example.com" ]; };
    passkeys = true;
    require_uv = true;
    oidc = [
      {
        id = "google";
        issuer = "https://accounts.google.com";
        client_id = "123456.apps.googleusercontent.com";
        # OIDC client secrets MUST live under `auth/<realm>/*`
        client_secret = "auth/my-app/google";
        display_name = "Google";
      }
    ];
  };

  services.web = lib.mkService {
    package = myWebPkg;
    exec = [ "bin/web" ];
    routes = [
      {
        host = "app.example.com";
        path_prefix = "/";
        auth = {
          realm = "my-app";
          mode = "required"; # "required" | "optional" | "public"
          roles = [ ];       # e.g. [ "admin" ] to enforce RBAC at the edge
        };
      }
      {
        host = "app.example.com";
        path_prefix = "/healthz";
        auth = {
          realm = "my-app";
          mode = "public";
        };
      }
    ];
  };
}
```

Store any OIDC client secret under `auth/<realm>/*` before deploying:

```bash
alakir secret set auth/my-app/google --api "$API"
alakir deploy .#alakirApp --api "$API"
```

:::note[OIDC redirect URI & secret isolation]
- Configure your IdP's callback URL as `https://<your-host>/__alakir_auth/oidc/<provider-id>/callback`.
- OIDC `client_secret` names are strictly scoped to `auth/<realm>/*` so an app deploy can never reference another realm's secrets or cluster credentials.
- Unauthenticated OIDC logins **never auto-link** to an existing user by email (`409 Conflict` anti-ATO protection) and require `email_verified === true` (boolean).
:::

---

## Reading verified identity in your app

### Nix Services (HTTP headers)

Edge Ingress strips any client-supplied auth headers and injects these verified headers on authenticated requests:

| Header | Meaning |
|---|---|
| `x-alakir-auth-user` | Stable user ID (`usr_...`) |
| `x-alakir-auth-email` | Normalized lowercase email |
| `x-alakir-auth-roles` | Comma-separated roles (e.g. `admin,editor`) |
| `x-alakir-auth-realm` | Realm name (`_cluster` or `<app>`) |
| `x-alakir-auth-method` | Authentication method (`passkey`, `oidc:<id>`, `invite`) |
| `x-alakir-auth-session-id` | Session ID (`ses_...`) |

### Elm-Wasm Workers (`alakir-sdk`)

Use `req.auth()` on `HttpRequest`:

```rust
Msg::Http(req) => {
    let Some(id) = req.auth() else {
        return (state, vec![Cmd::reply_http(req.id, HttpResponse::text(401, "unauthorized"))]);
    };
    if !id.has_role("admin") {
        return (state, vec![Cmd::reply_http(req.id, HttpResponse::text(403, "forbidden"))]);
    }
    let body = format!("hello {} ({})", id.email, id.user);
    (state, vec![Cmd::reply_http(req.id, HttpResponse::text(200, body))])
}
```

---

## Day-2 operations

```bash
# List all configured realms (signup policy, passkeys, OIDC count, revocation epoch, enforce_ui)
alakir auth realms --api "$API"

# List users in a realm
alakir auth users --realm _cluster --api "$API"

# Mint a one-time invite (default TTL 86400s)
alakir auth invite --realm my-app --email alice@example.com --roles editor --host app.example.com --api "$API"

# Disable a user or replace their roles (blocks refresh immediately)
alakir auth user-update --realm my-app --id usr_... --disable --api "$API"
alakir auth user-update --realm my-app --id usr_... --enable --roles admin,editor --api "$API"

# Emergency kill-switch: bump revocation_epoch & revoke all active tokens + sessions in a realm
alakir auth revoke-all --realm _cluster --api "$API"

# Delete an unused realm (fails closed if any route still references it)
alakir auth realm-delete old-app --api "$API"
```

---

## Endpoint reference

### Edge Auth Gateway (`/__alakir_auth/*` on any realm host)

| Method & Path | Purpose |
|---|---|
| `GET /__alakir_auth/login` | Built-in Passkey + OIDC login UI |
| `GET /__alakir_auth/invite?token=...` | Prefetch-safe invite landing page (sets sealed `__Host-alakir_tx` cookie) |
| `POST /__alakir_auth/invite/accept` | Same-origin atomic invite acceptance (creates user & session cookies) |
| `POST /__alakir_auth/passkey/register/{start,finish}` | WebAuthn ES256/Ed25519 passkey registration |
| `POST /__alakir_auth/passkey/login/{start,finish}` | WebAuthn assertion login (supports synced `sign_count == 0` passkeys + strict monotonicity) |
| `GET /__alakir_auth/oidc/{provider}/{start,callback}` | Upstream OIDC PKCE `S256` + JWKS (`RS256` / `ES256` / `EdDSA`) flow |
| `GET /__alakir_auth/me` | Returns current verified identity JSON (`401` if unauthenticated) |
| `GET` / `POST /__alakir_auth/refresh` | Rotates `__Host-alakir_rt` (with 10s grace) and mints fresh `__Host-alakir_at` |
| `POST /__alakir_auth/logout` | Revokes session in `_auth` and clears `__Host-alakir_*` cookies |

### Control API (`/v1/auth/*`, Bearer token or `_cluster` admin cookie)

- `GET /v1/auth/realms` · `PUT /v1/auth/realms/:realm` · `DELETE /v1/auth/realms/:realm`
- `POST /v1/auth/realms/:realm/revoke-all` · `POST /v1/auth/realms/:realm/rotate-key`
- `POST /v1/auth/realms/:realm/invites`
- `GET /v1/auth/realms/:realm/users` · `PATCH /v1/auth/realms/:realm/users/:user_id`

---

## Security guarantees

- **Canonical path enforcement:** `validate_ingress_path` rejects `//`, `/./`, `/../`, `\`, `;`, `\0`, and percent-encoded traversal/unreserved ASCII (`/%61dmin`, `/.%2e/admin`) with `400 Bad Request` before auth or route matching.
- **Unforgeable headers:** Ingress strips hop-by-hop headers (including client-nominated `Connection:` headers), `x-alakir-auth-*` / `X_Alakir_Auth_*`, and `__Host-alakir_*` cookies before forwarding; `do_backend` also strips `x-alakir-auth-*` on outbound `HttpFetch`.
- **Single-realm-per-host & `/__alakir_auth` reservation:** Raft rejects routes overlapping `/__alakir_auth` or binding two different realms on the same host.
- **Pinned-IP SSRF protection (OIDC):** Discovery, JWKS, and token endpoints resolve DNS once, block loopback/RFC1918/link-local/IMDS/CGNAT/ULA IPs, pin the validated IP for TLS dialing, disable redirects, and enforce a 60s unknown-`kid` refresh cooldown.
- **Verified under fault injection:** Covered by `alakir-core` PBTs (`auth_pbt`), end-to-end tests (`auth_e2e`, `ingress_test`), and the `kinoko/auth` multi-node Linux DST suite (see `PROPERTIES.md` Section 16).
