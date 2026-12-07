---
title: Capabilities & Secrets
description: Deny-by-default capability graphs validated fail-closed on deploy and enforced at runtime across Wasm and Nix workloads.
---

Every workload in Alakir starts with **zero permissions**. A service, job, worker, or Durable Object can only touch the secrets, databases, streams, DO classes, services, CAS scopes, lease prefixes, and egress hosts it explicitly declares.

## Declaring capabilities

Every helper in `alakir.lib.alakir` (`mkService`, `mkJob`, `mkWorker`) defaults to an empty capability set:

```nix
capabilities = {
  secrets   = [ "STRIPE_KEY" "CLERK_PEM_PUBLIC_KEY" ];
  databases = [ "app" ];
  streams   = [ "events" ];
  dos       = [
    { class = "User"; ops = [ "call" ]; }
    { class = "AuditLog"; ops = [ "call" "cast" ]; }
  ];
  services  = [ "morphology" ];
  cas       = [ "read" "write" ];
  leases    = [ "billing/*" ];
  egress    = [ "api.stripe.com" ];
};
```

## Fail-closed validation & enforcement

1. **Deploy-time validation:** `alakir deploy` resolves the full directed Capability Graph across the app and cluster and **fails closed** if a workload references a missing secret, database, stream, service, or DO class.
2. **Wasm runtime enforcement:** `DoRuntime` checks every outbound `Cmd` (`HttpFetch`, `CallDo`, `CastDo`, `QueryDb`, `CasPut`/`CasGet`, `AcquireLease`) against the caller's capability set. Disallowed commands return `EffectOutput::CapabilityDenied` without executing side effects, and `StepContext.env` only receives declared secrets.
3. **Nix runtime enforcement (`ALAKIR_SOCK`):** Every systemd allocation gets its own identity-bound Unix socket (`/run/alakir/alloc-<id>.sock`). The daemon authenticates the caller by socket and applies the exact same capability checks.

## Inspecting the Capability Graph

```bash
# Human-readable dependency summary
alakir graph

# Machine-readable JSON or Graphviz DOT
alakir graph --json
alakir graph --dot | dot -Tsvg > graph.svg
```

The `/ui` dashboard also renders the live interactive Capability Graph.

## Managing Secrets

Secrets are encrypted at rest with AES-256-GCM inside Core Raft (capped at `<= 64 KiB` per secret so Core Raft stays tiny and bootstraps without S3).

```bash
# Prompt interactively with hidden input (keeps secrets out of shell history)
alakir secret set STRIPE_KEY CLERK_SECRET_KEY

# Pipe from a file or stdin
alakir secret set CLERK_PEM_PUBLIC_KEY < pub.pem

# Bulk load from a .env file (or `-` for stdin)
alakir secret set --from-env .env

# Inline KEY=VALUE pairs (for automation)
alakir secret set ENV_NAME=prod

# List secret names & versions (never prints values)
alakir secret list

# Delete secrets
alakir secret delete OLD_KEY
```

### How workloads read secrets
- **Nix Services & Jobs:** Declared `secrets` are delivered via systemd `LoadCredential=` under `/run/alakir/creds/<name>`, mapped into environment variables via `secret_env = { ENV_VAR = "secret/name"; }`, or fetched over `ALAKIR_SOCK` (`GET /v1/secrets/<name>`).
- **Wasm Workers & DOs:** Resolved into `ctx.env("ENV_VAR")` via `secret_env` and gated by `capabilities.secrets`.

:::tip[Transport, Ingress & API hardening]
- **Control API (`:7400`):** Requires a valid Bearer token (`ALAKIR_TOKEN` / `--api-token`) or a CSRF-hardened `_cluster` admin cookie (see [Identity & Edge Auth](/docs/operations/auth/)) and rejects plaintext requests from public IPs by default (`--allow-public-http-api` to override); access remotely via `https://<control_host>`, WireGuard/Tailscale, or SSH tunnel.
- **Edge Ingress:** Strips untrusted `X-Forwarded-*`, `Tailscale-User-*`, `X-Auth-Request-*`, and `x-alakir-auth-*` (plus underscore variants and `__Host-alakir_*` cookies) from external requests, enforces canonical paths, and serves `/ui` with strict CSP and `X-Frame-Options: DENY`.
- **Cluster Mesh:** Internal peer mTLS (`:7401`) negotiates TLS 1.3 with hybrid PQC (`X25519MLKEM768`) and P-384 certs, and WireGuard (`alakir0`) enables HKDF-derived 256-bit PSKs by default on fresh clusters (`alakir wg-psk --enable` after upgrading existing clusters).
- **Workload Isolation:** On Linux, `ALAKIR_SOCK` authenticates callers by `SO_PEERCRED` + `/proc/<pid>/cgroup` matching the allocation's systemd unit; user workloads cannot target built-in `_ci/*` / `_temporal/*` DOs, the reserved `_auth` system database, or reserved secrets (`db/_auth/*`, `auth/_cluster/*`, `alerts/*`).
:::
