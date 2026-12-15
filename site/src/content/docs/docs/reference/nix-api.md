---
title: Nix API (lib.alakir)
description: Reference for flake.nix helpers (mkApp, mkAuthRealm, mkService, mkJob, mkWorker, mkDo, mkWorkflow, mkDatabase, mkStream) and nixosModules.alakir.
---

Import Alakir in your `flake.nix`. Most apps use the single declarative entrypoint **`alakir.mkFlake`** (which wires Rust/Wasm builds, checks, `alakir.<sys>.default`, `alakirEnv.<sys>`, and `alakirCi.{effects,fuzzSuites}`); low-level helpers are also exposed under `alakir.lib.alakir`:

```nix
outputs = { self, alakir, ... }: alakir.mkFlake {
  inherit self;
  src = ./.;
  rust = { wasm.edge = { package = "edge-worker"; }; bins.api = { package = "api"; }; };
  env = { name, build, ... }: { ... };
  ci = { deploy = { ... }; fuzz = [ ... ]; };
};
```

## `alakir.mkFlake`

| Field | Type | Default | Description |
|---|---|---|---|
| `src` | path *(required)* | — | Project source root |
| `rust` | attrset \| null | `null` | `{ extraFiles, wasm = { ... }, bins = { ... }, nativeBuildInputs, checkWorkspace }` — builds Rust/Wasm crates via crane + rust-overlay, wraps `bins.<name>.runtimeDeps` with `PATH` & `SSL_CERT_FILE`, and emits `checks.{fmt, clippy, tests}` |
| `app` | `{ pkgs, system, build, lib } -> attrset` | `null` | Single-environment app passed through `mkApp` |
| `env` | `{ name, pkgs, system, build, lib } -> attrset` | `null` | Arbitrary-environment app exposed as `alakir.<sys>.default` (`defaultEnv`) and pure `alakirEnv.<sys>` (`alakir deploy --env <name>`) |
| `defaultEnv` | string | `"prod"` | Environment name used for `alakir.<sys>.default` |
| `ci` | attrset | `{ }` | `{ system, deploy = { branch, env, healthUrl, tokenSecret, ... }, fuzz = [ { name, wasm, time, ... } ] }` |

## Shorthands & Logical Bindings (`mkService`, `mkJob`, `mkWorker`)

Inside `mkApp` (or `alakir.mkFlake`), entries can be plain attrsets (no need to wrap in `mkWorker`/`mkService`/`mkDatabase`/`mkJob`). Top-level fields automatically populate both attachments/bindings and `capabilities` with zero repetition:

- **`routes`:** strings `"example.com/"`, `"example.com/rooms=Room"` or full `{ host, path_prefix, do_class }` attrsets.
- **`healthcheck`:** path string `"/healthz"` or `{ HttpGet = { path = "/healthz"; }; }`.
- **`secrets`:** `{ ENV_VAR = "cluster/secret"; }` populates both `secret_env` and `capabilities.secrets`; a list `["secret"]` mounts via `LoadCredential=` + `capabilities.secrets`.
- **`databases` / `jobs` / `streams` / `services` / `dos`:** pass a list (`["app"]`, `["Session" "other/Billing:call"]`) or a logical→physical map (`{ main = "app-pr-42"; }`, `{ Billing = "billing-pr-42/Billing:call"; }`) to populate both `bindings.*` and `capabilities.*`.
- **`wasm` (Workers):** pass a derivation (`wasm = build.edge;`); `alakir deploy` resolves `<out>/lib/*.wasm` and auto-discovers `do_classes` from `alakir_manifest()`.
- **`exec` (Services/Jobs):** defaults to `[ "bin/<mainProgram or pname>" ]`.

Every workload helper still defaults `capabilities` to an explicit empty (deny-by-default) set:

```nix
{
  secrets = [ ];
  databases = [ ];
  streams = [ ];
  dos = [ ];
  services = [ ];
  jobs = [ ];
  cas = [ ];
  leases = [ ];
  egress = [ ];
  sandbox = null;
}
```

See [Sandboxes](/docs/workloads/sandboxes/) for the full `capabilities.sandbox` schema (`max_concurrent`, `max_memory_mb`, `max_cpu_millicores`, `max_timeout_ms`, `max_disk_mb`, `allow_capture_layer`, `egress`, `databases`).

## `lib.mkApp`

Composes a full application bundle evaluated by `alakir deploy`:

| Field | Type | Default | Description |
|---|---|---|---|
| `databases` | attrset of `mkDatabase` | `{ }` | Managed Postgres databases |
| `streams` | attrset of `mkStream` | `{ }` | Alakir Streams (`durable` / `local`) |
| `auth_realms` | attrset of `mkAuthRealm` | `{ }` | Zero-Trust Edge Auth realms (cannot target `_cluster`) |
| `services` | attrset of `mkService` | `{ }` | Native Nix + systemd services |
| `workers` | attrset of `mkWorker` | `{ }` | Elm-Wasm Request Workers & DO hosts |
| `jobs` | attrset of `mkJob` | `{ }` | Registered one-shot Jobs |
| `crons` | attrset | `{ }` | Declarative UTC cron schedules |

## `lib.mkService`

| Field | Type | Default | Description |
|---|---|---|---|
| `package` | derivation *(required)* | — | Nix package whose store path is shipped (`store_path`) |
| `exec` | list of string *(required)* | — | Command & arguments relative to `package` (e.g. `["bin/api"]`) |
| `name` | string \| null | `null` | Optional override (inferred from attr name inside `mkApp`) |
| `replicas` | int | `1` | Desired running replicas |
| `routes` | list of `{ host, path_prefix, auth? }` | `[ ]` | Public HTTP/HTTPS ingress routes (optional `auth = { realm, mode, roles? }`) |
| `internal_port` | int \| null | `null` | Internal port exposed on `<service>.alakir` VIP |
| `healthcheck` | attrset \| null | `null` | e.g. `{ HttpGet = { path = "/healthz"; }; }` |
| `resources` | `{ memory_mb, cpu_millicores }` | `{ memory_mb = 256; cpu_millicores = 250; }` | Systemd cgroup limits |
| `env` | attrset of string | `{ }` | Plain environment variables |
| `secrets` | list of string | `[ ]` | Secret names mounted via systemd `LoadCredential=` |
| `secret_env` | attrset of string | `{ }` | Map `ENV_VAR = "secret/name"` |
| `databases` | list of string | `[ ]` | Attached Mini-Neon DBs (injects `DATABASE_URL`) |
| `placement` | attrset | `{ }` | Node label placement constraints |
| `strategy` | string | `"Rolling"` | Rollout strategy |
| `pre_deploy` | string \| null | `null` | Registered Job name to run before cutover |
| `capabilities` | attrset | `{ }` | Merged into deny-by-default capability set |

## `lib.mkJob`

| Field | Type | Default | Description |
|---|---|---|---|
| `package` | derivation *(required)* | — | Nix package derivation |
| `exec` | list of string *(required)* | — | Command & arguments relative to `package` |
| `name` | string \| null | `null` | Optional name override |
| `resources` | `{ memory_mb, cpu_millicores }` | `{ memory_mb = 256; cpu_millicores = 250; }` | Cgroup limits |
| `max_retries` | int | `3` | Retry count on non-zero exit |
| `env`, `secrets`, `secret_env`, `databases`, `placement`, `capabilities` | *(same as `mkService`)* | empty | Execution environment & permissions |

## `lib.mkWorker`

| Field | Type | Default | Description |
|---|---|---|---|
| `wasm_path` | path \| string *(required)* | — | Path to compiled `.wasm` binary (uploaded to CAS) |
| `assets` | path \| derivation \| null | `null` | Static asset directory (`assets_dir`, uploaded & deduped to CAS) |
| `name` | string \| null | `null` | Optional name override |
| `routes` | list | `[ ]` | Bound HTTP routes (supports optional `auth = { realm, mode, roles? }`) |
| `do_classes` | list of `mkDo` / `mkWorkflow` | `[ ]` | Exported Durable Object & Workflow classes |
| `env`, `secret_env`, `required_secrets`, `databases` | — | empty | Runtime config & attachments |
| `max_fuel`, `max_memory_mb`, `reply_timeout_ms` | int \| null | `null` | Optional per-request sandbox limits |
| `capabilities` | attrset | `{ }` | Merged into deny-by-default capability set |

## `lib.mkDo` & `lib.mkWorkflow`

`mkDo` sets `workflow = false`; `mkWorkflow` sets `workflow = true`.

| Field | Type | Default | Description |
|---|---|---|---|
| `name` | string *(required)* | — | Exported class name matching `export_worker!` |
| `idle_hibernate_ms` | int | `30000` | Idle duration before flushing to S3 and evicting from RAM |
| `max_fuel` | int | `10000000` | Per-step Wasmtime fuel cap |
| `max_memory_mb` | int | `32` | Per-step linear memory cap |

## `lib.mkDatabase`

| Field | Type | Default | Description |
|---|---|---|---|
| `name` | string \| null | `null` | Optional name override |
| `replicas` | int | `1` | Compute replica count |
| `pg_port` | int | `0` | Explicit pgwire port (`0` = auto-allocate) |
| `idle_suspend_ms` | int \| null | `null` | Scale-to-zero idle timeout in milliseconds |
| `archive` | attrset \| null | `null` | Optional S3 archive override |
| `placement` | attrset | `{ }` | Node placement constraints |

## `lib.mkAuthRealm`

Declares an [Identity & Edge Auth](/docs/operations/auth/) realm inside `mkApp.auth_realms`:

| Field | Type | Default | Description |
|---|---|---|---|
| `signup` | attrset | `{ kind = "invite_only"; }` | `{ kind = "invite_only"; }`, `{ kind = "domains"; domains = [ ... ]; }`, or `{ kind = "open"; }` |
| `passkeys` | bool | `true` | Enable WebAuthn Passkeys (ES256 / Ed25519) |
| `require_uv` | bool | `true` | Require WebAuthn User Verification (`UV`) |
| `oidc` | list of attrset | `[ ]` | Upstream OIDC providers: `{ id, issuer, client_id, client_secret, display_name? }` (`client_secret` must be under `auth/<realm>/*`) |
| `rp_id` | string \| null | `null` | Optional WebAuthn Relying Party ID override |
| `access_ttl_secs` | int | `0` | Access cookie TTL (`0` = default: `900s` for app realms, `300s` for `_cluster`) |
| `session_ttl_secs` | int | `1209600` | Refresh session TTL (14 days default) |

## `lib.mkStream`

| Field | Type | Default | Description |
|---|---|---|---|
| `name` | string \| null | `null` | Optional name override |
| `mode` | `"durable"` \| `"local"` | `"durable"` | S3-fenced durable log vs node-local telemetry log |
| `partitions` | int | `1` | Partition count |
| `retention_ms` | int | `604800000` | Retention window in milliseconds (default: 7 days) |

## `nixosModules.alakir` (`services.alakir.*`)

| Option | Type | Default | Description |
|---|---|---|---|
| `enable` | bool | `false` | Enable the `alakir` systemd daemon |
| `package` | package | `alakir.packages.<sys>.default` | Alakir binary package |
| `dataDir` | path | `/var/lib/alakir` | Node data directory |
| `ingressHttp` / `ingressHttps` | string \| null | `"0.0.0.0:80"` / `"0.0.0.0:443"` | Edge ingress bind addresses |
| `redirectHttps` | bool | `false` | Redirect HTTP to HTTPS (preserving ACME HTTP-01) |
| `acmeEmail` / `acmeStaging` / `selfSignedCerts` | — | `null` / `false` / `false` | TLS certificate provisioning |
| `dnsAddr` | string \| null | `"127.0.0.1:5353"` | Embedded `.alakir` UDP DNS server |
| `casCacheMb` | int \| null | `null` *(256)* | Local CAS disk LRU cap (MiB) |
| `neonPageCacheMb` | int \| null | `null` *(64)* | Mini-Neon compute buffer pool cap (MiB) |
| `neonMaxCachedLayers` / `doMaxCachedLayers` | int \| null | `null` *(256)* | Max S3 LSM layers cached in RAM per PageServer |
| `openFirewall` | bool | `true` | Trust `alakir0` and open TCP `80, 443, 7400, 7401` + UDP `51820` |
