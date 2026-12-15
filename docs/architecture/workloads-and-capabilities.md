# Workloads, Unified Primitives & Capability Graph

Alakir exposes one consistent model across **Nix + systemd services**, **one-shot Jobs**, **Request Workers**, **Durable Objects**, **Workflows**, and **Databases**:
1. **Definitions are separate from Deployments/Runs.**
2. **All workloads share the same core primitives.**
3. **Every cross-resource access is declared and enforced through a Capability Graph.**
4. **One tiny CLI (`alakir deploy`, `alakir run`) drives everything.**

---

## 1. Definition vs Deployment / Run

Conflating *what a workload is* with *when/how it runs* makes it impossible to trigger workloads manually via API/CLI without re-supplying their full build and execution spec. Alakir separates them cleanly:

| Workload Kind | **Definition** *(immutable manifest in CAS, pinned by `name + gen` in Raft)* | **Deployment / Run** *(live coordination state in Raft)* |
|---|---|---|
| **Service** | `store_path`, `exec`, `resources`, `healthcheck`, `internal_port`, `env`, `capabilities` | `replicas`, public `routes`, `placement`, `strategy`, live `allocs` |
| **Job** | `store_path`, `exec`, `resources`, `max_retries`, `env`, `capabilities` | Triggered on demand (`alakir run <job>`), by `cron`, or by `pre_deploy` — referencing only the registered job name |
| **Worker** *(Request/Edge)* | `wasm_digest`, `assets_digest`, `limits` (`max_fuel`, `max_memory_mb`, `reply_timeout_ms`), `env`, `capabilities` | Bound HTTP `routes` (supports canary/staged routing across generations) |
| **Durable Object** | `wasm_digest`, `class`, `idle_hibernate_ms`, `limits`, `env`, `capabilities` | Addressable instances `class/<id>` hosted on RF=3 DO shards, invoked via `CallDo`/`CastDo` or HTTP |
| **Workflow** | Ephemeral DO class definition (`wasm_digest`, `class`, `limits`, `capabilities`) that cleans up via `Cmd::DestroySelf` | Triggered via `CallDo`/`CastDo` or manual `alakir run <workflow> <id> --input ...`; survives crashes/rebalances in Mini-Neon until completion |
| **Database** | `name`, schema/migrations | `replicas`, `branches`, `archive`, `idle_suspend_ms` |

---

## 2. Unified Primitives Across All Workloads

Every Alakir primitive is available to **every** workload type — a native Nix service, a one-shot Job, a Request Worker, and a Durable Object all use the same underlying cluster capabilities:

| Primitive | Operations | Elm-Wasm Interface (`Ctx` / `Cmd`) | Nix Service / Job Interface (`ALAKIR_SOCK`) |
|---|---|---|---|
| **Clock & Entropy** | Current wall time, deterministic UUID/random | `ctx.now_ms()`, `ctx.uuid_v4()`, `ctx.random_u64()` *(host-supplied on `StepInput`, 100% DST-pure)* | Standard OS syscalls |
| **Logging & Tracing** | Structured logs, W3C `traceparent` waterfalls, OTLP/HTTP | `ctx.log(...)` + automatic host spans → `_telemetry` | `journald` tailer + auto-injected `OTEL_EXPORTER_OTLP_*` (`x-alakir-alloc`) → `_telemetry` |
| **Streams** | `append`, `read`, SSE `tail`, consumer groups | `Cmd::StreamAppend` | `ALAKIR_SOCK` `/v1/streams/...` |
| **CAS** | `put(bytes) -> digest`, `get(digest)`, `head(digest)`, GC `pin`/`unpin` | `Cmd::CasPut`, `Cmd::CasGet`, `Cmd::CasPin`, `Cmd::CasUnpin`, `Cmd::ReadAsset` | `ALAKIR_SOCK` `/v1/cas/...` |
| **Leases** | `acquire` (with optional monotonic `generation` HWM), `renew`, `release` (monotonic `fence_token`) | `Cmd::AcquireLease`, `Cmd::RenewLease`, `Cmd::ReleaseLease` | `ALAKIR_SOCK` `/v1/leases/...` |
| **Databases** | Parameterized SQL / `pgwire` + O(1) CoW branches | `Cmd::QueryDb { id, db, sql, params }` | `DATABASE_URL` + `ALAKIR_SOCK` `/v1/db/<db>/{sql,branches}` |
| **Ephemeral Sandboxes** | Fast isolated `exec` (ALSB CAS layers, diffs, timeout) & idle-reaped HTTP previews (`start`/`http`/`DELETE`) | — *(native Linux runtime)* | `ALAKIR_SOCK` `/v1/sandbox/{exec,start,<id>,<id>/http}` |
| **Durable Objects** | Elixir-style sync **`call`** & async **`cast`** | `Cmd::CallDo { id, target, payload, timeout_ms }`, `Cmd::CastDo { target, payload }`, `Cmd::ReplyCall` | `ALAKIR_SOCK` `/v1/do/...` |
| **Services** | Internal HTTP/TCP (`<svc>.alakir`) | `Cmd::HttpFetch` (with configurable `timeout_ms`) | `<svc>.alakir` DNS/VIP |
| **Jobs** | Trigger registered one-shot Jobs by name with `env` overrides | `Cmd::RunJob { id, job, env }` (`EffectOutput::JobStarted`) | `ALAKIR_SOCK` `POST /v1/jobs/run/<name>` |
| **Secrets** | Read declared named secrets | `ctx.secret("KEY")` (resolved from Raft `secret_env`) | Scoped `/run/alakir/creds/` + env |
| **Edge Auth** | First-party Passkeys / OIDC realms (`_cluster` & app realms) | `req.auth()` over edge-verified `x-alakir-auth-*` headers | Trusted `x-alakir-auth-*` headers (spoof-stripped at ingress & `HttpFetch`) |
| **Egress** | Outbound HTTPS (TLS via `hyper-rustls`) | `Cmd::HttpFetch` (plus detached background fetch for `waitUntil`) | Direct HTTPS (allowlist-enforceable) |
| **Lifecycle** | Durable timers & self-cleanup | `Cmd::SetAlarm`, `Cmd::CancelAlarm`, `Cmd::DestroySelf` | systemd restart / exit code |

### Request Workers vs Durable Objects vs Workflows
- **Request Worker (edge router / multi-turn read-orchestrator):** Executes an ephemeral, in-memory multi-turn loop (0 Raft writes per request) that can emit `CallDo`, `CastDo`, `HttpFetch`, `QueryDb`, `CasGet`, `ReadAsset`, and detached background `HttpFetch` (`waitUntil`) before emitting `Cmd::ReplyHttp`. If the node dies mid-request, the HTTP connection drops and the client retries.
- **Durable Object:** Long-lived single-writer actor backed by DO Shard Multi-Raft + Mini-Neon PageServer. Hibernates to S3 at 0 RAM when idle; supports lock-free `view(&state, req, ctx)` reads (including `AT LSN`).
- **Workflow:** A Durable Object that represents one finite execution (e.g. `story-workflow/<requestKey>`). Survives node crashes, restarts, and rebalances via durable outbox + alarms, then emits `Cmd::DestroySelf` when done so its timeline and metadata are reclaimed automatically.

---

## 3. Deny-by-Default Capability Graph

Every workload Definition explicitly declares what it can touch:

```nix
capabilities = {
  secrets   = [ "GATEWAY_API_TOKEN" "TYPESAFE_API_KEY" ];
  databases = [ "dictionary" ];
  dos       = [ { class = "user"; ops = [ "call" ]; }
                { class = "content-plan"; ops = [ "call" "cast" ]; } ];
  services  = [ "morphology" ];
  jobs      = [ "import-dictionary" ];
  cas       = [ "read" "write" ];
  leases    = [ "billing/*" ];
  egress    = [ "gateway.ai.cloudflare.com" "api.typesafe.ai" ];
  sandbox   = {
    max_concurrent = 4; max_memory_mb = 512; max_cpu_millicores = 2000;
    max_timeout_ms = 30000; max_disk_mb = 256; allow_capture_layer = true;
    egress = [ "registry.npmjs.org" ]; databases = [ "dictionary" ];
  };
};
```

### How Enforcement Works
1. **Wasm Manifest Contract ("code needs" vs "flake gets"):** Every Wasm bundle built with `alakir-sdk` exports a pure `alakir_manifest()` listing its exported DO/Workflow classes and logical `needs` (`secrets`, `databases`, `jobs`, `streams`, `services`, `dos`, `cas`, `leases`, `egress`). `alakir deploy` auto-populates `do_classes` (flake entries only override limits) and fails closed if any declared need is unbound or missing from `capabilities`.
2. **Logical-to-Physical Bindings (`WorkerSpec.bindings`):** Code addresses logical names (`ctx.db("main")`, `ctx.job("runner")`, `ctx.do_call::<Session>(...)`) while each deployment environment binds concrete physical resources (`databases.main = "app-pr-42"`, `jobs.runner = "runner-pr-42"`, `secrets.API_KEY = "app-pr-42/api_key"`). `DoRuntime` resolves logical → physical names **before** capability checks so one `.wasm` binary deploys unchanged to `prod`, `dev`, and `pr-N`.
3. **Deploy-time validation:** `alakir deploy` builds the full directed capability graph across the app/cluster and **fails closed** if any referenced secret, database, service, or DO class does not exist (no silent runtime misconfigurations).
4. **Runtime enforcement (Wasm):** `DoRuntime` checks the calling workload's capability set on every resolved `Cmd` (`HttpFetch` host, `CallDo`/`CastDo` target class, `QueryDb` database, `CasPut`/`CasGet`, `AcquireLease` prefix, `StreamAppend`, `RunJob`) and only injects declared secrets into `StepInput`.
5. **Runtime enforcement (Nix Services & Jobs):** Each systemd allocation receives an identity-bound local Unix socket (`/run/alakir/alloc-<id>.sock` via `ALAKIR_SOCK`). The local daemon identifies the caller from the socket and runs the **exact same capability check**.
6. **Introspection:** Because the graph is stored as structured metadata in the definitions, `alakir graph` and `/ui` render exact "who can access what" dependencies automatically.

---

## 4. Declarative Nix Packaging & Tiny CLI

There is no `deploy-worker` vs `deploy-service` split. The CLI surface stays tiny:
- **`alakir deploy [flake-ref] [--env <name>]`** — defaults to `.` (`alakir.<system>.default`, or pure `alakirEnv.<system> "<name>"` when `--env` is set). Probes `alakir_manifest()`, uploads only missing blobs to S3 CAS, copies Nix closures for native services/jobs, validates manifest needs + capability graph fail-closed, registers Definitions, and reconciles Deployments.
- **`alakir run <job-or-workflow> [id] [--input ...]`** — triggers a registered Job or Workflow by name without re-supplying its definition.
- **`alakir graph`** — inspects the live capability graph.

### Example Declarative Flake (`alakir.mkFlake`)
```nix
outputs = { self, alakir, ... }: alakir.mkFlake {
  inherit self;
  src = ./.;

  rust = {
    wasm.app-worker = { package = "app-worker"; };
    bins.runner = {
      package = "app-runner";
      runtimeDeps = pkgs: [ pkgs.git pkgs.cacert ];
    };
  };

  # Same compiled .wasm deploys to arbitrary environments (`prod`, `dev`, `pr-42`)
  env = { name, build, ... }:
    let
      prefix = if name == "prod" then "app" else "app-${name}";
      host = if name == "prod" then "app.example.com" else "${name}.app.example.com";
    in {
      databases.${prefix} = { idle_suspend_ms = 60000; };

      workers.${prefix} = {
        wasm = build.app-worker;              # DO/Workflow classes discovered from alakir_manifest()
        routes = [ "${host}/" ];
        secrets.API_KEY = "${prefix}/api_key"; # sets secret_env + capabilities.secrets
        databases.main = prefix;               # sets bindings.databases + capabilities.databases
        jobs.runner = "${prefix}-runner";
        dos = [ "Session" ];
        cas = [ "read" "write" ];
        egress = [ "api.example.com" ];
      };

      jobs."${prefix}-runner" = {
        package = build.runner;                # exec defaults to ["bin/app-runner"]
        cas = [ "read" "write" ];
        dos = [ "${prefix}/Session" ];
      };
    };

  ci = {
    deploy = {
      branch = "main";
      healthUrl = "https://app.example.com/healthz";
      tokenSecret = "app/alakir_api_token";
    };
    fuzz = [ { name = "ledger"; wasm = "app-worker"; time = "15s"; } ];
  };
};
```
