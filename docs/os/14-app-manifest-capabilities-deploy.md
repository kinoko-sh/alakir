# Slice 14 — Declarative App Manifest (`alakir.toml`), Per-Object Capabilities (`ALKRAP01`) & Cargo-Building `alakir-deploy` CLI

## Goal

Replace Nix-based resource/deploy declarations with a **pure-Wasm, zero-Linux, zero-Bun** declarative app model tailored to AlakirOS's minimal public attack surface:

1. **One flat, auditable `alakir.toml`** declaring an app's data resources (`db`, `stream`, `secret`) and compute objects (`worker`, `do`, `workflow`) with **per-object deny-by-default capabilities** — mirroring EL1/EL0 seL4 capability attenuation directly into Layer 4 user apps.
2. **One compact, `no_std`, Ed25519-signed binary manifest (`ALKRAP01`)** covering every compiled Pulley64 `.cwasm` digest, `format_version`, `pulley_abi_hash`, and every object's exact capability table, limits, and metadata (zero JSON in EL0, zero unsigned header fields, zero ambient authority, zero TOCTOU).
3. **One Cargo-building `alakir-deploy` CLI** that reads `alakir.toml`, builds referenced Rust crates once to `wasm32-unknown-unknown`, statically verifies zero imports / exact exports / memory budget locally, AOT-compiles to Pulley64 `.cwasm` in-process using the exact shared `pulley_config()`, Ed25519-signs the `ALKRAP01` bundle, and pushes it over `:8443` mTLS.

---

## Scope & Layer Boundaries

AlakirOS has **no Linux kernel, no Nix daemon, no systemd, no Bun/JS runtime, and no native host services or jobs**. Every user workload is a pure `wasm32-unknown-unknown` Elm-style actor (`memory`, `alakir_alloc`, `alakir_step[_<export>]`, `alakir_healthcheck[_<export>]`, zero host imports) running inside MMU-isolated EL0 `alakir-wasm-worker` processes.

- **In Scope (Slice 14):**
  - `alakir.toml` authoring schema & local fail-closed validator.
  - `no_std` canonical binary `AppManifest` (`ALKRAP01`), `ObjectSpec`, `ObjectCaps`, `PULLEY_ABI_SPEC` / `PULLEY_ABI_HASH`, exact user-capability `ActorCmd` / `ActorInput::CmdErr` wire tags, and strict `is_valid_app_name` in `os/crates/alakir-os-abi`.
  - Ed25519 signing/verification (`"ALAKIR-OS-APP-V1\0"`) in `os/crates/alakir-tls-crypto`.
  - Host builder/deployer CLI `os/tools/alakir-deploy` (`check`, `build`, `deploy`).
  - AlakirOS deploy plane (`alakir-tlsd`, `alakir-netd`, `alakir-wasm-worker`, `core-raft` internal authenticated app floor) accepting `ALKRAP01` bundles alongside Slice 13's `ALKRWM01` (expand-and-contract, zero downgrade), building on Slice 13's **2-phase seqlock `DeployShm` (`PREPARE` → `COMMIT` / `ABORT`)** with **zero EL1 kernel changes** (`DEPLOY_SHM_PAGES <= 64`, `248 KiB`), per-object isolated Wasmtime `Store`s, multi-turn capability filtering (`CapDenied` vs `NotImplemented`), `/w/<app>/<object>[/<subpath>]` routing, and `GET /admin/apps` telemetry.
- **Explicitly Out of Scope (Later Slices):**
  - Implementing Mini-Neon DB, Streams, DO Shard Multi-Raft, Secrets store, User Egress (`tlsd` worker channel + DNS), Cron scheduler, or `Host`-header ingress dispatch in `netd`. In Slice 14:
    - `worker` HTTP handling (`ReplyHttp`) and per-object capability enforcement (`CapDenied` vs `NotImplemented` via `ActorInput::CmdErr`) work end-to-end.
    - Capabilities for not-yet-wired subsystems (`db`, `streams`, `cas`, `leases`, `dos`, `egress`) are **parsed, signed, validated, and fail-closed enforced**: undeclared commands return `CmdErr(CapDenied)`; declared commands return `CmdErr(NotImplemented)` — never failing open.
    - Non-empty `crons` or `assets` in `alakir.toml` are rejected with a clear `NotImplemented` diagnostic in Slice 14 (their binary slots stay present with `count = 0` so future slices require zero wire break).
    - `do` and `workflow` objects cannot declare external `routes` and return `404` on `/w/<app>/<object>` until DO sharding + instance-ID routing arrives (preventing diverging per-worker DO copies across `wasm-worker-{0,1}`).
  - In-cluster compilation (`src -> .wasm` stays in `alakir-deploy`; `wasm_sha256` is recorded as advisory provenance for future CAS/in-cluster builders).

---

## 1. Authoring Format (`alakir.toml`)

An app consists of **passive data resources** and **active compute objects** (`worker`, `do`, `workflow`). There is no config evaluator inside AlakirOS; `alakir.toml` compiles locally into the canonical binary `ALKRAP01` manifest.

### Example `alakir.toml`

> Top-level keys (`schema`, `app`, `secrets`) MUST appear before the first `[table]` header in TOML.

```toml
schema = 1
app = "katarineko"
secrets = ["STRIPE_KEY", "AUTH_SIGNING_KEY"]

# --- Passive data resources ---
[db.main]
idle_suspend_ms = 60_000

[stream.events]
retention_ms = 604_800_000

# --- Compute objects (each gets its own least-privilege caps & isolated Wasm Store) ---
[worker.edge]
crate = "katarineko-edge"
limits = { max_fuel = 2_000_000, max_memory_kib = 256, max_turns = 8, reply_timeout_ms = 2_000 }
caps.dos = ["user:call", "story:cast"]
caps.db  = ["main:ro"]
caps.cas = ["read"]

[do.user]
crate  = "katarineko-actors"      # shared crate -> built ONCE, stored ONCE in ALKRAP01
export = "user"                   # calls `alakir_step_user` & `alakir_healthcheck_user`
idle_hibernate_ms = 30_000
limits = { max_memory_kib = 128 }
caps.db      = ["main:rw"]
caps.streams = ["events:produce"]
caps.dos     = ["billing:call"]

[do.billing]
crate  = "katarineko-actors"
export = "billing"
limits = { max_memory_kib = 64 }
caps.leases  = ["billing/*"]
caps.secrets = ["STRIPE_KEY"]
caps.egress  = ["api.stripe.com"]

[workflow.story]
crate  = "katarineko-actors"
export = "story"
limits = { max_memory_kib = 64 }
caps.dos = ["user:call"]
caps.cas = ["read", "write"]
```

*(Notice `sum(max_memory_kib) = 256 + 128 + 64 + 64 = 512 KiB <= OS_MAX_APP_TOTAL_MEM_KIB`.)*

### Authoring Rules

1. **Unified Compute Model (`worker` / `do` / `workflow`):**
   - All three compile to the exact same `ObjectSpec` struct differentiated by `ObjectKind::{Worker = 1, Do = 2, Workflow = 3}`.
   - **Code Source (mutually exclusive):**
     - `crate = "<cargo-pkg>"` (default Rust path; optional `bin = "<bin-name>"`, `features = [...]`, `no_default_features = false`).
     - `wasm = "<relative/path.wasm>"` (escape hatch for prebuilt/non-Rust `wasm32-unknown-unknown` modules; canonicalized path MUST remain inside the manifest directory unless `--allow-external-wasm` is passed on the CLI).
   - **`export` (optional):**
     - Omitted: guest exports `alakir_step` and `alakir_healthcheck` (plus `memory` and `alakir_alloc`).
     - Set to `<id>` (`[a-z0-9][a-z0-9_]{0,31}`): guest exports `alakir_step_<id>` and `alakir_healthcheck_<id>` (sharing `memory` and `alakir_alloc` within its **own isolated `Store`**).
     - **Isolation rule:** Two objects referencing the same compiled `.cwasm` `Module` MUST ALWAYS execute in **separate Wasmtime `Store`s** with distinct linear memories and `StoreLimits`, so secrets or state in `do.billing` are unreachable from `do.user`.
2. **Zero Legacy Duplication:**
   - No `runtime` field, no `services`, no `jobs`, no `sandbox`, no `secret_env`, no top-level `databases` on objects — **`caps` is the single source of truth**.
   - Omitted `caps` means **empty capabilities** (pure compute, `ReplyHttp` only).
3. **Triggers & Reserved Tables:**
   - `routes`: allowed ONLY on `worker` objects (`{ host = "...", path_prefix = "/..." }`). Forbidden on `do` and `workflow` in Slice 14 (returns validation error until DO sharding lands). Note: in Slice 14, `routes` are validated and stored in the signed manifest, while live HTTP ingress uses `/w/<app>/<object>[/<subpath>]`; `Host`-header dispatch lands in a dedicated `netd` Ingress slice.
   - `crons`: allowed ONLY on `do` and `workflow`; rejected in Slice 14 (`NotImplemented`) until the user scheduler lands.
   - `assets`: reserved for CAS static assets; rejected in Slice 14 (`NotImplemented`).
   - `[verify.<name>]` / `[fuzz.<name>]`: reserved TOML tables for future post-compile Wasm test/fuzz gates reusing the exact same `crate = "..."` pipeline.

---

## 2. Deny-by-Default Capability Model (7 Primitives)

Every compute object carries a non-optional `ObjectCaps`. **Explicit ops are required** (no broad shorthands like bare `"main"` or `"user"` that silently grant write/all access). All validators and matchers are pure `no_std` functions in `alakir-os-abi`.

| # | Primitive | Required TOML Syntax | Binary Encoding & Ops | Security Invariants (Fail-Closed) |
|---|---|---|---|---|
| 1 | **`dos`** | `["user:call", "billing:call,cast"]` | `target: LenStr8`, `ops: u8` (`CALL=0x01`, `CAST=0x02`; non-zero, `<= 0x03`) | Intra-app object name ONLY in Slice 14 (cross-app targets deferred until callee consent exists). **No `*` wildcards**. MUST NOT start with `_`. Target MUST exist in `manifest.objects` with `kind ∈ {Do, Workflow}` (cannot target a `Worker`). Duplicate targets rejected. |
| 2 | **`db`** | `["main:ro", "main:rw", "main:rw,branch"]` | `db: LenStr8`, `ops: u8` (`RO=0x01`, `RW=0x02`, `BRANCH=0x04`; non-zero, `<= 0x07`) | Exact DB name only (no `*`). MUST NOT start with `_`. MUST exist in `manifest.databases`. **Canonical bit rule:** `rw` encodes as `RO \| RW` (`0x03`); decoder rejects `RW` without `RO` (`(ops & RW) != 0 && (ops & RO) == 0`). Duplicate DB names rejected (`["main:ro", "main:rw"]` is an error). |
| 3 | **`streams`** | `["events:produce", "audit:consume", "jobs:produce,consume"]` | `stream: LenStr8`, `ops: u8` (`PRODUCE=0x01`, `CONSUME=0x02`; non-zero, `<= 0x03`) | Exact stream name only (no `*`). MUST NOT start with `_`. MUST exist in `manifest.streams`. Duplicate stream names rejected. |
| 4 | **`cas`** | `["read"]`, `["read", "write"]` | `ops: u8` (`READ=0x01`, `WRITE=0x02`; `<= 0x03`) | Scoped to app CAS namespace when CAS data-plane lands. |
| 5 | **`leases`** | `["billing/*", "singleton"]` | `SortedUnique<LenStr8>` (max 64 B each) | **Reject bare `"*"`**. Allowed chars `[a-z0-9_-/]` with optional single trailing `/*`; no leading `/`, no `//`, no `..`, no leading `_`. When wired in the future Lease slice, user leases MUST live in an authenticated internal namespace keyed by `(app_name, lease_key)` — **NEVER** on public unauthenticated `:8080 /raft/lease/<k>` (which rejects `/` and has no auth). |
| 6 | **`secrets`** | `["STRIPE_KEY"]` | `SortedUnique<LenStr8>` (max 32 B each) | **No `*` wildcards**. MUST exist in top-level `manifest.secrets`. Grammar `[A-Z][A-Z0-9_]{0,31}` (leading `_` impossible) and MUST NOT start with reserved `ALAKIR_` prefix. *(Secret injection into `StepInput` lands in a future slice; Slice 14 validates/signs declarations and returns `NotImplemented` for declared secret access.)* |
| 7 | **`egress`** | `["api.stripe.com", "*.openai.com"]` | `SortedUnique<LenStr8>` (max 128 B each) | Exact lowercase ASCII LDH hostname OR `*.<domain>` (at least 2 labels after `*.`; matches `sub.openai.com` / `a.b.openai.com`, NEVER bare `openai.com` or `evilopenai.com`). **Reject bare `"*"`**, IPv4/IPv6 literals, `localhost`, `*.local`, `*.internal`, `*.alakir`, ports, schemes, paths, uppercase, trailing `.`, or non-ASCII. *(Worker-to-`tlsd` egress channel & DNS land in a future slice; in Slice 14, `TAG_CMD_USER_EGRESS` returns `CapDenied` if host not matched and `NotImplemented` if matched.)* |

### Strict Identifier & Route Grammar (`alakir-os-abi`)

- **Tighten `is_valid_app_name`** (and reuse for object/db/stream/export names): length `1..=32`, first byte `[a-z0-9]`, remaining bytes `[a-z0-9_-]` (for `export`: `[a-z0-9_]` only so `alakir_step_<export>` is a valid C/Rust symbol). **Leading `_` and `-` are rejected everywhere**, preventing `_sys`/`_ci`/`_auth` app spoofing.
- **Secret names:** length `1..=32`, `[A-Z][A-Z0-9_]{0,31}`, MUST NOT start with `ALAKIR_` (reserved for system secrets).
- **`RouteSpec`:**
  - `host`: length `1..=128`, lowercase ASCII LDH hostname (labels `1..=63` of `[a-z0-9-]`, no leading/trailing `-`, at least one `.`, no IP literals, no `localhost`/`*.local`/`*.internal`/`*.alakir`).
  - `path_prefix`: length `1..=128`, starts with `/`, printable ASCII only, no `..`, no `//`, no `\`, no `%`, no `?`, no `#`, no trailing `/` (except `"/"`), and MUST NOT equal or fall under reserved system prefixes `/raft`, `/admin`, `/w`, `/__alakir`.

### Resource Limits & Worker Memory Budget (Exact Worst-Case Math)

Each `ObjectSpec` carries `ObjectLimits` (attenuation-only; exceeding OS hard ceilings is **rejected with `400`**, never silently clamped):

| Limit | Default | OS Hard Ceiling (Slice 14) | Notes |
|---|---|---|---|
| `max_fuel: u64` | `2_000_000` | `4_000_000` | Prevents starving co-hosted apps past `netd::CONN_IDLE_TIMEOUT_MS` (`4_000 ms`) |
| `max_memory_kib: u32` | `128` | `512` (per-object AND **per-app sum**) | Positive multiple of `64` KiB (1 Wasm page); `validate_manifest` enforces `sum(obj.limits.max_memory_kib) <= OS_MAX_APP_TOTAL_MEM_KIB = 512` |
| `max_turns: u16` | `8` | `16` | Positive (`1..=16`) |
| `reply_timeout_ms: u32` | `2_000` | `3_500` | Strictly `< netd::CONN_IDLE_TIMEOUT_MS` (`4_000 ms`) |

**Worst-Case `alakir-wasm-worker` Heap Budget (Zero EL1 Kernel Changes):**

Keeping `MAX_USER_APPS = 4`, `MAX_OBJECTS_PER_APP = 4`, `OS_MAX_APP_TOTAL_MEM_KIB = 512`, and `DEPLOY_SHM_MAX_BUNDLE = 248 KiB` (`DEPLOY_SHM_PAGES <= 64`, matching `alakir-kernel/src/proc.rs` `MAX_SHARED_PAGES = 64`):

| Allocation | Worst Case |
|---|---|
| 4 live apps × 512 KiB linear memories | `2.00 MiB` |
| 1 staged 2PC `PREPARE` candidate app (512 KiB) | `0.50 MiB` |
| 4 live + 1 staged `.cwasm` deserialized modules (`5 × 232 KiB`) | `1.16 MiB` |
| 20 Pulley64 per-`Store` interpreter stacks (`5 apps × 4 objects × 64 KiB`, allocated per `Store` in `wasmtime 42`) | `1.25 MiB` |
| 1 private `DeployShm` copy buffer (`248 KiB`) | `0.25 MiB` |
| `Store`/instance metadata + allocator fragmentation headroom | `~1.05 MiB` |
| **Worst-case total** | **`~6.21 MiB`** |

**Mandatory heap increase:** Bump `alakir-wasm-worker`'s `HEAP` from `6 MiB` to **`8 MiB`** (`El0Heap<{ 8 * 1024 * 1024 }>`, well inside `MAX_ELF_IMAGE_PAGES = 4096` = `16 MiB`) with zero EL1 kernel changes (`DEPLOY_SHM_PAGES <= 64`, `248 KiB` bundle + 64-byte header = 63 pages). Workers enforce these exact bounds **before** `Module::deserialize` (`ACK_ERR_BUDGET`), never relying on catching Rust allocator aborts! *(Also fix the stale doc comment in `os/crates/alakir-wasm-worker/src/main.rs:13` from `256 KiB` to `512 KiB`.)*

---

## 3. Compact Binary Wire Format (`ALKRAP01`) & Cryptographic Binding

All types and codecs live in `os/crates/alakir-os-abi` (`#![no_std]`, zero external dependencies).

### 3.1 Single-Source `pulley_abi_hash` (Anti-UB Guard for `Module::deserialize`)

Create one shared helper crate/module (or feature-gated function in `alakir-os-abi` / shared `os/crates/alakir-pulley-cfg` with `wasmtime =42.0.2`, `default-features = false`) exporting `build_pulley_config() -> wasmtime::Config` used by **both** `alakir-wasm-worker` and `alakir-deploy`:
- Shared settings: `target("pulley64")`, `consume_fuel(true)`, `signals_based_traps(false)`, `memory_reservation(0)`, `memory_reservation_for_growth(0)`, `memory_guard_size(0)`, `memory_init_cow(false)`, `memory_may_move(true)`, `wasm_multi_memory(false)`, `max_wasm_stack(64 * 1024)`. *(Host macOS AOT additionally sets `macos_use_mach_ports(false)`, which does not affect `.cwasm` output.)*
- Canonical string in `alakir-os-abi`:
  ```rust
  pub const PULLEY_ABI_SPEC: &[u8] = b"wasmtime=42.0.2;target=pulley64;fuel=1;signals=0;mem_res=0;mem_grow_res=0;mem_guard=0;mem_cow=0;mem_move=1;multi_mem=0;stack=65536";
  pub const PULLEY_ABI_HASH: [u8; 32] = [ /* precomputed SHA-256(PULLEY_ABI_SPEC) */ ];
  ```
- A unit test in `alakir-tls-crypto` asserts `sha256(PULLEY_ABI_SPEC) == PULLEY_ABI_HASH`, and a host test in `alakir-deploy` asserts `build_pulley_config()` produces a `.cwasm` deserializable by the exact `alakir-wasm-worker` config. Both `tlsd` and `alakir-wasm-worker` reject `manifest.pulley_abi_hash != PULLEY_ABI_HASH` with **`422 abi mismatch`** BEFORE `Module::deserialize`.

### 3.2 Exact Constants (Separate from Legacy `ALKRWM01`)

Do **NOT** modify Slice 13's `MAX_DEPLOY_BUNDLE_BYTES` / `MAX_DEPLOY_CWASM_BYTES` (keep `ALKRWM01` unchanged). Add dedicated `ALKRAP01` constants:

```rust
pub const APP_BUNDLE_MAGIC: &[u8; 8] = b"ALKRAP01";
pub const APP_SIGN_DOMAIN: &[u8] = b"ALAKIR-OS-APP-V1\0";
pub const APP_ENVELOPE_HEADER_LEN: usize = 8 + 4 + 64; // 76 bytes (magic + manifest_len + sig)
pub const MAX_APP_MANIFEST_BYTES: usize = 8 * 1024;    // 8 KiB
pub const MAX_APP_MODULES: usize = 4;
pub const MAX_APP_TOTAL_CWASM_BYTES: usize = 232 * 1024;
pub const MAX_APP_BUNDLE_BYTES: usize = 248 * 1024;    // == DEPLOY_SHM_MAX_BUNDLE (<= 64 pages!)
pub const MAX_OBJECTS_PER_APP: usize = 4;
pub const MAX_DATABASES_PER_APP: usize = 4;
pub const MAX_STREAMS_PER_APP: usize = 4;
pub const MAX_SECRETS_PER_APP: usize = 16;
pub const MAX_ROUTES_PER_OBJECT: usize = 4;
pub const MAX_CRONS_PER_OBJECT: usize = 4;
pub const MAX_CAP_ENTRIES: usize = 16;                 // per cap kind per object
```

*(Worst-case `ManifestBody` size: `~80 B` header + `4×68 B` modules + `4×42 B` dbs + `4×42 B` streams + `16×33 B` secrets + `4 × (~120 B + 4×258 B routes + 4×65 B crons + 16×34 B dos + 16×34 B db + 16×34 B streams + 16×65 B leases + 16×33 B secrets + 16×129 B egress)` is capped by `MAX_APP_MANIFEST_BYTES = 8_192`, enforced at encode and decode time — oversized manifests fail cleanly with `400 manifest too large`.)*

### 3.3 Exact Byte Layout (`ALKRAP01`, Little-Endian, Zero Unsigned Metadata)

Every list `SortedUnique<T>` is encoded as `count: u16` followed by `count` entries in **strictly ascending bytewise lexicographical order of its sort key** (decoder rejects unsorted or duplicate keys). `LenStr8` is `len: u8` + `len` ASCII bytes.

```text
+-------------------------------------------------------------------+
| Envelope Header (76 bytes)                                        |
|   magic:          [u8; 8]   = b"ALKRAP01"                         |
|   manifest_len:   u32       (1..=MAX_APP_MANIFEST_BYTES = 8192)   |
|   ed25519_sig:    [u8; 64]  verify_strict(APP_SIGN_DOMAIN ||      |
|                                           SHA-256(ManifestBody))  |
+-------------------------------------------------------------------+
| ManifestBody (exact `manifest_len` bytes — 100% signed!)          |
|   format_version:  u16      = 1                                   |
|   flags:           u16      = 0 (MUST be 0 in v1)                 |
|   app_name:        LenStr8  (1..=32, is_valid_app_name)           |
|   version:         u64      (strictly > 0, monotonic per app)     |
|   pulley_abi_hash: [u8; 32] (exact PULLEY_ABI_HASH)               |
|   modules:         u16 count (1..=4), entries:                    |
|     - cwasm_sha256: [u8; 32] (unique across table; all referenced)|
|     - cwasm_len:    u32      (1..=MAX_APP_TOTAL_CWASM_BYTES)      |
|     - wasm_sha256:  [u8; 32] (advisory provenance; 0s if omitted) |
|   databases:       SortedUnique<DbSpec>      (key: name, <= 4)    |
|     - name: LenStr8, idle_suspend_ms: u64                         |
|   streams:         SortedUnique<StreamSpec>  (key: name, <= 4)    |
|     - name: LenStr8, retention_ms: u64                            |
|   secrets:         SortedUnique<LenStr8>     (key: name, <= 16)   |
|   objects:         SortedUnique<ObjectSpec>  (key: name, 1..=4)   |
|     - name:              LenStr8                                  |
|     - kind:              u8  (1=Worker, 2=Do, 3=Workflow)         |
|     - module_idx:        u16 (< modules.len())                    |
|     - export:            LenStr8 (empty = default `alakir_step`)  |
|     - idle_hibernate_ms: u64 (MUST be 0 for Worker)               |
|     - limits:            max_fuel:u64, max_memory_kib:u32,        |
|                          max_turns:u16, reply_timeout_ms:u32      |
|     - routes:            SortedUnique<RouteSpec>                  |
|                          (key: (host, path_prefix), <= 4)         |
|                          - host: LenStr8, path_prefix: LenStr8    |
|     - crons:             SortedUnique<LenStr8> (key: expr, <= 4)  |
|                          (MUST be empty in Slice 14)              |
|     - caps:              ObjectCaps:                              |
|         cas_ops:  u8                                              |
|         dos:      SortedUnique<(target: LenStr8, ops: u8)>        |
|         dbs:      SortedUnique<(db: LenStr8, ops: u8)>            |
|         streams:  SortedUnique<(stream: LenStr8, ops: u8)>        |
|         leases:   SortedUnique<LenStr8>                           |
|         secrets:  SortedUnique<LenStr8>                           |
|         egress:   SortedUnique<LenStr8>                           |
+-------------------------------------------------------------------+
| Deduplicated Module Table (derived count = ManifestBody.modules)  |
|   For i in 0..modules.len():                                      |
|     cwasm_bytes[i]: exact `modules[i].cwasm_len` bytes            |
+-------------------------------------------------------------------+
```

**Strict Decoder Invariants:**
- Exact total length: `76 + manifest_len + sum(modules[i].cwasm_len) == buf.len()` (checked arithmetic; zero trailing bytes).
- `sum(modules[i].cwasm_len) <= MAX_APP_TOTAL_CWASM_BYTES` and `buf.len() <= MAX_APP_BUNDLE_BYTES`.
- Module table has **strictly unique `cwasm_sha256`** entries and **every** `module_idx` in `0..modules.len()` is referenced by at least one `ObjectSpec` (zero dead blobs).
- `format_version == 1 && flags == 0` (both inside `ManifestBody`, so covered by `ed25519_sig`).
- `url_app_name == manifest.app_name` checked on `POST /admin/deploy/<app>`.

### 3.4 User-Capability Command & Multi-Turn Wire ABI (`alakir-os-abi`)

To make `CapDenied` vs `NotImplemented` testable end-to-end without conflating them with `BadCmd`:

- **New `ActorCmd` tags (user capability commands):**
  - `TAG_CMD_CALL_DO = 16`, `TAG_CMD_CAST_DO = 17`, `TAG_CMD_QUERY_DB = 18`, `TAG_CMD_STREAM_APPEND = 19`, `TAG_CMD_CAS_OP = 20`, `TAG_CMD_LEASE_OP = 21`, `TAG_CMD_USER_EGRESS = 22`.
  - Uniform compact layout: `tag: u8`, `io_id: u64`, `op: u8` (exact capability op bit being requested), `target_len: u8`, `target: [u8; target_len]` (`<= 128`), `payload_len: u16`, `payload: [u8; payload_len]` (`<= 512`).
- **New `ActorInput` tag (capability/subsystem error feedback):**
  - `TAG_IN_CMD_ERR = 16` → `ActorInput::CmdErr { io_id: u64, code: u8 }` where `CMD_ERR_CAP_DENIED = 1`, `CMD_ERR_NOT_IMPLEMENTED = 2`.
- **Multi-turn execution loop in `alakir-wasm-worker` (bounded by `object.limits.max_turns`):**
  - Turn 1 delivers `ActorInput::HttpReq { req_id, method, path, body }`.
  - **System-only commands** (`BlockRead`/`BlockWrite`/`BlockFlush`/`SendPeer`/`EgressHttp`) are **immediately fatal** (increment `caps_denied_total`, reset that object's `Store`, return `500`, zero further turns).
  - **User capability commands** (`16..=22`) are evaluated against `object.caps.authorize(&cmd)`:
    - Denied → increment `caps_denied_total`, queue `ActorInput::CmdErr { io_id, CMD_ERR_CAP_DENIED }` for the next turn.
    - Allowed → queue `ActorInput::CmdErr { io_id, CMD_ERR_NOT_IMPLEMENTED }` for the next turn (in Slice 14).
  - A step batch may emit either `1` `ReplyHttp` (terminates request) OR `1..=4` user capability commands (never mixing `ReplyHttp` with further commands). Each queued `CmdErr` is delivered on the next turn (one turn per `CmdErr`, sharing the object's linear memory across turns within the same request). **`object.limits.max_fuel` is a TOTAL per-request fuel budget** set once on Turn 1 and carried across all `1..=object.limits.max_turns` turns (never reset per turn, so multi-turn execution can never exceed `max_fuel` or blow `reply_timeout_ms`). Exhausting fuel, exceeding `max_turns`, or trapping resets only that object's `Store` and returns `500`.

---

## 4. `alakir-deploy` Host CLI (`os/tools/alakir-deploy`)

Single developer & CI entrypoint replacing manual `cargo build` + `wasm-aot --sign` + `curl`:

```bash
alakir-deploy check  [--manifest alakir.toml] [--allow-external-wasm]
alakir-deploy build  [--manifest alakir.toml] --key deploy.key --version <N> --out app.alkrap [--allow-external-wasm]
alakir-deploy deploy [--manifest alakir.toml] --key deploy.key [--version <N>] \
                     --endpoint https://127.0.0.1:8443 \
                     --ca ca.pem --cert admin.pem --cert-key admin.key [--allow-external-wasm]
```

### Pure Build & Deploy Pipeline

1. **Key Format & Pubkey Discovery:**
   - `--key` (or `ALAKIR_DEPLOY_KEY`) points to a **32-byte raw Ed25519 seed** (identical to `os/tools/gen-pki` & `wasm-aot`).
   - Automatically checks for sibling `deploy.pub` in the same directory for post-sign self-verification.
2. **Parse & Validate `alakir.toml`:**
   - Parse TOML → canonical sorted `ManifestBody` → run the **exact `alakir_os_abi::validate_manifest`** used inside AlakirOS.
   - Fail fast on duplicate capability targets, forbidden `_` names, missing explicit ops, disallowed `crons`/`assets`, over-ceiling limits, or `sum(max_memory_kib) > 512`.
3. **Deduplicated Cargo Build:**
   - Group objects by unique build key `(crate, bin, features, no_default_features)`.
   - Invoke `Command::new("cargo")` directly (never `sh -c`):
     ```text
     cargo build --release --target wasm32-unknown-unknown --message-format=json-render-diagnostics -p <crate> [--bin <bin>] [--no-default-features] [--features ...]
     ```
   - Parse Cargo JSON `compiler-artifact` lines to extract the exact `.wasm` path (fail loudly if 0 or >1 `.wasm` artifacts match).
   - For `wasm = "..."`, canonicalize and require path containment inside the manifest directory unless `--allow-external-wasm` is set.
4. **Pre-AOT Static Wasm Checks (Instant Local Feedback):**
   - Inspect each unique `.wasm` with `wasmparser` / `wasmtime::Module::new`:
     - **Zero imports:** reject any import (`wasi_snapshot_preview1`, env, etc.) with a diagnostic listing offending imports.
     - **Exactly 1 memory** and `memory.minimum_pages * 64 KiB <= min(object.limits.max_memory_kib)` across all objects using this module (if exceeded, print hint: `add -C link-arg=-zstack-size=16384 in build.rs`).
     - **Exact exports:** verify `memory`, `alakir_alloc: (u32) -> u32`, and for every object using this module, `alakir_step[_<export>]: (u32, u32) -> u64` and `alakir_healthcheck[_<export>]: () -> u32`; reject unexpected extra function exports.
5. **In-Process Pulley64 AOT Compilation:**
   - Precompile each unique `.wasm` → `.cwasm` using the shared `build_pulley_config()` (`PULLEY_ABI_HASH`).
   - Record `(cwasm_sha256, cwasm_len, wasm_sha256)` in `ManifestBody.modules[i]` and reject locally if `total_bundle_bytes > MAX_APP_BUNDLE_BYTES`.
6. **Version Resolution (`deploy`):**
   - If `--version` is omitted, query `GET /admin/apps/<app>` over `:8443` mTLS and select **`floor_version + 1`** (or `1` on `404`), never `live_version + 1`.
7. **Sign, Self-Verify & Push:**
   - Encode canonical `ManifestBody`, sign with `alakir_tls_crypto::sign_app_manifest(&seed, &manifest_bytes)`, assemble `ALKRAP01` bundle, self-verify with `parse_app_bundle` + `verify_app_manifest` + module SHA-256 check.
   - Push `POST /admin/deploy/<app>` over TLS 1.3 mTLS (`Content-Type: application/octet-stream`; no `Origin` or `Sec-Fetch-Site` headers — matching `tlsd`'s existing CSRF gate).

---

## 5. AlakirOS Runtime Integration (`tlsd`, `netd`, `wasm-worker`, `core-raft`)

Slice 14 keeps the existing fixed `WORKER_COUNT = 2` (`wasm-worker-0`, `wasm-worker-1`, `wack0`/`wack1`).

```text
  alakir-deploy (host)
    │  :8443 mTLS  POST /admin/deploy/<app>  (ALKRAP01, <= 248 KiB)
    ▼
  [EL0 alakir-tlsd]  (single in-flight deploy body cap -> prevents OOM across 16 TLS sessions!)
    1. Reject concurrent large deploy uploads (`429` BEFORE allocating 250 KiB buffer)
    2. Parse ALKRAP01 (exact len, canonical sorted-unique, format_version==1, flags==0)
    3. Check url_app == manifest.app_name & pulley_abi_hash == PULLEY_ABI_HASH (`422`)
    4. Verify Ed25519 `verify_strict` vs `deploy.pub` (`403`)
    5. Verify SHA-256(cwasm[i]) == modules[i].cwasm_sha256 for every module (`403`)
    6. Run `validate_manifest(&manifest)` fail-closed (`400`)
    7. Linearizable `GetAppFloor` via `SHM_TLS_WASM` (`ReadIndex` on leader; followers forward
       over `:9000` mTLS peer mesh to `leader_id`; `503` only if no leader/quorum):
       reject ALKRWM01 if app already ALKRAP01 (`409`);
       require `version > floor_version` OR `(version == floor_version && body_sha256 == floor_sha256)` (`409`)
    8. Phase 1 (2PC `DEPLOY_OP_PREPARE`): seqlock-write `DeployShm` (only when fence clear!),
       notify `wasm-worker-{0,1}`, wait acks (`DEPLOY_PREPARE_TIMEOUT_MS = (10s + 1s*objects).min(20s)`,
       replacing `DEPLOY_TIMEOUT_MS = 4_000`)
    9. On explicit worker error -> Phase 2 (`DEPLOY_OP_ABORT(target_seq, app, version)`),
       wait abort acks, return exact mapped status (`409`/`422`/`500`/`507`) — version NOT burned!
       On PREPARE timeout -> return `504` and enter `FenceWaitAbort(prepare_seq)` (DO NOT touch
       `DeployShm` until late worker acks arrive or 30 s quarantine releases the fence, then
       immediately publish `DEPLOY_OP_ABORT`!)
   10. On ALL workers `ACK_OK` -> atomic CAS `SetAppFloor(app, version, format, body_sha256)` via
       `SHM_TLS_WASM` Raft proposal (`503` / `409` on race -> `DEPLOY_OP_ABORT`) ->
       Phase 2 (`DEPLOY_OP_COMMIT(target_seq, app, version)`), wait commit acks -> `200 OK`
    │
    │  DeployShm (63/64 pages <= 256 KiB, mapped UserRo / GrantMode::ReadOnly)
    ▼
  [EL0 alakir-wasm-worker-{0,1}]  (independent TTBR0_EL1, 8 MiB HEAP, ZERO MMIO/blk/keys, slots 5..32 empty)
    On `DEPLOY_OP_PREPARE` (seqlock copy-once into private heap; re-check s1 == s2):
    1. Re-parse ALKRAP01, re-check `pulley_abi_hash`, re-verify Ed25519 signature,
       re-verify every module SHA-256, re-run `validate_manifest`, enforce pre-deserialize budget
       (`ACK_ERR_BUDGET` if slot/memory/module ceiling exceeded), check anti-downgrade
    2. Idempotent same-hash check: if `live` exists with `version == live.version &&
       format == live.format && body_sha256 == live.body_sha256`, stage
       `StagedAction::Noop { prepare_seq, app, version }` (0 new Stores) and ack `ACK_OK`!
       Else if `version <= live.version`, reject with `ACK_ERR_STALE_VER` (`409`).
    3. ONLY THEN call `unsafe { Module::deserialize(&engine, cwasm[i]) }`
    4. For EACH object in `manifest.objects`:
       - Create its OWN isolated `Store<StoreLimits>` (`object.limits.max_memory_kib * 1024`)
       - Instantiate with `&[]` (zero host imports)
       - Resolve all 4 exports with exact types (`memory`, `alakir_alloc`, `alakir_step[_x]`, `alakir_healthcheck[_x]`)
       - Run `alakir_healthcheck[_x]() == 1` under `object.limits.max_fuel`
    5. Stage `StagedAction::Swap { prepare_seq, app, version, candidate }` without mutating live `apps`, ack `ACK_OK`
    On `DEPLOY_OP_COMMIT(target_seq, app, version)`:
       Verify `staged` matches `(target_seq, app, version)` (else `ACK_ERR_STALE_SEQ`);
       apply `Swap` (storing `body_sha256` + `format`) or `Noop`, update `WorkerAckShm`, ack `ACK_OK`
    On `DEPLOY_OP_ABORT(target_seq, app, version)`:
       If `staged` matches `(target_seq, app, version)`, drop `staged = None`, ack `ACK_OK`
```

### Runtime Contracts & Fixes

1. **Zero-TOCTOU, Bound `COMMIT`/`ABORT` & Timeout Fence State Machine:**
   - Extend `DeployShm` header (still 63 pages `<= 64`) with `target_seq: u64` and `target_version: u64` so `DEPLOY_OP_COMMIT` and `DEPLOY_OP_ABORT` are cryptographically/logically bound to the exact `prepare_seq` they finalize (workers reject mismatched `COMMIT` with `ACK_ERR_STALE_SEQ`).
   - Replace `tlsd`'s `DEPLOY_TIMEOUT_MS = 4_000` with `DEPLOY_PREPARE_TIMEOUT_MS = (10_000 + 1_000 * object_count).min(20_000)`.
   - `tlsd` **NEVER** writes `DeployShm` while any non-quarantined worker has `ack_seq < fenced_seq`. On `PREPARE` timeout, `tlsd` responds `504` and holds `FenceWaitAbort { prepare_seq }`: once the late worker ack arrives, `tlsd` immediately publishes `DEPLOY_OP_ABORT(prepare_seq)` and releases the fence after all non-quarantined workers ack the `ABORT`. If a worker still has not acked `prepare_seq` after `DEPLOY_QUARANTINE_TIMEOUT_MS = 30_000`, `tlsd` marks that worker **quarantined** (using Slice 13c's quarantine bit so a wedged worker cannot deadlock `DeployShm` forever) and releases the fence for remaining healthy workers (returning `503` if all workers are quarantined).
   - **Recovery after `COMMIT` failure:** If `SetAppFloor` already committed in `core-raft` and a worker fails/times out during `DEPLOY_OP_COMMIT`, the operator simply retries the exact same signed bundle — the idempotent `(version == floor && body_sha256 == floor_sha256)` path heals both workers cleanly.
2. **`tlsd` OOM Protection:**
   - Only **1** admin TLS session may allocate a `> MAX_ADMIN_HEADER_BYTES` deploy body buffer at a time (`deploy_upload_conn: Option<u64>`); concurrent `POST /admin/deploy/*` requests receive `429` before buffering, keeping `tlsd` well inside its `4 MiB` heap alongside the Raft peer mesh.
3. **Authenticated Internal Version Floor (`core-raft` over `SHM_TLS_WASM`):**
   - **Transport (exact `SHM_TLS_WASM` contract):** Reuses `SHM_TLS_WASM`'s existing `NetSqe` (`encode_http_input` + `req_id`) / `NetCqe` (`req_id`, `status: 200..=599`, `data`) admin channel — strictly isolated from `SHM_NET_WASM` (`:8080`). `wasm-sys` ONLY accepts `/_internal/app-floor/<app>` on `SHM_TLS_WASM` (rejecting `/_internal/*` with `403` on `SHM_NET_WASM`!).
     - `GET /_internal/app-floor/<app>`: executes a **linearizable `ReadIndex`** read on the leader; if this node is a follower, `core-raft` forwards the request to `leader_id` over the authenticated `:9000` mTLS peer mesh (`MSG_FLOOR_REQ` / `MSG_FLOOR_RESP`, `503` only if `leader_id == None` or quorum lost), returning `200` with 41-byte little-endian body `(version: u64, format: u8, body_sha256: [u8; 32])`, or `404` if never deployed.
     - `POST /_internal/app-floor/<app>` (41-byte body `(version, format, body_sha256)`): proposes `WAL_CMD_SET_APP_FLOOR` on the leader (followers forward over `:9000` mTLS `MSG_FLOOR_REQ` to `leader_id`; `503` if no leader/quorum). This ensures multi-node operator rollouts can push the signed `ALKRAP01` bundle directly to **every** node (leader and followers alike) without follower `503` deadlocks.
   - **Atomic CAS at Raft `apply` time:** Inside `core-raft`'s state-machine `apply`, re-check:
     - Refuse `ALKRWM01` (`format = 1`) if `existing.format == ALKRAP01` (`format = 2`) (`409`).
     - Accept iff `new.version > existing.version` OR `(new.version == existing.version && new.format == existing.format && new.body_sha256 == existing.body_sha256)`; otherwise return `409` (eliminates concurrent-node last-writer-wins races!).
   - **Rolling-upgrade WAL & snapshot compatibility (`AGENTS.md` Rule 3):**
     - `os/actors/core-raft` adds a new compact WAL command tag (`WAL_CMD_SET_APP_FLOOR`) and snapshot format `ALKRCS02` (storing `app_floors: BTreeMap<AppName, AppFloorEntry>`). Release N decodes both `ALKRCS01` and `ALKRCS02`; because `core-raft` WAL entries are node-replicated, `SetAppFloor` MUST only be emitted after all cluster nodes run the N binary (or in mixed-version rollouts, `N-1` rejects unknown WAL tags — explicitly document that `ALKRAP01` deploys require all 3 nodes upgraded to Slice 14 first, while `ALKRCS01` snapshots upgrade seamlessly).
4. **Worker Live Slot & `WorkerAckShm` Extension (Still 1 Page = 4096 B) + `GET /admin/apps`:**
   - Each live `AppSlot` in `alakir-wasm-worker` stores `(version: u64, format: u8, body_sha256: [u8; 32])` (for legacy `ALKRWM01`, `body_sha256 = SHA-256(cwasm)`), enabling the idempotent `StagedAction::Noop` path on both `PREPARE` and `COMMIT`.
   - Extend `WorkerAckShm` (still `WORKER_ACK_PAGES == 1`), keeping `ack_ok: AtomicU32` (`1` iff `ack_code == ACK_OK`, preserving Slice 13 compatibility) alongside:
     - `ack_code: AtomicU32` (`ACK_OK=0`, `ACK_ERR_PARSE=1`, `ACK_ERR_ABI=2`, `ACK_ERR_SIG=3`, `ACK_ERR_STALE_VER=4`, `ACK_ERR_DOWNGRADE=5`, `ACK_ERR_HEALTHCHECK=6`, `ACK_ERR_BUDGET=7`, `ACK_ERR_LIMITS=8`, `ACK_ERR_STALE_SEQ=9`)
     - `staged_version: AtomicU64`, `caps_denied_total: AtomicU64`
     - `apps: [AppSlotSummary; MAX_USER_APPS]` (`4 × 64 B = 256 B`: `app_name: [u8; 32]`, `app_len: u8`, `format: u8`, `object_count: u8`, `active: u8`, `_pad: u32`, `version: u64`, `reqs: u64`, `traps: u64`)
   - `tlsd` serves `GET /admin/apps` and `GET /admin/apps/<app>` (reporting `floor_version` via `ReadIndex` `GetAppFloor` + per-worker `live_version`, `format`, `object_count`, `reqs`, `traps`, `caps_denied`) directly from `core-raft` + `ReadOnly` `WorkerAckShm` with zero new SHM channels.
5. **Unambiguous Routing (`alakir-netd` & `alakir-wasm-worker`):**
   - `netd` continues forwarding `/w/...` unchanged over existing `NetSqe` (`1 KiB`).
   - Inside `alakir-wasm-worker`:
     - Legacy `ALKRWM01` apps route `/w/<app>[/<subpath>]` identically to Slice 13.
     - `ALKRAP01` apps route strictly **`/w/<app>/<object>[/<subpath>]`** (zero ambiguity if objects are added/removed!). If `<object>` is a `Worker`, dispatch to that object's isolated `Store`; if `<object>` is a `Do`/`Workflow` or unknown, return `404`.

---

## 6. Security Properties to Add to `PROPERTIES.md` (In the Same Sub-Slice!)

- **Signed Manifest Integrity, `pulley_abi_hash` & Zero-TOCTOU Deserialization:** `ALKRAP01` covers `format_version`, `flags`, `pulley_abi_hash`, all module SHA-256 digests, limits, and capabilities under Ed25519 `verify_strict` (`"ALAKIR-OS-APP-V1\0" || SHA-256(ManifestBody)`). Both `tlsd` and each `alakir-wasm-worker` independently verify signature, `pulley_abi_hash`, canonical sorted-unique encoding, and per-module SHA-256 on private heap copies BEFORE `unsafe { Module::deserialize(...) }`.
- **Per-Object `Store` Isolation & Bounded Worker Memory:** Objects sharing a `.cwasm` `Module` run in separate Wasmtime `Store`s with separate linear memories and `StoreLimits`; `validate_manifest` enforces `sum(max_memory_kib) <= 512 KiB` so 4 live apps + 1 staged 2PC candidate fit strictly inside `alakir-wasm-worker`'s heap.
- **Deny-by-Default Capabilities & Strict Identifier Containment:** Empty `ObjectCaps` permits only `ReplyHttp`; explicit ops are mandatory; `is_valid_app_name` forbids leading `_`/`-`; system commands (`Block*`/`SendPeer`/`EgressHttp`) immediately reset the object's `Store` (`500`); user capability commands (`16..=22`) return `CmdErr(CapDenied)` if undeclared and `CmdErr(NotImplemented)` if declared.
- **2PC Atomic Multi-Object Rollback & Authenticated Monotonic Anti-Replay:** `DeployShm` seqlock + 2PC (`PREPARE` → `COMMIT` / `ABORT`) ensures zero worker split-brain and zero `DeployShm` overwrite under slow workers. `AppFloor` lives in an authenticated internal `core-raft` namespace unreachable from `:8080`, rejects `ALKRAP01 → ALKRWM01` downgrades (`409`), fails closed (`503`) without quorum, and permits idempotent redeploy iff `(version == floor && body_sha256 == floor_sha256)`.

---

## 7. Stacked Implementation Slices & Proof of Done

Every new test file MUST be registered in `flake.nix` (`AGENTS.md` Rule 4) and `PROPERTIES.md` MUST be updated in the same sub-slice (`AGENTS.md` Rule 6).

| Sub-slice | Bookmark | Scope & Proof of Done |
|---|---|---|
| **14a** | `mcoll/os-14a-manifest-abi-crypto` | `ALKRAP01` canonical binary codec, `ObjectSpec`, `ObjectCaps`, `PULLEY_ABI_SPEC`/`PULLEY_ABI_HASH`, shared `build_pulley_config()`, tightened `is_valid_app_name`, `TAG_CMD_CALL_DO..=TAG_CMD_USER_EGRESS` + `TAG_IN_CMD_ERR`, `validate_manifest`, and `sign_app_manifest`/`verify_app_manifest` in `alakir-os-abi` + `alakir-tls-crypto`. **Proof:** Layer 1 host unit tests + 10,000-case fuzzer on `parse_app_bundle`, unsorted/duplicate rejection, explicit-op & `RW`-without-`RO` rejection, `_`/wildcard/SSRF-host rejection, `sum(max_memory_kib) <= 512` rejection, `PULLEY_ABI_HASH` self-test, and 1-bit tamper tests across every signed field. |
| **14b** | `mcoll/os-14b-alakir-deploy-cli` | `os/tools/alakir-deploy` (`check`, `build`, `deploy`) with `alakir.toml` parser, deduplicated `cargo build --release --target wasm32-unknown-unknown --message-format=json-render-diagnostics`, static zero-import / 1-memory / stack-budget / exact-export Wasm checks, in-process Pulley64 AOT using shared `build_pulley_config()`, Ed25519 signing, and mTLS push (`floor_version + 1`). **Proof:** Host integration suite building a real 2-object Rust crate (`os/actors/multi-app`: `edge` worker + `restricted` worker sharing 1 crate with 2 exports & different `caps`), proving 1 deduplicated `.cwasm` in `ALKRAP01`, rejecting WASI imports, rejecting oversized Wasm memory minimum, rejecting missing/extra exports, and rejecting invalid `alakir.toml`. |
| **14c** | `mcoll/os-14c-runtime-caps-e2e` | `tlsd` (single-inflight deploy body cap + `ALKRAP01` 2PC bound by `target_seq` + `FenceWaitAbort` with 30 s quarantine release + `DEPLOY_PREPARE_TIMEOUT_MS` + `GET /admin/apps`), `core-raft` (`SHM_TLS_WASM`-only `/_internal/app-floor/<app>` `ReadIndex` + CAS `WAL_CMD_SET_APP_FLOOR` + `:9000` mTLS follower-to-leader `MSG_FLOOR_REQ`/`RESP` forwarding + `ALKRCS02`), `alakir-ring` (`DeployShm.target_seq`/`target_version` + `WorkerAckShm.ack_code`/`AppSlotSummary`), and `alakir-wasm-worker` (mandatory `8 MiB` `HEAP`, pre-deserialize `ACK_ERR_BUDGET`, `StagedAction::Noop` idempotent path, `ALKRAP01` + `ALKRWM01` no-downgrade, per-object isolated `Store`s, total-fuel multi-turn `CmdErr` loop, `/w/<app>/<object>` routing, `PROPERTIES.md` update). **Proof:** 4-core QEMU (`os/scripts/test-qemu.sh`) + Apple Silicon HVF (`os/scripts/stress-smp.sh`) E2E via `alakir-deploy`: (1) tampered-cap `403`, (2) wrong `pulley_abi_hash` `422`, (3) concurrent deploy upload `429` without `tlsd` OOM, (4) `v1` multi-object deploy & `/w/multi/edge` vs `/w/multi/restricted` routing across both SMP workers, (5) sibling memory & trap isolation, (6) declared `QueryDb("main")` → `CmdErr(NotImplemented)` vs undeclared `QueryDb("other")` → `CmdErr(CapDenied)` vs `BlockRead` → immediate `500` Store reset, (7) `v1` replay after `v2` → `409`, `ALKRWM01` downgrade → `409`, `:8080 /_internal/app-floor/multi` → `403`, AND idempotent `v2` same-hash redeploy → `200`, (8) partial `v3-broken` healthcheck failure on 1 object rolls back ALL objects atomically across both workers via bound `DEPLOY_OP_ABORT(target_seq)` without burning `v3`, (9) **3-node cluster E2E**: deploy `v1` to leader, deploy same `v1` through a follower (proving `:9000` `MSG_FLOOR_REQ` forwarding + idempotent floor check + `/w/multi/edge` `200` on follower), deploy `v2` on leader, then verify replaying `v1` against the follower returns `409`. |
