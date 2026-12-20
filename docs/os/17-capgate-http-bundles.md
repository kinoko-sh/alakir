# Slice 17 — Sealed `CapGate` Chokepoint, Granular Fail-Closed Capabilities (`ALKRAP01` v2), Full HTTP Envelope & Multi-MiB Bundles

## Goal

Bridge AlakirOS from demo workers to running real production pure-Wasm backends (such as `katari-api` and `katarineko`) while strengthening — never weakening — AlakirOS's seL4-style least-privilege security model:

1. **Slice `17a` (This Sub-Slice) — Single Sealed `CapGate` Chokepoint & Granular Fail-Closed Capabilities (`ALKRAP01` `format_version = 2`):**
   - Replace coarse per-target checks with **fine-grained, strictly fail-closed capability rules across all 7 capability families** (`db`, `dos`, `egress`, `secrets`, `cas`, `streams`, `leases`).
   - Route **every** user compute object (`Worker`, `Do`, `Workflow`) through **one single sealed chokepoint** (`CapGate::authorize`) in `no_std` `alakir-app-manifest`.
   - Enforce unbypassability at compile time via a sealed affine (non-`Clone`) type-state token (`AuthorizedCap<'a>`): backend IPC dispatchers in `alakir-wasm-worker` consume **only `AuthorizedCap<'a>`**, never raw `(tag, op, target, payload)`.
   - Preserve full expand-and-contract compatibility with `format_version = 1` (`schema = 1`, `APP_FORMAT_AP01 = 2`) bundles while monotonically locking upgraded apps to `APP_FORMAT_AP02 = 3` in `AppFloorWire`, `core-raft`, `tlsd`, and `wasm-worker` so `schema = 2 -> schema = 1` downgrades are rejected with `409`.
2. **Slice `17b-1` (Implemented & Hardened) — Full HTTP v2 Envelope:**
   - HTTP request/response headers (`Authorization`, `X-Admin-Key`, `Content-Type`, `Host`, `Cache-Control`, etc.), `DELETE`/`PATCH` request bodies, RFC 9110 `HEAD` zero-body framing, `204`/`304` rules, 4 KiB header cap (`<= 32` headers), `X-Alakir*` / `X_Alakir*` underscore-folded & `Connection:`-nominated hop-by-hop stripping on inbound requests, response-splitting / duplicate `Content-Type` or `Location` / framing-header (`Content-Length`/`Transfer-Encoding`/`Host`/`X-Alakir*`) rejection on `ReplyHttpV2`, `0xFFFF` u32 `CmdBatch` length escape (shared `next_cmd_batch_range`), progressive 256 KiB chunked streaming over `NetWasmChannel` (`RING_FLAG_HTTP_V2 | RING_FLAG_CHUNK_START | RING_FLAG_CHUNK_CONT | RING_FLAG_CHUNK_END`, strict `CHUNK_START`-only stream opening, oldest-arrival eviction, 15 s orphan reap, `<= 16` chunk cap), deterministic 16 MiB worker-wide aggregate Wasm memory budget + fallible `try_reserve_exact` OOM protection, and `OS_MAX_OBJECT_MEM_KIB = 4096` / `OS_MAX_APP_TOTAL_MEM_KIB = 8192`.
3. **Slice `17b-2` (Implemented & Hardened) — Multi-MiB Deploy Bundles & Cold-Reboot S3 CAS App Reload:**
   - Chunked `DEPLOY_OP_CHUNK` transfer over the unchanged 256 KiB `DeployShm` lifting `MAX_APP_TOTAL_CWASM_BYTES` to `4 MiB` (`MAX_APP_BUNDLE_BYTES = 4 MiB + 16 KiB`), per-connection TCP-window-coupled credit flow control (`TLS_NET_TX_ACK`) across `netd <-> tlsd`, combined `linear_mem + 1.5x .cwasm` worker memory admission (dropping chunk buffers immediately after `Module::deserialize` before `GuestInstance::instantiate`), reserved `conn_id` namespace isolation (`0`, `1<<62`, `1<<63`) against untrusted `netd`, strict 4 KiB S3 response header cap + pre-header `18 KiB` cap + exact `Content-Length` reservation + strict `1xx`/`204`/`304`/trailing-byte validation, single-4-MiB exclusivity between `FetchingBundle` and `:8443` deploys, zero-copy streaming S3 CAS `PUT /alakir-os/apps/<app>/<version>-<body_sha256_hex>.bundle` (after worker `PREPARE` passes and before `SetAppFloor` + `COMMIT`), internal `core-raft` `GET /_internal/app-floors` (with `:9000` follower forwarding), and Ed25519 + `AppFloorWire` verified cold-reboot app auto-reload in `tlsd` (with bounded transient S3 retries and fail-closed rejection of any tampered or valid-Ed25519 wrong-version S3 object).

---

## 1. Non-Negotiable Fail-Closed Invariants (`CapGate`)

Every rule in `ALKRAP01` `format_version = 2` (`schema = 2`) obeys **strict fail-closed semantics** enforced at **both** manifest validation time (`validate_manifest` / `alakir-deploy check`) **and** runtime (`CapGate::authorize`):

1. **Empty capability list = ZERO access.** Omitting or setting `caps.db = []`, `caps.dos = []`, `caps.egress = []`, `caps.secrets = []`, `caps.cas = []`, `caps.streams = []`, or `caps.leases = []` denies every command in that family.
2. **Empty sub-field or zero limit = ZERO access (NEVER a wildcard).**
   - `db`: `ops == 0` → denied (as if table was never declared); `branches == []` → denied; `columns == Some([])` → denied (distinct from `columns == None` which allows all columns on that table); `max_rows == 0` → denied.
   - `dos`: `methods == []` → denied; `mode == 0` → denied; `key_pat == ""` → denied; `allow_create` defaults to `false` and is forbidden on `DO_MODE_RO`; `max_payload_bytes == 0` or `max_calls_per_req == 0` → denied.
   - `egress`: `methods == 0` → denied; `paths == []` → denied (callers must explicitly declare exact paths like `"/auth/keys"` or prefix `"/v1beta/models/*"`). Wildcard `*.domain` is forbidden with `inject_secret`.
   - `cas`: `prefixes == []` → denied; `ops == 0` → denied; `max_object_bytes == 0` → denied. `$self` requires a single-segment principal key (no `/`) to prevent hierarchical prefix collisions.
   - `streams`: `ops == 0` → denied; `event_types == Some([])` → denied (distinct from `None`); `max_event_bytes == 0` → denied.
   - `leases`: `keys == []` → denied; `ops == 0` → denied; `max_ttl_ms == 0` → denied.
3. **Strict SQL, path, header, and batch validation = DENIED on evasion.**
   - Single-pass quote-aware SQL lexer rejects control bytes (including NUL `0x00`), comments (`--`, `/*`), backslashes `\`, escape/typed string prefixes (`E'...'`, `U&'...'`, `B'...'`, `X'...'`), dollar-quoting (`$$`, `$tag$`), double-quoted identifiers, embedded `;`, multi-table `JOIN`/comma-`FROM`/`UNION`/subqueries/`UPDATE ... FROM`/`DELETE ... USING`, unknown/privileged functions (`pg_*`), and `SELECT` without `FROM`.
   - `DbCapRule.columns` verifies **every actual column referenced in the parsed SQL statement** (rejecting `SELECT *`, column-less `INSERT`, and spoofed `cols=` headers) and propagates `allowed_columns` into `AuthorizedCapKind::QueryDb`.
   - Path/key validators reject `.` and `..` segments (`/./`, trailing `/.`), `;` matrix params, `//`, `\`, `%`, `?`, `#`, `ALAKIR_*` secrets, and forbidden hop-by-hop/framing/ambient/internal headers (`host`, `content-length`, `transfer-encoding`, `connection`, `proxy-connection`, `expect`, `forwarded`, `x-forwarded-*`, `x-real-ip`, `x-alakir-*`, `x-amz-*`, `cookie`).
   - `alakir-wasm-worker` validates the entire `CmdBatchIter` in Pass 1 before authorizing or dispatching any `UserCap` in Pass 2, tracking `do_calls_used` per target DO object.
4. **Type-state unbypassability:**
   - `AuthorizedCap<'a>` is a non-`Clone` affine token wrapping private fields inside `alakir_app_manifest::cap_gate`. No external crate (including `alakir-wasm-worker`) can construct or duplicate an `AuthorizedCap<'a>` without passing through `CapGate::authorize(&caller, raw_cmd)`.

---

## 2. Granular Capability Rules (All 7 Families)

| # | Family | Wire Tag | Granular Rule Fields (`format_version = 2`) | Runtime Check in `CapGate::authorize` |
|---|---|---|---|---|
| 1 | **`db`** | `TAG_CMD_QUERY_DB` (18) | `db`, `table`, `branches: Vec<String>`, `ops: u8` (`DB_OP_SELECT\|INSERT\|UPDATE\|DELETE\|DDL\|BRANCH\|TIME_TRAVEL`), `columns: Option<Vec<String>>`, `row_scope: Option<RowScope>` (`column` + `PrincipalBind::{SelfKey, AuthSub}`), `max_rows: u32` | Parses `<db>/<branch>/<table>` + optional `cols=...;rows=...\0<sql>`, runs single-pass quote-aware SQL inspector, requires exact `cmd.op == sql_required_op`, exact single table match (and target branch check on `BRANCH`), verifies every SQL-referenced column ∈ `rule.columns` (if `Some`), binds `row_scope` principal (`$self`/`$auth.sub`), enforces `max_rows`, and emits `allowed_columns` + `row_scope` on `AuthorizedCapKind::QueryDb`. |
| 2 | **`dos`** | `TAG_CMD_CALL_DO` (16), `TAG_CMD_CAST_DO` (17) | `target`, `methods: Vec<String>`, `mode: u8` (`DO_MODE_RO\|RW\|CAST`), `key_pat: String` (exact / `prefix/*` / `$self` / `$auth.sub`), `allow_create: bool` (default `false`, forbidden on `DO_MODE_RO`), `max_payload_bytes: u32`, `max_calls_per_req: u16` | Parses `<do_obj>/<method>@<key>`, requires intra-app DO/Workflow target, `method ∈ rule.methods`, `(rule.mode & mode) == mode`, key matches `rule.key_pat` (`$self` forbidden on `Worker`), `!wants_create \|\| rule.allow_create`, `payload.len() <= max_payload_bytes`, and per-target `do_calls_used < max_calls_per_req`. |
| 3 | **`egress`** | `TAG_CMD_USER_EGRESS` (22) | `host` (exact or `*.domain`; exact-only with `inject_secret`), `methods: u8` (`EGRESS_METHOD_GET\|POST\|PUT\|DELETE\|PATCH\|HEAD`), `paths: Vec<String>` (exact or `/prefix/*`), `inject_secret: Option<SecretHeaderInjection>` (`header` + `secret`), `max_req_bytes: u32`, `max_resp_bytes: u32` | Parses `(host, single method bit, path\0body)`, requires valid non-local hostname matching `rule.host`, `(rule.methods & method) != 0`, path matching `rule.paths` (no `.`/`..`/`//`/`\`/`%`/`;`), exact host + valid header/secret when `inject_secret.is_some()`, and `body.len() <= max_req_bytes`. |
| 4 | **`secrets`** | `TAG_CMD_READ_SECRET` (23) | `secrets: Vec<String>` (direct-read allowlist only; secrets referenced ONLY in `egress.inject_secret` are NOT granted for direct Wasm read!) | Requires `op == SECRET_OP_READ`, empty `payload`, exact `secret ∈ caller.caps.secrets`, valid `[A-Z][A-Z0-9_]{0,31}`, never `ALAKIR_*`. |
| 5 | **`cas`** | `TAG_CMD_CAS_OP` (20) | `prefixes: Vec<String>` (exact / `prefix/*` / `prefix/$self/*`), `ops: u8` (`CAS_OP_READ\|WRITE\|DELETE`), `immutable: bool`, `max_object_bytes: u32` | Requires single `CAS_OP_*` bit, empty payload on `READ`/`DELETE`, valid key matching `rule.prefixes` (single-segment `$self`), rejects `DELETE` when `immutable == true`, enforces `payload.len() <= max_object_bytes`, and emits `max_object_bytes` on `AuthorizedCapKind::CasOp`. |
| 6 | **`streams`** | `TAG_CMD_STREAM_APPEND` (19) | `stream`, `ops: u8` (`STREAM_OP_PRODUCE\|CONSUME`), `event_types: Option<Vec<String>>`, `max_event_bytes: u32` | Requires `op == STREAM_OP_PRODUCE`, exact `stream`, `event_type ∈ rule.event_types` (if `Some`), `payload.len() <= max_event_bytes`. |
| 7 | **`leases`** | `TAG_CMD_LEASE_OP` (21) | `keys: Vec<String>` (exact / `prefix/*` / `$self` / `$auth.sub`), `ops: u8` (`LEASE_OP_ACQUIRE\|READ\|RELEASE`), `max_ttl_ms: u32` | Requires single `LEASE_OP_*` bit, 4-byte non-zero LE `ttl_ms` on `ACQUIRE` (empty payload on `READ`/`RELEASE`), valid lease key matching `rule.keys`, `ttl_ms <= rule.max_ttl_ms`. |

---

## 3. Binary & Authoring Compatibility (`format_version = 1` vs `format_version = 2`)

- **Same `ALKRAP01` envelope & Ed25519 signature domain (`"ALAKIR-OS-APP-V1\0"`):**
  - `ManifestBody.format_version == 1` (`schema = 1` in `alakir.toml`) maps to `APP_FORMAT_AP01 = 2` in `AppFloorWire` (41 bytes unchanged).
  - `ManifestBody.format_version == 2` (`schema = 2` in `alakir.toml`) maps to `APP_FORMAT_AP02 = 3` in `AppFloorWire` (same 41-byte layout).
  - `core-raft`, `alakir-tlsd`, and `alakir-wasm-worker` enforce monotonic `new.format >= existing.format` (`WM01 (1) -> AP01 (2) -> AP02 (3)`), rejecting `schema = 2 -> schema = 1` downgrades with `409` / `ACK_ERR_DOWNGRADE`.
  - Every V2 capability list (`dbs`, `dos`, `egress`, `secrets`, `cas`, `streams`, `leases`) is canonically sorted and duplicate-free across `alakir-deploy`, `encode_manifest_body`, `decode_manifest_body`, and `validate_manifest`.
- **Structured `UserCap` request framing (`alakir-os-abi`):**
  - Reuses `ActorCmd::UserCap { tag, io_id, op, target, payload }` (plus `TAG_CMD_READ_SECRET = 23`), keeping the wire envelope zero-`alloc` and backward compatible:
    - `TAG_CMD_QUERY_DB`: `target = "<db>/<branch>/<table>"` (or `"<db>"` in v1), `op` = `DB_OP_*` bitmask, optional `cols=...;rows=...\0<sql>` or `<sql>` in `payload`.
    - `TAG_CMD_CALL_DO` / `TAG_CMD_CAST_DO`: `target = "<do_obj>/<method>@<key>"`, `op` = `DO_MODE_*` (`| DO_REQ_FLAG_CREATE` on non-RO), `payload` = RPC body.
    - `TAG_CMD_USER_EGRESS`: `target = "<host>"`, `op` = single `EGRESS_METHOD_*` bit, `payload = "<path>\0<body>"` (or legacy `"<VERB> <path>"` in v1).
    - `TAG_CMD_READ_SECRET`: `target = "<SECRET_NAME>"`, `op = SECRET_OP_READ`, `payload = ""`.
    - `TAG_CMD_CAS_OP`: `target = "<key>"`, `op` = single `CAS_OP_*` bit, `payload` = object bytes (empty on `READ`/`DELETE`).
    - `TAG_CMD_STREAM_APPEND`: `target = "<stream>"` or `"<stream>/<event_type>"`, `op = STREAM_OP_PRODUCE`, `payload` = event bytes.
    - `TAG_CMD_LEASE_OP`: `target = "<lease_key>"`, `op` = single `LEASE_OP_*` bit, `payload` = 4-byte LE `ttl_ms` on `ACQUIRE` (empty on `READ`/`RELEASE`).

---

## 4. Verification Plan (Mechanical Catch, Not Inference)

1. **`alakir-os-abi` host unit tests:**
   - Tests `APP_FORMAT_AP02` in `AppFloorWire` and all 14 granular validators/matchers including `.`/`..` path segments, `;` matrix params, `x-alakir-*`/`x-forwarded-*`/`x-amz-*` injection header denylist, and single-segment `$self` isolation.
2. **`alakir-app-manifest` host PBTs & 100,000-case `CapGate` adversarial fuzzer:**
   - Exhaustively tests empty caps, empty sub-fields, zero limits, SQL quote-desync/multi-table/subquery/column-spoof evasions, wildcard+`inject_secret` ban, canonical V2 sorting on all 7 families, V1 hardening, `$self`/`$auth.sub` bindings, DO fanout limits, and a 5,000-case V2 binary mutation fuzzer.
3. **`alakir-deploy` & `core-raft` host tests:**
   - Parses full `schema = 2` `katari-api` `alakir.toml` + 22 negative fail-closed TOML cases (`ops = []`, duplicate tokens/rules, `col`+`column` conflict, `create = true` on `ro`, wildcard+`inject_secret`, `ALAKIR_*` secrets, unimplemented `verify`/`fuzz`), plus `core-raft` WAL `AP02 -> AP01` downgrade rejection.
4. **Live 4-core QEMU E2E (`os/scripts/test-qemu.sh`):**
   - Deploys `multi` v3 (`schema = 2`, `APP_FORMAT_AP02 = 3`) over live v2 (`schema = 1`, `APP_FORMAT_AP01 = 2`), probes 17 live CapGate checks (`revenue_events` `INSERT`/`DELETE`/verb-spoof, `sessions` column allowlist + `cols=id\0SELECT *`/`email` spoof denials, `billing` DO `get_entitlement:ro@acct/1` allow vs `refund:rw` & wrong-key deny, `appleid.apple.com` method/path lock, opaque `GEMINI_API_KEY` egress injection vs denied direct read, empty-cap `restricted`), and verifies `v4 schema = 1` downgrade rejection (`409`) and `floor_format=3`.
5. **Carbon + Neon dual review** + all three QEMU suites (`test-qemu.sh`, `test-qemu-cluster.sh`, `stress-smp.sh`).
