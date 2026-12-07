# Slice 02 — Pure `alakir-core::sandbox` Specs, Capabilities & Layer Codec

## Goal
Define the pure, sans-IO data model, capability enforcement rules, and deterministic layer/diff validation for Ephemeral Sandboxes in `alakir-core` (zero Linux syscalls or I/O).

## Scope
1. **`crates/alakir-core/src/sandbox.rs`:**
   - `SandboxCapability` (`max_concurrent`, `max_memory_mb`, `max_cpu_millicores`, `max_timeout_ms`, `allow_capture_layer`, `egress: Vec<String>`, `databases: Vec<DbName>`).
   - `SandboxExecRequest` (`cmd: Vec<String>`, `env`, `store_path: Option<StorePath>`, `layers: Vec<CasDigest>`, `files: BTreeMap<String, Vec<u8>>`, `db: Option<SandboxDbAttach>`, `egress: Vec<String>`, `capture_layer: bool`, `timeout_ms`, `memory_mb`, `cpu_millicores`, `disk_mb`).
   - `SandboxStartRequest` (`port: u16`, `idle_timeout_ms: u64`, plus same sandbox environment fields).
   - `SandboxExecResponse` (`exit_code`, `stdout`, `stderr`, `diff_files`, `deleted_paths`, `layer_digest: Option<CasDigest>`, `timings_ms`).
   - Pure fail-closed validators: `validate_exec_request`, `validate_start_request`, `validate_relative_path` (rejects `..`, absolute paths, NUL bytes, escaping symlinks), `validate_egress_host` (denies private/loopback/link-local/IMDS CIDRs and undeclared hosts).
   - Deterministic `SandboxLayerTar` path/link validator and `SandboxScheduler` (pure local concurrency & idle-expiry tracker).
2. **`crates/alakir-core/src/capabilities.rs`:**
   - Add `#[serde(default)] pub sandbox: Option<SandboxCapability>` to `Capabilities` (expand-and-contract safe).
   - Wire into deploy-time validation (`validate_workload_capabilities` verifies any `sandbox.databases` exist) and `CapabilityGraph` edges.
   - Expose `sandbox` option in `flake.nix` `mkCaps`.
3. **Tests:**
   - `crates/alakir-core/tests/sandbox_pbt.rs`: capability fail-closed enforcement (memory/cpu/timeout/egress/db/capture_layer bounds), path-traversal rejection, SSRF/IMDS egress blocking, expand-and-contract serde round-trip.
