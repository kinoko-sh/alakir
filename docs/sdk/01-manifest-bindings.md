# Slice 01 — Wasm Manifest, Logical Bindings & `--env` (`mcoll/sdk-01-manifest-bindings`)

## Goal
Let a compiled `.wasm` bundle self-describe its exported DO/Workflow classes and logical resource needs (`alakir_manifest()`), let `WorkerSpec` bind logical names to environment-specific physical resources (`ResourceBindings`), and let `alakir deploy` resolve manifests and arbitrary `--env <name>` targets purely and fail-closed.

## Changes

1. **`crates/alakir-sdk/src/lib.rs` (Wasm ABI v1, expand-and-contract safe):**
   - Add `#[serde(default)] pub worker: String` to `StepContext` and `ViewContext`; expose `ctx.worker() -> &str` (falling back to `self_key.worker` for older hosts).
   - Add `WorkerManifest`, `ManifestDoClass`, `ResourceNeeds`, `DoNeed`, `DoNeedOp`, `CasNeedOp`, `StreamNeed`, `StreamNeedOp`.
   - Export helper `encode_manifest(&WorkerManifest) -> Vec<u8>`.
2. **`crates/alakir-core/src/types.rs` & `crates/alakir-core/src/capabilities.rs`:**
   - Add `ResourceBindings` (`databases`, `jobs`, `streams`, `services`, `dos`) to `WorkerSpec` with `#[serde(default, skip_serializing_if = "ResourceBindings::is_empty")]` and pure resolution methods (`resolve_db`, `resolve_job`, `resolve_stream`, `resolve_service`, `resolve_do`).
   - Add `DoTargetBinding { worker: Option<WorkerName>, class: String }` (accepts `"Class"` or `"worker/Class"` in JSON/Nix).
   - Add `validate_worker_bindings` (never alias to `_auth`/`_telemetry`; all bound physical targets must exist and be allowed by `capabilities`).
   - Add pure `validate_manifest_against_spec(manifest: &WorkerManifest, spec: &WorkerSpec) -> Vec<String>` + `merge_manifest_do_classes(manifest: &WorkerManifest, flake_classes: Vec<DoClassSpec>) -> Vec<DoClassSpec>` (flake entries override limits for matching names).
   - Add PBTs in `crates/alakir-core/tests/capabilities_pbt.rs`.
3. **`crates/alakir-api/src/lib.rs` & `crates/alakir/src/daemon.rs`:**
   - Thread `#[serde(default)] pub bindings: ResourceBindings` through `DeployWorkerRequest` → `WorkerSpec`.
4. **`crates/alakir/src/do_runtime.rs`:**
   - Add `WasmEngine::probe_manifest(&self, wasm_bytes: &[u8]) -> Result<Option<WorkerManifest>, WasmExecError>`.
   - Populate `StepContext.worker` and `ViewContext.worker` with `spec.name.0` for both Request Workers and DOs.
   - Resolve logical → physical targets via `spec.bindings` (and default empty `target.worker` to `spec.name.0`) **before** capability checks and execution in both stateless Request Worker turns and durable DO outbox runs.
5. **`crates/alakir/src/cli.rs`:**
   - In `materialize_worker_spec`: probe `alakir_manifest()` on the `.wasm` bytes, merge `do_classes` (flake overrides limits), and run `validate_manifest_against_spec` fail-closed before deploying.
   - Make `alakir deploy [TARGET]` optional (`TARGET` defaults to `.`), add `--system <sys>`, and when `--env <name>` is passed against a flake ref, evaluate `.#alakirEnv.<sys>` via pure `nix eval --json ... --apply 'f: f "<name>"'` (falling back to `.#alakir.<sys>.<name>`).
   - Add unit + E2E tests verifying manifest auto-discovery, limit overrides, fail-closed missing-need rejection, and logical→physical DB/DO/Job binding isolation.
