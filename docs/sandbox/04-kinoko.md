# Slice 04 — `PROPERTIES.md`, Kinoko Sandbox DST Suite & Docs

## Goal
Verify all sandbox isolation, resource-bounding, CAS-pinning, and Mini-Neon branching invariants under real Linux fault injection in Kinoko and update living architecture docs.

## Scope
1. **`PROPERTIES.md`:**
   - Add safety & liveness properties for DO `CasPin`/`CasUnpin` GC preservation, `ALAKIR_SOCK` DB branch isolation, sandbox filesystem/network isolation, cgroup OOM/timeout reaping, and CAS layer cache integrity.
2. **`kinoko/sandbox/`:**
   - Real Linux VM DST suite exercising `POST /v1/sandbox/exec` (real namespaces, cgroup v2, OverlayFS, `capture_layer`, `layers`), egress allowlist vs blocked host/IMDS, OOM & timeout `cgroup.kill` with zero zombie processes, Mini-Neon CoW branch attach & cleanup, and DO `CasPin` survival across `CasStore::gc_sweep` + node crash.
3. **Architecture docs & `flake.nix`:**
   - Update `docs/architecture/overview.md`, `storage.md`, and `workloads-and-capabilities.md`.
   - Register new test binaries in `flake.nix` and verify full workspace `fmt`, `clippy`, PBTs, and E2E tests.
