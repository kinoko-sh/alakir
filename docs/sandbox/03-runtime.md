# Slice 03 — Linux Ephemeral Sandbox Runtime, OverlayFS Layers & `ALAKIR_SOCK` API

## Goal
Implement the fast (~10–15 ms spawn, 0 Core Raft writes) node-local Ephemeral Sandbox runtime in `crates/alakir` and wire it into `ALAKIR_SOCK` with full capability enforcement and a macOS/mock fallback.

## Scope
1. **`crates/alakir/src/sandbox.rs`:**
   - `SandboxRuntime` trait with `LinuxSandboxRuntime` (production + Kinoko) and `MockSandboxRuntime` (macOS/local dev).
   - **CAS Layer Cache (`<data_dir>/sandbox-layers/<hex>/`):** bounded local disk LRU unpacking `.tar.zst` CAS layers once with escaping-symlink rejection; mounted read-only as OverlayFS `lowerdir`s.
   - **Linux Isolation (`alakir _sandbox-init` internal subcommand):**
     - Direct cgroup v2 (`memory.max`, `cpu.max`, `pids.max`, `cgroup.kill` on timeout/exit).
     - OverlayFS (`lowerdir` = RO CAS layers + empty base, `upperdir` = bounded `tmpfs`) → O(changed files) diff and optional `capture_layer: true` pack into `CasStore`.
     - `unshare(CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS)` + `pivot_root` (read-only `/nix/store`, `/work`, `/tmp`, minimal `/dev`) + unprivileged UID + `PR_SET_NO_NEW_PRIVS` + cap drop + seccomp filter.
     - **Controlled holes:** Unix-socket HTTP CONNECT egress proxy (strict allowlist + private-IP SSRF guard) and optional local Mini-Neon `<db>/<branch>` TCP/Unix forwarder injecting `DATABASE_URL`.
   - **Preview sessions (`start` / `http` / `stop`):** keeps sandbox alive until `idle_timeout_ms` expires, proxies HTTP to guest loopback port, reaps cgroup atomically on idle or shutdown.
2. **`crates/alakir/src/alloc_sock.rs` & `daemon.rs`:**
   - Expose `POST /v1/sandbox/exec`, `POST /v1/sandbox/start`, `ANY /v1/sandbox/<id>/http/<*path>`, and `DELETE /v1/sandbox/<id>` on `ALAKIR_SOCK`, gated by `Capabilities.sandbox`.
   - Emit `_telemetry` spans for every sandbox execution.
3. **Tests:**
   - `crates/alakir/tests/sandbox_e2e.rs`: `exec` roundtrip, `capture_layer` → `CasStore` → second `exec` mounting `layers: [digest]`, diff & delete tracking, timeout termination, capability denial (403), `start` + HTTP proxy + idle reap, Mini-Neon branch attach.
