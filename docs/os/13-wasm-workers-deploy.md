# AlakirOS Slice 13: Multi-Core EL0 `wasm-worker` Pool & Ed25519-Signed Dynamic User Wasm Deploy

## Goal

Run **dynamically deployed user WebAssembly workloads** in parallel across physical AArch64 SMP cores without embedding them in the OS image, without introducing a JIT or RWX pages into EL0/EL1, and without expanding the privilege surface of user workloads.

## Architecture

```
                     :8443 mTLS (admin.alakir.internal)
                         POST /admin/deploy/<app>
                         GET  /admin/workers
                                    │
                                    ▼
                        ┌───────────────────────┐
                        │   EL0 alakir-tlsd     │
                        │ - verifies Ed25519 sig│
                        │ - owns DeployShm (RW) │
                        │ - polls WorkerAckShm  │
                        └──────┬─────────┬──────┘
                  DeployShm(RO)│         │DeployShm(RO)
                WorkerAckShm[0]│         │WorkerAckShm[1]
                               ▼         ▼
┌─────────────────┐    ┌──────────────┐ ┌──────────────┐
│ EL0 alakir-netd │───▶│wasm-worker-0 │ │wasm-worker-1 │
│ :8080 /w/<app>  │    │ (TTBR0 #A)   │ │ (TTBR0 #B)   │
│ least-loaded RR │───▶│ Pulley64 AOT │ │ Pulley64 AOT │
└─────────────────┘    │ ZERO MMIO    │ │ ZERO MMIO    │
                       │ ZERO #blk    │ │ ZERO #blk    │
                       │ ZERO keys    │ │ ZERO keys    │
                       └──────────────┘ └──────────────┘
```

### 1. Isolated Multi-Core EL0 Worker Pool (`os/crates/alakir-wasm-worker`)
- `supervisor` spawns `WORKER_COUNT = 2` completely independent EL0 processes (`wasm-worker-0`, `wasm-worker-1`) with separate `TTBR0_EL1` page tables, scheduled preemptively across all 4 GICv3 SMP cores.
- **Strict Capability Attenuation:** Each worker receives ONLY:
  - `WORKER_CAP_EP` (receive endpoint for `NETD_WORKER_BADGE` and `TLSD_WORKER_BADGE`)
  - `WORKER_CAP_SHM_NET` (`NetWasmChannel`, private to `netd` ↔ that worker)
  - `WORKER_CAP_SHM_DEPLOY` (`DeployShm`, 64 pages = 256 KiB, mapped **`GrantMode::ReadOnly`** / `PagePerm::UserRo`)
  - `WORKER_CAP_SHM_ACK` (`WorkerAckShm`, 1 page, private to `tlsd` ↔ that worker)
  - `WORKER_CAP_TLS_EP` (`WORKER_TLSD_BADGE` notify cap to wake `tlsd`)
  - ZERO MMIO, ZERO DMA, ZERO `#blk` WAL, ZERO private keys, ZERO `SHM_TLS_WASM`; self-verified across all 32 capability slots on boot.
- **Sandbox & Command Filtering:** User Wasm apps execute under `wasmtime =42.0.2` (`pulley64`, zero JIT, zero RWX), zero host imports (`Instance::new(..., &[])`), `USER_STEP_FUEL = 2_000_000`, `USER_MAX_MEM_BYTES = 512 KiB`, `max_wasm_stack = 64 KiB`, and strict `ActorCmd` filtering: ONLY a single `ActorCmd::ReplyHttp` matching `req_id` is allowed. Any `BlockRead`/`BlockWrite`/`SendPeer`/`EgressHttp`, trap, or `OutOfFuel` aborts and resets only that app's `Store` (`500`), leaving `core-raft`, `tlsd`, `netd`, and the other worker untouched.

### 2. Zero-JIT, Zero-TOCTOU Ed25519 Signed Deploy Plane (`ALKRWM01`)
- Because Wasmtime's `Module::deserialize` trusts the compiled Pulley64 artifact format, unsigned deserialization would be a memory-safety hole.
- `gen-pki` generates a dedicated Ed25519 deploy keypair (`deploy.key` 32 B seed, `deploy.pub` 32 B verifying key embedded read-only into `tlsd` and `alakir-wasm-worker`).
- `wasm-aot --sign <deploy.key> <app> <version> <in.wasm> <out.bundle>` compiles `wasm32-unknown-unknown` to Pulley64 `.cwasm` and wraps it in an 80-byte `ALKRWM01` header with an Ed25519 signature over:
  ```
  "ALAKIR-OS-DEPLOY-V1\0" || SHA-256(app_name || 0x00 || version_le || cwasm_len_le || cwasm)
  ```
- **Defense-in-Depth Verification (Zero TOCTOU):**
  1. `tlsd` terminates `:8443` mTLS (`admin.alakir.internal` SAN + CSRF/RFC 9112 checks), verifies the Ed25519 signature (`403` on failure), writes `DeployShm` (`Release` store of monotonic `seq`), and notifies both workers.
  2. Each `wasm-worker` copies the bundle from `ReadOnly` `DeployShm` into a **private heap buffer first**, **independently re-verifies the Ed25519 signature** (`verify_strict`), and ONLY THEN calls `unsafe { Module::deserialize(...) }`.
  3. Each worker instantiates the candidate module and runs `alakir_healthcheck()` before swapping it into `apps[app_name]`, rolling back cleanly on healthcheck failure (`500`).

### 3. Least-Loaded Round-Robin SMP Routing (`alakir-netd`)
- `netd` routes `:8080 /w/<app>[/<subpath>]` to the worker with the lowest `worker_inflight[w]` count (round-robin tie-breaker), releasing `worker_inflight[w]` on completion, timeout (`504`), or client disconnect.
- `GET /admin/workers` on `:8443` mTLS reports live per-worker counters (`w0_reqs`, `w0_apps`, `w0_traps`, `w1_reqs`, `w1_apps`, `w1_traps`).

## Verification

- **External User Workload:** `os/actors/user-worker` (`v1`, `v2`, `v3-broken`) is compiled and signed outside the OS image (`~27.7 KiB` signed Pulley64 bundle).
- **Host Unit Tests:** `alakir-os-abi` (`deploy_bundle_parser_and_app_name_validation`), `alakir-tls-crypto` (`ed25519_deploy_signature_roundtrip_and_tamper_rejection`).
- **Single-Node QEMU 4-Core SMP (`os/scripts/test-qemu.sh`):** Pre-deploy `404`, tampered signature `403`, live `v1` deploy across both workers, `POST /w/demo/echo`, 8× parallel `GET /w/demo/cpu/20000` proving both `wasm-worker-0` and `wasm-worker-1` execute in parallel (`w0_reqs > 0 && w1_reqs > 0`), `/trap` + `/loop` + `/bad-cmd` isolation (`500` while Raft and `/w/demo/hello` stay `200`), live `v1 -> v2` upgrade, and `v3-broken` rollback.
- **4-Core Apple Silicon HVF Stress (`os/scripts/stress-smp.sh`):** Live deploy + concurrent multi-core user-worker CPU & trap storm alongside 76 WAL-compacted Raft writes and 3-node SIGKILL chaos.
