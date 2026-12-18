# Slice 04 — Unprivileged EL0 `wasm-sys` (`wasmtime` `no_std` Pulley) & First Wasm Actor

## Goal

Run **`wasmtime` 42 (`no_std`, Pulley bytecode, zero RWX/JIT pages)** inside a dedicated, unprivileged **EL0 process (`alakir-wasm-sys`)** with **zero hardware MMIO capabilities**, moving the HTTP counter application completely out of `netd` into a pure `wasm32-unknown-unknown` actor (`counter-actor.wasm`, zero host imports).

## Trust Boundaries

```text
Host HTTP  ──►  [EL0 netd]       virtio-net-pci BAR ONLY · ZERO disk/blkd caps!
                   │  IPC (#wasm badge=1 + SHM_NET_WASM)
                   ▼
                [EL0 wasm-sys]   ZERO MMIO caps · ZERO Root caps!
                   │  wasmtime =42.0.2 (no_std Pulley, fuel=500k, mem=256KiB, memories=1, stack=64KiB)
                   │  runs pure `counter-actor.cwasm` (zero host imports, zero shutdown authority)
                   │  IPC (#blk badge=2 + SHM_WASM_BLK)
                   ▼
                [EL0 blkd]       virtio-blk-pci BAR ONLY · badge=2 -> blocks 4..8
```

## Components

- **`os/crates/alakir-os-abi` (`no_std`, zero deps, host unit-tested):** Compact binary framing for typed `ActorInput` (`HttpReq`, `BlockReadDone`, `BlockWriteDone`, `BlockFlushDone`) and `ActorCmd` (`BlockRead`, `BlockWrite`, `BlockFlush`, `ReplyHttp`), shared framing limits (`MAX_HTTP_BODY_LEN = 768`, `MAX_NET_IPC_REQ_LEN = 1024`), and `FmtBuf`. Zero machine-control/shutdown commands exist in the guest ABI.
- **`os/crates/alakir-heap` (`no_std`, zero deps, host unit-tested):** Strict-provenance, re-entrancy-guarded, first-fit coalescing `#[global_allocator]` over a static 4 MiB EL0 arena (splits both leading alignment padding and trailing slack).
- **`os/actors/counter-actor` (`wasm32-unknown-unknown` `cdylib`, `-zstack-size=16384`):** Pure Elm-style Wasm actor with an explicit `Phase` state machine exporting only `memory`, `alakir_alloc`, and `alakir_step`. Handles `GET /` (read → increment → write → flush via `ActorCmd`), `404`, and `405`. Hostile sandbox-probe routes (`/loop`, `/trap`, `/oom`, `/bad-cmd`, `/many-turns`, `/bad-ptr`) are compiled only under `--features test-hooks`.
- **`os/tools/wasm-aot` (host CLI):** Precompiles `.wasm` → `pulley64` `.cwasm` using `wasmtime =42.0.2` with `consume_fuel(true)`, `signals_based_traps(false)`, `wasm_multi_memory(false)`, and `max_wasm_stack(64 KiB)` so AlakirOS never runs a JIT compiler or creates RWX pages.
- **`os/crates/alakir-wasm-sys` (EL0 binary):** Embeds `counter_actor.cwasm`, enforces `badge == NETD_WASM_BADGE` on `#wasm`, steps the Wasm actor with zero per-request heap allocations and strict fuel/memory limits, resets the `Store` on every abnormal exit (trap, bounds violation, invalid command, turn exhaustion), and dispatches `Block*` `Cmd`s to `blkd` over badged IPC.
- **Thin `alakir-netd`:** Drops `#blk` completely; strictly parses HTTP/1.x request heads (`\r\n`, exact `HTTP/1.0`/`HTTP/1.1`, RFC 9112 §5.1 token validation, rejects `Transfer-Encoding` and non-zero/duplicate `Content-Length` while allowing bodyless `Content-Length: 0`), forwards `encode_http_input` frames to `wasm-sys` over `#wasm`, and fails loudly if `wasm-sys` exits. Test-only `POST /shutdown` lives exclusively behind `--features test-hooks` in `netd`.
  *(Hardware caveat: as noted in [03-pci-netd-xarxa.md](03-pci-netd-xarxa.md), without an SMMU/IOMMU yet, `netd`'s zero-disk isolation is enforced at the capability/CPU-MMU layer while `netd`/`blkd` hold raw PCIe Bus Master DMA; `wasm-sys` holds zero DMA.)*

## Proof of Done (Host Unit Tests + 2-Boot QEMU Suite)

1. Host unit tests pass for `alakir-heap` (coalescing, large alignment padding splits, re-entrancy, 10k-op stress) and `alakir-os-abi` (strict exact lengths, round-trips).
2. All Slice 01/02/03 isolation, PCIe BAR, badge-0 rejection on `#wasm`, and HTTP DoS/malformed-request checks pass.
3. `wasm-sys` verifies all 32 capability slots have **zero** `Mmio` caps (`SysError::Perm`), slots `4..32` are empty, and rejects both out-of-bounds reads and writes on `#blk`; `netd` verifies slots `3..32` are empty (no `Endpoint`, `Mmio`, or `SharedMem` caps).
4. Hostile sandbox probes verify `OutOfFuel` (5× consecutive + mid-run after `counter=1`), `UnreachableCodeReached`, `StoreLimits` `memory.grow` denial (`/oom`), `BadCmd`, `TooManyTurns`, and `Bounds` — every abort cleanly resets the `Store` without leaking heap memory or corrupting persisted disk state.
5. **Boot 1:** `GET /` → `alakir-os wasm counter=1`, mid-run `/loop` trap, second `GET /` → `counter=2`.
6. **Boot 2 (full reboot against same `disk.img`):** `GET /` → `alakir-os wasm counter=3`!
