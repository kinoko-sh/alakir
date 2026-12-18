# Slice 05 — Async Ring IPC (`SYS_NOTIFY`, Payload-Inline SPSC Rings) & Concurrent EL0 Pipeline

## Goal

Eliminate synchronous request-at-a-time head-of-line blocking across the async `netd` -> `wasm-sys` -> `blkd` pipeline (while preserving crash-safe flush barrier ordering and Slice 02 sync `client` compatibility) with minimal EL1 surface (~30 LoC):
- **`netd`** never blocks waiting for `wasm-sys` or disk I/O (8 concurrent TCP sockets).
- **`wasm-sys`** multiplexes concurrent HTTP requests and in-flight disk I/Os across non-blocking SPSC rings with safe reset quiesce.
- **`blkd`** drives up to 8 concurrent VirtIO-Blk DMA slots with a VirtIO-compliant **Flush Drain Barrier**.

## Architecture

```text
[EL0 netd (8 TCP sockets)]
   │  SHM_NET_WASM: payload-inline SPSC NetWasmChannel (depth 16, 9 pages)
   │  SYS_NOTIFY(#wasm, NETD_WASM_BADGE = 1<<0)
   ▼
[EL0 wasm-sys (wasmtime pulley64, zero MMIO, zero DMA)]
   │  - Correlates concurrent HTTP req_ids + host-scoped io_ids
   │  - Group-committing counter-actor (4 LBAs + instant /health, multi-Cmd batches)
   │  - Reset quiesce: never steps a fresh Store until orphaned blkd I/Os finish
   │  SHM_WASM_BLK: payload-inline SPSC WasmBlkChannel (depth 8, 17 pages)
   │  SYS_NOTIFY(#blk, WASM_BLK_BADGE = 2)  /  SYS_NOTIFY(#wasm, BLKD_WASM_BADGE = 1<<1)
   ▼
[EL0 blkd (virtio-blk-pci, QUEUE_SIZE=32, 8 private 4 KiB DMA slots)]
   - Submits batched concurrent VirtIO-Blk chains with a single doorbell notify
   - Flush drain barrier: holds Flush until all prior in-flight Writes complete
   - Still serves Slice 02 sync `client` (badge=1) via `ipc_recv` when idle
```

## Security Defenses Against Compromised Peers (`alakir-ring`)

1. **Zero EL1 ring parsing:** EL1 only maps `SharedMem` and ORs a 64-bit `notify_word` on `ProcSlot` — completely eliminating Linux `io_uring`'s kernel UAF/refcount/kworker attack surface.
2. **Payload-inline records:** no external slot pool or slot-lifecycle/aliasing races on timeout or trap.
3. **Private cursors & copy-once:** Producer tracks `local_tail`, Consumer tracks `local_head`; each reads the peer's cursor once (`Acquire`), rejects any `delta > CAPACITY` (`RingErr::CorruptPeer`), and copies plain-integer `#[repr(C)]` records into private memory (zero `&`/`&mut` aliasing over shared RAM; VirtIO hardware never DMAs directly from `SharedMem`).
4. **Per-badge quarantine & loud failure:** `blkd` quarantines a corrupt `wasm-sys` ring without crashing other clients; `SYS_NOTIFY` checks `(owner, owner_gen)` so dead peers immediately return `Err(SysError::NotFound)`.

## Proof of Done (Host Unit Tests + 2-Boot Parallel QEMU Suite)

1. Host unit tests pass for `alakir-ring` (FIFO, `u32::MAX` wraparound, 4 adversarial forged-index tests, 5k randomized interleavings), `alakir-heap` (5 tests), and `alakir-os-abi` (4 tests).
2. All Slice 01..04 isolation, RFC 9112 HTTP, and hostile Wasm sandbox probes pass.
3. **8-way parallel `GET /` burst:** all 8 concurrent clients receive unique monotonic `counter=3..10` (zero lost updates via group commit), and Boot 2 reads back `counter=11`.
4. **8-way parallel multi-LBA (`/slot/1..3`) + `/health` burst:** all 8 succeed concurrently (`slot1..3` = `{1, 2}`, `/health` = `ok`).
