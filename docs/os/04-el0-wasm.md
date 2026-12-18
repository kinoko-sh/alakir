# Slice 04 — Unprivileged EL0 `wasm-sys` (`wasmtime` `no_std` Pulley) & First Wasm Actor

## Goal

Run **`wasmtime` 42 (`no_std`, Pulley bytecode, zero RWX/JIT pages)** inside a dedicated, unprivileged **EL0 process (`alakir-wasm-sys`)** with **zero hardware MMIO capabilities**, moving the HTTP counter application completely out of `netd` into a pure `wasm32-unknown-unknown` actor (`counter-actor.wasm`, zero host imports).

## Trust Boundaries

```text
Host HTTP  ──►  [EL0 netd]       virtio-net-pci BAR ONLY · ZERO disk/blkd caps!
                   │  IPC (#wasm + SHM_NET_WASM)
                   ▼
                [EL0 wasm-sys]   ZERO MMIO caps · ZERO Root caps!
                   │  wasmtime 42 (no_std Pulley, fuel=500k, mem=1MiB)
                   │  runs pure `counter-actor.cwasm` (zero host imports)
                   │  IPC (#blk badge=2 + SHM_WASM_BLK)
                   ▼
                [EL0 blkd]       virtio-blk-pci BAR ONLY · badge=2 -> blocks 4..8
```

## Components

- **`os/crates/alakir-os-abi` (`no_std`, zero deps):** Compact binary framing for `ActorInput` (`HttpRequest`, `BlockReadDone`, `BlockWriteDone`, `BlockFlushDone`) and `ActorCmd` (`BlockRead`, `BlockWrite`, `BlockFlush`, `ReplyHttp`, `Shutdown`), plus `netd <-> wasm-sys` shared-page HTTP IPC framing.
- **`os/actors/counter-actor` (`wasm32-unknown-unknown` `cdylib`):** Pure Elm-style Wasm actor exporting only `memory`, `alakir_alloc`, and `alakir_step`. Handles `GET /` (reads, increments, writes, flushes block 0 via `Cmd`s), `GET /loop` (intentional infinite loop to prove fuel-exhaustion sandboxing), `POST /shutdown`, and `404`/`405`.
- **`os/tools/wasm-aot` (host CLI):** Precompiles `.wasm` → `pulley64` `.cwasm` using `wasmtime` 42 with `consume_fuel(true)` and `signals_based_traps(false)` so AlakirOS never runs a JIT compiler or creates RWX pages.
- **`os/crates/alakir-wasm-sys` (EL0 binary):** Embeds `counter_actor.cwasm`, provides a tiny static `#[global_allocator]` + the 2 `wasmtime_tls_{get,set}` hooks, steps the Wasm actor with strict fuel & memory caps, dispatches `Block*` `Cmd`s to `blkd` over badged IPC, and recovers cleanly from Wasm traps (`500 wasm trap`).
- **Thin `alakir-netd`:** Drops `#blk` completely; forwards validated HTTP requests to `wasm-sys` over `#wasm` IPC.

## Proof of Done (2-Boot QEMU Suite)

1. All Slice 01/02/03 isolation, PCIe BAR, and HTTP DoS checks pass.
2. `wasm-sys` verifies it has **zero** `Mmio`/`DMA`/`Root` caps (`ERR_PERM`).
3. `GET /loop` triggers a real Wasmtime **out-of-fuel trap** → `wasm-sys` catches it cleanly, returns `HTTP 500`, and continues serving subsequent requests!
4. **Boot 1:** `GET /` → `alakir-os wasm counter=1`, second `GET /` → `counter=2`.
5. **Boot 2 (full reboot against same `disk.img`):** `GET /` → `alakir-os wasm counter=3`!
