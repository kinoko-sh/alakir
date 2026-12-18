# AlakirOS — Pure-Wasm Microkernel Plan

AlakirOS eliminates Linux kernel and userspace CVE surfaces by running Alakir on a minimal pure-Rust **AArch64 EL1/EL0 microkernel** where hardware drivers, networking (`embassy-rs/xarxa`), TLS (`rustls`), and the Wasm runtime (`wasmtime`) all live in hardware MMU-isolated **EL0 (Ring 3)** processes, and core Alakir subsystems (`core-raft`, `safekeeper`, `pageserver`, `ingress`, `sql`) run as hot-upgradable resident Wasm actors.

---

## Architecture Boundaries

```text
┌────────────────────────────────────────────────────────────────────────┐
│ EL0 (Ring 3) · Hardware MMU-Isolated Processes                         │
│                                                                        │
│  supervisor (PID 1: caps, A/B superblock, Erlang upgrade watchdogs)    │
│  blkd       (virtio-blk-pci BAR only · 4 KiB badge-scoped Read/Write/Flush)│
│  netd       (virtio-net-pci BAR only · embassy-rs/xarxa TCP/UDP/DHCPv4)    │
│  tlsd       (rustls + node mTLS keys · zero MMIO)                          │
│  wasm-sys   (EL0 wasmtime · resident core-raft, safekeeper, pageserver)    │
│  wasm-user  (EL0 wasmtime · user Workers, DOs, Workflows · isolated)       │
├────────────────────────────────────────────────────────────────────────────┤
│ EL1 (Ring 0) · Minimal Rust Microkernel (MMU, PCIe BAR discovery, IPC)     │
│  AArch64 MMU (W^X, TTBR0/TTBR1) · FP/SIMD ctx switch · cap/IPC syscalls    │
└────────────────────────────────────────────────────────────────────────┘
```

### Core Design Rules
1. **Zero network/crypto/Wasm in Ring 0:** EL1 owns only MMU page tables, static ELF/PCIe BAR boot discovery, exception routing, physical page allocation, and capability-gated IPC (plus future `smmuv3` DMA isolation for Bus-Master drivers).
2. **seL4-style Capability Table:** Each EL0 process has a fixed kernel-owned `[Option<KernelCap>; 32]` table (`Root`, `Endpoint { owner, badge, rights }`, `Mmio`, `SharedMem`; plus `Irq`/`Quota` as drivers grow). EL1 stamps unforgeable `badge` values on delivered IPC messages.
3. **Zero-Filesystem Raw Block Storage:** `blkd` exposes only `Read`, `Write`, and `Flush` over 4 KiB blocks scoped by Region Capabilities. Crash safety uses A/B ping-pong slots (superblock, snapshots, `.cwasm` bundles) and CRC32C-chained 4 KiB-aligned append-only WALs.
4. **Erlang-like Live Upgrades:** System Wasm actors live in A/B module slots with a boot-image genesis fallback. Upgrades run `export_state -> migrate -> heartbeat watchdog`, auto-rolling back on trap or missed heartbeat.

---

## Stacked Slices

| Slice | Bookmark | Scope & QEMU Verification |
|---|---|---|
| **00** | `mcoll/os-00-plan` | Architecture & slice specs (`docs/os/`). |
| **01** | `mcoll/os-01-el1-el0-boot` | AArch64 EL1 boot, exception vectors, W^X MMU (TTBR0/TTBR1), `svc #0` syscalls, `eret` into EL0 init binary + negative fault isolation test in QEMU. |
| **02** | `mcoll/os-02-ipc-blkd` | Capability Handle Table, multi-process scheduler, synchronous badged IPC, `SharedMem`/`map_mmio`/`alloc_dma`/`spawn`, isolated EL0 `supervisor` + `blkd` (`virtio-blk`) + 3-boot persistence & isolation test. |
| **03** | `mcoll/os-03-pci-netd-xarxa` | PCIe ECAM + `virtio-pci` (64 KiB-spaced per-device 16 KiB BAR isolation, move-on-grant MMIO), isolated EL0 `netd` (`virtio-net-pci` + `embassy-rs/xarxa`) + 2-boot HTTP-to-`blkd` persistence & DoS checks. |
| **04** | `mcoll/os-04-el0-wasm` (+ `04b`/`04c`) | `alakir-os-abi` (binary) + `alakir-heap` + `wasmtime` (`no_std`, `pulley64`) inside unprivileged EL0 `wasm-sys` + first pure Wasm actor (`counter-actor`, zero host imports, zero shutdown authority). |
| **05** | `mcoll/os-05a-async-net-ring` + `mcoll/os-05b-async-blkd-concurrency` | EL1 `SYS_NOTIFY` + `alakir-ring` payload-inline lock-free SPSC rings, non-blocking `netd` (8 sockets), concurrent `blkd` (queue depth 8 + VirtIO Flush Drain Barrier), group-commit `counter-actor` + 8-way parallel QEMU tests. |
| **06** | `mcoll/os-06-gic-irqs-smp` | ARM GICv3 Timer & VirtIO IRQs (`wfi` idle + preemptive scheduling) + PSCI SMP multi-core (`netd`/`blkd`/`wasm-sys` in parallel). |
| **07** | `mcoll/os-07-erlang-upgrades` | EL0 `supervisor` A/B superblock + `SwapActor` (`ExportState` → `Migrate` → watchdog `Heartbeat`) with live upgrade & broken-v3 rollback QEMU test. |
| **08** | `mcoll/os-08-core-raft` | 1-node `core-raft` resident Wasm actor (`alakir-core::raft` + Chubby leases) over `blkd` WAL with reboot recovery QEMU test. |
| **09** | `mcoll/os-09-cluster-tlsd` | Isolated EL0 `tlsd` (`rustls` `no_std`) + 3-node QEMU Raft quorum, leader kill/re-election, and catch-up. |
