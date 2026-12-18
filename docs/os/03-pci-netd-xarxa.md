# Slice 03 — PCIe ECAM `virtio-pci` Isolation + EL0 `netd` (`embassy-rs/xarxa`)

## Goal

Replace shared-page `virtio-mmio` with **PCIe ECAM `virtio-pci`** so every hardware device (`virtio-blk-pci`, `virtio-net-pci`) lives in its own hardware-isolated 64 KiB BAR, and run an isolated Ring-3 **`alakir-netd`** using **`embassy-rs/xarxa`** (`no_std`, `no_alloc`, `#![forbid(unsafe_code)]`, TCP CUBIC + SACK + Timestamps + DHCPv4) serving live HTTP traffic persisted via badged IPC to isolated Ring-3 **`alakir-blkd`**.

## Architecture

- **EL1 PCIe ECAM (`pci.rs`):** Scans Bus 0 (`0x40_1000_0000`), locates modern VirtIO-PCI devices (`1AF4:1042` block, `1AF4:1041` net), walks PCI capability ID `0x09` (`COMMON`/`NOTIFY`/`ISR`/`DEVICE`), assigns each device a unique 64 KiB-aligned physical BAR in `0x1000_0000+`, enables Memory Space + Bus Master, and grants each BAR as a separate `KernelCap::Mmio`.
- **Shared `alakir-virtio` crate:** Typed VirtIO-PCI 1.0+ transport (`CommonCfg`, `VirtqDesc`/`VirtqAvail`/`VirtqUsed`, `dsb sy`/`dmb sy` barriers) shared by both `alakir-blkd` and `alakir-netd`.
- **Per-client isolated `SharedPage`s in `blkd`:** `client` (`badge=1`, blocks `0..4`) and `netd` (`badge=2`, blocks `4..8`) each get their own `SharedMem` page — zero shared RAM between clients.
- **EL0 `alakir-netd` (`virtio-net-pci` + `xarxa`):**
  - Implements `xarxa_driver::Driver` over VirtIO-Net RX/TX queues (`tx_headroom = 12` for `VirtioNetHdr`).
  - Acquires IPv4 + gateway via **DHCPv4** on QEMU user-net.
  - Listens on TCP `:8080`, increments & flushes a raw-block counter via `blkd` IPC on `GET /`, and exits cleanly on `POST /shutdown`.

## Proof of Done (2-Boot QEMU + Live `curl`)

1. All Slice 01/02 fault & capability isolation checks stay green.
2. **Boot 1:** `netd` acquires IP via DHCPv4; host `curl http://127.0.0.1:<port>/` returns `alakir-os counter=1`, second `curl` returns `counter=2`, `POST /shutdown` exits cleanly.
3. **Boot 2 (fresh reboot against same `disk.img`):** `curl` returns `alakir-os counter=3`.
