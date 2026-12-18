# Slice 03 — PCIe ECAM `virtio-pci` BAR Isolation + EL0 `netd` (`embassy-rs/xarxa`)

## Goal

Replace shared-page `virtio-mmio` with **PCIe ECAM `virtio-pci`** so every hardware device (`virtio-blk-pci`, `virtio-net-pci`) receives its own page-isolated MMIO BAR (16 KiB BARs placed at a 64 KiB stride), and run an isolated Ring-3 **`alakir-netd`** using **`embassy-rs/xarxa`** (`no_std`, `no_alloc`, `deny(unsafe_code)` core, TCP CUBIC + SACK + Timestamps + DHCPv4) serving live HTTP traffic persisted via badged IPC to isolated Ring-3 **`alakir-blkd`**.

## Architecture & Security Boundaries

- **EL1 PCIe ECAM (`pci.rs`):** Scans Bus 0 (`0x40_1000_0000`) Type-0 endpoints for modern VirtIO-PCI devices (`1AF4:1042` block, `1AF4:1041` net), validates all 4 VirtIO capability windows (`COMMON`/`NOTIFY`/`ISR`/`DEVICE`) reside on the same BAR and fit inside the full 32/64-bit BAR size, assigns each device a unique 64 KiB-spaced BAR in `0x1000_0000+`, and **moves** each `KernelCap::Mmio` on `SYS_GRANT` so only one process owns a BAR. On driver exit or fault, EL1 disables PCI Memory Space + Bus Master.
- **DMA Trust-Boundary Note:** PCIe BARs isolate driver MMIO registers from each other via the CPU MMU, while Bus Master DMA isolation against a compromised driver requires pairing with `smmuv3` (planned for a follow-up IOMMU slice before running untrusted drivers).
- **Shared `alakir-virtio` crate:** Typed VirtIO-PCI 1.0+ transport (`CommonCfg`, 16-byte aligned `VirtqDesc`, `bar_bytes`-checked `notify()` and `device_cfg_*()`, `dsb sy`/`dmb sy` barriers, bounded reset loops) shared by both `alakir-blkd` and `alakir-netd`.
- **Per-client isolated `SharedPage`s in `blkd`:** `client` (`badge=1`, blocks `0..4`) and `netd` (`badge=2`, blocks `4..8`) each get their own `SharedMem` page; `blkd` zeroes its DMA bounce buffer before reads and verifies `used.id`/`used.len` so bytes can never leak across badges.
- **EL0 `alakir-netd` (`virtio-net-pci` + `xarxa`):**
  - Implements `xarxa_driver::Driver` over VirtIO-Net RX/TX queues (`tx_headroom = 0`, prepending the 12-byte `VirtioNetHdr` in DMA TX slots; RX backpressure when stash is empty).
  - Pre-allocates 4 `xarxa` TCP sockets once on stack-owned buffers (reused across connections, zero static aliasing).
  - Acquires IPv4 + gateway via **DHCPv4** on QEMU user-net, enforces strict `GET / HTTP/1.` routing (`404`/`405`/`431`, 2s idle deadline, immediate `CloseWait` reclaim), and quiesces VirtIO-Net before exiting on `POST /shutdown`.

## Proof of Done (2-Boot QEMU + Live HTTP & Hardening Suite)

1. All Slice 01/02 hardware fault, W^X, MMIO `SYS_WRITE`, and last-runnable deadlock checks pass under unforgeable `^EL1:` / `U| ` log separation.
2. Distinct PCIe BARs verified (`blk_bar != net_bar`).
3. **Boot 1:** 5× connect-and-close, `>1 KiB` header (`431`), `/favicon.ico` (`404`, no disk write), `GET /` → `counter=1` & `counter=2`, `POST /shutdown` → clean exit.
4. **Boot 2 (fresh reboot against same `disk.img`):** `GET /` → `counter=3`.
