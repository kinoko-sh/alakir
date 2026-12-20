# Slice 25: Hetzner CAX21 Real Cloud Hardware Support

Slice 25 bridges the final four hardware and networking gaps discovered from live inspection of a real **Hetzner Cloud CAX21** ARM64 server (Ampere Altra 4 vCPU, 8 GiB RAM, 76.3 GiB NVMe, KVM/QEMU + Ubuntu EDK II UEFI v2.7 in ACPI mode) so AlakirOS boots and serves traffic natively on bare cloud VMs with zero Linux involvement.

## 1. Real Hardware Audit (Hetzner CAX21)

Live inspection (`lspci -tv`, `/proc/iomem`, `lsblk`, `ip route`, `dmesg`) revealed four differences from QEMU's flat `virt` dev setup:

| Subsystem | QEMU Dev Default | Real Hetzner CAX21 |
|---|---|---|
| **PCIe Topology** | Flat Bus 0 | Multi-function `pcie-root-port` (`00:02.0..00:02.5`) -> Buses 1..6 (`virtio-net` Bus 1, `qemu-xhci` Bus 2, `virtio-console` Bus 3, `virtio-balloon` Bus 4, `virtio-rng` Bus 5, `virtio-scsi` Bus 6) |
| **Storage Device** | `virtio-blk-pci` (`1af4:1042`) | `virtio-scsi-pci` (`1af4:1048`) with `sr0` CD-ROM (target 0, peripheral type `0x05`) and `sda` 76.3 GiB disk (target 1, peripheral type `0x00`) |
| **Wall Clock (RTC)** | PL031 at `0x0901_0000` | Absent from `/proc/iomem` (ACPI-only EDK2); time available via UEFI `RuntimeServices->GetTime()` |
| **Networking** | `10.0.2.15/24`, gw `10.0.2.2` | `78.18.39.44/32` via DHCPv4 with RFC 3442 Option 121 (`172.31.1.1/32` on-link, `0.0.0.0/0 -> 172.31.1.1`) |

## 2. Architecture Changes (Zero `alloc`, Zero Kernel Bloat)

1. **Multi-Bus PCIe ECAM, Root-Port Isolation & GICv4 Mapping (`alakir-kernel/src/{mmu.rs,pci.rs,cap.rs,main.rs}`):**
   - `mmu.rs` maps 16 MiB PCIe ECAM (`0x40_1000_0000..+16 MiB`, Buses `0..15`), 16 MiB 32-bit PCI MMIO (`0x1000_0000..0x1100_0000`), and 256 KiB/CPU GICv3/v4 redistributors (handling Ampere Altra GIC-600 `GICR_TYPER.VLPIS == 1`).
   - `main.rs` runs `pci::probe_virtio_pci()` immediately after `TTBR1_EL1` init (before PMM/EL0 tests reclaim UEFI `BootServicesData`), quiescing all functions across Buses `0..15` (skipping Host Bridge `00:00.0` `class=0x0600`), deterministically enumerating Bus-0 Type-1 bridges (`pri=0, sec=b, sub=b`), and opening dedicated 1 MiB MMIO windows (512 KiB active + 512 KiB parked per bus, persistent across `virtio-scsi` fallback) ONLY for claimed VirtIO devices.
   - `SYS_MAP_MMIO` returns `device_id` in `x4` (`MappedMmio::device_id`) so Ring-3 `alakir-blkd` dispatches cleanly between `virtio-blk-pci` (`0x1042`) and `virtio-scsi-pci` (`0x1048`).
2. **Zero-`alloc` VirtIO 1.0 SCSI Backend (`alakir-blkd/src/main.rs`):**
   - Adds `StorageBackend::VirtioScsi` using `requestq` (`queue_idx = 2`), validating `sense_size == 96`, `cdb_size == 32`, and `max_sectors`, fitting 51-byte `VirtioScsiCmdReq` and 108-byte `VirtioScsiCmdResp` slots inside the existing single-page `DmaMeta` (`DMA_PAGES = 9` unchanged).
   - Probes `target in 0..=max_target` (config offset `30`) and `lun in 0..=max_lun` (config offset `32`) via `INQUIRY` (`0x12`, requiring exact `inq_buf[0] == 0x00` connected Direct-Access with verified `used.len`/`resid`), `TEST UNIT READY` (`0x00`), and `READ CAPACITY (16)` (`0x9E`/`0x10`, requiring 512 B logical sectors for GPT).
   - Executes async/sync `READ (16)` (`0x88`), `WRITE (16)` (`0x8A`), and universal `SYNCHRONIZE CACHE (10)` (`0x35`) with VirtIO 1.2 12-byte response-header validation, transparent `UNIT ATTENTION` retry, and RAII `pci.reset()` on drop under the exact same GPT `ALAKIR-DATA` partition isolation and flush-drain-barrier state machine.
3. **UEFI `GetTime()` UTC Handoff (`alakir-os-abi/src/boot.rs`, `alakir-uefi-boot`, `alakir-kernel/src/{fdt.rs,timer.rs}`):**
   - Replaces `AlakirBootInfo`'s reserved `u64` field (bytes `48..56`, covered by CRC32C) with `boot_unix_secs: u64` (backward-compatible `version = 1`; `0` when unused).
   - `BOOTAA64.EFI` validates `RuntimeServices` alignment, signature, `header_size`, and nullable `get_time`, calls `GetTime()` before `ExitBootServices`, validates exact Gregorian calendar dates (`1970..=9999`) + UEFI `timezone` (`-1440..=1440` or `0x07FF`), and seals `boot_unix_secs` into `AlakirBootInfo`.
   - `alakir-kernel/src/timer.rs` enforces `[2026..=2099]` plausibility bounds (`rtc=uefi-rtc`) and never touches PL031 MMIO (`0x0901_0000`) on ACPI-only UEFI boots even if `GetTime()` fails.
4. **Hetzner `/32` DHCPv4 + RFC 3442 Option 121 + On-Link Gateway ARP Shim (`alakir-os-abi/src/dns.rs`, `alakir-netd`):**
   - Enables `xarxa` `dhcpv4-options` + `dhcp-options-buf-size-512` (preventing truncation on verbose cloud DHCP ACKs) and requests Option `121` in DHCP `Parameter Request List`.
   - Concatenates split RFC 3396 Option 121 TLVs into a stack buffer and extracts `0.0.0.0/0` with strict RFC 3442 precedence over Option 3, draining stale default routes on every lease change/expiry.
   - For off-subnet `/32` gateways (`172.31.1.1`), `OnlinkGwState` + `VirtioNet` runs L2/ARP anti-spoofing checks (`eth_src == sha`, `tpa == self_ip`, strict unicast `op == 2`), rate-limits ARP replies (<= 1 per 100 ms), refreshes `xarxa`'s `NeighborCache`, re-probes every 30 s, and evicts stale MACs after 90 s for automatic router failover / live-migration recovery.

## 3. Verification (`os/scripts/test-qemu-hetzner.sh`)

- **Boot #1 & Boot #2:** Exact Hetzner CAX21 PCIe mirror (`00:02.0..00:02.5` `pcie-root-port` -> Bus 1 `virtio-net` MAC `92:00:0a:d7:ee:fc`, Bus 2 `qemu-xhci`, Bus 3 `virtio-serial`, Bus 4 `virtio-balloon`, Bus 5 `virtio-rng`, Bus 6 `virtio-scsi` with `scsi-cd` target 0 + GPT FAT32 `scsi-hd` target 1), booting via EDK2 UEFI (zero `-kernel`), asserting `rtc=uefi-rtc`, 4/4 SMP, `virtio-scsi-pci ready (target=1, ...)`, `mode=gpt`, 20 SQL rows persisted across cold UEFI reboot, and untouched MBR/Primary+Backup GPT/ESP.
- **Boot #3 (Wire-Level `/32` L2 Harness):** Connects QEMU `virtio-net-pci` via `-netdev socket` to a Python Hetzner L2 switch that leases `78.18.39.44/32` with ONLY RFC 3442 Option 121 (no Option 3), verifies AlakirOS's ARP probe for `172.31.1.1`, verifies AlakirOS's ARP reply to `172.31.1.1`, verifies external (`1.1.1.1`) ICMP Echo Reply routed to router MAC `fe:00:00:00:01:01`, and completes full TCP HTTP `GET /health` (`200 OK`) and `POST /shutdown` (`200 OK`) over the `/32` link.
