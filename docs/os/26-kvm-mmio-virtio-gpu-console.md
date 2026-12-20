# Slice 26: Real-Silicon ARM64 KVM MMIO Safety & Live VirtIO-GPU VNC Console

Live deployment onto real **Hetzner Cloud CAX21** (Ampere Altra 4 vCPU, KVM/QEMU + Ubuntu EDK II UEFI) uncovered two real-hardware gaps that local Apple Silicon HVF testing could not observe:

1. **ARM64 KVM Sign-Extending & Writeback MMIO Load Quirk (`ldrsb` / `stur` / `ESR_EL2.ISV`):**
   - LLVM compiled `if (f0.r8(0x0E) & 0x80) != 0 { 8 } else { 1 }` in `pci::probe_virtio_pci` into `ldrsb w8, [x8]; cmn w8, #1; csinc w8, #8, wzr, le` (and emitted negative-offset `stur` on PL011 `UART_DR`).
   - Under real Ampere Altra Linux KVM, that sign-extending byte MMIO load returned `0x0000_0081` (`+129` unsigned) instead of `-127`, flipping `max_func` from `8` to `1` and hiding multi-function root ports `00:02.1..00:02.7` (including `virtio-rng` on Bus 5 and `virtio-scsi` on Bus 6).
   - **Fix:** Factored shared `alakir-kernel/src/mmio.rs` (`r8`/`w8`/`r16`/`w16`/`r32`/`w32`/`r64` with explicit unsigned, non-writeback `[addr]` inline asm matching Linux's `arch/arm64/include/asm/io.h`) and routed ALL EL1 MMIO (`pci.rs`, `rng.rs`, `gpu.rs`, `gic.rs`, `uart.rs`, `timer.rs`) plus EL0 `alakir-virtio` through explicit unsigned non-writeback instructions, with natural alignment validation (`common_off % 4`, `notify_off % 2`, `notify_mult % 2`, `device_off % 4`) for ARM64 `Device-nGnRnE` bars.
2. **Headless Cloud VNC Console (`virtio-gpu-pci` `1af4:1050` + UEFI `ClearScreen`):**
   - Hetzner Cloud exposes VNC via `virtio-gpu-pci` (`00:01.0`, discovered across all scanned PCIe buses `0..15`) rather than a raw PL011 serial port, and Ubuntu EDK II keeps the TianoCore BGRT splash visible until `ClearScreen()`.
   - **Fix:**
     - `BOOTAA64.EFI` validates 8-byte alignment/`header_size`/nullable `ConOut` function pointers, calls `ConOut->ClearScreen()`, runs one unified post-`GetTime()` `GetMemoryMap` probe with 16-descriptor slack growth, and prints detected `utc_secs` and raw `ram_mib`.
     - `alakir-kernel/src/gpu.rs` adds a zero-`alloc`, zero-`.bss`-bloat 640×480 (80×48 text, 5×7 ASCII font, `\t` expansion) VirtIO 1.0 GPU 2D console:
       - Dynamically allocates its `1`-page cache-line-padded `GpuDma` and `300`-page framebuffer from PMM's contiguous DMA zone ONLY when `virtio-gpu-pci` is present (0 bytes `.bss` cost when absent).
       - Uses an `80×48` (3,840 B) text cell grid with batched `Uart -> gpu::write_bytes_pair` mirroring and dirty-row-strip rasterization/transfer (`TRANSFER_TO_HOST_2D` + `RESOURCE_FLUSH`) so scrolling/bursts never copy 1.2 MiB per newline.
       - Enforces VirtIO 1.2 two-step `ACK`/`DRIVER` + `num_queues >= 1` + `VIRTIO_F_VERSION_1` negotiation, `dmb sy` before `avail.idx` + `dsb sy` before MMIO doorbell, `timer::uptime_ms()` deadline + `used.ring` `id == 0 && len >= 24` + `VIRTIO_GPU_RESP_OK_NODATA` checks, and fail-closed hardware reset + `pci::disable_bus_master` on any init/command failure or graceful shutdown (`gpu::quiesce()` after the final check-passed log).
     - On EL1 panic/trap, single-winner `PANIC_OWNER` CAS broadcasts `PANIC_HALT` + SGI to park all other SMP CPUs in `el0_irq_handler`/`el0_sync_handler`/`run_cpu_loop` before quiescing non-GPU PCI Bus Master devices, pinning the crimson panic banner on row 0, and rendering the exact newest 47 visual lines directly from `Uart`'s 16 KiB ring buffer (zero extra `.bss` copy buffer, zero 9-byte tail truncation, zero scrolling). Production builds halt cleanly for VNC inspection; `test-hooks` builds power off immediately so CI fails fast.

## Live Cloud Verification

- Booted live on **Hetzner CAX21 (`78.18.47.141`)**: 4/4 Ampere Altra CPUs, 4096 MiB RAM, `timer_hz=25000000`, `rtc=uefi-rtc`, live 640×480 VirtIO-GPU console, VirtIO-SCSI NVMe GPT `ALAKIR-DATA`, `/32` DHCPv4 + RFC 3442 Option 121 + `172.31.1.1` ARP shim, ICMP ping, HTTP `:8080 /raft/status`, `psql` `:5432` (`CREATE TABLE`, `INSERT`, `SELECT`, `\d`), and Ring-3 TLS 1.3 mTLS `:8443` (`TLS_CHACHA20_POLY1305_SHA256`, `wal_seq=3`).
