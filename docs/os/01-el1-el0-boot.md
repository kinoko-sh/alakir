# Slice 01 — EL1 Boot, W^X MMU, Exception Vectors & First EL0 Process

## Goal

Boot a minimal pure-Rust `aarch64-unknown-none` microkernel on QEMU `virt`, enable the AArch64 MMU with strict W^X permissions and EL1/EL0 isolation, drop into an unprivileged **EL0 (Ring 3)** binary via `eret`, handle `svc #0` syscalls, and prove hardware fault isolation when EL0 tries to read EL1 kernel memory.

## Crate Layout

Keeping the bare-metal crates outside the default host Cargo workspace members (or in a dedicated `os/` Cargo workspace) prevents `cargo test --workspace` on macOS/Linux from trying to compile `no_std` AArch64 assembly targets with host `std` flags, while keeping a single repo and clean `./os/test.sh` runner.

```text
os/
├── Cargo.toml                 # Dedicated bare-metal workspace (aarch64-unknown-none)
├── .cargo/config.toml         # Default target = aarch64-unknown-none, rust-lld linker
├── crates/
│   ├── alakir-syscall/        # Shared EL1 <-> EL0 syscall numbers & ABI constants (no_std)
│   ├── alakir-init/           # Tiny EL0 (Ring 3) init binary (prints via svc #0, fault test)
│   └── alakir-kernel/         # EL1 (Ring 0) microkernel: boot, UART, timer, MMU, vectors, syscalls
└── scripts/
    └── test-qemu.sh           # Builds EL0 init + EL1 kernel and runs QEMU assertions
```

## Memory Map (QEMU `virt`, 128 MiB RAM @ `0x4000_0000`, 39-bit VA 3-level 4 KiB pages)

- **EL1 Kernel in `TTBR1_EL1` (`0xFFFF_FF80_0000_0000 + paddr`, EL1-only, `UXN = 1`):**
  - `0xFFFF_FF80_0900_0000` (4 KiB): PL011 UART0 (Device-nGnRnE, RW, PXN+UXN)
  - `0xFFFF_FF80_4008_0000 ..`: Kernel `.text` (`RX`, `UXN=1`), `.rodata` (`RO`, `PXN=1, UXN=1`), `.data/.bss/stack` (`RW`, `PXN=1, UXN=1`)
  - Physical RAM pool: managed by 4 KiB frame allocator for page tables & EL0 address spaces
- **EL0 Process in `TTBR0_EL1` (completely private per process; ZERO kernel mappings exist in `TTBR0`):**
  - ELF `PT_LOAD` segments mapped at their declared user VAs (e.g. `0x0040_0000 ..`) with strict W^X:
    - `PF_X` → `RX` (`AP=11` EL0 RO, `UXN=0, PXN=1`)
    - `PF_R` → `RO` (`AP=11` EL0 RO, `UXN=1, PXN=1`)
    - `PF_W` → `RW` (`AP=01` EL0 RW, `UXN=1, PXN=1`)
  - `0x0000_0000_0080_0000` (16 KiB): EL0 user stack (`RW`, `UXN=1, PXN=1`)

## Minimal Syscall ABI (`svc #0`, AArch64 `x8` = syscall nr, `x0..x5` = args, `x0` = return)

- `SYS_WRITE (1)`: `(ptr, len)` — validates user buffer lies in EL0 mapped range, writes bytes to UART
- `SYS_CLOCK_MS (2)`: `()` — returns monotonic milliseconds from `CNTPCT_EL0 / CNTFRQ_EL0`
- `SYS_EXIT (3)`: `(code)` — terminates EL0 process cleanly and returns control to EL1 scheduler

## Proof of Done (Automated QEMU Tests)

1. **Happy path (EL0 Process 1):**
   - EL1 boots in `boot.S`, enables 39-bit W^X `TTBR1_EL1` MMU, parses embedded EL0 ELF, maps private `TTBR0_EL1`, drops to EL0 via `eret`.
   - EL0 Process 1 calls `SYS_CLOCK_MS` and `SYS_WRITE`, prints `EL0: hello from ring 3`, calls `SYS_EXIT(0)`.
   - EL1 logs `EL1: process 1 exited with code 0`.
2. **Hardware isolation test (EL0 Process 2 — fault probe):**
   - EL1 spawns a second EL0 process (separate `TTBR0_EL1`) that attempts to read an EL1 kernel address (`0xFFFF_FF80_4008_0000`).
   - Hardware MMU immediately traps with EL0 Data Abort (`ESR_EL1.EC = 0x24`).
   - EL1 exception vector catches it, prints `EL1: trapped EL0 fault`, terminates process 2 cleanly without crashing EL1, and powers off QEMU cleanly via PSCI `SYSTEM_OFF`.
