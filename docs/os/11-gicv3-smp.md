# Slice 11 — GICv3 & AArch64 Multi-Core SMP

AlakirOS now boots and schedules EL0 capability processes across multiple AArch64 cores using **ARM GICv3** (system-register CPU interface `ICC_*_EL1` + per-CPU Redistributors `GICR`) and **PSCI 0.2+ `CPU_ON`/`CPU_OFF`**, verified on QEMU `virt` (`-accel tcg,thread=multi -smp 4`, `-smp 1`, 3-node cluster `-smp 2`) and **real Apple Silicon hardware virtualization (`-accel hvf -cpu host -smp 4`)**.

## Architecture

### 1. Topology Discovery (`fdt.rs` + `gic.rs`)
- On DTB boots (`x0 != 0` or `FDT_MAGIC` at `RAM_BASE`), `fdt::parse()` extracts hardware CPU MPIDRs from `/cpus/*/reg` and the PSCI conduit (`hvc` vs `smc`) from `/psci/method`.
- On raw ELF boots where QEMU sets `x0 = 0`, `gic::discover_cpus_from_gicr()` walks the hardware GICv3 Redistributor `GICR_TYPER[63:32]` aperture (`0x080A_0000`) until `GICR_TYPER.Last == 1`, discovering every CPU's exact MPIDR without probing arbitrary indices.
- `MAX_CPUS = 64` (no GICv2 8-CPU ceiling); guarded 64 KiB EL1 stacks are allocated **only** for discovered secondary CPUs in a dedicated VA window (`CPU_STACK_VA_BASE`) with a 64 KiB unmapped guard page below each stack. All `TTBR1_EL1` mappings (including full 64 KiB `GICD` and `N × 128 KiB` `GICR`) are frozen **before** `PSCI CPU_ON`.

### 2. Secondary Boot Trampoline (`boot.S` + `percpu.rs`)
- CPU 0 publishes the frozen W^X `TTBR1_EL1` root PA in `KERNEL_TTBR1_PA` and calls `PSCI_0_2_FN64_CPU_ON(mpidr, _secondary_start_phys, cpu_idx)`.
- `_secondary_start` drops EL2→EL1 (enabling `ICC_SRE_EL2`), configures `MAIR_EL1`/`TCR_EL1`/`CPACR_EL1`, enables the MMU using `__boot_l1_low`/`__boot_l1_high` (written by CPU 0 with MMU off so RAM is coherent), switches `TTBR1_EL1` to `KERNEL_TTBR1_PA` while executing in the `TTBR0` identity map (avoiding TLB-conflict aborts on real ARMv8 silicon), jumps to `__secondary_high_entry`, loads `TPIDR_EL1 = &PERCPU_TABLE[cpu_idx]` + its guarded 64 KiB stack, disables `TTBR0_EL1` (`EPD0 = 1`), initializes its local GICv3 redistributor + `ICC_*_EL1` interface, and enters `proc::secondary_entry_loop()`.
- `vectors.S` saves/restores `saved_sp` strictly via `[tpidr_el1, #0]` (`PerCpu::saved_sp`) — zero global `KERNEL_SAVED_SP`.

### 3. GICv3, Virtual Timer (`CNTV`), and Lost-Wakeup-Free Idle (`gic.rs`, `timer.rs`, `proc.rs`)
- **Virtual Timer (PPI 27, `CNTV_*_EL0`):** Used instead of `CNTP_*_EL0` (PPI 30) so 5 ms per-CPU hardware preemption works identically on QEMU TCG, Apple Silicon HVF, KVM, and bare-metal ARMv8.
- **Masked-`wfi` Idle Loop:** EL1 runs with `DAIF.I` permanently masked (zero nested EL1 IRQ complexity). Idle cores park in `wfi` with `DAIF.I = 1`; GICv3 SGI 0 (`IRQ_SGI_RESCHED`) wakes `wfi` even while masked, and `gic::drain_pending()` acknowledges/EOIs the SGI before re-checking the run queue.
- **Store→IPI Ordering:** Every reschedule IPI executes `dsb ishst; msr ICC_SGI1R_EL1, val; isb` after releasing `SCHED_LOCK`.

### 4. Multi-Core Scheduler & Lock Discipline (`spin.rs`, `uart.rs`, `rng.rs`, `proc.rs`)
- **Fair Ticket Spinlocks (`SpinLock<T>`):** `SCHED`, `UART_LOCK`, and `RNG` (`pmm` stays lock-free CAS). Lock order is strictly `SCHED → {UART, RNG}`.
- **Fast-Path Lockless I/O Syscalls:** While a process is `ProcState::Running { _cpu }`, its owning core has exclusive access to its `TrapFrame` and `PageTable`. `SYS_CLOCK_MS` takes zero locks; `SYS_WRITE` and `SYS_GETRANDOM` run without `SCHED_LOCK` (acquiring only `UART_LOCK` or `RNG`).
- **Whole-Line UART Anti-Spoofing:** `UART_LOCK` is held across each complete `kprintln!` line and each multi-page `SYS_WRITE` buffer, preventing cross-core line interleaving or `^EL1:` spoofing (with bounded try-lock + force-unlock on fatal panics).
- **Capability-Aware Deadlock & Clean SMP Shutdown:** `SYS_IPC_RECV` rejects blocking on an unshared self-endpoint with zero external `RIGHT_SEND` holders (`has_external_sender`), and `SYS_IPC_CALL`/`WAIT_EXIT` count `Running` processes on other cores (`has_other_active`). Root exit on *any* core sets `SHUTDOWN_FLAG`, broadcasts SGI 0 (`IRM = 1`), waits for all secondary cores to exit EL0 (`in_el0 == false`) before `quiesce_all_mmio()`, and parks all secondary cores via `PSCI_CPU_OFF` before `PSCI_SYSTEM_OFF`.

## Verification
- `os/scripts/test-qemu.sh`: Boot #1 runs `-machine virt,gic-version=3 -smp 4 -accel tcg,thread=multi` (verifying `4/4 CPUs online`, `smp_active_cpus >= 2`, `total_ipis >= 1`, plus all Slice 01–10 tests); Boot #2 runs `-smp 1` (verifying graceful single-core fallback and cold-reboot persistence).
- `os/scripts/test-qemu-cluster.sh`: 3-node mTLS Raft cluster running `-machine virt,gic-version=3 -smp 2 -accel tcg,thread=multi` per node.
- Apple Silicon HVF (`-machine virt,gic-version=3 -cpu host -accel hvf -smp 4`): verified `4/4 CPUs online`, `smp_active_cpus=4`, `total_ipis=39`, clean HTTP + `PSCI_CPU_OFF` shutdown on real ARMv8 hardware.
