# Slice 06 — ARM GICv2 & Generic Timer Preemptive Scheduling

## Goal

Close the cooperative-only scheduling / fuel-only preemption gap by wiring QEMU `virt`'s **ARM GICv2** (`GICD` + `GICC`) and **ARM Generic Timer (`CNTP_*_EL0`, PPI 30)** into EL1 so hardware timer interrupts preempt CPU-bound EL0 processes every 5 ms while preserving full GPR + `NZCV` (`SPSR_EL1`) + SIMD/FP (`q0..q31`) + `TPIDR_EL0` state.

## Design

- **`gic.rs` (~65 LoC):** Maps `GICD_BASE = 0x0800_0000` (8 KiB) and `GICC_BASE = 0x0801_0000` (8 KiB) as `PagePerm::KernelDevice` in `TTBR1_EL1`, enables INTID 30 (EL1 Physical Timer PPI), and exposes `ack()` / `eoi()`.
- **`timer.rs`:** `arm_quantum_ms(5)` programs `CNTP_TVAL_EL0` and sets `CNTP_CTL_EL0.ENABLE = 1, IMASK = 0`; `disarm()` clears `ENABLE = 0` whenever EL1 leaves `enter_el0`.
- **`vectors.S`:** Wires the Lower-EL AArch64 IRQ vector (`el0_irq_entry`) using the exact same 816-byte `TrapFrame` save/restore sequence as `el0_sync_entry` (preserving `x0..x30`, `sp_el0`, `elr_el1`, `spsr_el1` including `NZCV`, `tpidr_el0`, `fpcr`, `fpsr`, and `q0..q31`). EL1 keeps `DAIF.I = 1` during trap handling so `with_sched` remains strictly non-re-entrant.
- **`proc.rs` (`el0_irq_handler`):** Acknowledges INTID 30, re-arms the next 5 ms quantum, EOIs GICv2, increments `PREEMPT_IRQS`, saves the preempted `TrapFrame`, and round-robin switches to the next `Ready` process (if any).

## Proof of Done (QEMU Suite)

1. **`INIT_MODE_PREEMPT_SPIN`:** An EL0 process runs a tight zero-syscall checksum loop (verifying GPR + `NZCV` + SIMD state integrity across preemption) and asserts hardware Timer IRQs actually fired (`preempt_irqs >= 1`) during the zero-syscall loop!
2. All Slice 01..05 isolation, RFC 9112 HTTP, hostile Wasm sandbox, and 8-way parallel concurrency + 2-boot persistence checks pass with hardware timer preemption continuously firing.
