.section .text.boot, "ax"
.global _start
.global _secondary_start

_start:
    // Preserve DTB/BootInfo pointer passed in x0, and track whether we entered at EL2 in x20.
    mov x19, x0
    mov x20, #0

    // If QEMU/UEFI started us in EL2 (e.g. virtualization=on), drop to EL1 cleanly with GICv3 SRE enabled.
    mrs x0, CurrentEL
    lsr x0, x0, #2
    cmp x0, #2
    b.ne 1f

    mov x20, #1                 // Record EL2 entry so kernel defaults PSCI conduit to SMC when no DTB exists

    msr cnthp_ctl_el2, xzr      // Disable EL2 physical timer before dropping to EL1
    msr vttbr_el2, xzr          // Clear Stage-2 translation root
    mov x0, #(1 << 31)          // HCR_EL2.RW = 1 (AArch64 EL1, E2H=0, IMO=0, FMO=0)
    msr hcr_el2, x0
    isb                         // Ensure E2H=0 takes effect before writing CNTHCTL_EL2
    mov x0, #3                  // CNTHCTL_EL2: allow EL1 physical timer/counter
    msr cnthctl_el2, x0
    msr cntvoff_el2, xzr
    msr cptr_el2, xzr           // Do not trap EL1/EL0 SIMD/FP to EL2
    mov x0, #0x9                // ICC_SRE_EL2: SRE=1 | Enable=1 (allow EL1 ICC_* access)
    msr S3_4_C12_C9_5, x0
    ldr x0, =0x30D00800         // Clean ARMv8 RES1 SCTLR_EL1 with M=C=I=A=EE=E0E=0
    msr sctlr_el1, x0
    isb
    mov x0, #0x3c5              // SPSR_EL2: EL1h, DAIF masked
    msr spsr_el2, x0
    adr x0, 1f
    msr elr_el2, x0
    eret

1:
    // Mask all interrupts during early boot and deny EL0 access to physical timer/counter.
    msr daifset, #0xf
    msr cntkctl_el1, xzr
    isb

    // Enable FP/SIMD in EL1 and EL0 (CPACR_EL1.FPEN = 0b11).
    mov x0, #(3 << 20)
    msr cpacr_el1, x0
    isb

    // Zero .bss.boot (boot page tables).
    adrp x0, __boot_bss_start
    add  x0, x0, :lo12:__boot_bss_start
    adrp x1, __boot_bss_end
    add  x1, x1, :lo12:__boot_bss_end
2:
    cmp x0, x1
    b.hs 3f
    str xzr, [x0], #8
    b 2b

3:
    // Populate temporary 1 GiB L1 block mappings for TTBR0 (identity) and TTBR1 (higher half).
    // Written with MMU off so secondary CPUs read coherent tables straight from RAM.
    // Entry 0: 0x0000_0000 .. 0x3FFF_FFFF -> Device-nGnRnE, UXN=1, PXN=1, AF=1
    // Entry 1: 0x4000_0000 .. 0x7FFF_FFFF -> Normal WBWA, IS, UXN=1, AF=1
    // Entries 2..4 (TTBR1 only): 0x8000_0000 .. 0x1_3FFF_FFFF -> temporary 4 GiB RAM window
    // so early boot can read DTB/BootInfo anywhere in up to 4 GiB RAM before `install_kernel_wx_tables`
    // replaces TTBR1_EL1 with exact `[RAM_BASE .. RAM_BASE + ram_size]` mappings.
    ldr x2, =0x0060000000000401
    ldr x3, =0x0040000040000705

    adrp x0, __boot_l1_low
    add  x0, x0, :lo12:__boot_l1_low
    str  x2, [x0, #0]
    str  x3, [x0, #8]

    adrp x1, __boot_l1_high
    add  x1, x1, :lo12:__boot_l1_high
    str  x2, [x1, #0]
    str  x3, [x1, #8]
    ldr  x3, =0x0060000080000705
    str  x3, [x1, #16]
    ldr  x3, =0x00600000C0000705
    str  x3, [x1, #24]
    ldr  x3, =0x0060000100000705
    str  x3, [x1, #32]

    // Ensure page table stores are visible in DRAM and invalidate any stale speculative D-cache
    // lines covering `.bss.boot` before enabling SCTLR_EL1 M/C bits.
    dsb sy
    mrs x4, ctr_el0
    ubfx x4, x4, #16, #4
    mov x5, #4
    lsl x5, x5, x4              // D-cache minimum line size
    adrp x6, __boot_bss_start
    add  x6, x6, :lo12:__boot_bss_start
    adrp x7, __boot_bss_end
    add  x7, x7, :lo12:__boot_bss_end
31:
    cmp x6, x7
    b.hs 32f
    dc ivac, x6
    add x6, x6, x5
    b 31b
32:
    dsb sy

    // MAIR_EL1: Attr0 = 0x00 (Device-nGnRnE), Attr1 = 0xFF (Normal WBWA)
    ldr x4, =0x000000000000FF00
    msr mair_el1, x4

    // TCR_EL1: 39-bit VA (T0SZ=25, T1SZ=25), 4 KiB granule (TG0=0, TG1=2), IS WBWA, IPS=40-bit
    ldr x4, =0x00000002B5193519
    msr tcr_el1, x4

    msr ttbr0_el1, x0
    msr ttbr1_el1, x1
    isb
    tlbi vmalle1
    dsb ish
    isb

    // Explicitly initialize SCTLR_EL1 to clean ARMv8 RES1 baseline + M | C | I.
    ldr x4, =0x30D01805
    msr sctlr_el1, x4
    isb

    // Jump to higher-half virtual address space (TTBR1_EL1).
    ldr x4, =__high_entry
    br  x4

// Physical entry point passed to PSCI_0_2_FN64_CPU_ON(mpidr, _secondary_start, cpu_idx).
// Runs with MMU initially off; receives logical `cpu_idx` in x0.
_secondary_start:
    mov x19, x0

    mrs x0, CurrentEL
    lsr x0, x0, #2
    cmp x0, #2
    b.ne 10f

    msr cnthp_ctl_el2, xzr
    msr vttbr_el2, xzr
    mov x0, #(1 << 31)          // HCR_EL2.RW = 1 (AArch64 EL1, E2H=0, IMO=0, FMO=0)
    msr hcr_el2, x0
    isb
    mov x0, #3                  // CNTHCTL_EL2: allow EL1 physical timer/counter
    msr cnthctl_el2, x0
    msr cntvoff_el2, xzr
    msr cptr_el2, xzr
    mov x0, #0x9                // ICC_SRE_EL2: SRE=1 | Enable=1
    msr S3_4_C12_C9_5, x0
    ldr x0, =0x30D00800         // Clean ARMv8 RES1 SCTLR_EL1 with M=C=I=A=EE=E0E=0
    msr sctlr_el1, x0
    isb
    mov x0, #0x3c5              // SPSR_EL2: EL1h, DAIF masked
    msr spsr_el2, x0
    adr x0, 10f
    msr elr_el2, x0
    eret

10:
    msr daifset, #0xf
    msr cntkctl_el1, xzr
    isb

    mov x0, #(3 << 20)
    msr cpacr_el1, x0
    isb

    ldr x4, =0x000000000000FF00
    msr mair_el1, x4

    ldr x4, =0x00000002B5193519
    msr tcr_el1, x4

    // Enable MMU using boot L1 tables (written by CPU 0 with MMU off -> coherent in RAM).
    adrp x0, __boot_l1_low
    add  x0, x0, :lo12:__boot_l1_low
    adrp x1, __boot_l1_high
    add  x1, x1, :lo12:__boot_l1_high
    msr ttbr0_el1, x0
    msr ttbr1_el1, x1
    isb
    tlbi vmalle1
    dsb ish
    isb

    ldr x4, =0x30D01805
    msr sctlr_el1, x4
    isb

    // MMU is now ON (cache-coherent!) while executing from TTBR0 identity map.
    // Load CPU 0's frozen W^X TTBR1_EL1 root through cacheable memory and switch TTBR1_EL1
    // BEFORE jumping high (eliminates TLB-conflict abort on real ARMv8 cores).
    ldr x0, =KERNEL_TTBR1_PA
    ldr x0, [x0]
    msr ttbr1_el1, x0
    isb
    tlbi vmalle1
    dsb ish
    isb

    ldr x4, =__secondary_high_entry
    br  x4

.section .text, "ax"
__high_entry:
    // Switch to higher-half EL1 stack.
    ldr x0, =__stack_top
    mov sp, x0

    // Zero kernel .bss (in higher-half VA).
    ldr x0, =__bss_start
    ldr x1, =__bss_end
4:
    cmp x0, x1
    b.hs 5f
    str xzr, [x0], #8
    b 4b

5:
    // Install exception vector table.
    ldr x0, =__exception_vectors
    msr vbar_el1, x0
    isb

    // Disable TTBR0 walks (EPD0=1) BEFORE zeroing TTBR0_EL1 to prevent speculative walks at PA 0.
    mrs x0, tcr_el1
    orr x0, x0, #(1 << 7)
    msr tcr_el1, x0
    isb
    msr ttbr0_el1, xzr
    isb
    tlbi vmalle1
    dsb ish
    isb

    // Enter Rust kernel_main(dtb_paddr: u64, booted_from_el2: u64).
    mov x0, x19
    mov x1, x20
    bl  kernel_main

6:
    wfi
    b 6b

__secondary_high_entry:
    // Load this CPU's PerCpu pointer into TPIDR_EL1 and switch to its guarded 64 KiB EL1 stack.
    ldr x1, =SECONDARY_PERCPU_PTRS
    ldr x0, [x1, x19, lsl #3]
    msr tpidr_el1, x0
    isb
    ldr x2, [x0, #8]            // PerCpu::stack_top (offset 8)
    mov sp, x2

    ldr x0, =__exception_vectors
    msr vbar_el1, x0
    isb

    // Disable TTBR0 walks (EPD0=1) BEFORE zeroing TTBR0_EL1.
    mrs x0, tcr_el1
    orr x0, x0, #(1 << 7)
    msr tcr_el1, x0
    isb
    msr ttbr0_el1, xzr
    isb
    tlbi vmalle1
    dsb ish
    isb

    // Enter Rust secondary_main(cpu_idx: u64).
    mov x0, x19
    bl  secondary_main

11:
    wfi
    b 11b

// Return the 64-bit physical address of `_secondary_start` via an ABS64 literal pool entry
// (avoids PC-relative ADRP overflow between high-half `.text` and low-half `.text.boot`).
.global secondary_start_phys
secondary_start_phys:
    ldr x0, =_secondary_start
    ret

.section .bss.boot, "aw", @nobits
.balign 4096
__boot_l1_low:
    .space 4096
.balign 4096
__boot_l1_high:
    .space 4096
