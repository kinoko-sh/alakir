.section .text.boot, "ax"
.global _start

_start:
    // Preserve DTB pointer passed by QEMU in x0.
    mov x19, x0

    // If QEMU started us in EL2 (e.g. virtualization=on), drop to EL1.
    mrs x0, CurrentEL
    lsr x0, x0, #2
    cmp x0, #2
    b.ne 1f

    mov x0, #(1 << 31)          // HCR_EL2.RW = 1 (AArch64 EL1)
    msr hcr_el2, x0
    mov x0, #3                  // CNTHCTL_EL2: allow EL1 physical timer/counter
    msr cnthctl_el2, x0
    msr cntvoff_el2, xzr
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
    // Entry 0: 0x0000_0000 .. 0x3FFF_FFFF -> Device-nGnRnE, UXN=1, PXN=1, AF=1
    // Entry 1: 0x4000_0000 .. 0x7FFF_FFFF -> Normal WBWA, IS, UXN=1, AF=1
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

    // Ensure page table stores are visible to table walker before enabling MMU.
    dsb ishst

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

    // Explicitly initialize SCTLR_EL1 to clean ARMv8 RES1 baseline + M | C | I
    // (clears any stale/UNKNOWN firmware bits like WXN, EE, E0E, A).
    ldr x4, =0x30D01805
    msr sctlr_el1, x4
    isb

    // Jump to higher-half virtual address space (TTBR1_EL1).
    ldr x4, =__high_entry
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

    // Enter Rust kernel_main(dtb_paddr: u64).
    mov x0, x19
    bl  kernel_main

6:
    wfi
    b 6b

.section .bss.boot, "aw", @nobits
.balign 4096
__boot_l1_low:
    .space 4096
.balign 4096
__boot_l1_high:
    .space 4096
