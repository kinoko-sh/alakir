.section .text, "ax"
.balign 2048
.global __exception_vectors

.macro VECTOR target
    .balign 128
    b \target
.endm

__exception_vectors:
    // Current EL with SP0
    VECTOR el1_unhandled
    VECTOR el1_unhandled
    VECTOR el1_unhandled
    VECTOR el1_unhandled

    // Current EL with SPx
    VECTOR el1_sync_trap
    VECTOR el1_unhandled
    VECTOR el1_unhandled
    VECTOR el1_unhandled

    // Lower EL using AArch64 (EL0 -> EL1)
    VECTOR el0_sync_entry
    VECTOR el0_irq_entry
    VECTOR el1_unhandled
    VECTOR el1_unhandled

    // Lower EL using AArch32
    VECTOR el1_unhandled
    VECTOR el1_unhandled
    VECTOR el1_unhandled
    VECTOR el1_unhandled

el1_sync_trap:
    mrs x0, esr_el1
    mrs x1, far_el1
    mrs x2, elr_el1
    bl  el1_trap_handler
1:
    wfi
    b 1b

el1_unhandled:
    mrs x0, esr_el1
    mrs x1, far_el1
    mrs x2, elr_el1
    bl  el1_unhandled_handler
2:
    wfi
    b 2b

// TrapFrame layout (816 bytes, 16-byte aligned):
//   [0   .. 248)  x0 .. x30
//   [248 .. 256)  sp_el0
//   [256 .. 264)  elr_el1
//   [264 .. 272)  spsr_el1
//   [272 .. 280)  tpidr_el0
//   [280 .. 288)  fpcr
//   [288 .. 296)  fpsr
//   [296 .. 304)  _pad
//   [304 .. 816)  q0 .. q31

.macro SAVE_EL0_FRAME
    sub sp, sp, #816
    stp x0,  x1,  [sp, #0]
    stp x2,  x3,  [sp, #16]
    stp x4,  x5,  [sp, #32]
    stp x6,  x7,  [sp, #48]
    stp x8,  x9,  [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x19, [sp, #144]
    stp x20, x21, [sp, #160]
    stp x22, x23, [sp, #176]
    stp x24, x25, [sp, #192]
    stp x26, x27, [sp, #208]
    stp x28, x29, [sp, #224]
    str x30,      [sp, #240]

    mrs x0, sp_el0
    mrs x1, elr_el1
    mrs x2, spsr_el1
    mrs x3, tpidr_el0
    mrs x4, fpcr
    mrs x5, fpsr
    stp x0, x1, [sp, #248]
    stp x2, x3, [sp, #264]
    stp x4, x5, [sp, #280]
    // Initialize `TrapFrame._pad: u64` (avoid Rust UB on `*frame` copy) and reset EL1 FPCR.
    str xzr,    [sp, #296]
    msr fpcr,   xzr

    stp q0,  q1,  [sp, #304]
    stp q2,  q3,  [sp, #336]
    stp q4,  q5,  [sp, #368]
    stp q6,  q7,  [sp, #400]
    stp q8,  q9,  [sp, #432]
    stp q10, q11, [sp, #464]
    stp q12, q13, [sp, #496]
    stp q14, q15, [sp, #528]
    stp q16, q17, [sp, #560]
    stp q18, q19, [sp, #592]
    stp q20, q21, [sp, #624]
    stp q22, q23, [sp, #656]
    stp q24, q25, [sp, #688]
    stp q26, q27, [sp, #720]
    stp q28, q29, [sp, #752]
    stp q30, q31, [sp, #784]
.endm

el0_sync_entry:
    SAVE_EL0_FRAME
    mov x0, sp
    bl  el0_sync_handler
    cbnz x0, el0_exit_to_kernel
    b   el0_restore_and_eret

el0_irq_entry:
    SAVE_EL0_FRAME
    mov x0, sp
    bl  el0_irq_handler
    cbnz x0, el0_exit_to_kernel
    b   el0_restore_and_eret

el0_restore_and_eret:
    // Restore full EL0 state (SIMD + sysregs + GPRs) and return to EL0.
    ldp q0,  q1,  [sp, #304]
    ldp q2,  q3,  [sp, #336]
    ldp q4,  q5,  [sp, #368]
    ldp q6,  q7,  [sp, #400]
    ldp q8,  q9,  [sp, #432]
    ldp q10, q11, [sp, #464]
    ldp q12, q13, [sp, #496]
    ldp q14, q15, [sp, #528]
    ldp q16, q17, [sp, #560]
    ldp q18, q19, [sp, #592]
    ldp q20, q21, [sp, #624]
    ldp q22, q23, [sp, #656]
    ldp q24, q25, [sp, #688]
    ldp q26, q27, [sp, #720]
    ldp q28, q29, [sp, #752]
    ldp q30, q31, [sp, #784]

    ldp x0, x1, [sp, #248]
    ldp x2, x3, [sp, #264]
    ldp x4, x5, [sp, #280]
    msr sp_el0,    x0
    msr elr_el1,   x1
    msr spsr_el1,  x2
    msr tpidr_el0, x3
    msr fpcr,      x4
    msr fpsr,      x5

    ldp x0,  x1,  [sp, #0]
    ldp x2,  x3,  [sp, #16]
    ldp x4,  x5,  [sp, #32]
    ldp x6,  x7,  [sp, #48]
    ldp x8,  x9,  [sp, #64]
    ldp x10, x11, [sp, #80]
    ldp x12, x13, [sp, #96]
    ldp x14, x15, [sp, #112]
    ldp x16, x17, [sp, #128]
    ldp x18, x19, [sp, #144]
    ldp x20, x21, [sp, #160]
    ldp x22, x23, [sp, #176]
    ldp x24, x25, [sp, #192]
    ldp x26, x27, [sp, #208]
    ldp x28, x29, [sp, #224]
    ldr x30,      [sp, #240]
    add sp, sp, #816
    eret

el0_exit_to_kernel:
    // Restore default EL1 FPCR + callee-saved GPRs (x19..x30) + FP regs (d8..d15).
    msr fpcr, xzr
    ldr x1, =KERNEL_SAVED_SP
    ldr x1, [x1]
    mov sp, x1

    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp x25, x26, [sp, #48]
    ldp x27, x28, [sp, #64]
    ldp x29, x30, [sp, #80]
    ldp d8,  d9,  [sp, #96]
    ldp d10, d11, [sp, #112]
    ldp d12, d13, [sp, #128]
    ldp d14, d15, [sp, #144]
    add sp, sp, #160
    ret

// extern "C" fn enter_el0(frame: &TrapFrame) -> u64
.global enter_el0
enter_el0:
    // Save AAPCS64 EL1 callee-saved registers (x19..x30 + d8..d15).
    sub sp, sp, #160
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    stp x29, x30, [sp, #80]
    stp d8,  d9,  [sp, #96]
    stp d10, d11, [sp, #112]
    stp d12, d13, [sp, #128]
    stp d14, d15, [sp, #144]

    ldr x1, =KERNEL_SAVED_SP
    mov x2, sp
    str x2, [x1]

    // Load full EL0 state from TrapFrame pointer in x9 (zeroes SIMD/tpidr on fresh proc).
    mov x9, x0
    ldp q0,  q1,  [x9, #304]
    ldp q2,  q3,  [x9, #336]
    ldp q4,  q5,  [x9, #368]
    ldp q6,  q7,  [x9, #400]
    ldp q8,  q9,  [x9, #432]
    ldp q10, q11, [x9, #464]
    ldp q12, q13, [x9, #496]
    ldp q14, q15, [x9, #528]
    ldp q16, q17, [x9, #560]
    ldp q18, q19, [x9, #592]
    ldp q20, q21, [x9, #624]
    ldp q22, q23, [x9, #656]
    ldp q24, q25, [x9, #688]
    ldp q26, q27, [x9, #720]
    ldp q28, q29, [x9, #752]
    ldp q30, q31, [x9, #784]

    ldp x0, x1, [x9, #248]
    ldp x2, x3, [x9, #264]
    ldp x4, x5, [x9, #280]
    msr sp_el0,    x0
    msr elr_el1,   x1
    msr spsr_el1,  x2
    msr tpidr_el0, x3
    msr fpcr,      x4
    msr fpsr,      x5

    ldp x0,  x1,  [x9, #0]
    ldp x2,  x3,  [x9, #16]
    ldp x4,  x5,  [x9, #32]
    ldp x6,  x7,  [x9, #48]
    ldp x10, x11, [x9, #80]
    ldp x12, x13, [x9, #96]
    ldp x14, x15, [x9, #112]
    ldp x16, x17, [x9, #128]
    ldp x18, x19, [x9, #144]
    ldp x20, x21, [x9, #160]
    ldp x22, x23, [x9, #176]
    ldp x24, x25, [x9, #192]
    ldp x26, x27, [x9, #208]
    ldp x28, x29, [x9, #224]
    ldr x30,      [x9, #240]
    ldr x8,       [x9, #64]
    ldr x9,       [x9, #72]
    eret

.section .bss, "aw", @nobits
.balign 8
.global KERNEL_SAVED_SP
KERNEL_SAVED_SP:
    .quad 0
