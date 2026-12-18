.section .text, "ax"
.balign 2048
.global __exception_vectors

// Macro for 128-byte aligned vector table slot.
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
    VECTOR el1_unhandled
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

// TrapFrame layout (272 bytes, 16-byte aligned):
//   [0..248)   x0..x30
//   [248]      sp_el0
//   [256]      elr_el1
//   [264]      spsr_el1

el0_sync_entry:
    sub sp, sp, #272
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
    str x0, [sp, #248]
    str x1, [sp, #256]
    str x2, [sp, #264]

    // Call Rust el0_sync_handler(frame: &mut TrapFrame) -> u64.
    // Returns 0 to resume EL0, or non-zero to unwind back to enter_el0 caller.
    mov x0, sp
    bl  el0_sync_handler
    cbnz x0, el0_exit_to_kernel

    // Resume EL0 with updated TrapFrame.
    ldr x0, [sp, #248]
    ldr x1, [sp, #256]
    ldr x2, [sp, #264]
    msr sp_el0,   x0
    msr elr_el1,  x1
    msr spsr_el1, x2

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
    add sp, sp, #272
    eret

el0_exit_to_kernel:
    // Restore kernel stack saved by enter_el0; x0 carries the return status.
    ldr x1, =KERNEL_SAVED_SP
    ldr x1, [x1]
    mov sp, x1

    ldp x19, x20, [sp, #0]
    ldp x21, x22, [sp, #16]
    ldp x23, x24, [sp, #32]
    ldp x25, x26, [sp, #48]
    ldp x27, x28, [sp, #64]
    ldp x29, x30, [sp, #80]
    add sp, sp, #96
    ret

// extern "C" fn enter_el0(frame: &TrapFrame) -> u64
.global enter_el0
enter_el0:
    // Save EL1 callee-saved registers so we can cleanly return when EL0 exits/faults.
    sub sp, sp, #96
    stp x19, x20, [sp, #0]
    stp x21, x22, [sp, #16]
    stp x23, x24, [sp, #32]
    stp x25, x26, [sp, #48]
    stp x27, x28, [sp, #64]
    stp x29, x30, [sp, #80]

    ldr x1, =KERNEL_SAVED_SP
    mov x2, sp
    str x2, [x1]

    // Load EL0 state from TrapFrame pointer in x9.
    mov x9, x0
    ldr x0, [x9, #248]
    ldr x1, [x9, #256]
    ldr x2, [x9, #264]
    msr sp_el0,   x0
    msr elr_el1,  x1
    msr spsr_el1, x2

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
