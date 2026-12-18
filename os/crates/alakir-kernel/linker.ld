ENTRY(_start)

KERNEL_VMA = 0xFFFFFF8000000000;

PHDRS {
    boot   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    text   PT_LOAD FLAGS(5); /* PF_R | PF_X */
    rodata PT_LOAD FLAGS(4); /* PF_R */
    data   PT_LOAD FLAGS(6); /* PF_R | PF_W */
}

SECTIONS {
    /* Physical entry loaded by QEMU virt at 0x4008_0000 (MMU initially off). */
    . = 0x40080000;

    .text.boot : ALIGN(4096) {
        __boot_start = .;
        KEEP(*(.text.boot))
        . = ALIGN(4096);
    } :boot

    .bss.boot (NOLOAD) : ALIGN(4096) {
        __boot_bss_start = .;
        KEEP(*(.bss.boot))
        . = ALIGN(4096);
        __boot_bss_end = .;
    } :boot

    /* Higher-half kernel in TTBR1_EL1 with strict 4 KiB W^X segment alignment. */
    __high_phys_start = ALIGN(4096);
    . = KERNEL_VMA + __high_phys_start;

    .text : AT(__high_phys_start) ALIGN(4096) {
        __text_start = .;
        *(.text .text.*)
        . = ALIGN(4096);
        __text_end = .;
    } :text

    .rodata : AT(ADDR(.rodata) - KERNEL_VMA) ALIGN(4096) {
        __rodata_start = .;
        *(.rodata .rodata.*)
        . = ALIGN(4096);
        __rodata_end = .;
    } :rodata

    .data : AT(ADDR(.data) - KERNEL_VMA) ALIGN(4096) {
        __data_start = .;
        *(.data .data.*)
        . = ALIGN(4096);
        __data_end = .;
    } :data

    .bss (NOLOAD) : AT(ADDR(.bss) - KERNEL_VMA) ALIGN(4096) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(4096);
        __bss_end = .;
        /* 64 KiB EL1 kernel stack */
        __stack_bottom = .;
        . += 0x10000;
        . = ALIGN(4096);
        __stack_top = .;
        __kernel_end = .;
    } :data

    /DISCARD/ : {
        *(.comment)
        *(.note.*)
        *(.eh_frame*)
    }
}
