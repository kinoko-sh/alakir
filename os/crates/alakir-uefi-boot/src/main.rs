#![cfg_attr(target_os = "uefi", no_std)]
#![cfg_attr(target_os = "uefi", no_main)]

#[cfg(not(target_os = "uefi"))]
fn main() {}

#[cfg(target_os = "uefi")]
mod uefi_entry {
    use core::arch::asm;
    use core::ffi::c_void;
    use core::mem::offset_of;
    use core::panic::PanicInfo;

    use alakir_os_abi::{AlakirBootInfo, BOOT_FLAG_UEFI};
    use alakir_uefi_boot::loader::{
        EFI_LOADER_DATA, MAX_LOAD_SEGMENTS, PAGE_SIZE, ParsedKernelElf, RAM_BASE,
        compute_contiguous_ram_size, compute_raw_contiguous_ram_size, efi_time_to_unix_secs,
        parse_kernel_elf, ranges_disjoint,
    };

    type EfiStatus = usize;
    type EfiHandle = *mut c_void;

    const EFI_SUCCESS: EfiStatus = 0;
    const EFI_LOAD_ERROR: EfiStatus = (1usize << 63) | 1;
    const EFI_INVALID_PARAMETER: EfiStatus = (1usize << 63) | 2;
    const EFI_UNSUPPORTED: EfiStatus = (1usize << 63) | 3;
    const EFI_BUFFER_TOO_SMALL: EfiStatus = (1usize << 63) | 5;
    const EFI_OUT_OF_RESOURCES: EfiStatus = (1usize << 63) | 9;

    const EFI_SYSTEM_TABLE_SIGNATURE: u64 = 0x5453_5953_2049_4249; // "IBI SYST"
    const EFI_BOOT_SERVICES_SIGNATURE: u64 = 0x5652_4553_544F_4F42; // "BOOTSERV"
    const EFI_RUNTIME_SERVICES_SIGNATURE: u64 = 0x5652_4553_544E_5552; // "RUNTSERV"
    const EFI_MEMORY_DESCRIPTOR_VERSION: u32 = 1;

    const ALLOCATE_ANY_PAGES: u32 = 0;
    const ALLOCATE_ADDRESS: u32 = 2;

    const EFI_FILE_MODE_READ: u64 = 0x0000_0000_0000_0001;
    const EFI_FILE_DIRECTORY: u64 = 0x0000_0000_0000_0010;

    const DTB_STAGING_PADDR: u64 = RAM_BASE + 0x1000; // 0x4000_1000
    const MAX_DTB_BYTES: usize = 508 * 1024; // fits inside [0x4000_1000 .. 0x4008_0000)
    const MAX_KERNEL_ELF_FILE_BYTES: u64 = 32 * 1024 * 1024;
    const FDT_MAGIC: u32 = 0xD00D_FEED;

    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct EfiGuid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const EFI_LOADED_IMAGE_PROTOCOL_GUID: EfiGuid = EfiGuid {
        data1: 0x5B1B_31A1,
        data2: 0x9562,
        data3: 0x11D2,
        data4: [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
    };

    const EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID: EfiGuid = EfiGuid {
        data1: 0x964E_5B22,
        data2: 0x6459,
        data3: 0x11D2,
        data4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
    };

    const EFI_FILE_INFO_ID: EfiGuid = EfiGuid {
        data1: 0x0957_6E92,
        data2: 0x6D3F,
        data3: 0x11D2,
        data4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
    };

    const EFI_DTB_TABLE_GUID: EfiGuid = EfiGuid {
        data1: 0xB1B6_21D5,
        data2: 0xF19C,
        data3: 0x41A5,
        data4: [0x83, 0x0B, 0xD9, 0x15, 0x2C, 0x69, 0xAA, 0xE0],
    };

    #[repr(C)]
    struct EfiTableHeader {
        signature: u64,
        revision: u32,
        header_size: u32,
        crc32: u32,
        reserved: u32,
    }

    #[repr(C)]
    struct EfiSimpleTextOutputProtocol {
        reset: Option<extern "efiapi" fn(*mut Self, u8) -> EfiStatus>,
        output_string: Option<extern "efiapi" fn(*mut Self, *const u16) -> EfiStatus>,
        test_string: *const c_void,
        query_mode: *const c_void,
        set_mode: *const c_void,
        set_attribute: *const c_void,
        clear_screen: Option<extern "efiapi" fn(*mut Self) -> EfiStatus>,
    }

    #[repr(C)]
    struct EfiConfigurationTable {
        vendor_guid: EfiGuid,
        vendor_table: *const c_void,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct EfiTime {
        year: u16,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
        pad1: u8,
        nanosecond: u32,
        timezone: i16,
        daylight: u8,
        pad2: u8,
    }

    #[repr(C)]
    struct EfiRuntimeServices {
        hdr: EfiTableHeader,
        get_time: Option<extern "efiapi" fn(*mut EfiTime, *mut c_void) -> EfiStatus>,
    }

    #[repr(C)]
    struct EfiSystemTable {
        hdr: EfiTableHeader,
        firmware_vendor: *const u16,
        firmware_revision: u32,
        console_in_handle: EfiHandle,
        con_in: *mut c_void,
        console_out_handle: EfiHandle,
        con_out: *mut EfiSimpleTextOutputProtocol,
        standard_error_handle: EfiHandle,
        std_err: *mut EfiSimpleTextOutputProtocol,
        runtime_services: *mut EfiRuntimeServices,
        boot_services: *mut EfiBootServices,
        number_of_table_entries: usize,
        configuration_table: *const EfiConfigurationTable,
    }

    #[repr(C)]
    struct EfiBootServices {
        hdr: EfiTableHeader,
        // Task Priority Services
        raise_tpl: *const c_void,
        restore_tpl: *const c_void,
        // Memory Services
        allocate_pages: extern "efiapi" fn(u32, u32, usize, *mut u64) -> EfiStatus,
        free_pages: extern "efiapi" fn(u64, usize) -> EfiStatus,
        get_memory_map: extern "efiapi" fn(
            *mut usize,
            *mut u8,
            *mut usize,
            *mut usize,
            *mut u32,
        ) -> EfiStatus,
        allocate_pool: *const c_void,
        free_pool: *const c_void,
        // Event & Timer Services
        create_event: *const c_void,
        set_timer: *const c_void,
        wait_for_event: *const c_void,
        signal_event: *const c_void,
        close_event: *const c_void,
        check_event: *const c_void,
        // Protocol Handler Services
        install_protocol_interface: *const c_void,
        reinstall_protocol_interface: *const c_void,
        uninstall_protocol_interface: *const c_void,
        handle_protocol: extern "efiapi" fn(EfiHandle, *const EfiGuid, *mut *mut c_void) -> EfiStatus,
        reserved: *const c_void,
        register_protocol_notify: *const c_void,
        locate_handle: *const c_void,
        locate_device_path: *const c_void,
        install_configuration_table: *const c_void,
        // Image Services
        load_image: *const c_void,
        start_image: *const c_void,
        exit: *const c_void,
        unload_image: *const c_void,
        exit_boot_services: extern "efiapi" fn(EfiHandle, usize) -> EfiStatus,
    }

    #[repr(C)]
    struct EfiLoadedImageProtocol {
        revision: u32,
        parent_handle: EfiHandle,
        system_table: *mut EfiSystemTable,
        device_handle: EfiHandle,
        file_path: *mut c_void,
        reserved: *mut c_void,
        load_options_size: u32,
        load_options: *mut c_void,
        image_base: *mut c_void,
        image_size: u64,
        image_code_type: u32,
        image_data_type: u32,
        unload: *const c_void,
    }

    #[repr(C)]
    struct EfiSimpleFileSystemProtocol {
        revision: u64,
        open_volume: extern "efiapi" fn(*mut Self, *mut *mut EfiFileProtocol) -> EfiStatus,
    }

    #[repr(C)]
    struct EfiFileProtocol {
        revision: u64,
        open: extern "efiapi" fn(
            *mut Self,
            *mut *mut EfiFileProtocol,
            *const u16,
            u64,
            u64,
        ) -> EfiStatus,
        close: extern "efiapi" fn(*mut Self) -> EfiStatus,
        delete: *const c_void,
        read: extern "efiapi" fn(*mut Self, *mut usize, *mut c_void) -> EfiStatus,
        write: *const c_void,
        get_position: *const c_void,
        set_position: *const c_void,
        get_info: extern "efiapi" fn(
            *mut Self,
            *const EfiGuid,
            *mut usize,
            *mut c_void,
        ) -> EfiStatus,
    }

    #[repr(C, align(8))]
    struct AlignedFileInfo([u8; 512]);

    #[repr(C, align(16))]
    struct AlignedMapBuf([u8; 32768]);

    /// Plain physical handoff descriptor consumed by the stack-free MMU-off assembly trampoline.
    #[repr(C, align(16))]
    struct PostExitPlan {
        low_reserved: u64,                  // offset 0
        dtb_src: u64,                       // offset 8
        dtb_len: u64,                       // offset 16
        seg_count: u64,                     // offset 24
        entry_paddr: u64,                   // offset 32
        target_end: u64,                    // offset 40
        boot_info: [u8; 64],                // offset 48..112
        segs: [[u64; 4]; MAX_LOAD_SEGMENTS], // offset 112: [src_pa, dst_pa, file_size, mem_size]
    }

    const _: () = {
        assert!(offset_of!(PostExitPlan, low_reserved) == 0);
        assert!(offset_of!(PostExitPlan, dtb_src) == 8);
        assert!(offset_of!(PostExitPlan, dtb_len) == 16);
        assert!(offset_of!(PostExitPlan, seg_count) == 24);
        assert!(offset_of!(PostExitPlan, entry_paddr) == 32);
        assert!(offset_of!(PostExitPlan, target_end) == 40);
        assert!(offset_of!(PostExitPlan, boot_info) == 48);
        assert!(offset_of!(PostExitPlan, segs) == 112);
    };

    static mut MEM_MAP_BUF: AlignedMapBuf = AlignedMapBuf([0u8; 32768]);
    static mut POST_EXIT_PLAN: PostExitPlan = PostExitPlan {
        low_reserved: 0,
        dtb_src: 0,
        dtb_len: 0,
        seg_count: 0,
        entry_paddr: 0,
        target_end: 0,
        boot_info: [0u8; 64],
        segs: [[0u64; 4]; MAX_LOAD_SEGMENTS],
    };

    fn con_print(con_out: *mut EfiSimpleTextOutputProtocol, msg: &str) {
        if con_out.is_null() || !(con_out as usize).is_multiple_of(8) {
            return;
        }
        let Some(output_string) = (unsafe { (*con_out).output_string }) else {
            return;
        };
        let mut utf16 = [0u16; 128];
        let mut i = 0usize;
        for b in msg.bytes() {
            if i + 2 >= utf16.len() {
                utf16[i] = 0;
                output_string(con_out, utf16.as_ptr());
                i = 0;
            }
            if b == b'\n' {
                utf16[i] = b'\r' as u16;
                i += 1;
            }
            utf16[i] = b as u16;
            i += 1;
        }
        utf16[i] = 0;
        output_string(con_out, utf16.as_ptr());
    }

    fn con_print_u64(con_out: *mut EfiSimpleTextOutputProtocol, mut val: u64) {
        let mut buf = [0u8; 20];
        let mut i = buf.len();
        if val == 0 {
            con_print(con_out, "0");
            return;
        }
        while val > 0 {
            i -= 1;
            buf[i] = b'0' + (val % 10) as u8;
            val /= 10;
        }
        if let Ok(s) = core::str::from_utf8(&buf[i..]) {
            con_print(con_out, s);
        }
    }

    #[inline]
    fn align_up(v: u64, align: u64) -> u64 {
        (v + (align - 1)) & !(align - 1)
    }

    enum DtbProbe {
        NotPresent,
        Valid(*const u8, usize),
        InvalidOrOversized,
    }

    /// Locate an FDT/DTB table in UEFI's `ConfigurationTable`.
    unsafe fn find_uefi_dtb(st: &EfiSystemTable) -> DtbProbe {
        if st.configuration_table.is_null() || st.number_of_table_entries == 0 {
            return DtbProbe::NotPresent;
        }
        let count = st.number_of_table_entries.min(256);
        let tables = unsafe { core::slice::from_raw_parts(st.configuration_table, count) };
        for tbl in tables {
            if tbl.vendor_guid == EFI_DTB_TABLE_GUID && !tbl.vendor_table.is_null() {
                let ptr = tbl.vendor_table as *const u8;
                let hdr = unsafe { core::slice::from_raw_parts(ptr, 8) };
                let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                let size = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
                if magic == FDT_MAGIC && (40..=MAX_DTB_BYTES).contains(&size) {
                    return DtbProbe::Valid(ptr, size);
                }
                return DtbProbe::InvalidOrOversized;
            }
        }
        DtbProbe::NotPresent
    }

    /// Copy parsed `PT_LOAD` segments to their physical load addresses and zero `.bss` tails
    /// (only called BEFORE `ExitBootServices` when `[RAM_BASE .. target_end)` is explicitly reserved).
    unsafe fn load_elf_segments(elf_base: *const u8, parsed: &ParsedKernelElf) {
        for i in 0..parsed.count {
            let seg = parsed.segments[i];
            let dst = seg.phys_addr as *mut u8;
            if seg.file_size > 0 {
                let src = unsafe { elf_base.add(seg.file_offset) };
                unsafe { core::ptr::copy_nonoverlapping(src, dst, seg.file_size) };
            }
            let bss_len = (seg.mem_size as usize).saturating_sub(seg.file_size);
            if bss_len > 0 {
                unsafe { core::ptr::write_bytes(dst.add(seg.file_size), 0, bss_len) };
            }
        }
    }

    /// Clean & invalidate D-cache lines to Point of Coherency (`dc civac`) for `[start, start+len)`.
    #[inline(never)]
    unsafe fn clean_invalidate_dcache_range(start: u64, len: u64) {
        if len == 0 {
            return;
        }
        let ctr: u64;
        unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags)) };
        let dmin_line = ((ctr >> 16) & 0xF) as u32;
        let line_size = 4u64 << dmin_line;
        let mut addr = start & !(line_size - 1);
        let end = start.saturating_add(len);
        while addr < end {
            unsafe {
                asm!("dc civac, {}", in(reg) addr, options(nostack, preserves_flags));
            }
            addr = addr.saturating_add(line_size);
        }
        unsafe { asm!("dsb sy", options(nostack, preserves_flags)) };
    }

    /// Stack-free, caller-saved-only AArch64 MMU-off trampoline:
    /// 1. Masks DAIF and disables `SCTLR_ELx.{M,C,I}` (EL2 or EL1; halts on unexpected EL).
    ///    On EL2, also initializes `SCTLR_EL1` to clean ARMv8 RES1 MMU-off (`0x30D0_0800`).
    /// 2. With MMU OFF (so UEFI's `TTBR0`/RO-code tables are no longer active):
    ///    - If `plan.low_reserved == 0`, copies all `PT_LOAD` segments + zeros `.bss` tails +
    ///      copies DTB to `0x4000_1000`.
    ///    - Copies the 64-byte CRC32C-sealed `AlakirBootInfo` to `0x4000_0000`.
    /// 3. Invalidates D-cache (`dc ivac`) over `[0x4000_0000 .. plan.target_end)` with `M=0, C=0`
    ///    so no prior speculative D-cache refill can shadow `.bss.boot` or kernel data when
    ///    `alakir-kernel::_start` re-enables `SCTLR_EL1.{M,C}=1`.
    /// 4. Executes `dsb sy; ic ialluis; dsb sy; isb`, sets `x0 = 0x4000_0000`, and branches to
    ///    `plan.entry_paddr` (`0x4008_0000`).
    #[inline(never)]
    unsafe fn disable_mmu_copy_and_jump(plan_pa: u64) -> ! {
        unsafe {
            asm!(
                "msr daifset, #0xf",
                "isb",
                "dsb sy",
                "ic ialluis",
                "dsb sy",
                "isb",
                // Check CurrentEL (must be EL2 or EL1; halt otherwise)
                "mrs x9, CurrentEL",
                "lsr x9, x9, #2",
                "cmp x9, #2",
                "b.ne 1f",
                // EL2 path: initialize SCTLR_EL1 cleanly before disabling SCTLR_EL2.{M,C,I}
                "movz x10, #0x0800",
                "movk x10, #0x30D0, lsl #16",
                "msr sctlr_el1, x10",
                "isb",
                "mrs x10, sctlr_el2",
                "bic x10, x10, #(1 << 0)",
                "bic x10, x10, #(1 << 2)",
                "bic x10, x10, #(1 << 12)",
                "dsb sy",
                "msr sctlr_el2, x10",
                "isb",
                "tlbi alle2",
                "ic ialluis",
                "dsb sy",
                "isb",
                "b 2f",
                // EL1 path
                "1:",
                "cmp x9, #1",
                "b.eq 11f",
                "10:",
                "wfe",
                "b 10b",
                "11:",
                "mrs x10, sctlr_el1",
                "bic x10, x10, #(1 << 0)",
                "bic x10, x10, #(1 << 2)",
                "bic x10, x10, #(1 << 12)",
                "dsb sy",
                "msr sctlr_el1, x10",
                "isb",
                "tlbi vmalle1",
                "ic ialluis",
                "dsb sy",
                "isb",
                // MMU is now OFF. x15 = &POST_EXIT_PLAN (already cleaned to PoC).
                "2:",
                "ldr x9, [x15, #0]",        // low_reserved
                "cbnz x9, 5f",
                // Copy PT_LOAD segments & zero .bss tails (plan.segs at offset 112)
                "ldr x10, [x15, #24]",      // seg_count
                "add x11, x15, #112",       // seg cursor
                "3:",
                "cbz x10, 4f",
                "ldr x12, [x11, #0]",       // src_pa
                "ldr x13, [x11, #8]",       // dst_pa
                "ldr x14, [x11, #16]",      // file_size
                "ldr x16, [x11, #24]",      // mem_size
                "sub x16, x16, x14",        // bss_len
                "31:",
                "cbz x14, 32f",
                "ldrb w17, [x12], #1",
                "strb w17, [x13], #1",
                "sub x14, x14, #1",
                "b 31b",
                "32:",
                "cbz x16, 33f",
                "strb wzr, [x13], #1",
                "sub x16, x16, #1",
                "b 32b",
                "33:",
                "add x11, x11, #32",
                "sub x10, x10, #1",
                "b 3b",
                // Copy optional DTB from dtb_src -> 0x4000_1000
                "4:",
                "ldr x12, [x15, #8]",       // dtb_src
                "ldr x14, [x15, #16]",      // dtb_len
                "movz x13, #0x1000",
                "movk x13, #0x4000, lsl #16", // DTB_STAGING_PADDR = 0x4000_1000
                "41:",
                "cbz x14, 5f",
                "ldrb w17, [x12], #1",
                "strb w17, [x13], #1",
                "sub x14, x14, #1",
                "b 41b",
                // Always write 64-byte AlakirBootInfo (plan.boot_info at offset 48) -> 0x4000_0000
                "5:",
                "add x12, x15, #48",
                "movz x13, #0x4000, lsl #16", // BOOT_INFO_PADDR = 0x4000_0000
                "mov x14, #8",
                "51:",
                "ldr x17, [x12], #8",
                "str x17, [x13], #8",
                "sub x14, x14, #1",
                "cbnz x14, 51b",
                // Invalidate D-cache (dc ivac) over [0x4000_0000 .. plan.target_end) with M=0,C=0
                // so no stale speculative D-cache lines survive when boot.S enables MMU+caches.
                "dsb sy",
                "mrs x9, ctr_el0",
                "ubfx x9, x9, #16, #4",
                "mov x10, #4",
                "lsl x10, x10, x9",         // cache line size
                "movz x12, #0x4000, lsl #16",
                "ldr x13, [x15, #40]",      // target_end
                "6:",
                "cmp x12, x13",
                "b.hs 7f",
                "dc ivac, x12",
                "add x12, x12, x10",
                "b 6b",
                "7:",
                "dsb sy",
                "ic ialluis",
                "dsb sy",
                "isb",
                "ldr x1, [x15, #32]",       // entry_paddr = 0x4008_0000
                "movz x0, #0x4000, lsl #16", // x0 = BOOT_INFO_PADDR = 0x4000_0000
                "br x1",
                in("x15") plan_pa,
                options(noreturn)
            );
        }
    }

    struct PageAlloc {
        pa: u64,
        pages: usize,
    }

    impl PageAlloc {
        const EMPTY: Self = Self { pa: 0, pages: 0 };
        fn free(&mut self, bs: &EfiBootServices) {
            if self.pa != 0 && self.pages > 0 {
                (bs.free_pages)(self.pa, self.pages);
                self.pa = 0;
                self.pages = 0;
            }
        }
        fn end(&self) -> u64 {
            self.pa.saturating_add((self.pages as u64) * PAGE_SIZE)
        }
    }

    #[unsafe(no_mangle)]
    extern "efiapi" fn efi_main(
        image_handle: EfiHandle,
        system_table: *mut EfiSystemTable,
    ) -> EfiStatus {
        if system_table.is_null() || !(system_table as usize).is_multiple_of(8) {
            return EFI_INVALID_PARAMETER;
        }
        let st = unsafe { &*system_table };
        if st.hdr.signature != EFI_SYSTEM_TABLE_SIGNATURE
            || (st.hdr.header_size as usize) < core::mem::size_of::<EfiSystemTable>()
        {
            return EFI_UNSUPPORTED;
        }
        let con_out = st.con_out;
        let bs_ptr = st.boot_services;
        if bs_ptr.is_null() || !(bs_ptr as usize).is_multiple_of(8) {
            return EFI_UNSUPPORTED;
        }
        let bs = unsafe { &*bs_ptr };
        if bs.hdr.signature != EFI_BOOT_SERVICES_SIGNATURE
            || (bs.hdr.header_size as usize) < core::mem::size_of::<EfiBootServices>()
        {
            return EFI_UNSUPPORTED;
        }

        if !con_out.is_null() && (con_out as usize).is_multiple_of(8) {
            let clear = unsafe { (*con_out).clear_screen };
            if let Some(f) = clear {
                let _ = f(con_out);
            }
        }
        con_print(con_out, "AlakirOS UEFI Boot Stub (BOOTAA64.EFI)\n");

        // 1. Open EFI_LOADED_IMAGE_PROTOCOL to locate our boot ESP device handle & own image bounds.
        let mut loaded_img_raw: *mut c_void = core::ptr::null_mut();
        let status = (bs.handle_protocol)(
            image_handle,
            &EFI_LOADED_IMAGE_PROTOCOL_GUID,
            &mut loaded_img_raw,
        );
        if status != EFI_SUCCESS || loaded_img_raw.is_null() {
            con_print(con_out, "ERR: LoadedImage protocol unavailable\n");
            return EFI_LOAD_ERROR;
        }
        let loaded_img = unsafe { &*(loaded_img_raw as *const EfiLoadedImageProtocol) };
        let self_start = loaded_img.image_base as u64;
        let self_end = self_start.saturating_add(loaded_img.image_size);

        // 2. Open EFI_SIMPLE_FILE_SYSTEM_PROTOCOL on the boot partition and open `\EFI\ALAKIR\KERNEL.ELF`.
        let mut sfs_raw: *mut c_void = core::ptr::null_mut();
        let status = (bs.handle_protocol)(
            loaded_img.device_handle,
            &EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID,
            &mut sfs_raw,
        );
        if status != EFI_SUCCESS || sfs_raw.is_null() {
            con_print(con_out, "ERR: SimpleFileSystem protocol unavailable\n");
            return EFI_LOAD_ERROR;
        }
        let sfs = sfs_raw as *mut EfiSimpleFileSystemProtocol;
        let mut root: *mut EfiFileProtocol = core::ptr::null_mut();
        let status = unsafe { ((*sfs).open_volume)(sfs, &mut root) };
        if status != EFI_SUCCESS || root.is_null() {
            con_print(con_out, "ERR: OpenVolume failed\n");
            return EFI_LOAD_ERROR;
        }

        const KERNEL_PATH_UTF16: [u16; 23] = [
            b'\\' as u16, b'E' as u16, b'F' as u16, b'I' as u16, b'\\' as u16, b'A' as u16,
            b'L' as u16, b'A' as u16, b'K' as u16, b'I' as u16, b'R' as u16, b'\\' as u16,
            b'K' as u16, b'E' as u16, b'R' as u16, b'N' as u16, b'E' as u16, b'L' as u16,
            b'.' as u16, b'E' as u16, b'L' as u16, b'F' as u16, 0,
        ];
        let mut kfile: *mut EfiFileProtocol = core::ptr::null_mut();
        let status = unsafe {
            ((*root).open)(
                root,
                &mut kfile,
                KERNEL_PATH_UTF16.as_ptr(),
                EFI_FILE_MODE_READ,
                0,
            )
        };
        if status != EFI_SUCCESS || kfile.is_null() {
            con_print(con_out, "ERR: \\EFI\\ALAKIR\\KERNEL.ELF not found\n");
            unsafe { ((*root).close)(root) };
            return EFI_LOAD_ERROR;
        }

        // 3. Query kernel file metadata via 8-byte-aligned EFI_FILE_INFO buffer (UEFI 2.10 §13.5.16).
        let mut info_buf = AlignedFileInfo([0u8; 512]);
        let mut info_sz = info_buf.0.len();
        let status = unsafe {
            ((*kfile).get_info)(
                kfile,
                &EFI_FILE_INFO_ID,
                &mut info_sz,
                info_buf.0.as_mut_ptr() as *mut c_void,
            )
        };
        if status != EFI_SUCCESS || info_sz < 82 {
            con_print(con_out, "ERR: GetInfo(KERNEL.ELF) failed\n");
            unsafe {
                ((*kfile).close)(kfile);
                ((*root).close)(root);
            }
            return EFI_LOAD_ERROR;
        }
        let file_size = u64::from_le_bytes(info_buf.0[8..16].try_into().unwrap());
        let file_attr = u64::from_le_bytes(info_buf.0[72..80].try_into().unwrap());
        if (file_attr & EFI_FILE_DIRECTORY) != 0
            || !(64..=MAX_KERNEL_ELF_FILE_BYTES).contains(&file_size)
        {
            con_print(con_out, "ERR: KERNEL.ELF is a directory or size out of bounds\n");
            unsafe {
                ((*kfile).close)(kfile);
                ((*root).close)(root);
            }
            return EFI_LOAD_ERROR;
        }

        // 4. Read KERNEL.ELF into a UEFI-allocated staging buffer.
        let mut dtb_alloc = PageAlloc::EMPTY;
        let mut low_alloc = PageAlloc::EMPTY;
        let mut dyn_map_alloc = PageAlloc::EMPTY;

        let elf_pages = (align_up(file_size, PAGE_SIZE) / PAGE_SIZE) as usize;
        let mut elf_pa: u64 = 0;
        let status = (bs.allocate_pages)(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, elf_pages, &mut elf_pa);
        if status != EFI_SUCCESS || elf_pa == 0 {
            con_print(con_out, "ERR: AllocatePages(KERNEL.ELF) failed\n");
            unsafe {
                ((*kfile).close)(kfile);
                ((*root).close)(root);
            }
            return EFI_OUT_OF_RESOURCES;
        }
        let mut elf_alloc = PageAlloc {
            pa: elf_pa,
            pages: elf_pages,
        };

        let total_len = file_size as usize;
        let mut read_off = 0usize;
        while read_off < total_len {
            let rem = total_len - read_off;
            let mut chunk = rem;
            let dst = unsafe { (elf_alloc.pa as *mut u8).add(read_off) as *mut c_void };
            let st_rd = unsafe { ((*kfile).read)(kfile, &mut chunk, dst) };
            if st_rd != EFI_SUCCESS || chunk == 0 || chunk > rem {
                con_print(con_out, "ERR: Read(KERNEL.ELF) failed\n");
                unsafe {
                    ((*kfile).close)(kfile);
                    ((*root).close)(root);
                }
                elf_alloc.free(bs);
                return EFI_LOAD_ERROR;
            }
            read_off += chunk;
        }
        unsafe {
            ((*kfile).close)(kfile);
            ((*root).close)(root);
        }

        let elf_slice = unsafe { core::slice::from_raw_parts(elf_alloc.pa as *const u8, total_len) };
        let parsed = match parse_kernel_elf(elf_slice) {
            Ok(p) => p,
            Err(_) => {
                con_print(con_out, "ERR: Invalid KERNEL.ELF header or segments\n");
                elf_alloc.free(bs);
                return EFI_LOAD_ERROR;
            }
        };

        let target_end = align_up(parsed.max_paddr, PAGE_SIZE);
        let target_pages = ((target_end - RAM_BASE) / PAGE_SIZE) as usize;

        // If a bottom-up UEFI allocator placed `elf_alloc` inside `[RAM_BASE .. target_end)`,
        // relocate it to a higher buffer before attempting to reserve `[RAM_BASE .. target_end)`.
        if !ranges_disjoint(RAM_BASE, target_end, elf_alloc.pa, elf_alloc.end()) {
            let mut high_pa: u64 = 0;
            if (bs.allocate_pages)(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, elf_pages, &mut high_pa)
                == EFI_SUCCESS
                && high_pa != 0
                && ranges_disjoint(
                    RAM_BASE,
                    target_end,
                    high_pa,
                    high_pa.saturating_add((elf_pages as u64) * PAGE_SIZE),
                )
            {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        elf_alloc.pa as *const u8,
                        high_pa as *mut u8,
                        total_len,
                    );
                }
                elf_alloc.free(bs);
                elf_alloc = PageAlloc {
                    pa: high_pa,
                    pages: elf_pages,
                };
            } else {
                if high_pa != 0 {
                    (bs.free_pages)(high_pa, elf_pages);
                }
                con_print(con_out, "ERR: KERNEL.ELF staging overlaps load range\n");
                elf_alloc.free(bs);
                return EFI_LOAD_ERROR;
            }
        }

        // 5. Try to reserve `[0x4000_0000 .. target_end)` BEFORE staging DTB or printing more,
        //    so subsequent allocations stay outside the kernel load range.
        let mut low_pa = RAM_BASE;
        let low_reserved = (bs.allocate_pages)(
            ALLOCATE_ADDRESS,
            EFI_LOADER_DATA,
            target_pages,
            &mut low_pa,
        ) == EFI_SUCCESS;
        if low_reserved {
            low_alloc = PageAlloc {
                pa: low_pa,
                pages: target_pages,
            };
        }

        // 6. Optional firmware DTB (EFI_DTB_TABLE_GUID) — stage into UEFI memory with loud warning on issue.
        let mut dtb_len: usize = 0;
        match unsafe { find_uefi_dtb(st) } {
            DtbProbe::Valid(dtb_src, len) => {
                let dtb_pages = (align_up(len as u64, PAGE_SIZE) / PAGE_SIZE) as usize;
                let mut pa = 0u64;
                if (bs.allocate_pages)(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, dtb_pages, &mut pa)
                    == EFI_SUCCESS
                    && pa != 0
                {
                    unsafe { core::ptr::copy_nonoverlapping(dtb_src, pa as *mut u8, len) };
                    dtb_alloc = PageAlloc {
                        pa,
                        pages: dtb_pages,
                    };
                    dtb_len = len;
                } else {
                    con_print(con_out, "WARN: EFI_DTB_TABLE_GUID allocation failed; skipping DTB\n");
                }
            }
            DtbProbe::InvalidOrOversized => {
                con_print(con_out, "WARN: EFI_DTB_TABLE_GUID invalid or >508 KiB; skipping DTB\n");
            }
            DtbProbe::NotPresent => {}
        }

        // Verify our own image, stack, and staging buffers are strictly disjoint from `[RAM_BASE .. target_end)`.
        let cur_sp: u64;
        unsafe { asm!("mov {}, sp", out(reg) cur_sp, options(nomem, nostack, preserves_flags)) };
        let stack_lo = cur_sp.saturating_sub(64 * 1024);
        let stack_hi = cur_sp.saturating_add(64 * 1024);

        if !ranges_disjoint(RAM_BASE, target_end, self_start, self_end)
            || !ranges_disjoint(RAM_BASE, target_end, stack_lo, stack_hi)
            || !ranges_disjoint(RAM_BASE, target_end, elf_alloc.pa, elf_alloc.end())
            || (dtb_alloc.pa != 0
                && !ranges_disjoint(RAM_BASE, target_end, dtb_alloc.pa, dtb_alloc.end()))
        {
            con_print(con_out, "ERR: UEFI image/staging overlaps kernel load range\n");
            dtb_alloc.free(bs);
            low_alloc.free(bs);
            elf_alloc.free(bs);
            return EFI_LOAD_ERROR;
        }

        if low_reserved {
            unsafe {
                load_elf_segments(elf_alloc.pa as *const u8, &parsed);
                if dtb_len > 0 && dtb_alloc.pa != 0 {
                    core::ptr::copy_nonoverlapping(
                        dtb_alloc.pa as *const u8,
                        DTB_STAGING_PADDR as *mut u8,
                        dtb_len,
                    );
                }
            }
        }

        con_print(con_out, "Loaded KERNEL.ELF (");
        con_print_u64(con_out, file_size / 1024);
        con_print(con_out, " KiB, ");
        con_print_u64(con_out, parsed.count as u64);
        con_print(con_out, " PT_LOAD segs); probing time + memmap...\n");

        // Sample UTC wall-clock time from UEFI RuntimeServices->GetTime() BEFORE ExitBootServices
        // so cloud VMs without a PL031 RTC (e.g. Hetzner CAX21 ACPI) still have exact UTC time.
        let mut boot_unix_secs: u64 = 0;
        if !st.runtime_services.is_null()
            && (st.runtime_services as usize).is_multiple_of(8)
        {
            let rt = unsafe { &*st.runtime_services };
            if rt.hdr.signature == EFI_RUNTIME_SERVICES_SIGNATURE
                && (rt.hdr.header_size as usize) >= core::mem::size_of::<EfiRuntimeServices>()
                && let Some(get_time) = rt.get_time
            {
                let mut t = EfiTime::default();
                if get_time(&mut t, core::ptr::null_mut()) == EFI_SUCCESS
                    && let Some(secs) = efi_time_to_unix_secs(
                        t.year, t.month, t.day, t.hour, t.minute, t.second, t.timezone,
                    )
                {
                    boot_unix_secs = secs;
                }
            }
        }

        // Single unified pre-exit GetMemoryMap probe AFTER GetTime(): dynamically grow the buffer
        // whenever the map overflows OR leaves fewer than 16 descriptors of headroom for final
        // console output + ExitBootServices retries, then report the raw contiguous RAM size.
        let mut map_buf_ptr = unsafe { core::ptr::addr_of_mut!(MEM_MAP_BUF.0) as *mut u8 };
        let mut map_buf_cap = core::mem::size_of::<AlignedMapBuf>();
        let mut probe_ram_mib: u64 = 0;
        {
            let mut probe_sz = map_buf_cap;
            let mut probe_key = 0usize;
            let mut probe_dsz = 0usize;
            let mut probe_dver = 0u32;
            let mut st_probe = (bs.get_memory_map)(
                &mut probe_sz,
                map_buf_ptr,
                &mut probe_key,
                &mut probe_dsz,
                &mut probe_dver,
            );
            let min_slack = probe_dsz.max(64).saturating_mul(16);
            if st_probe == EFI_BUFFER_TOO_SMALL
                || (st_probe == EFI_SUCCESS && map_buf_cap.saturating_sub(probe_sz) < min_slack)
            {
                let need_bytes = align_up(probe_sz.saturating_add(min_slack) as u64, PAGE_SIZE);
                let need_pages = (need_bytes / PAGE_SIZE) as usize;
                let mut pa = 0u64;
                if (bs.allocate_pages)(ALLOCATE_ANY_PAGES, EFI_LOADER_DATA, need_pages, &mut pa)
                    != EFI_SUCCESS
                    || pa == 0
                    || !ranges_disjoint(
                        RAM_BASE,
                        target_end,
                        pa,
                        pa.saturating_add(need_bytes),
                    )
                {
                    if pa != 0 {
                        (bs.free_pages)(pa, need_pages);
                    }
                    con_print(con_out, "ERR: AllocatePages(MemoryMap) failed\n");
                    dtb_alloc.free(bs);
                    low_alloc.free(bs);
                    elf_alloc.free(bs);
                    return EFI_OUT_OF_RESOURCES;
                }
                dyn_map_alloc = PageAlloc {
                    pa,
                    pages: need_pages,
                };
                map_buf_ptr = pa as *mut u8;
                map_buf_cap = need_bytes as usize;
                probe_sz = map_buf_cap;
                st_probe = (bs.get_memory_map)(
                    &mut probe_sz,
                    map_buf_ptr,
                    &mut probe_key,
                    &mut probe_dsz,
                    &mut probe_dver,
                );
            }
            if st_probe == EFI_SUCCESS && probe_dver == EFI_MEMORY_DESCRIPTOR_VERSION {
                let sl = unsafe { core::slice::from_raw_parts(map_buf_ptr, probe_sz) };
                if let Some(det) = compute_raw_contiguous_ram_size(sl, probe_dsz) {
                    probe_ram_mib = det / (1024 * 1024);
                }
            }
        }
        con_print(con_out, "UEFI utc_secs=");
        con_print_u64(con_out, boot_unix_secs);
        con_print(con_out, " ram_mib=");
        con_print_u64(con_out, probe_ram_mib);
        con_print(con_out, " low_res=");
        con_print_u64(con_out, u64::from(low_reserved));
        con_print(con_out, " dtb=");
        con_print_u64(con_out, dtb_len as u64);
        con_print(con_out, "\n");

        // 7. GetMemoryMap + ExitBootServices retry loop.
        //    Per UEFI 2.10 §7.4, once ExitBootServices has been invoked, NO other boot services
        //    (ConOut, FreePages, etc.) may be called even if ExitBootServices returns an error!
        let mut ram_size: u64 = 0;
        let mut exited = false;
        let mut exit_attempted = false;
        for _ in 0..8 {
            let mut map_size = map_buf_cap;
            let mut map_key: usize = 0;
            let mut desc_size: usize = 0;
            let mut desc_ver: u32 = 0;
            let st_mm = (bs.get_memory_map)(
                &mut map_size,
                map_buf_ptr,
                &mut map_key,
                &mut desc_size,
                &mut desc_ver,
            );
            if st_mm != EFI_SUCCESS || desc_ver != EFI_MEMORY_DESCRIPTOR_VERSION {
                if !exit_attempted {
                    con_print(con_out, "ERR: GetMemoryMap failed or unsupported descriptor version\n");
                    dyn_map_alloc.free(bs);
                    dtb_alloc.free(bs);
                    low_alloc.free(bs);
                    elf_alloc.free(bs);
                    return EFI_LOAD_ERROR;
                }
                break;
            }
            let map_slice = unsafe { core::slice::from_raw_parts(map_buf_ptr, map_size) };
            let Some(detected) = compute_contiguous_ram_size(map_slice, desc_size) else {
                if !exit_attempted {
                    con_print(con_out, "ERR: Contiguous UEFI RAM < 128 MiB\n");
                    dyn_map_alloc.free(bs);
                    dtb_alloc.free(bs);
                    low_alloc.free(bs);
                    elf_alloc.free(bs);
                    return EFI_LOAD_ERROR;
                }
                break;
            };
            if RAM_BASE.saturating_add(detected) < target_end {
                if !exit_attempted {
                    con_print(con_out, "ERR: Kernel exceeds contiguous UEFI RAM\n");
                    dyn_map_alloc.free(bs);
                    dtb_alloc.free(bs);
                    low_alloc.free(bs);
                    elf_alloc.free(bs);
                    return EFI_LOAD_ERROR;
                }
                break;
            }
            ram_size = detected;
            exit_attempted = true;
            let st_exit = (bs.exit_boot_services)(image_handle, map_key);
            if st_exit == EFI_SUCCESS {
                exited = true;
                break;
            }
            if st_exit != EFI_INVALID_PARAMETER {
                break;
            }
        }
        if !exited {
            if !exit_attempted {
                con_print(con_out, "ERR: ExitBootServices failed\n");
                dyn_map_alloc.free(bs);
                dtb_alloc.free(bs);
                low_alloc.free(bs);
                elf_alloc.free(bs);
                return EFI_LOAD_ERROR;
            }
            // Boot Services may be partially torn down; halt cleanly without calling UEFI services.
            loop {
                unsafe { asm!("msr daifset, #0xf", "wfe") };
            }
        }

        // === Boot Services are GONE — mask interrupts immediately ===
        unsafe { asm!("msr daifset, #0xf", "isb", options(nomem, nostack, preserves_flags)) };

        // Populate static POST_EXIT_PLAN (inside our own image) for the stack-free MMU-off trampoline.
        let dtb_paddr = if dtb_len > 0 { DTB_STAGING_PADDR } else { 0 };
        let boot_info = AlakirBootInfo::new_with_time(
            RAM_BASE,
            ram_size,
            dtb_paddr,
            dtb_len as u64,
            BOOT_FLAG_UEFI,
            boot_unix_secs,
        );
        let plan_ptr = core::ptr::addr_of_mut!(POST_EXIT_PLAN);
        unsafe {
            (*plan_ptr).low_reserved = u64::from(low_reserved);
            (*plan_ptr).dtb_src = dtb_alloc.pa;
            (*plan_ptr).dtb_len = dtb_len as u64;
            (*plan_ptr).seg_count = parsed.count as u64;
            (*plan_ptr).entry_paddr = parsed.entry_paddr;
            (*plan_ptr).target_end = target_end;
            (*plan_ptr).boot_info = boot_info.to_bytes();
            for i in 0..parsed.count {
                let seg = parsed.segments[i];
                (*plan_ptr).segs[i] = [
                    elf_alloc.pa.saturating_add(seg.file_offset as u64),
                    seg.phys_addr,
                    seg.file_size as u64,
                    seg.mem_size,
                ];
            }
        }

        // Clean & invalidate to Point of Coherency (`dc civac`):
        // 1. Our own loaded EFI image `[self_start .. self_end)` (including POST_EXIT_PLAN and
        //    `disable_mmu_copy_and_jump` code, since UEFI PE loaders only clean to PoU!).
        // 2. If `low_reserved`: all pre-loaded kernel segments + DTB in `[0x4000_0000 .. target_end)`.
        // 3. If `!low_reserved`: the ELF + DTB staging buffers so MMU-off reads see coherent RAM.
        unsafe {
            clean_invalidate_dcache_range(self_start, loaded_img.image_size);
            clean_invalidate_dcache_range(
                plan_ptr as u64,
                core::mem::size_of::<PostExitPlan>() as u64,
            );
            if low_reserved {
                if dtb_len > 0 {
                    clean_invalidate_dcache_range(DTB_STAGING_PADDR, dtb_len as u64);
                }
                for i in 0..parsed.count {
                    let seg = parsed.segments[i];
                    clean_invalidate_dcache_range(seg.phys_addr, seg.mem_size);
                }
            } else {
                clean_invalidate_dcache_range(elf_alloc.pa, total_len as u64);
                if dtb_len > 0 && dtb_alloc.pa != 0 {
                    clean_invalidate_dcache_range(dtb_alloc.pa, dtb_len as u64);
                }
            }
            disable_mmu_copy_and_jump(plan_ptr as u64);
        }
    }

    #[panic_handler]
    fn panic(_info: &PanicInfo) -> ! {
        loop {
            unsafe { asm!("msr daifset, #0xf", "wfe") };
        }
    }
}
