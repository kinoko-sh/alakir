//! Pure, zero-`alloc` ELF64 AArch64 loader & UEFI memory-map analyzer for `BOOTAA64.EFI`.
//!
//! Kept hardware-independent so every bounds check, 4 KiB page-level W^X check, overlap check,
//! and UEFI MemoryMap contiguous-RAM calculation can be exhaustively unit-tested on the host.

pub const RAM_BASE: u64 = 0x4000_0000;
pub const KERNEL_LOAD_BASE: u64 = 0x4008_0000;
/// Upper physical ceiling for the kernel ELF image (64 MiB from `RAM_BASE`).
pub const KERNEL_LOAD_LIMIT: u64 = RAM_BASE + 64 * 1024 * 1024;
pub const MIN_RAM_SIZE: u64 = 128 * 1024 * 1024;
pub const MAX_RAM_SIZE: u64 = 4 * 1024 * 1024 * 1024;
pub const PAGE_SIZE: u64 = 4096;
pub const MAX_LOAD_SEGMENTS: usize = 16;

// ELF64 constants
const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;
const ET_EXEC: u16 = 2;
const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 1 << 0;
const PF_W: u32 = 1 << 1;

// UEFI EFI_MEMORY_TYPE values (UEFI Spec 2.10 §7.2)
pub const EFI_LOADER_CODE: u32 = 1;
pub const EFI_LOADER_DATA: u32 = 2;
pub const EFI_BOOT_SERVICES_CODE: u32 = 3;
pub const EFI_BOOT_SERVICES_DATA: u32 = 4;
pub const EFI_CONVENTIONAL_MEMORY: u32 = 7;
pub const EFI_ACPI_RECLAIM_MEMORY: u32 = 9;

// UEFI EFI_MEMORY_* attribute flags (UEFI Spec 2.10 §7.2)
pub const EFI_MEMORY_WB: u64 = 0x0000_0000_0000_0008;
pub const EFI_MEMORY_SP: u64 = 0x0000_0000_0004_0000;
pub const EFI_MEMORY_RUNTIME: u64 = 0x8000_0000_0000_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadSegment {
    pub file_offset: usize,
    pub file_size: usize,
    pub phys_addr: u64,
    pub mem_size: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedKernelElf {
    pub entry_paddr: u64,
    pub min_paddr: u64,
    pub max_paddr: u64,
    pub count: usize,
    pub segments: [LoadSegment; MAX_LOAD_SEGMENTS],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    TooShort,
    BadHeader,
    BadEntry,
    TooManySegments,
    NoLoadSegments,
    WxSegment,
    OutOfBounds,
    OverlappingSegments,
}

#[inline]
fn le_u16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn le_u32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn le_u64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

#[inline]
const fn align_down_4k(v: u64) -> u64 {
    v & !(PAGE_SIZE - 1)
}

#[inline]
fn checked_align_up_4k(v: u64) -> Option<u64> {
    v.checked_add(PAGE_SIZE - 1).map(|x| x & !(PAGE_SIZE - 1))
}

/// Strictly parse and validate an AArch64 `ET_EXEC` kernel ELF64 binary.
///
/// Enforces:
/// - `ET_EXEC`, `EM_AARCH64`, exact entry `0x4008_0000`
/// - Zero `PF_W | PF_X` segments
/// - 4 KiB page-granularity disjointness across `PT_LOAD` segments (prevents sub-page W^X sharing)
/// - `e_entry` resides inside an executable segment's initialized file bytes (`[p_paddr .. p_paddr + p_filesz)`)
pub fn parse_kernel_elf(bytes: &[u8]) -> Result<ParsedKernelElf, ElfError> {
    if bytes.len() < 64 {
        return Err(ElfError::TooShort);
    }
    if bytes[0..4] != ELF_MAGIC
        || bytes[4] != ELFCLASS64
        || bytes[5] != ELFDATA2LSB
        || bytes[6] != EV_CURRENT
    {
        return Err(ElfError::BadHeader);
    }
    let e_type = le_u16(bytes, 16).ok_or(ElfError::BadHeader)?;
    let e_machine = le_u16(bytes, 18).ok_or(ElfError::BadHeader)?;
    let e_version = le_u32(bytes, 20).ok_or(ElfError::BadHeader)?;
    if e_type != ET_EXEC || e_machine != EM_AARCH64 || e_version != 1 {
        return Err(ElfError::BadHeader);
    }
    let e_entry = le_u64(bytes, 24).ok_or(ElfError::BadHeader)?;
    if e_entry != KERNEL_LOAD_BASE {
        return Err(ElfError::BadEntry);
    }
    let e_phoff = usize::try_from(le_u64(bytes, 32).ok_or(ElfError::BadHeader)?)
        .map_err(|_| ElfError::OutOfBounds)?;
    let e_phentsize = usize::from(le_u16(bytes, 54).ok_or(ElfError::BadHeader)?);
    let e_phnum = usize::from(le_u16(bytes, 56).ok_or(ElfError::BadHeader)?);
    if e_phentsize < 56 || e_phnum == 0 {
        return Err(ElfError::BadHeader);
    }
    let ph_end = e_phnum
        .checked_mul(e_phentsize)
        .and_then(|n| e_phoff.checked_add(n))
        .ok_or(ElfError::OutOfBounds)?;
    if ph_end > bytes.len() {
        return Err(ElfError::OutOfBounds);
    }

    let empty = LoadSegment {
        file_offset: 0,
        file_size: 0,
        phys_addr: 0,
        mem_size: 0,
    };
    let mut segments = [empty; MAX_LOAD_SEGMENTS];
    let mut count = 0usize;
    let mut min_paddr = u64::MAX;
    let mut max_paddr = 0u64;
    let mut entry_covered = false;

    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        let p_type = le_u32(bytes, off).ok_or(ElfError::OutOfBounds)?;
        if p_type != PT_LOAD {
            continue;
        }
        let p_flags = le_u32(bytes, off + 4).ok_or(ElfError::OutOfBounds)?;
        let p_offset = le_u64(bytes, off + 8).ok_or(ElfError::OutOfBounds)?;
        let p_paddr = le_u64(bytes, off + 24).ok_or(ElfError::OutOfBounds)?;
        let p_filesz = le_u64(bytes, off + 32).ok_or(ElfError::OutOfBounds)?;
        let p_memsz = le_u64(bytes, off + 40).ok_or(ElfError::OutOfBounds)?;

        if (p_flags & (PF_W | PF_X)) == (PF_W | PF_X) {
            return Err(ElfError::WxSegment);
        }
        if p_memsz == 0 {
            continue;
        }
        if p_filesz > p_memsz {
            return Err(ElfError::OutOfBounds);
        }
        let file_offset = usize::try_from(p_offset).map_err(|_| ElfError::OutOfBounds)?;
        let file_size = usize::try_from(p_filesz).map_err(|_| ElfError::OutOfBounds)?;
        let file_end = file_offset
            .checked_add(file_size)
            .ok_or(ElfError::OutOfBounds)?;
        if file_end > bytes.len() {
            return Err(ElfError::OutOfBounds);
        }
        let seg_end = p_paddr
            .checked_add(p_memsz)
            .ok_or(ElfError::OutOfBounds)?;
        let page_start = align_down_4k(p_paddr);
        let page_end = checked_align_up_4k(seg_end).ok_or(ElfError::OutOfBounds)?;
        if page_start < KERNEL_LOAD_BASE || page_end > KERNEL_LOAD_LIMIT {
            return Err(ElfError::OutOfBounds);
        }
        if count >= MAX_LOAD_SEGMENTS {
            return Err(ElfError::TooManySegments);
        }
        // Check 4 KiB page-granularity disjointness against all previously accepted segments.
        for prev in &segments[..count] {
            let prev_page_start = align_down_4k(prev.phys_addr);
            let prev_page_end =
                checked_align_up_4k(prev.phys_addr + prev.mem_size).ok_or(ElfError::OutOfBounds)?;
            if page_start < prev_page_end && prev_page_start < page_end {
                return Err(ElfError::OverlappingSegments);
            }
        }
        if (p_flags & PF_X) != 0
            && p_filesz >= 4
            && e_entry >= p_paddr
            && e_entry
                .checked_add(4)
                .is_some_and(|end| end <= p_paddr + p_filesz)
        {
            entry_covered = true;
        }
        min_paddr = min_paddr.min(p_paddr);
        max_paddr = max_paddr.max(seg_end);
        segments[count] = LoadSegment {
            file_offset,
            file_size,
            phys_addr: p_paddr,
            mem_size: p_memsz,
        };
        count += 1;
    }

    if count == 0 {
        return Err(ElfError::NoLoadSegments);
    }
    if !entry_covered {
        return Err(ElfError::BadEntry);
    }

    Ok(ParsedKernelElf {
        entry_paddr: e_entry,
        min_paddr,
        max_paddr,
        count,
        segments,
    })
}

/// Returns true iff a UEFI memory descriptor type + attribute pair represents normal WB DRAM
/// safely reclaimable by AlakirOS immediately after `ExitBootServices` (excluding
/// `RuntimeServices*`, `Reserved`, `ACPI NVS`, `MMIO`, `Unusable`, `EFI_MEMORY_RUNTIME`,
/// `EFI_MEMORY_SP`, and non-WB descriptors).
#[inline]
pub const fn is_reclaimable_uefi_ram(mem_type: u32, attr: u64) -> bool {
    let type_ok = matches!(
        mem_type,
        EFI_LOADER_CODE
            | EFI_LOADER_DATA
            | EFI_BOOT_SERVICES_CODE
            | EFI_BOOT_SERVICES_DATA
            | EFI_CONVENTIONAL_MEMORY
            | EFI_ACPI_RECLAIM_MEMORY
    );
    if !type_ok {
        return false;
    }
    if (attr & EFI_MEMORY_RUNTIME) != 0 || (attr & EFI_MEMORY_SP) != 0 {
        return false;
    }
    if attr != 0 && (attr & EFI_MEMORY_WB) == 0 {
        return false;
    }
    true
}

/// Raw UEFI `EFI_MEMORY_DESCRIPTOR` layout (UEFI Spec 2.10 §7.2).
/// Note: callers MUST stride by the firmware-reported `descriptor_size` (>= 40 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EfiMemoryDescriptor {
    pub typ: u32,
    pub _pad: u32,
    pub physical_start: u64,
    pub virtual_start: u64,
    pub number_of_pages: u64,
    pub attribute: u64,
}

/// Compute the largest contiguous reclaimable physical RAM span starting at `RAM_BASE`
/// (`0x4000_0000`) clamped strictly below any overlapping/upper non-reclaimable region and
/// capped at `MAX_RAM_SIZE` (4 GiB), without enforcing `MIN_RAM_SIZE` (used for diagnostics).
pub fn compute_raw_contiguous_ram_size(map_bytes: &[u8], descriptor_size: usize) -> Option<u64> {
    if descriptor_size < core::mem::size_of::<EfiMemoryDescriptor>() || map_bytes.is_empty() {
        return None;
    }
    if !map_bytes.len().is_multiple_of(descriptor_size) {
        return None;
    }
    let count = map_bytes.len() / descriptor_size;
    if count == 0 {
        return None;
    }

    let mut max_end = RAM_BASE + MAX_RAM_SIZE;

    // Pass 1: validate EVERY descriptor (strict checked arithmetic + page alignment) and clamp
    // `max_end` strictly below any non-reclaimable descriptor overlapping `[RAM_BASE .. max_end)`.
    for i in 0..count {
        let off = i * descriptor_size;
        let typ = le_u32(map_bytes, off)?;
        let phys_start = le_u64(map_bytes, off + 8)?;
        let num_pages = le_u64(map_bytes, off + 24)?;
        let attr = le_u64(map_bytes, off + 32)?;
        if !phys_start.is_multiple_of(PAGE_SIZE) {
            return None;
        }
        let len = num_pages.checked_mul(PAGE_SIZE)?;
        let phys_end = phys_start.checked_add(len)?;
        if num_pages == 0 {
            continue;
        }
        if !is_reclaimable_uefi_ram(typ, attr) && phys_end > RAM_BASE && phys_start < max_end {
            if phys_start <= RAM_BASE {
                return None;
            }
            max_end = max_end.min(phys_start);
        }
    }

    // Pass 2: advance `cursor` across contiguous reclaimable descriptors up to `max_end`.
    let mut cursor = RAM_BASE;
    for _ in 0..=count {
        let mut advanced = false;
        for i in 0..count {
            let off = i * descriptor_size;
            let typ = le_u32(map_bytes, off)?;
            let attr = le_u64(map_bytes, off + 32)?;
            if !is_reclaimable_uefi_ram(typ, attr) {
                continue;
            }
            let phys_start = le_u64(map_bytes, off + 8)?;
            let num_pages = le_u64(map_bytes, off + 24)?;
            let len = num_pages.checked_mul(PAGE_SIZE)?;
            let phys_end = phys_start.checked_add(len)?;
            if phys_start <= cursor && phys_end > cursor {
                cursor = phys_end.min(max_end);
                advanced = true;
            }
        }
        if !advanced || cursor == max_end {
            break;
        }
    }

    Some(cursor.checked_sub(RAM_BASE)? & !(PAGE_SIZE - 1))
}

/// Compute the largest contiguous reclaimable physical RAM span starting at `RAM_BASE`
/// (`0x4000_0000`), clamping strictly below any overlapping or upper non-reclaimable
/// firmware/runtime region and clamped to `MAX_RAM_SIZE` (4 GiB).
///
/// Fails closed (`None`) on trailing bytes, unaligned `physical_start`, integer overflow,
/// a non-reclaimable descriptor covering `RAM_BASE`, or `< MIN_RAM_SIZE` (128 MiB).
/// Works on unsorted UEFI memory maps with zero heap allocation.
pub fn compute_contiguous_ram_size(map_bytes: &[u8], descriptor_size: usize) -> Option<u64> {
    let ram_size = compute_raw_contiguous_ram_size(map_bytes, descriptor_size)?;
    if ram_size < MIN_RAM_SIZE {
        return None;
    }
    Some(ram_size)
}

/// Check whether `[a_start, a_end)` is disjoint from `[b_start, b_end)`.
#[inline]
pub const fn ranges_disjoint(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_end <= b_start || b_end <= a_start
}

/// UEFI `EFI_UNSPECIFIED_TIMEZONE` (`0x07FF` = 2047): local time is already UTC / unspecified.
pub const EFI_UNSPECIFIED_TIMEZONE: i16 = 0x07FF;

#[inline]
const fn is_gregorian_leap(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

#[inline]
const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_gregorian_leap(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Convert a Gregorian calendar date/time from UEFI `EFI_TIME` into Unix epoch seconds
/// using Howard Hinnant's branchless civil-from-days inverse algorithm.
/// Enforces UEFI 2.10 §8.3 bounds (`1970..=9999`, exact Gregorian days-in-month) and rejects
/// out-of-range calendar fields.
pub const fn civil_to_unix_secs(
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Option<u64> {
    if year < 1970 || year > 9999 || month < 1 || month > 12 {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return None;
    }
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let y = year as i64 - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64; // [0, 399]
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    let sec = if second == 60 { 59 } else { second } as u64;
    Some(
        (days as u64) * 86_400
            + (hour as u64) * 3_600
            + (minute as u64) * 60
            + sec,
    )
}

/// Convert a full UEFI `EFI_TIME` (including `timezone: i16`) into UTC Unix epoch seconds.
///
/// Per UEFI 2.10 §8.3, `timezone` is either `EFI_UNSPECIFIED_TIMEZONE` (`0x07FF`, treated as UTC)
/// or a signed offset in minutes (`-1440..=1440`) such that `UTC = LocalTime + timezone * 60`.
pub const fn efi_time_to_unix_secs(
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    timezone: i16,
) -> Option<u64> {
    let Some(local_secs) = civil_to_unix_secs(year, month, day, hour, minute, second) else {
        return None;
    };
    if timezone == EFI_UNSPECIFIED_TIMEZONE || timezone == 0 {
        return Some(local_secs);
    }
    if timezone < -1440 || timezone > 1440 {
        return None;
    }
    let delta = (timezone as i64) * 60;
    let adjusted = (local_secs as i64).checked_add(delta);
    match adjusted {
        Some(v) if v >= 0 => Some(v as u64),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_desc_attr(
        buf: &mut Vec<u8>,
        stride: usize,
        typ: u32,
        start: u64,
        pages: u64,
        attr: u64,
    ) {
        let mut d = vec![0u8; stride];
        d[0..4].copy_from_slice(&typ.to_le_bytes());
        d[8..16].copy_from_slice(&start.to_le_bytes());
        d[24..32].copy_from_slice(&pages.to_le_bytes());
        d[32..40].copy_from_slice(&attr.to_le_bytes());
        buf.extend_from_slice(&d);
    }

    #[test]
    fn uefi_memory_map_stops_at_runtime_services_and_handles_unsorted_stride() {
        let mut map = Vec::new();
        let stride = 48; // realistic EDK2 descriptor_size > 40
        // Reverse-ordered descriptors starting at 0x4000_0000:
        // [0x5F00_0000 .. 0x6000_0000) RuntimeServicesData (16 MiB) -> MUST NOT be included!
        push_desc_attr(&mut map, stride, 6, 0x5F00_0000, 4096, EFI_MEMORY_WB | EFI_MEMORY_RUNTIME);
        // [0x5000_0000 .. 0x5F00_0000) BootServicesData (240 MiB)
        push_desc_attr(&mut map, stride, EFI_BOOT_SERVICES_DATA, 0x5000_0000, 240 * 256, EFI_MEMORY_WB);
        // [0x4000_0000 .. 0x5000_0000) ConventionalMemory (256 MiB)
        push_desc_attr(&mut map, stride, EFI_CONVENTIONAL_MEMORY, 0x4000_0000, 256 * 256, EFI_MEMORY_WB);

        let ram = compute_contiguous_ram_size(&map, stride).unwrap();
        assert_eq!(ram, 496 * 1024 * 1024);

        // Under-minimum RAM (64 MiB) MUST fail closed (`None`).
        let mut small = Vec::new();
        push_desc_attr(&mut small, 48, EFI_CONVENTIONAL_MEMORY, 0x4000_0000, 64 * 256, EFI_MEMORY_WB);
        assert_eq!(compute_contiguous_ram_size(&small, 48), None);
    }

    #[test]
    fn uefi_memory_map_clamps_overlapping_reserved_holes_and_rejects_overflow_and_attrs() {
        let stride = 48;

        // 1. Overlapping EfiReservedMemoryType hole inside a 512 MiB Conventional bank MUST clamp!
        let mut ov = Vec::new();
        push_desc_attr(&mut ov, stride, EFI_CONVENTIONAL_MEMORY, 0x4000_0000, 512 * 256, EFI_MEMORY_WB);
        push_desc_attr(&mut ov, stride, 0, 0x5000_0000, 256, 0); // 1 MiB reserved at +256 MiB
        assert_eq!(compute_contiguous_ram_size(&ov, stride), Some(256 * 1024 * 1024));

        // 2. Overlapping Reserved hole at RAM_BASE MUST fail closed (`None`)!
        let mut low_rsv = Vec::new();
        push_desc_attr(&mut low_rsv, stride, EFI_CONVENTIONAL_MEMORY, 0x4000_0000, 512 * 256, EFI_MEMORY_WB);
        push_desc_attr(&mut low_rsv, stride, 0, 0x4000_0000, 16, 0);
        assert_eq!(compute_contiguous_ram_size(&low_rsv, stride), None);

        // 3. `num_pages = u64::MAX` overflow MUST fail closed (`None`), NEVER fabricate 4 GiB!
        let mut of = Vec::new();
        push_desc_attr(&mut of, stride, EFI_CONVENTIONAL_MEMORY, 0x4000_0000, u64::MAX, EFI_MEMORY_WB);
        assert_eq!(compute_contiguous_ram_size(&of, stride), None);

        // 4. `EFI_MEMORY_RUNTIME`, `EFI_MEMORY_SP`, and non-WB (`UC=1`) descriptors MUST stop clamping!
        let mut attrs = Vec::new();
        push_desc_attr(&mut attrs, stride, EFI_CONVENTIONAL_MEMORY, 0x4000_0000, 256 * 256, EFI_MEMORY_WB);
        push_desc_attr(&mut attrs, stride, EFI_CONVENTIONAL_MEMORY, 0x5000_0000, 256 * 256, EFI_MEMORY_WB | EFI_MEMORY_SP);
        assert_eq!(compute_contiguous_ram_size(&attrs, stride), Some(256 * 1024 * 1024));

        let mut non_wb = Vec::new();
        push_desc_attr(&mut non_wb, stride, EFI_CONVENTIONAL_MEMORY, 0x4000_0000, 256 * 256, 0x1); // UC only
        assert_eq!(compute_contiguous_ram_size(&non_wb, stride), None);

        // 5. > 4 GiB DRAM clamps cleanly to MAX_RAM_SIZE (4 GiB).
        let mut huge = Vec::new();
        push_desc_attr(&mut huge, stride, EFI_CONVENTIONAL_MEMORY, 0x4000_0000, 6 * 1024 * 256, EFI_MEMORY_WB);
        assert_eq!(compute_contiguous_ram_size(&huge, stride), Some(MAX_RAM_SIZE));

        // 6. Trailing bytes or unaligned physical_start MUST fail closed (`None`).
        let mut bad_len = ov.clone();
        bad_len.push(0);
        assert_eq!(compute_contiguous_ram_size(&bad_len, stride), None);

        let mut unaligned = Vec::new();
        push_desc_attr(&mut unaligned, stride, EFI_CONVENTIONAL_MEMORY, 0x4000_0004, 256 * 256, EFI_MEMORY_WB);
        assert_eq!(compute_contiguous_ram_size(&unaligned, stride), None);
    }

    #[test]
    fn elf64_validator_accepts_valid_and_rejects_wx_subpage_overlap_bss_entry_oob() {
        let mut elf = vec![0u8; 4096];
        elf[0..4].copy_from_slice(&ELF_MAGIC);
        elf[4] = ELFCLASS64;
        elf[5] = ELFDATA2LSB;
        elf[6] = EV_CURRENT;
        elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        elf[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&KERNEL_LOAD_BASE.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

        let write_ph = |buf: &mut [u8], idx: usize, flags: u32, off: u64, pa: u64, fsz: u64, msz: u64| {
            let p = 64 + idx * 56;
            buf[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            buf[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
            buf[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
            buf[p + 24..p + 32].copy_from_slice(&pa.to_le_bytes());
            buf[p + 32..p + 40].copy_from_slice(&fsz.to_le_bytes());
            buf[p + 40..p + 48].copy_from_slice(&msz.to_le_bytes());
        };

        // Valid page-disjoint RX + RW segments
        write_ph(&mut elf, 0, 5, 512, 0x4008_0000, 1024, 4096);
        write_ph(&mut elf, 1, 6, 1536, 0x4008_1000, 512, 8192);
        let parsed = parse_kernel_elf(&elf).unwrap();
        assert_eq!(parsed.count, 2);
        assert_eq!(parsed.min_paddr, 0x4008_0000);
        assert_eq!(parsed.max_paddr, 0x4008_3000);

        // W+X segment MUST be rejected
        let mut wx = elf.clone();
        write_ph(&mut wx, 0, 7, 512, 0x4008_0000, 1024, 4096);
        assert_eq!(parse_kernel_elf(&wx), Err(ElfError::WxSegment));

        // Sub-page W^X sharing (RX 0x4008_0000..0x4008_0800 + RW 0x4008_0800..0x4008_1000) MUST be rejected!
        let mut subpage = elf.clone();
        write_ph(&mut subpage, 0, 5, 512, 0x4008_0000, 512, 0x800);
        write_ph(&mut subpage, 1, 6, 1536, 0x4008_0800, 512, 0x800);
        assert_eq!(parse_kernel_elf(&subpage), Err(ElfError::OverlappingSegments));

        // e_entry inside zero-filled .bss (p_filesz = 0) MUST be rejected!
        let mut bss_entry = elf.clone();
        write_ph(&mut bss_entry, 0, 5, 512, 0x4008_0000, 0, 4096);
        assert_eq!(parse_kernel_elf(&bss_entry), Err(ElfError::BadEntry));

        // Below KERNEL_LOAD_BASE MUST be rejected
        let mut low = elf.clone();
        write_ph(&mut low, 1, 6, 1536, 0x4000_0000, 512, 4096);
        assert_eq!(parse_kernel_elf(&low), Err(ElfError::OutOfBounds));
    }

    #[test]
    fn uefi_efi_time_civil_to_unix_secs_vectors() {
        assert_eq!(civil_to_unix_secs(1970, 1, 1, 0, 0, 0), Some(0));
        assert_eq!(civil_to_unix_secs(2026, 1, 1, 0, 0, 0), Some(1_767_225_600));
        assert_eq!(civil_to_unix_secs(2024, 2, 29, 12, 30, 45), Some(1_709_209_845));
        assert_eq!(civil_to_unix_secs(1969, 12, 31, 23, 59, 59), None);
        assert_eq!(civil_to_unix_secs(2026, 13, 1, 0, 0, 0), None);
        assert_eq!(civil_to_unix_secs(2026, 1, 1, 24, 0, 0), None);
        // Impossible Gregorian dates & out-of-spec years must be rejected.
        assert_eq!(civil_to_unix_secs(2025, 2, 29, 0, 0, 0), None);
        assert_eq!(civil_to_unix_secs(2100, 2, 29, 0, 0, 0), None);
        assert_eq!(civil_to_unix_secs(2026, 4, 31, 0, 0, 0), None);
        assert_eq!(civil_to_unix_secs(10000, 1, 1, 0, 0, 0), None);
        // UEFI timezone adjustment: UTC = Local + timezone * 60 (e.g. UTC+2 has timezone = -120).
        assert_eq!(
            efi_time_to_unix_secs(2026, 1, 1, 0, 0, 0, EFI_UNSPECIFIED_TIMEZONE),
            Some(1_767_225_600)
        );
        assert_eq!(
            efi_time_to_unix_secs(2026, 1, 1, 2, 0, 0, -120),
            Some(1_767_225_600)
        );
        assert_eq!(
            efi_time_to_unix_secs(2025, 12, 31, 19, 0, 0, 300),
            Some(1_767_225_600)
        );
        assert_eq!(efi_time_to_unix_secs(2026, 1, 1, 0, 0, 0, 1441), None);
        assert_eq!(efi_time_to_unix_secs(2026, 1, 1, 0, 0, 0, -1441), None);
        assert_eq!(efi_time_to_unix_secs(1970, 1, 1, 0, 0, 0, -60), None);
    }

    #[test]
    fn uefi_raw_contiguous_ram_reports_sub_min_size() {
        let mut map = Vec::new();
        // 64 MiB contiguous reclaimable RAM starting at RAM_BASE (below 128 MiB minimum)
        map.extend_from_slice(&EFI_CONVENTIONAL_MEMORY.to_le_bytes());
        map.extend_from_slice(&0u32.to_le_bytes());
        map.extend_from_slice(&RAM_BASE.to_le_bytes());
        map.extend_from_slice(&0u64.to_le_bytes());
        map.extend_from_slice(&(64u64 * 256).to_le_bytes());
        map.extend_from_slice(&EFI_MEMORY_WB.to_le_bytes());
        map.extend_from_slice(&[0u8; 8]); // 48-byte stride
        assert_eq!(compute_raw_contiguous_ram_size(&map, 48), Some(64 * 1024 * 1024));
        assert_eq!(compute_contiguous_ram_size(&map, 48), None);
    }
}
