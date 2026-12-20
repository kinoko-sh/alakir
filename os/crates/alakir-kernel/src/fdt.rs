//! Minimal zero-allocation Flattened Device Tree (FDT / DTB) & UEFI `AlakirBootInfo` parser
//! for EL1 boot discovery.
//!
//! Extracts:
//! - Physical RAM size from UEFI `AlakirBootInfo` (if passed in `x0` or at `RAM_BASE`) or FDT
//!   `/memory` `reg` (clamped below any upper FDT `/memreserve/` firmware regions)
//! - Hardware CPU MPIDRs from `/cpus/*/reg`
//! - PSCI conduit (`hvc` vs `smc`) from `/psci/method`
//!
//! with strict bounds checking and fail-closed rejection of under-minimum physical RAM.

use alakir_os_abi::{ALAKIR_BOOT_INFO_MAGIC, AlakirBootInfo, BOOT_FLAG_UEFI};
use alakir_syscall::KERNEL_VMA_BASE;

use crate::percpu::MAX_CPUS;
use crate::pmm::{DEFAULT_RAM_SIZE, MAX_RAM_SIZE, MIN_RAM_SIZE, PAGE_SIZE, RAM_BASE, align_down};

const FDT_MAGIC: u32 = 0xD00D_FEED;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;
/// Firmware-reserved blocks (`off_mem_rsvmap`) at or above `RAM_BASE + 32 MiB` cap usable RAM
/// so PMM never allocates over TF-A / OP-TEE Secure DRAM holes at the top of memory.
const UPPER_RSV_CLAMP_FLOOR: u64 = RAM_BASE + 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PsciConduit {
    Hvc,
    Smc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RamSource {
    BootInfo,
    Dtb,
    Default,
}

impl RamSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BootInfo => "uefi-bootinfo",
            Self::Dtb => "dtb",
            Self::Default => "default",
        }
    }
}

pub struct BootTopology {
    pub cpus: [u64; MAX_CPUS],
    pub cpu_count: usize,
    pub psci_conduit: PsciConduit,
    pub from_dtb: bool,
    pub from_uefi: bool,
    pub ram_size: u64,
    pub ram_source: RamSource,
    pub boot_unix_secs: u64,
}

impl BootTopology {
    pub fn single_cpu(boot_mpidr: u64) -> Self {
        let mut cpus = [0u64; MAX_CPUS];
        cpus[0] = boot_mpidr;
        Self {
            cpus,
            cpu_count: 1,
            psci_conduit: PsciConduit::Hvc,
            from_dtb: false,
            from_uefi: false,
            ram_size: DEFAULT_RAM_SIZE,
            ram_source: RamSource::Default,
            boot_unix_secs: 0,
        }
    }
}

#[inline]
fn be_u32(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let s = buf.get(off..end)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn be_u64(buf: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let s = buf.get(off..end)?;
    Some(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn cstr_at(buf: &[u8], off: usize) -> Option<&[u8]> {
    let tail = buf.get(off..)?;
    let nul = tail.iter().position(|&b| b == 0)?;
    Some(&tail[..nul])
}

/// Mask `MPIDR_EL1` down to the 4 affinity fields (`Aff3 | Aff2 | Aff1 | Aff0`) used by PSCI `CPU_ON`
/// and GICv3 `GICR_TYPER`.
#[inline]
pub const fn mpidr_affinity(raw: u64) -> u64 {
    raw & 0x0000_00FF_00FF_FFFF
}

/// Attempt to decode a CRC32C-verified `AlakirBootInfo` struct at `paddr`.
fn try_parse_boot_info(paddr: u64) -> Option<AlakirBootInfo> {
    if paddr == 0
        || !paddr.is_multiple_of(8)
        || !(RAM_BASE..=RAM_BASE + MAX_RAM_SIZE - 64).contains(&paddr)
    {
        return None;
    }
    let ptr = (KERNEL_VMA_BASE + paddr) as *const u8;
    let mut magic_raw = [0u8; 8];
    for (i, b) in magic_raw.iter_mut().enumerate() {
        *b = unsafe { core::ptr::read_volatile(ptr.add(i)) };
    }
    if u64::from_le_bytes(magic_raw) != ALAKIR_BOOT_INFO_MAGIC {
        return None;
    }
    let mut raw = [0u8; 64];
    for (i, b) in raw.iter_mut().enumerate() {
        *b = unsafe { core::ptr::read_volatile(ptr.add(i)) };
    }
    AlakirBootInfo::from_bytes(&raw)
}

fn read_cells(val: &[u8], off: usize, cells: u32) -> Option<u64> {
    match cells {
        1 => be_u32(val, off).map(u64::from),
        2 => be_u64(val, off),
        _ => None,
    }
}

/// Parse `AlakirBootInfo` or FDT/DTB passed in `x0` while the boot 4 GiB RAM mapping is active.
/// QEMU `virt` loads the DTB at `RAM_BASE` (`0x4000_0000`) even when passing `x0 = 0` to ELF kernels,
/// so `boot_arg == 0` falls back to probing `RAM_BASE` for `AlakirBootInfo` or `FDT_MAGIC`.
/// Fails closed (panics) if `AlakirBootInfo` or FDT `/memory` explicitly reports `< MIN_RAM_SIZE`.
pub fn parse(boot_arg: u64, boot_mpidr: u64, booted_from_el2: bool) -> BootTopology {
    let boot_aff = mpidr_affinity(boot_mpidr);
    let mut topo = BootTopology::single_cpu(boot_aff);
    // When firmware entered `_start` at EL2, EL2 belongs to the OS (not an underlying hypervisor),
    // so `hvc #0` from EL1 would trap into dead VBAR_EL2; default PSCI conduit to `smc #0`!
    if booted_from_el2 {
        topo.psci_conduit = PsciConduit::Smc;
    }

    let probe_boot_info_pa = if boot_arg == 0 { RAM_BASE } else { boot_arg };
    let mut boot_dtb_size_cap: Option<usize> = None;
    let dtb_paddr = if let Some(info) = try_parse_boot_info(probe_boot_info_pa) {
        topo.from_uefi = (info.flags & BOOT_FLAG_UEFI) != 0;
        assert!(
            info.ram_base == RAM_BASE,
            "AlakirBootInfo ram_base {:#x} != expected {:#x}",
            info.ram_base,
            RAM_BASE
        );
        assert!(
            info.ram_size >= MIN_RAM_SIZE,
            "AlakirBootInfo ram_size {} MiB < minimum {} MiB",
            info.ram_size / (1024 * 1024),
            MIN_RAM_SIZE / (1024 * 1024)
        );
        topo.ram_size = align_down(info.ram_size.min(MAX_RAM_SIZE), PAGE_SIZE);
        topo.ram_source = RamSource::BootInfo;
        topo.boot_unix_secs = info.boot_unix_secs;
        if info.dtb_size != 0 {
            boot_dtb_size_cap = Some((info.dtb_size.min(2 * 1024 * 1024)) as usize);
        }
        if info.dtb_paddr == 0 {
            return topo;
        }
        info.dtb_paddr
    } else if boot_arg == 0 {
        RAM_BASE
    } else {
        boot_arg
    };

    let map_limit = if topo.ram_source == RamSource::BootInfo {
        RAM_BASE + topo.ram_size
    } else {
        RAM_BASE + MAX_RAM_SIZE
    };
    if !(RAM_BASE..map_limit).contains(&dtb_paddr) || !dtb_paddr.is_multiple_of(4) {
        return topo;
    }
    let mut max_avail = (map_limit - dtb_paddr).min(2 * 1024 * 1024) as usize;
    if let Some(cap) = boot_dtb_size_cap {
        max_avail = max_avail.min(cap);
    }
    if max_avail < 40 {
        return topo;
    }
    let base_ptr = (KERNEL_VMA_BASE + dtb_paddr) as *const u8;
    let hdr = unsafe { core::slice::from_raw_parts(base_ptr, 40) };
    if be_u32(hdr, 0) != Some(FDT_MAGIC) {
        return topo;
    }
    let totalsize = match be_u32(hdr, 4) {
        Some(n) if (40..=max_avail as u32).contains(&n) => n as usize,
        _ => return topo,
    };
    let off_struct = be_u32(hdr, 8).unwrap_or(0) as usize;
    let off_strings = be_u32(hdr, 12).unwrap_or(0) as usize;
    let off_mem_rsvmap = be_u32(hdr, 16).unwrap_or(0) as usize;
    let size_strings = be_u32(hdr, 32).unwrap_or(0) as usize;
    let size_struct = be_u32(hdr, 36).unwrap_or(0) as usize;

    let (Some(struct_end), Some(strings_end)) = (
        off_struct.checked_add(size_struct),
        off_strings.checked_add(size_strings),
    ) else {
        return topo;
    };
    if struct_end > totalsize || strings_end > totalsize {
        return topo;
    }
    let effective_len = struct_end.max(strings_end).max(off_mem_rsvmap.min(totalsize));
    if effective_len > max_avail {
        return topo;
    }

    let blob = unsafe { core::slice::from_raw_parts(base_ptr, effective_len) };
    topo.from_dtb = true;
    let structs = &blob[off_struct..struct_end];
    let strings = &blob[off_strings..strings_end];

    let mut pos = 0usize;
    let mut depth = 0usize;
    let mut in_cpus = false;
    let mut in_cpu_node = false;
    let mut in_psci = false;
    let mut in_memory = false;
    let mut mem_disabled = false;
    let mut pending_mem_reg: Option<&[u8]> = None;
    let mut best_dtb_ram: Option<u64> = None;
    let mut root_addr_cells: u32 = 2;
    let mut root_size_cells: u32 = 2;
    let mut cpus_addr_cells: u32 = 2;

    while let Some(token) = be_u32(structs, pos) {
        pos += 4;
        match token {
            FDT_BEGIN_NODE => {
                let Some(name) = cstr_at(structs, pos) else {
                    break;
                };
                let step = (name.len() + 1 + 3) & !3;
                pos = match pos.checked_add(step) {
                    Some(p) if p <= structs.len() => p,
                    _ => break,
                };
                depth += 1;
                if depth == 2 {
                    in_cpus = name == b"cpus";
                    in_psci = name == b"psci";
                    in_memory = name == b"memory" || name.starts_with(b"memory@");
                    mem_disabled = false;
                    pending_mem_reg = None;
                    in_cpu_node = false;
                } else if depth == 3 && in_cpus {
                    in_cpu_node = name.starts_with(b"cpu@") || name == b"cpu";
                }
            }
            FDT_END_NODE => {
                if depth == 3 && in_cpus {
                    in_cpu_node = false;
                } else if depth == 2 {
                    // Evaluate memory node at END_NODE so `reg` vs `device_type`/`status` order never matters.
                    if in_memory
                        && !mem_disabled
                        && topo.ram_source != RamSource::BootInfo
                        && let Some(val) = pending_mem_reg
                    {
                        let a_bytes = (root_addr_cells as usize).saturating_mul(4);
                        let s_bytes = (root_size_cells as usize).saturating_mul(4);
                        let tuple_bytes = a_bytes.saturating_add(s_bytes);
                        let mut off = 0usize;
                        while tuple_bytes > 0 && off + tuple_bytes <= val.len() {
                            if let (Some(base), Some(size)) = (
                                read_cells(val, off, root_addr_cells),
                                read_cells(val, off + a_bytes, root_size_cells),
                            ) {
                                let end = base.saturating_add(size);
                                if base <= RAM_BASE && end > RAM_BASE {
                                    let avail = end - RAM_BASE;
                                    best_dtb_ram = Some(best_dtb_ram.map_or(avail, |prev| prev.max(avail)));
                                }
                            }
                            off += tuple_bytes;
                        }
                    }
                    in_cpus = false;
                    in_psci = false;
                    in_memory = false;
                    mem_disabled = false;
                    pending_mem_reg = None;
                }
                depth = depth.saturating_sub(1);
            }
            FDT_PROP => {
                let Some(len) = be_u32(structs, pos).map(|v| v as usize) else {
                    break;
                };
                let Some(nameoff) = be_u32(structs, pos + 4).map(|v| v as usize) else {
                    break;
                };
                pos += 8;
                let Some(val) = structs.get(pos..pos.saturating_add(len)) else {
                    break;
                };
                let step = (len + 3) & !3;
                pos = match pos.checked_add(step) {
                    Some(p) if p <= structs.len() => p,
                    _ => break,
                };
                let Some(prop_name) = cstr_at(strings, nameoff) else {
                    continue;
                };

                if depth == 1 && prop_name == b"#address-cells" && val.len() == 4 {
                    if let Some(cells) = be_u32(val, 0) {
                        root_addr_cells = cells;
                    }
                } else if depth == 1 && prop_name == b"#size-cells" && val.len() == 4 {
                    if let Some(cells) = be_u32(val, 0) {
                        root_size_cells = cells;
                    }
                } else if depth == 2 && prop_name == b"device_type" {
                    let trimmed = val.strip_suffix(&[0]).unwrap_or(val);
                    if trimmed == b"memory" {
                        in_memory = true;
                    }
                } else if depth == 2 && prop_name == b"status" {
                    let trimmed = val.strip_suffix(&[0]).unwrap_or(val);
                    if trimmed != b"okay" && trimmed != b"ok" {
                        mem_disabled = true;
                    }
                } else if depth == 2 && prop_name == b"reg" {
                    pending_mem_reg = Some(val);
                } else if depth == 2 && in_cpus && prop_name == b"#address-cells" && val.len() == 4
                {
                    if let Some(cells) = be_u32(val, 0) {
                        cpus_addr_cells = cells;
                    }
                } else if depth == 3 && in_cpu_node && prop_name == b"reg" {
                    if let Some(m) = read_cells(val, 0, cpus_addr_cells) {
                        let aff = mpidr_affinity(m);
                        if !topo.cpus[..topo.cpu_count].contains(&aff) && topo.cpu_count < MAX_CPUS
                        {
                            topo.cpus[topo.cpu_count] = aff;
                            topo.cpu_count += 1;
                        }
                    }
                } else if depth == 2 && in_psci && prop_name == b"method" {
                    let trimmed = val.strip_suffix(&[0]).unwrap_or(val);
                    if trimmed == b"smc" {
                        topo.psci_conduit = PsciConduit::Smc;
                    } else if trimmed == b"hvc" {
                        topo.psci_conduit = PsciConduit::Hvc;
                    }
                }
            }
            FDT_NOP => {}
            FDT_END => break,
            _ => break,
        }
    }

    if topo.ram_source != RamSource::BootInfo
        && let Some(mut avail) = best_dtb_ram
    {
        // Clamp below any upper firmware `/memreserve/` entries (e.g. TF-A/OP-TEE at top of RAM).
        if off_mem_rsvmap >= 40 && off_mem_rsvmap + 16 <= totalsize {
            let rsv_slice = unsafe { core::slice::from_raw_parts(base_ptr, totalsize) };
            let mut rpos = off_mem_rsvmap;
            let mut ram_end = RAM_BASE.saturating_add(avail.min(MAX_RAM_SIZE));
            for _ in 0..64 {
                let (Some(raddr), Some(rsize)) = (be_u64(rsv_slice, rpos), be_u64(rsv_slice, rpos + 8))
                else {
                    break;
                };
                if raddr == 0 && rsize == 0 {
                    break;
                }
                if rsize > 0 && raddr >= UPPER_RSV_CLAMP_FLOOR && raddr < ram_end {
                    ram_end = raddr;
                }
                rpos += 16;
            }
            avail = ram_end.saturating_sub(RAM_BASE);
        }
        assert!(
            avail >= MIN_RAM_SIZE,
            "FDT /memory reports {} MiB < minimum {} MiB (refusing to fabricate RAM)",
            avail / (1024 * 1024),
            MIN_RAM_SIZE / (1024 * 1024)
        );
        topo.ram_size = align_down(avail.min(MAX_RAM_SIZE), PAGE_SIZE);
        topo.ram_source = RamSource::Dtb;
    }

    topo
}
