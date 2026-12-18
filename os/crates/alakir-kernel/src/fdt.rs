//! Minimal zero-allocation Flattened Device Tree (FDT / DTB) parser for EL1 boot discovery.
//!
//! Extracts hardware CPU MPIDRs from `/cpus/*/reg` and the PSCI conduit (`hvc` vs `smc`)
//! from `/psci/method`, with strict bounds checking and safe fallback to single-CPU mode.

use alakir_syscall::KERNEL_VMA_BASE;

use crate::percpu::MAX_CPUS;
use crate::pmm::{RAM_BASE, RAM_SIZE};

const FDT_MAGIC: u32 = 0xD00D_FEED;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PsciConduit {
    Hvc,
    Smc,
}

pub struct BootTopology {
    pub cpus: [u64; MAX_CPUS],
    pub cpu_count: usize,
    pub psci_conduit: PsciConduit,
    pub from_dtb: bool,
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

/// Parse the DTB passed in `x0` while the boot 1 GiB RAM mapping is active.
/// QEMU `virt` loads the DTB at `RAM_BASE` (`0x4000_0000`) even when passing `x0 = 0` to ELF kernels,
/// so `dtb_paddr == 0` falls back to probing `RAM_BASE` for `FDT_MAGIC` (`0xD00D_FEED`).
/// Always places `boot_mpidr` at index `0` so CPU 0 is guaranteed to be the BSP.
pub fn parse(dtb_paddr: u64, boot_mpidr: u64) -> BootTopology {
    let boot_aff = mpidr_affinity(boot_mpidr);
    let mut topo = BootTopology::single_cpu(boot_aff);
    let dtb_paddr = if dtb_paddr == 0 { RAM_BASE } else { dtb_paddr };

    if !(RAM_BASE..RAM_BASE + RAM_SIZE).contains(&dtb_paddr) || !dtb_paddr.is_multiple_of(4) {
        return topo;
    }
    let max_avail = (RAM_BASE + RAM_SIZE - dtb_paddr) as usize;
    if max_avail < 40 {
        return topo;
    }
    let base_ptr = (KERNEL_VMA_BASE + dtb_paddr) as *const u8;
    let hdr = unsafe { core::slice::from_raw_parts(base_ptr, 40) };
    if be_u32(hdr, 0) != Some(FDT_MAGIC) {
        return topo;
    }
    let totalsize = match be_u32(hdr, 4) {
        Some(n) if (40..=max_avail as u32).contains(&n) && n <= 2 * 1024 * 1024 => n as usize,
        _ => return topo,
    };
    let off_struct = be_u32(hdr, 8).unwrap_or(0) as usize;
    let off_strings = be_u32(hdr, 12).unwrap_or(0) as usize;
    let size_strings = be_u32(hdr, 32).unwrap_or(0) as usize;
    let size_struct = be_u32(hdr, 36).unwrap_or(0) as usize;

    if off_struct
        .checked_add(size_struct)
        .is_none_or(|e| e > totalsize)
        || off_strings
            .checked_add(size_strings)
            .is_none_or(|e| e > totalsize)
    {
        return topo;
    }

    let blob = unsafe { core::slice::from_raw_parts(base_ptr, totalsize) };
    topo.from_dtb = true;
    let structs = &blob[off_struct..off_struct + size_struct];
    let strings = &blob[off_strings..off_strings + size_strings];

    let mut pos = 0usize;
    let mut depth = 0usize;
    let mut in_cpus = false;
    let mut in_cpu_node = false;
    let mut in_psci = false;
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
                    in_cpu_node = false;
                } else if depth == 3 && in_cpus {
                    in_cpu_node = name.starts_with(b"cpu@") || name == b"cpu";
                }
            }
            FDT_END_NODE => {
                if depth == 3 && in_cpus {
                    in_cpu_node = false;
                } else if depth == 2 {
                    in_cpus = false;
                    in_psci = false;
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

                if depth == 2 && in_cpus && prop_name == b"#address-cells" && val.len() == 4 {
                    if let Some(cells) = be_u32(val, 0)
                        && (cells == 1 || cells == 2)
                    {
                        cpus_addr_cells = cells;
                    }
                } else if depth == 3 && in_cpu_node && prop_name == b"reg" {
                    let raw_mpidr = if cpus_addr_cells == 2 && val.len() >= 8 {
                        be_u64(val, 0)
                    } else if cpus_addr_cells == 1 && val.len() >= 4 {
                        be_u32(val, 0).map(u64::from)
                    } else {
                        None
                    };
                    if let Some(m) = raw_mpidr {
                        let aff = mpidr_affinity(m);
                        if !topo.cpus[..topo.cpu_count].contains(&aff) && topo.cpu_count < MAX_CPUS {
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

    topo
}
