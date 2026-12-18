//! ARM GICv3 driver for QEMU `virt` (`-machine virt,gic-version=3`) and ARMv8 servers.
//!
//! Uses memory-mapped Distributor (`GICD = 0x0800_0000`, 64 KiB) + per-CPU Redistributors
//! (`GICR = 0x080A_0000`, 128 KiB/CPU) and AArch64 system-register CPU interface (`ICC_*_EL1`).
//! Scales past GICv2's 8-CPU hardware ceiling with zero MMIO overhead on the IRQ hot path.

use core::arch::asm;

use alakir_syscall::KERNEL_VMA_BASE;

use crate::percpu;

pub const GICD_PHYS: u64 = 0x0800_0000;
pub const GICD_SIZE: u64 = 0x1_0000; // 64 KiB
pub const GICR_PHYS: u64 = 0x080A_0000;
pub const GICR_STRIDE: u64 = 0x2_0000; // 128 KiB per CPU (64 KiB RD_base + 64 KiB SGI_base)
pub const GICR_SGI_OFFSET: usize = 0x1_0000;

pub const IRQ_SGI_RESCHED: u32 = 0;
pub const IRQ_EL1_VIRT_TIMER: u32 = 27;

const GICD_VIRT: usize = (KERNEL_VMA_BASE + GICD_PHYS) as usize;
const GICR_VIRT: usize = (KERNEL_VMA_BASE + GICR_PHYS) as usize;

const GICD_CTLR: usize = 0x0000;
const GICD_CTLR_ARE_NS: u32 = 1 << 4;
const GICD_CTLR_ENABLE_GRP1_NS: u32 = 1 << 1;
const GICD_CTLR_RWP: u32 = 1 << 31;

const GICR_CTLR: usize = 0x0000;
const GICR_CTLR_RWP: u32 = 1 << 3;
const GICR_TYPER: usize = 0x0008;
const GICR_TYPER_VLPIS: u64 = 1 << 1;
const GICR_TYPER_LAST: u64 = 1 << 4;
const GICR_WAKER: usize = 0x0014;
const GICR_WAKER_PROCESSOR_SLEEP: u32 = 1 << 1;
const GICR_WAKER_CHILDREN_ASLEEP: u32 = 1 << 2;

// SGI_base frame offsets (`RD_base + 0x10000`).
const GICR_IGROUPR0: usize = 0x0080;
const GICR_ISENABLER0: usize = 0x0100;
const GICR_ICENABLER0: usize = 0x0180;
const GICR_ICPENDR0: usize = 0x0280;
const GICR_IPRIORITYR: usize = 0x0400;
const GICR_IGRPMODR0: usize = 0x0D00;

#[inline]
unsafe fn write_u32(addr: usize, val: u32) {
    unsafe { core::ptr::write_volatile(addr as *mut u32, val) };
}

#[inline]
unsafe fn read_u32(addr: usize) -> u32 {
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

#[inline]
unsafe fn read_u64(addr: usize) -> u64 {
    unsafe { core::ptr::read_volatile(addr as *const u64) }
}

fn wait_gicd_rwp() {
    for _ in 0..1_000_000 {
        if unsafe { read_u32(GICD_VIRT + GICD_CTLR) } & GICD_CTLR_RWP == 0 {
            return;
        }
        core::hint::spin_loop();
    }
}

fn wait_gicr_rwp(rd_base: usize) {
    for _ in 0..1_000_000 {
        if unsafe { read_u32(rd_base + GICR_CTLR) } & GICR_CTLR_RWP == 0 {
            return;
        }
        core::hint::spin_loop();
    }
}

/// Convert `MPIDR_EL1` affinity (`Aff3[39:32] | Aff2[23:16] | Aff1[15:8] | Aff0[7:0]`)
/// into the packed 32-bit affinity format stored in `GICR_TYPER[63:32]`.
#[inline]
const fn mpidr_to_typer_aff(mpidr: u64) -> u32 {
    let aff0 = (mpidr & 0xFF) as u32;
    let aff1 = ((mpidr >> 8) & 0xFF) as u32;
    let aff2 = ((mpidr >> 16) & 0xFF) as u32;
    let aff3 = ((mpidr >> 32) & 0xFF) as u32;
    (aff3 << 24) | (aff2 << 16) | (aff1 << 8) | aff0
}

#[inline]
const fn typer_aff_to_mpidr(aff: u32) -> u64 {
    let aff0 = (aff & 0xFF) as u64;
    let aff1 = ((aff >> 8) & 0xFF) as u64;
    let aff2 = ((aff >> 16) & 0xFF) as u64;
    let aff3 = ((aff >> 24) & 0xFF) as u64;
    (aff3 << 32) | (aff2 << 16) | (aff1 << 8) | aff0
}

/// Discover exact hardware CPU MPIDRs by walking GICv3 Redistributor `GICR_TYPER` frames
/// until `GICR_TYPER.Last == 1` (used when booted as a raw ELF without an in-RAM DTB).
/// Must be called while the boot 1 GiB Device mapping covers `0x080A_0000..0x0900_0000`.
pub fn discover_cpus_from_gicr(topo: &mut crate::fdt::BootTopology) {
    const MAX_GICR_WINDOW: usize = 0x00F6_0000; // QEMU virt GICR aperture (0x080A_0000..0x0900_0000)
    let mut off = 0usize;
    while off + (GICR_STRIDE as usize) <= MAX_GICR_WINDOW
        && topo.cpu_count < crate::percpu::MAX_CPUS
    {
        let rd_base = GICR_VIRT + off;
        let typer = unsafe { read_u64(rd_base + GICR_TYPER) };
        let mpidr = typer_aff_to_mpidr((typer >> 32) as u32);
        if !topo.cpus[..topo.cpu_count].contains(&mpidr) {
            topo.cpus[topo.cpu_count] = mpidr;
            topo.cpu_count += 1;
        }
        if (typer & GICR_TYPER_LAST) != 0 {
            break;
        }
        let stride = if (typer & GICR_TYPER_VLPIS) != 0 {
            0x4_0000
        } else {
            GICR_STRIDE as usize
        };
        off += stride;
    }
}

/// Initialize GICv3 Distributor once on CPU 0 (sets `ARE_NS` first, waits `RWP`, then enables Grp1).
pub fn init_distributor() {
    unsafe {
        write_u32(GICD_VIRT + GICD_CTLR, 0);
        wait_gicd_rwp();
        write_u32(GICD_VIRT + GICD_CTLR, GICD_CTLR_ARE_NS);
        wait_gicd_rwp();
        write_u32(
            GICD_VIRT + GICD_CTLR,
            GICD_CTLR_ARE_NS | GICD_CTLR_ENABLE_GRP1_NS,
        );
        wait_gicd_rwp();
        asm!("dsb sy", options(nostack));
    }
}

/// Find this core's GICv3 Redistributor frame by matching `MPIDR_EL1` against `GICR_TYPER[63:32]`.
fn find_redistributor(mpidr: u64, mapped_bytes: usize) -> usize {
    let want_aff = mpidr_to_typer_aff(mpidr);
    let mut off = 0usize;
    while off + (GICR_STRIDE as usize) <= mapped_bytes {
        let rd_base = GICR_VIRT + off;
        let typer = unsafe { read_u64(rd_base + GICR_TYPER) };
        let aff = (typer >> 32) as u32;
        if aff == want_aff {
            return rd_base;
        }
        if (typer & GICR_TYPER_LAST) != 0 {
            break;
        }
        let stride = if (typer & GICR_TYPER_VLPIS) != 0 {
            0x4_0000
        } else {
            GICR_STRIDE as usize
        };
        off += stride;
    }
    panic!("GICv3 redistributor not found for MPIDR {mpidr:#x}");
}

/// Initialize this CPU's GICv3 Redistributor (`RD_base` + `SGI_base`) and `ICC_*_EL1` CPU interface.
/// Unmasks PPI 30 (EL1 physical timer) and SGI 0 (cross-core reschedule IPI).
pub fn init_cpu(mapped_gicr_bytes: usize) {
    let mpidr = percpu::read_mpidr_affinity();
    let rd_base = find_redistributor(mpidr, mapped_gicr_bytes);
    let sgi_base = rd_base + GICR_SGI_OFFSET;

    unsafe {
        // 1. Wake this CPU's Redistributor.
        let mut waker = read_u32(rd_base + GICR_WAKER);
        waker &= !GICR_WAKER_PROCESSOR_SLEEP;
        write_u32(rd_base + GICR_WAKER, waker);
        for _ in 0..1_000_000 {
            if read_u32(rd_base + GICR_WAKER) & GICR_WAKER_CHILDREN_ASLEEP == 0 {
                break;
            }
            core::hint::spin_loop();
        }

        // 2. Configure SGIs/PPIs in SGI_base frame (`RD_base + 0x10000`) as Non-secure Group 1.
        write_u32(sgi_base + GICR_IGROUPR0, 0xFFFF_FFFF);
        write_u32(sgi_base + GICR_IGRPMODR0, 0);
        write_u32(sgi_base + GICR_ICENABLER0, 0xFFFF_FFFF);
        write_u32(sgi_base + GICR_ICPENDR0, 0xFFFF_FFFF);
        core::ptr::write_volatile(
            (sgi_base + GICR_IPRIORITYR + IRQ_SGI_RESCHED as usize) as *mut u8,
            0x80,
        );
        core::ptr::write_volatile(
            (sgi_base + GICR_IPRIORITYR + IRQ_EL1_VIRT_TIMER as usize) as *mut u8,
            0x80,
        );
        write_u32(
            sgi_base + GICR_ISENABLER0,
            (1u32 << IRQ_SGI_RESCHED) | (1u32 << IRQ_EL1_VIRT_TIMER),
        );
        wait_gicr_rwp(rd_base);

        // 3. Enable GICv3 system-register CPU interface (`ICC_*_EL1`).
        let mut sre: u64;
        asm!("mrs {}, S3_0_C12_C12_5", out(reg) sre, options(nomem, nostack));
        sre |= 1; // ICC_SRE_EL1.SRE = 1
        asm!(
            "msr S3_0_C12_C12_5, {sre}",
            "isb",
            "msr S3_0_C4_C6_0, {pmr}",      // ICC_PMR_EL1 = 0xFF
            "msr S3_0_C12_C12_3, xzr",      // ICC_BPR1_EL1 = 0
            "msr S3_0_C12_C12_4, xzr",      // ICC_CTLR_EL1 = 0 (EOImode=0)
            "msr S3_0_C12_C12_7, {en}",     // ICC_IGRPEN1_EL1 = 1
            "isb",
            sre = in(reg) sre,
            pmr = in(reg) 0xFFu64,
            en = in(reg) 1u64,
            options(nostack),
        );
    }
}

/// Acknowledge highest-priority pending Group 1 IRQ via `ICC_IAR1_EL1` (24-bit INTID).
#[inline]
pub fn ack() -> u32 {
    let iar: u64;
    unsafe {
        asm!("mrs {}, S3_0_C12_C12_0", out(reg) iar, options(nomem, nostack));
    }
    (iar & 0x00FF_FFFF) as u32
}

/// Signal End-Of-Interrupt via `ICC_EOIR1_EL1`.
#[inline]
pub fn eoi(iar: u32) {
    unsafe {
        asm!(
            "msr S3_0_C12_C12_1, {}",
            "isb",
            in(reg) iar as u64,
            options(nostack),
        );
    }
}

/// Drain all pending SGIs/IRQs after waking from masked `wfi` so pending SGIs don't busy-spin.
#[inline]
pub fn drain_pending() {
    loop {
        let intid = ack();
        if intid >= 1020 {
            break;
        }
        if intid == IRQ_SGI_RESCHED {
            percpu::current()
                .ipi_irqs
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        eoi(intid);
    }
}

/// Send SGI 0 (reschedule IPI) to a specific CPU identified by its hardware `mpidr`.
/// Issues `dsb ishst` BEFORE writing `ICC_SGI1R_EL1` so all prior scheduler stores are visible.
#[inline]
pub fn send_resched_ipi_to(mpidr: u64) {
    let aff0 = mpidr & 0xFF;
    let aff1 = (mpidr >> 8) & 0xFF;
    let aff2 = (mpidr >> 16) & 0xFF;
    let aff3 = (mpidr >> 32) & 0xFF;
    let val = if aff0 < 16 {
        (aff3 << 48)
            | (aff2 << 32)
            | ((IRQ_SGI_RESCHED as u64) << 24)
            | (aff1 << 16)
            | (1u64 << aff0)
    } else {
        // Fallback for Aff0 >= 16 without RS: broadcast to all other PEs.
        (1u64 << 40) | ((IRQ_SGI_RESCHED as u64) << 24)
    };
    unsafe {
        asm!(
            "dsb ishst",
            "msr S3_0_C12_C11_5, {}",
            "isb",
            in(reg) val,
            options(nostack),
        );
    }
}

/// Broadcast SGI 0 (`IRM=1`) to all other online CPUs (used for shutdown / wakeup).
#[inline]
pub fn broadcast_resched_ipi() {
    let val = (1u64 << 40) | ((IRQ_SGI_RESCHED as u64) << 24);
    unsafe {
        asm!(
            "dsb ishst",
            "msr S3_0_C12_C11_5, {}",
            "isb",
            in(reg) val,
            options(nostack),
        );
    }
}
