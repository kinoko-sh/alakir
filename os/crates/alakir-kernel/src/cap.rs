use alakir_syscall::{Badge, CapSlot, PhysAddr, SysError};

use crate::mmu::VIRTIO_MMIO_BASE;
use crate::pmm::{PAGE_SIZE, align_down, phys_to_virt};

pub const MAX_CAPS: usize = 32;

pub const RIGHT_SEND: u8 = 1 << 0;
pub const RIGHT_RECV: u8 = 1 << 1;

const VIRTIO_MAGIC: u32 = 0x7472_6976; // "virt"
const VIRTIO_MMIO_SLOTS: u64 = 32;
const VIRTIO_MMIO_STRIDE: u64 = 0x200;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtioDeviceId {
    Block = 2,
}

/// Unforgeable kernel capability stored ONLY inside EL1 per-process `CapTable`.
#[derive(Clone, Copy, Debug)]
pub enum KernelCap {
    /// Root privilege (ONLY PID 1 `supervisor`): spawn processes & grant caps.
    Root,
    /// IPC endpoint owned by `owner` PID. EL1 stamps `badge` on every delivered call.
    Endpoint {
        owner: usize,
        badge: Badge,
        rights: u8,
    },
    /// Hardware MMIO page(s) + sub-page byte offset (e.g. a single virtio-mmio slot).
    Mmio {
        paddr: PhysAddr,
        pages: u32,
        offset: u32,
    },
    /// Shared RAM page(s) for zero-copy IPC buffers.
    SharedMem {
        paddr: PhysAddr,
        pages: u32,
        rw: bool,
    },
}

#[derive(Clone, Copy)]
pub struct CapTable {
    slots: [Option<KernelCap>; MAX_CAPS],
}

impl CapTable {
    pub const fn empty() -> Self {
        Self {
            slots: [None; MAX_CAPS],
        }
    }

    pub fn get(&self, slot: CapSlot) -> Option<KernelCap> {
        *self.slots.get(slot.0 as usize)?
    }

    /// Check that `slot` is in bounds and currently unoccupied (prevents silent clobbering).
    pub fn validate_empty(&self, slot: CapSlot) -> Result<(), SysError> {
        let entry = self
            .slots
            .get(slot.0 as usize)
            .ok_or(SysError::InvalidArg)?;
        if entry.is_some() {
            return Err(SysError::InvalidArg);
        }
        Ok(())
    }

    pub fn set(&mut self, slot: CapSlot, cap: KernelCap) -> Result<(), SysError> {
        self.validate_empty(slot)?;
        self.slots[slot.0 as usize] = Some(cap);
        Ok(())
    }

    pub fn has_root(&self) -> bool {
        self.slots.iter().any(|c| matches!(c, Some(KernelCap::Root)))
    }

    pub fn has_mmio(&self) -> bool {
        self.slots
            .iter()
            .any(|c| matches!(c, Some(KernelCap::Mmio { .. })))
    }
}

/// Scan QEMU `virt`'s 32 `virtio-mmio` slots for the first device matching `device`.
pub fn probe_virtio_mmio(device: VirtioDeviceId) -> Option<KernelCap> {
    for i in 0..VIRTIO_MMIO_SLOTS {
        let slot_pa = VIRTIO_MMIO_BASE.add(i * VIRTIO_MMIO_STRIDE);
        let base = phys_to_virt(slot_pa) as *const u32;
        let (magic, version, dev_id) = unsafe {
            (
                core::ptr::read_volatile(base.add(0)),
                core::ptr::read_volatile(base.add(1)),
                core::ptr::read_volatile(base.add(2)),
            )
        };
        if magic == VIRTIO_MAGIC && version >= 2 && dev_id == device as u32 {
            let page_pa = PhysAddr(align_down(slot_pa.as_u64(), PAGE_SIZE));
            let offset = (slot_pa.as_u64() - page_pa.as_u64()) as u32;
            return Some(KernelCap::Mmio {
                paddr: page_pa,
                pages: 1,
                offset,
            });
        }
    }
    None
}
