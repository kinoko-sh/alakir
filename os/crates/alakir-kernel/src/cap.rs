use crate::mmu::VIRTIO_MMIO_BASE;
use crate::pmm::{PAGE_SIZE, align_down, phys_to_virt};

pub const MAX_CAPS: usize = 32;

pub const RIGHT_SEND: u8 = 1 << 0;
pub const RIGHT_RECV: u8 = 1 << 1;

pub const VIRTIO_DEV_BLK: u32 = 2;

const VIRTIO_MAGIC: u32 = 0x7472_6976; // "virt"
const VIRTIO_MMIO_SLOTS: u64 = 32;
const VIRTIO_MMIO_STRIDE: u64 = 0x200;

/// Unforgeable kernel capability stored ONLY inside EL1 per-process `CapTable`.
#[derive(Clone, Copy, Debug)]
pub enum KernelCap {
    /// Root privilege (ONLY PID 1 `supervisor`): spawn processes & grant caps.
    Root,
    /// IPC endpoint owned by `owner` PID. EL1 stamps `badge` on every delivered call.
    Endpoint { owner: usize, badge: u64, rights: u8 },
    /// Hardware MMIO page(s) + sub-page byte offset (e.g. a single virtio-mmio slot).
    Mmio { paddr: u64, pages: u32, offset: u32 },
    /// Shared RAM page(s) for zero-copy IPC buffers.
    SharedMem { paddr: u64, pages: u32, rw: bool },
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

    pub fn get(&self, slot: usize) -> Option<KernelCap> {
        *self.slots.get(slot)?
    }

    pub fn set(&mut self, slot: usize, cap: KernelCap) -> bool {
        let Some(dst) = self.slots.get_mut(slot) else {
            return false;
        };
        *dst = Some(cap);
        true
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

/// Scan QEMU `virt`'s 32 `virtio-mmio` slots for the first device matching `device_id`.
/// Returns an `Mmio` capability covering the 4 KiB page + exact slot offset.
pub fn probe_virtio_mmio(device_id: u32) -> Option<KernelCap> {
    for i in 0..VIRTIO_MMIO_SLOTS {
        let slot_pa = VIRTIO_MMIO_BASE + i * VIRTIO_MMIO_STRIDE;
        let base = phys_to_virt(slot_pa) as *const u32;
        let (magic, version, dev_id) = unsafe {
            (
                core::ptr::read_volatile(base.add(0)),
                core::ptr::read_volatile(base.add(1)),
                core::ptr::read_volatile(base.add(2)),
            )
        };
        if magic == VIRTIO_MAGIC && version >= 2 && dev_id == device_id {
            let page_pa = align_down(slot_pa, PAGE_SIZE);
            let offset = (slot_pa - page_pa) as u32;
            return Some(KernelCap::Mmio {
                paddr: page_pa,
                pages: 1,
                offset,
            });
        }
    }
    None
}
