use alakir_syscall::{Badge, CapSlot, PhysAddr, SysError, VirtioPciLayout};

pub const MAX_CAPS: usize = 32;

pub const RIGHT_SEND: u8 = 1 << 0;
pub const RIGHT_RECV: u8 = 1 << 1;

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
    /// Page-isolated PCIe BAR + VirtIO-PCI 1.0+ capability offsets.
    Mmio {
        paddr: PhysAddr,
        pages: u32,
        layout: VirtioPciLayout,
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
