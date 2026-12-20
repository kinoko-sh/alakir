use alakir_syscall::{Badge, CapSlot, MAX_CAPS, PhysAddr, SysError, VirtioPciLayout};

pub const RIGHT_SEND: u8 = 1 << 0;
pub const RIGHT_RECV: u8 = 1 << 1;

/// Unforgeable kernel capability stored ONLY inside EL1 per-process `CapTable`.
#[derive(Clone, Copy, Debug)]
pub enum KernelCap {
    /// Root privilege (ONLY PID 1 `supervisor`): spawn processes & grant caps.
    Root,
    /// IPC endpoint owned by `(owner, owner_gen)`. Generation prevents PID-reuse redirection.
    Endpoint {
        owner: usize,
        owner_gen: u64,
        badge: Badge,
        rights: u8,
    },
    /// Page-isolated PCIe BAR + VirtIO-PCI 1.0+ capability offsets (moved on grant).
    Mmio {
        paddr: PhysAddr,
        pages: u32,
        pci_bdf: u16,
        device_id: u16,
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

    pub fn take(&mut self, slot: CapSlot) -> Option<KernelCap> {
        self.slots.get_mut(slot.0 as usize)?.take()
    }

    pub fn iter(&self) -> impl Iterator<Item = &KernelCap> {
        self.slots.iter().flatten()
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
