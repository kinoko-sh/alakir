#![no_std]

//! Shared EL1 <-> EL0 typed syscall ABI, zero-cost address/handle newtypes,
//! EL0 formatted logging (`uprintln!`), and typed `blkd` IPC requests.
//!
//! AArch64 `svc #0` register convention:
//!   x8       = syscall number
//!   x0 .. x4 = arguments (and multi-word return values for IPC)
//!   x0       = non-negative value on success, negative `SysError` on failure

use core::fmt;

pub const SYS_WRITE: u64 = 1;
pub const SYS_CLOCK_MS: u64 = 2;
pub const SYS_EXIT: u64 = 3;
pub const SYS_SPAWN: u64 = 4;
pub const SYS_GRANT: u64 = 5;
pub const SYS_NEW_ENDPOINT: u64 = 6;
pub const SYS_NEW_SHARED: u64 = 7;
pub const SYS_MAP_MMIO: u64 = 8;
pub const SYS_MAP_SHARED: u64 = 9;
pub const SYS_ALLOC_DMA: u64 = 10;
pub const SYS_IPC_CALL: u64 = 11;
pub const SYS_IPC_RECV: u64 = 12;
pub const SYS_IPC_REPLY: u64 = 13;
pub const SYS_WAIT_EXIT: u64 = 14;
pub const SYS_YIELD: u64 = 15;
pub const SYS_NOTIFY: u64 = 16;
pub const SYS_START: u64 = 17;
pub const SYS_GETRANDOM: u64 = 18;
pub const SYS_MAP_ANON: u64 = 19;
pub const SYS_UNMAP_ANON: u64 = 20;
pub const SYS_WALL_CLOCK_MS: u64 = 21;
pub const SYS_IPC_RECV_TIMEOUT: u64 = 22;

/// Maximum timeout accepted by `SYS_IPC_RECV_TIMEOUT` (60 seconds).
pub const MAX_IPC_RECV_TIMEOUT_MS: u64 = 60_000;

/// Strict W^X protection flags for `SYS_MAP_ANON` (never executable, never device).
pub const ANON_PROT_RO: u64 = 1;
pub const ANON_PROT_RW: u64 = 2;

/// Maximum 4 KiB pages accepted by a single `SYS_MAP_ANON` or `SYS_UNMAP_ANON` syscall (16 MiB).
/// Larger allocations/unmaps are chunked in `alakir-heap`.
pub const MAX_MAP_ANON_PAGES: u64 = 4096;

/// Maximum bytes returned by a single `SYS_GETRANDOM` call.
pub const MAX_GETRANDOM_LEN: usize = 64;

/// Pack trusted `(node_id, cluster_size)` passed from EL1 -> `supervisor` -> `tlsd` via `arg0`.
pub const fn pack_boot_cluster_cfg(node_id: u64, cluster_size: u8) -> u64 {
    (node_id << 8) | (cluster_size as u64)
}

/// Unpack and strictly validate `(node_id, cluster_size)` received via `arg0`.
pub const fn unpack_boot_cluster_cfg(raw: u64) -> Option<(u64, u8)> {
    let node_id = raw >> 8;
    let cluster_size = (raw & 0xFF) as u8;
    if (cluster_size == 1 || cluster_size == 3)
        && node_id >= 1
        && node_id <= (cluster_size as u64)
    {
        Some((node_id, cluster_size))
    } else {
        None
    }
}

/// Maximum grantable `Endpoint` badge value (`0..=(1 << 62) - 1`).
/// Bit 62 is reserved for `NOTIFY_BADGE` (unforgeable by `ipc_call`), bit 63 for `SysError`.
pub const MAX_GRANT_BADGE: u64 = (1u64 << 62) - 1;
pub const NOTIFY_BADGE: Badge = Badge(1u64 << 62);

/// Kernel virtual address base (`TTBR1_EL1`).
pub const KERNEL_VMA_BASE: u64 = 0xFFFF_FF80_0000_0000;

/// Disjoint EL0 virtual address space layout enforced by EL1 across ELF loading,
/// device/SHM/DMA mappings, and anonymous heap mappings:
/// - `USER_VA_MIN .. USER_STACK_GUARD_VA`: ELF segments + early fixed driver mappings
/// - `USER_STACK_GUARD_VA .. USER_STACK_BASE`: unmapped 4 KiB stack guard page
/// - `USER_STACK_BASE .. USER_STACK_END`: 128 KiB private EL0 stack (`USER_STACK_PAGES = 32`)
/// - `USER_STACK_END .. USER_ANON_HEAP_BASE`: dynamic SHM / MMIO / DMA mappings
/// - `USER_ANON_HEAP_BASE .. USER_ANON_HEAP_END`: reserved 1 GiB anonymous heap window
pub const USER_VA_MIN: u64 = 0x0000_0000_0010_0000;
pub const USER_STACK_BASE: u64 = 0x0000_0000_0200_0000;
pub const USER_STACK_PAGES: u64 = 32;
pub const USER_STACK_GUARD_VA: u64 = USER_STACK_BASE - 4096;
pub const USER_STACK_END: u64 = USER_STACK_BASE + USER_STACK_PAGES * 4096;
pub const USER_ANON_HEAP_BASE: u64 = 0x0000_0000_1000_0000;
/// Upper half of the anonymous heap window (`0x3000_0000..0x5000_0000`), used by EL1 when
/// `SYS_MAP_ANON` is invoked with `va_hint == 0` so direct large allocations never collide with
/// the contiguous `brk`-style small-object arena growing upward from `USER_ANON_HEAP_BASE`.
pub const USER_ANON_LARGE_BASE: u64 = 0x0000_0000_3000_0000;
pub const USER_ANON_HEAP_END: u64 = 0x0000_0000_5000_0000;
pub const USER_VA_MAX: u64 = 1u64 << 39;

/// Typed syscall / IPC error codes encoded as negative `i64` in `x0`.
#[repr(i64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SysError {
    InvalidArg = -1,
    Fault = -2,
    UnknownSyscall = -3,
    Perm = -4,
    NoMem = -5,
    NotFound = -6,
    OutOfBounds = -7,
    Io = -8,
    TimedOut = -9,
}

impl SysError {
    #[inline]
    pub const fn to_raw(self) -> i64 {
        self as i64
    }

    #[inline]
    pub const fn from_raw(raw: i64) -> Result<u64, Self> {
        if raw >= 0 {
            return Ok(raw as u64);
        }
        Err(match raw {
            -1 => Self::InvalidArg,
            -2 => Self::Fault,
            -3 => Self::UnknownSyscall,
            -4 => Self::Perm,
            -5 => Self::NoMem,
            -6 => Self::NotFound,
            -7 => Self::OutOfBounds,
            -8 => Self::Io,
            -9 => Self::TimedOut,
            _ => Self::InvalidArg,
        })
    }
}

/// Zero-cost newtypes preventing argument mixups across EL1 <-> EL0 boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pid(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CapSlot(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Badge(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct VirtAddr(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PhysAddr(pub u64);

impl VirtAddr {
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn as_usize(self) -> usize {
        self.0 as usize
    }

    #[inline]
    pub const fn checked_add(self, offset: u64) -> Option<Self> {
        match self.0.checked_add(offset) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn add(self, offset: u64) -> Self {
        Self(self.0 + offset)
    }

    #[inline]
    pub const fn is_aligned(self, align: u64) -> bool {
        self.0.is_multiple_of(align)
    }
}

impl PhysAddr {
    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    #[inline]
    pub const fn checked_add(self, offset: u64) -> Option<Self> {
        match self.0.checked_add(offset) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    #[inline]
    pub const fn add(self, offset: u64) -> Self {
        Self(self.0 + offset)
    }

    #[inline]
    pub const fn is_aligned(self, align: u64) -> bool {
        self.0.is_multiple_of(align)
    }
}

/// Total number of embedded EL0 ELF binaries in `ElfId`.
pub const ELF_COUNT: usize = 9;

/// Number of isolated multi-core EL0 `alakir-wasm-worker` processes spawned by `supervisor`.
pub const WORKER_COUNT: usize = 2;

/// Number of capability slots per EL0 process `CapTable`.
pub const MAX_CAPS: usize = 32;

/// Embedded EL0 ELF binaries known to `SYS_SPAWN`.
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfId {
    Init = 0,
    Supervisor = 1,
    Blkd = 2,
    Client = 3,
    Netd = 4,
    WasmSys = 5,
    Tlsd = 6,
    WasmWorker = 7,
    Ingressd = 8,
}

impl ElfId {
    pub const fn from_raw(raw: u64) -> Result<Self, SysError> {
        match raw {
            0 => Ok(Self::Init),
            1 => Ok(Self::Supervisor),
            2 => Ok(Self::Blkd),
            3 => Ok(Self::Client),
            4 => Ok(Self::Netd),
            5 => Ok(Self::WasmSys),
            6 => Ok(Self::Tlsd),
            7 => Ok(Self::WasmWorker),
            8 => Ok(Self::Ingressd),
            _ => Err(SysError::InvalidArg),
        }
    }
}

/// Modern VirtIO-PCI BAR capability offsets returned by `SYS_MAP_MMIO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioPciLayout {
    pub common_off: u16,
    pub notify_off: u16,
    pub isr_off: u16,
    pub device_off: u16,
    pub notify_mult: u32,
}

impl VirtioPciLayout {
    pub const fn pack_offsets(self) -> u64 {
        (self.common_off as u64)
            | ((self.notify_off as u64) << 16)
            | ((self.isr_off as u64) << 32)
            | ((self.device_off as u64) << 48)
    }

    pub const fn unpack(packed_offsets: u64, notify_mult: u32) -> Self {
        Self {
            common_off: (packed_offsets & 0xFFFF) as u16,
            notify_off: ((packed_offsets >> 16) & 0xFFFF) as u16,
            isr_off: ((packed_offsets >> 32) & 0xFFFF) as u16,
            device_off: ((packed_offsets >> 48) & 0xFFFF) as u16,
            notify_mult,
        }
    }
}

/// Modern VirtIO 1.0 PCI Device IDs exposed via `MappedMmio::device_id()`.
pub const VIRTIO_PCI_DEV_NET: u16 = 0x1041;
pub const VIRTIO_PCI_DEV_BLK: u16 = 0x1042;
pub const VIRTIO_PCI_DEV_RNG: u16 = 0x1044;
pub const VIRTIO_PCI_DEV_SCSI: u16 = 0x1048;

/// Mapped hardware MMIO BAR returned exclusively by `user::map_mmio`.
/// Fields are private so safe EL0 code cannot forge arbitrary MMIO addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MappedMmio {
    base: VirtAddr,
    bar_bytes: u64,
    layout: VirtioPciLayout,
    device_id: u16,
}

impl MappedMmio {
    #[inline]
    pub const fn base(&self) -> VirtAddr {
        self.base
    }

    #[inline]
    pub const fn bar_bytes(&self) -> u64 {
        self.bar_bytes
    }

    #[inline]
    pub const fn layout(&self) -> VirtioPciLayout {
        self.layout
    }

    #[inline]
    pub const fn device_id(&self) -> u16 {
        self.device_id
    }
}

/// Attenuation mode passed to `SYS_GRANT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantMode {
    PassThrough,
    Badge(Badge),
    ReadWrite,
    ReadOnly,
}

impl GrantMode {
    #[inline]
    pub const fn to_raw(self) -> u64 {
        match self {
            Self::PassThrough | Self::ReadWrite => 0,
            Self::ReadOnly => 1,
            Self::Badge(b) => b.0,
        }
    }
}

/// EL0 test modes passed in `x0` to `alakir-init::_start(mode)`.
pub const INIT_MODE_HELLO: u64 = 0;
pub const INIT_MODE_FAULT_KERNEL_READ: u64 = 1;
pub const INIT_MODE_FAULT_WX_WRITE: u64 = 2;
pub const INIT_MODE_PREEMPT_SPIN: u64 = 3;
pub const INIT_MODE_EXIT_SILENT: u64 = 4;
pub const INIT_MODE_ANON_MEM_TEST: u64 = 5;

/// Well-known capability slots handed to PID 1 (`supervisor`) by EL1.
pub const SUP_CAP_ROOT: CapSlot = CapSlot(0);
pub const SUP_CAP_BLK_MMIO: CapSlot = CapSlot(1);
pub const SUP_CAP_NET_MMIO: CapSlot = CapSlot(2);

/// Well-known capability slots granted by `supervisor` to `blkd`.
pub const BLKD_CAP_MMIO: CapSlot = CapSlot(0);
pub const BLKD_CAP_EP: CapSlot = CapSlot(1);
pub const BLKD_CAP_SHM_CLIENT: CapSlot = CapSlot(2);
pub const BLKD_CAP_SHM_WASM: CapSlot = CapSlot(3);
pub const BLKD_CAP_WASM_EP: CapSlot = CapSlot(4);

/// Well-known capability slots granted by `supervisor` to `client`.
pub const CLIENT_CAP_BLK_EP: CapSlot = CapSlot(0);
pub const CLIENT_CAP_SHM: CapSlot = CapSlot(1);

/// Well-known capability slots granted by `supervisor` to `netd` (ZERO disk caps, ZERO private keys!).
pub const NETD_CAP_MMIO: CapSlot = CapSlot(0);
pub const NETD_CAP_WASM_EP: CapSlot = CapSlot(1);
pub const NETD_CAP_SHM_WASM: CapSlot = CapSlot(2);
pub const NETD_CAP_TLS_EP: CapSlot = CapSlot(3);
pub const NETD_CAP_SHM_TLS: CapSlot = CapSlot(4);
pub const NETD_CAP_WORKER0_EP: CapSlot = CapSlot(5);
pub const NETD_CAP_SHM_WORKER0: CapSlot = CapSlot(6);
pub const NETD_CAP_WORKER1_EP: CapSlot = CapSlot(7);
pub const NETD_CAP_SHM_WORKER1: CapSlot = CapSlot(8);
pub const NETD_CAP_INGRESS_EP: CapSlot = CapSlot(9);
pub const NETD_CAP_SHM_INGRESS: CapSlot = CapSlot(10);
pub const NETD_CAP_EP: CapSlot = CapSlot(11);

/// Well-known capability slots granted by `supervisor` to `wasm-sys` (ZERO MMIO/DMA/private-key caps!).
pub const WASM_CAP_EP: CapSlot = CapSlot(0);
pub const WASM_CAP_SHM_NET: CapSlot = CapSlot(1);
pub const WASM_CAP_BLK_EP: CapSlot = CapSlot(2);
pub const WASM_CAP_SHM_BLK: CapSlot = CapSlot(3);
pub const WASM_CAP_TLS_EP: CapSlot = CapSlot(4);
pub const WASM_CAP_SHM_TLS: CapSlot = CapSlot(5);
pub const WASM_CAP_SHM_W0: CapSlot = CapSlot(6);
pub const WASM_CAP_SHM_W1: CapSlot = CapSlot(7);
pub const WASM_CAP_WORKER0_EP: CapSlot = CapSlot(8);
pub const WASM_CAP_WORKER1_EP: CapSlot = CapSlot(9);
pub const WASM_CAP_NET_EP: CapSlot = CapSlot(10);

/// Well-known capability slots granted by `supervisor` to `tlsd` (ZERO MMIO/DMA/disk/Wasm caps!).
pub const TLSD_CAP_EP: CapSlot = CapSlot(0);
pub const TLSD_CAP_SHM_NET: CapSlot = CapSlot(1);
pub const TLSD_CAP_WASM_EP: CapSlot = CapSlot(2);
pub const TLSD_CAP_SHM_WASM: CapSlot = CapSlot(3);
pub const TLSD_CAP_SHM_DEPLOY: CapSlot = CapSlot(4);
pub const TLSD_CAP_WORKER0_EP: CapSlot = CapSlot(5);
pub const TLSD_CAP_SHM_WACK0: CapSlot = CapSlot(6);
pub const TLSD_CAP_WORKER1_EP: CapSlot = CapSlot(7);
pub const TLSD_CAP_SHM_WACK1: CapSlot = CapSlot(8);
pub const TLSD_CAP_SHM_WCAP0: CapSlot = CapSlot(9);
pub const TLSD_CAP_SHM_WCAP1: CapSlot = CapSlot(10);
pub const TLSD_CAP_INGRESS_EP: CapSlot = CapSlot(11);
pub const TLSD_CAP_SHM_INGRESS: CapSlot = CapSlot(12);
pub const TLSD_CAP_NET_EP: CapSlot = CapSlot(13);

/// Well-known capability slots granted by `supervisor` to each isolated `alakir-wasm-worker` EL0 process
/// (ZERO MMIO, ZERO DMA, ZERO `#blk`, ZERO private keys; deploy SHM is strictly ReadOnly!).
pub const WORKER_CAP_EP: CapSlot = CapSlot(0);
pub const WORKER_CAP_SHM_NET: CapSlot = CapSlot(1);
pub const WORKER_CAP_SHM_DEPLOY: CapSlot = CapSlot(2);
pub const WORKER_CAP_SHM_ACK: CapSlot = CapSlot(3);
pub const WORKER_CAP_TLS_EP: CapSlot = CapSlot(4);
pub const WORKER_CAP_SHM_TLS: CapSlot = CapSlot(5);
pub const WORKER_CAP_SHM_SYS: CapSlot = CapSlot(6);
pub const WORKER_CAP_SYS_EP: CapSlot = CapSlot(7);
pub const WORKER_CAP_SHM_INGRESS: CapSlot = CapSlot(8);
pub const WORKER_CAP_INGRESS_EP: CapSlot = CapSlot(9);
pub const WORKER_CAP_NET_EP: CapSlot = CapSlot(10);

/// Well-known capability slots granted by `supervisor` to heapless `alakir-ingressd`
/// (ZERO MMIO, ZERO DMA, ZERO `#blk`, ZERO `DeployShm`, ZERO private keys, ZERO `wasm-sys`!).
pub const INGRESS_CAP_EP: CapSlot = CapSlot(0);
pub const INGRESS_CAP_SHM_NET: CapSlot = CapSlot(1);
pub const INGRESS_CAP_TLS_EP: CapSlot = CapSlot(2);
pub const INGRESS_CAP_SHM_TLS: CapSlot = CapSlot(3);
pub const INGRESS_CAP_WORKER0_EP: CapSlot = CapSlot(4);
pub const INGRESS_CAP_SHM_WORKER0: CapSlot = CapSlot(5);
pub const INGRESS_CAP_WORKER1_EP: CapSlot = CapSlot(6);
pub const INGRESS_CAP_SHM_WORKER1: CapSlot = CapSlot(7);
pub const INGRESS_CAP_NET_EP: CapSlot = CapSlot(8);

/// Well-known IPC badges stamped by `supervisor` via `SYS_GRANT`.
/// Bitmask-disjoint for processes woken by multiple async peers via `SYS_NOTIFY`.
pub const CLIENT_BLK_BADGE: Badge = Badge(1);
pub const WASM_BLK_BADGE: Badge = Badge(2);
pub const NETD_WASM_BADGE: Badge = Badge(1 << 0);
pub const BLKD_WASM_BADGE: Badge = Badge(1 << 1);
pub const TLSD_WASM_BADGE: Badge = Badge(1 << 2);
pub const WORKER0_WASM_BADGE: Badge = Badge(1 << 3);
pub const WORKER1_WASM_BADGE: Badge = Badge(1 << 4);
pub const NETD_TLSD_BADGE: Badge = Badge(1 << 0);
pub const WASM_TLSD_BADGE: Badge = Badge(1 << 1);
pub const WORKER_TLSD_BADGE: Badge = Badge(1 << 2);
pub const INGRESS_TLSD_BADGE: Badge = Badge(1 << 3);
pub const NETD_WORKER_BADGE: Badge = Badge(1 << 0);
pub const TLSD_WORKER_BADGE: Badge = Badge(1 << 1);
pub const WASM_WORKER_BADGE: Badge = Badge(1 << 2);
pub const INGRESS_WORKER_BADGE: Badge = Badge(1 << 3);
pub const NETD_INGRESS_BADGE: Badge = Badge(1 << 0);
pub const TLSD_INGRESS_BADGE: Badge = Badge(1 << 1);
pub const WORKER0_INGRESS_BADGE: Badge = Badge(1 << 2);
pub const WORKER1_INGRESS_BADGE: Badge = Badge(1 << 3);
pub const WASM_NETD_BADGE: Badge = Badge(1 << 0);
pub const TLSD_NETD_BADGE: Badge = Badge(1 << 1);
pub const INGRESS_NETD_BADGE: Badge = Badge(1 << 2);
pub const WORKER0_NETD_BADGE: Badge = Badge(1 << 3);
pub const WORKER1_NETD_BADGE: Badge = Badge(1 << 4);

/// Block layout granted to `wasm-sys` by `blkd` (relative to `wasm-sys`'s region start):
/// - `0..4`: `counter-actor` app data
/// - `4..6`: `wasm-sys` host A/B release superblocks (`ALKRAB01`)
/// - `6..8`: reserved
/// - `8..72`: `core-raft` actor WAL (64 blocks = 256 KiB; 2 A/B HardState + 62 log entries)
/// - `72..136`: `mini-neon` actor WAL (64 blocks = 256 KiB; 2 A/B Neon meta superblocks + 62 WAL entries)
pub const WASM_COUNTER_BLOCKS: u64 = 4;
pub const WASM_CORE_RAFT_LBA_BASE: u64 = 8;
pub const WASM_CORE_RAFT_BLOCKS: u64 = 64;
pub const WASM_MINI_NEON_LBA_BASE: u64 = 72;
pub const WASM_MINI_NEON_BLOCKS: u64 = 64;
pub const WASM_TOTAL_BLOCKS: u64 = WASM_MINI_NEON_LBA_BASE + WASM_MINI_NEON_BLOCKS;

/// Typed IPC request protocol spoken between clients and EL0 `blkd`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlkReq {
    Read { lba: u64 },
    Write { lba: u64 },
    Flush,
}

impl BlkReq {
    const OP_READ: u64 = 1;
    const OP_WRITE: u64 = 2;
    const OP_FLUSH: u64 = 3;

    #[inline]
    pub const fn to_words(self) -> [u64; 4] {
        match self {
            Self::Read { lba } => [Self::OP_READ, lba, 0, 0],
            Self::Write { lba } => [Self::OP_WRITE, lba, 0, 0],
            Self::Flush => [Self::OP_FLUSH, 0, 0, 0],
        }
    }

    #[inline]
    pub const fn from_words(words: [u64; 4]) -> Result<Self, SysError> {
        match words[0] {
            Self::OP_READ => Ok(Self::Read { lba: words[1] }),
            Self::OP_WRITE => Ok(Self::Write { lba: words[1] }),
            Self::OP_FLUSH => Ok(Self::Flush),
            _ => Err(SysError::InvalidArg),
        }
    }
}

#[cfg(target_arch = "aarch64")]
pub mod user {
    use core::arch::asm;
    use core::fmt::{self, Write};

    use super::*;

    #[inline(always)]
    pub fn write(bytes: &[u8]) -> Result<usize, SysError> {
        write_raw(VirtAddr(bytes.as_ptr() as u64), bytes.len())
    }

    /// Raw pointer variant for negative fault tests (avoids constructing an invalid `&[u8]`).
    #[inline(always)]
    pub fn write_raw(ptr: VirtAddr, len: usize) -> Result<usize, SysError> {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_WRITE,
                inlateout("x0") ptr.0 => ret,
                in("x1") len as u64,
                options(nostack),
            );
        }
        SysError::from_raw(ret).map(|n| n as usize)
    }

    /// Raw-pointer wrapper over a kernel-mapped multi-page shared IPC region (avoids `&mut [u8]` aliasing UB).
    /// Obtainable safely via `user::map_shared`.
    #[derive(Clone, Copy)]
    pub struct SharedPage {
        ptr: *mut u8,
        len: usize,
    }

    impl SharedPage {
        /// Construct a `SharedPage` from a verified mapped user virtual address and byte length.
        ///
        /// # Safety
        /// `va..va+len` must be a valid, mapped shared region for the lifetime of this handle.
        #[inline]
        pub const unsafe fn from_va_len(va: VirtAddr, len: usize) -> Self {
            Self {
                ptr: va.as_usize() as *mut u8,
                len,
            }
        }

        #[inline]
        pub const fn as_ptr(&self) -> *mut u8 {
            self.ptr
        }

        #[inline]
        pub const fn len(&self) -> usize {
            self.len
        }

        #[inline]
        pub const fn is_empty(&self) -> bool {
            self.len == 0
        }

        #[inline]
        pub fn zero(&self) {
            unsafe { core::ptr::write_bytes(self.ptr, 0, self.len) };
        }

        #[inline]
        pub fn read_into(&self, offset: usize, dst: &mut [u8]) {
            assert!(offset.checked_add(dst.len()).is_some_and(|e| e <= self.len));
            unsafe {
                core::ptr::copy_nonoverlapping(self.ptr.add(offset), dst.as_mut_ptr(), dst.len())
            };
        }

        #[inline]
        pub fn write_from(&self, offset: usize, src: &[u8]) {
            assert!(offset.checked_add(src.len()).is_some_and(|e| e <= self.len));
            unsafe {
                core::ptr::copy_nonoverlapping(src.as_ptr(), self.ptr.add(offset), src.len())
            };
        }

        /// Copy `len` bytes from this shared region into `dst`.
        ///
        /// # Safety
        /// `dst` must be valid for writes of `len` bytes and not overlap this shared region.
        #[inline]
        pub unsafe fn copy_to_raw(&self, dst: *mut u8, len: usize) {
            assert!(len <= self.len);
            unsafe { core::ptr::copy_nonoverlapping(self.ptr, dst, len) };
        }

        /// Copy `len` bytes from `src` into this shared region.
        ///
        /// # Safety
        /// `src` must be valid for reads of `len` bytes and not overlap this shared region.
        #[inline]
        pub unsafe fn copy_from_raw(&self, src: *const u8, len: usize) {
            assert!(len <= self.len);
            unsafe { core::ptr::copy_nonoverlapping(src, self.ptr, len) };
        }
    }

    #[inline(always)]
    pub fn clock_ms() -> u64 {
        let ret: u64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_CLOCK_MS,
                lateout("x0") ret,
                options(nostack),
            );
        }
        ret
    }

    /// Real UTC wall-clock timestamp in milliseconds since 1970-01-01T00:00:00Z,
    /// anchored on boot from ARM PrimeCell PL031 RTC and monotonically advanced by CNTVCT_EL0.
    #[inline(always)]
    pub fn wall_clock_ms() -> u64 {
        let ret: u64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_WALL_CLOCK_MS,
                lateout("x0") ret,
                options(nostack),
            );
        }
        ret
    }

    /// Fill `dst` (`1..=MAX_GETRANDOM_LEN` bytes) with hardware entropy from EL1 (`virtio-rng-pci`).
    /// Fails closed with `SysError::Io` if no hardware RNG is available.
    #[inline(always)]
    pub fn getrandom(dst: &mut [u8]) -> Result<usize, SysError> {
        getrandom_raw(VirtAddr(dst.as_mut_ptr() as u64), dst.len())
    }

    /// Raw pointer variant for negative permission checks (e.g. verifying `PagePerm::UserRo` SHM).
    #[inline(always)]
    pub fn getrandom_raw(ptr: VirtAddr, len: usize) -> Result<usize, SysError> {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_GETRANDOM,
                inlateout("x0") ptr.0 => ret,
                in("x1") len as u64,
                options(nostack),
            );
        }
        SysError::from_raw(ret).map(|n| n as usize)
    }

    #[inline(always)]
    pub fn exit(code: u64) -> ! {
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_EXIT,
                in("x0") code,
                options(noreturn, nostack),
            );
        }
    }

    #[inline(always)]
    pub fn spawn(elf: ElfId, arg0: u64) -> Result<Pid, SysError> {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_SPAWN,
                inlateout("x0") elf as u64 => ret,
                in("x1") arg0,
                options(nostack),
            );
        }
        SysError::from_raw(ret).map(Pid)
    }

    /// Transition a newly spawned `Suspended` child process to `Ready` after granting its caps.
    #[inline(always)]
    pub fn start(target: Pid) -> Result<(), SysError> {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_START,
                inlateout("x0") target.0 => ret,
                options(nostack),
            );
        }
        SysError::from_raw(ret).map(|_| ())
    }

    #[inline(always)]
    pub fn grant(
        target: Pid,
        src: CapSlot,
        dst: CapSlot,
        mode: GrantMode,
    ) -> Result<(), SysError> {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_GRANT,
                inlateout("x0") target.0 => ret,
                in("x1") src.0,
                in("x2") dst.0,
                in("x3") mode.to_raw(),
                options(nostack),
            );
        }
        SysError::from_raw(ret).map(|_| ())
    }

    #[inline(always)]
    pub fn new_endpoint(
        owner: Pid,
        caller_slot: CapSlot,
        owner_slot: CapSlot,
    ) -> Result<(), SysError> {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_NEW_ENDPOINT,
                inlateout("x0") owner.0 => ret,
                in("x1") caller_slot.0,
                in("x2") owner_slot.0,
                options(nostack),
            );
        }
        SysError::from_raw(ret).map(|_| ())
    }

    #[inline(always)]
    pub fn new_shared(pages: u64, dst: CapSlot) -> Result<(), SysError> {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_NEW_SHARED,
                inlateout("x0") pages => ret,
                in("x1") dst.0,
                options(nostack),
            );
        }
        SysError::from_raw(ret).map(|_| ())
    }

    #[inline(always)]
    pub fn map_mmio(cap: CapSlot, target_va: VirtAddr) -> Result<MappedMmio, SysError> {
        let ret: i64;
        let packed_offsets: u64;
        let notify_mult: u64;
        let bar_bytes: u64;
        let device_id: u64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_MAP_MMIO,
                inlateout("x0") cap.0 => ret,
                inlateout("x1") target_va.0 => packed_offsets,
                lateout("x2") notify_mult,
                lateout("x3") bar_bytes,
                lateout("x4") device_id,
                options(nostack),
            );
        }
        let base = VirtAddr(SysError::from_raw(ret)?);
        Ok(MappedMmio {
            base,
            bar_bytes,
            layout: VirtioPciLayout::unpack(packed_offsets, notify_mult as u32),
            device_id: device_id as u16,
        })
    }

    #[inline(always)]
    pub fn yield_now() {
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_YIELD,
                lateout("x0") _,
                options(nostack),
            );
        }
    }

    #[inline(always)]
    pub fn map_shared(cap: CapSlot, target_va: VirtAddr) -> Result<SharedPage, SysError> {
        let ret: i64;
        let bytes: u64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_MAP_SHARED,
                inlateout("x0") cap.0 => ret,
                inlateout("x1") target_va.0 => bytes,
                options(nostack),
            );
        }
        let va = VirtAddr(SysError::from_raw(ret)?);
        Ok(unsafe { SharedPage::from_va_len(va, bytes as usize) })
    }

    /// Non-blocking async notification: ORs the endpoint capability's badge into the owner's
    /// `notify_word` and wakes it if blocked in `ipc_recv`. Returns `Err(NotFound)` if owner exited.
    #[inline(always)]
    pub fn notify(cap: CapSlot) -> Result<(), SysError> {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_NOTIFY,
                inlateout("x0") cap.0 => ret,
                options(nostack),
            );
        }
        SysError::from_raw(ret).map(|_| ())
    }

    #[inline(always)]
    pub fn alloc_dma(pages: u64, target_va: VirtAddr) -> Result<PhysAddr, SysError> {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_ALLOC_DMA,
                inlateout("x0") pages => ret,
                in("x1") target_va.0,
                options(nostack),
            );
        }
        SysError::from_raw(ret).map(PhysAddr)
    }

    /// Map `pages` zeroed private anonymous 4 KiB pages inside `USER_ANON_HEAP_BASE..USER_ANON_HEAP_END`.
    /// Passing `va_hint == VirtAddr(0)` lets EL1 choose an unmapped VA in `USER_ANON_LARGE_BASE..`.
    /// `prot` must be `ANON_PROT_RO` or `ANON_PROT_RW` (strict W^X: never executable).
    #[inline(always)]
    pub fn map_anon(va_hint: VirtAddr, pages: u64, prot: u64) -> Result<VirtAddr, SysError> {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_MAP_ANON,
                inlateout("x0") va_hint.0 => ret,
                in("x1") pages,
                in("x2") prot,
                options(nostack),
            );
        }
        SysError::from_raw(ret).map(VirtAddr)
    }

    /// Unmap `pages` private anonymous 4 KiB pages previously mapped by `map_anon`, returning
    /// their physical frames to the EL1 4 KiB PMM zone and crediting the process quota back.
    #[inline(always)]
    pub fn unmap_anon(va: VirtAddr, pages: u64) -> Result<(), SysError> {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_UNMAP_ANON,
                inlateout("x0") va.0 => ret,
                in("x1") pages,
                options(nostack),
            );
        }
        SysError::from_raw(ret).map(|_| ())
    }

    #[inline(always)]
    pub fn ipc_call(cap: CapSlot, msg: [u64; 4]) -> Result<[u64; 4], SysError> {
        let status: i64;
        let (r0, r1, r2, r3): (u64, u64, u64, u64);
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_IPC_CALL,
                inlateout("x0") cap.0 => status,
                inlateout("x1") msg[0] => r0,
                inlateout("x2") msg[1] => r1,
                inlateout("x3") msg[2] => r2,
                inlateout("x4") msg[3] => r3,
                options(nostack),
            );
        }
        SysError::from_raw(status)?;
        Ok([r0, r1, r2, r3])
    }

    #[inline(always)]
    pub fn ipc_recv(cap: CapSlot) -> Result<(Badge, [u64; 4]), SysError> {
        let badge_or_err: i64;
        let (m0, m1, m2, m3): (u64, u64, u64, u64);
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_IPC_RECV,
                inlateout("x0") cap.0 => badge_or_err,
                lateout("x1") m0,
                lateout("x2") m1,
                lateout("x3") m2,
                lateout("x4") m3,
                options(nostack),
            );
        }
        let badge = SysError::from_raw(badge_or_err)?;
        Ok((Badge(badge), [m0, m1, m2, m3]))
    }

    /// Block waiting for an IPC message or async notification on `cap`, waking with
    /// `Err(SysError::TimedOut)` after `timeout_ms` (`1..=MAX_IPC_RECV_TIMEOUT_MS`) if nothing arrives.
    /// Allows the owning EL0 process to park in EL1 hardware `wfi` with near-zero idle CPU.
    #[inline(always)]
    pub fn ipc_recv_timeout(cap: CapSlot, timeout_ms: u64) -> Result<(Badge, [u64; 4]), SysError> {
        let badge_or_err: i64;
        let (m0, m1, m2, m3): (u64, u64, u64, u64);
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_IPC_RECV_TIMEOUT,
                inlateout("x0") cap.0 => badge_or_err,
                inlateout("x1") timeout_ms => m0,
                lateout("x2") m1,
                lateout("x3") m2,
                lateout("x4") m3,
                options(nostack),
            );
        }
        let badge = SysError::from_raw(badge_or_err)?;
        Ok((Badge(badge), [m0, m1, m2, m3]))
    }

    #[inline(always)]
    pub fn ipc_reply(reply: [u64; 4]) -> Result<(), SysError> {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_IPC_REPLY,
                inlateout("x0") reply[0] => ret,
                in("x1") reply[1],
                in("x2") reply[2],
                in("x3") reply[3],
                options(nostack),
            );
        }
        SysError::from_raw(ret).map(|_| ())
    }

    /// Typed RPC helper for calling `blkd` over an endpoint capability.
    #[inline]
    pub fn blk_call(cap: CapSlot, req: BlkReq) -> Result<(), SysError> {
        let reply = ipc_call(cap, req.to_words())?;
        SysError::from_raw(reply[0] as i64).map(|_| ())
    }

    #[inline(always)]
    pub fn wait_exit(target: Pid) -> Result<u64, SysError> {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_WAIT_EXIT,
                inlateout("x0") target.0 => ret,
                options(nostack),
            );
        }
        SysError::from_raw(ret)
    }

    /// Tiny stack-buffered `fmt::Write` so EL0 binaries can use `uprintln!` without an allocator.
    pub struct LogBuf {
        buf: [u8; 160],
        len: usize,
    }

    impl LogBuf {
        pub const fn new() -> Self {
            Self {
                buf: [0; 160],
                len: 0,
            }
        }

        pub fn flush(&mut self) {
            if self.len > 0 {
                let _ = write(&self.buf[..self.len]);
                self.len = 0;
            }
        }
    }

    impl Default for LogBuf {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Write for LogBuf {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            for &b in s.as_bytes() {
                if self.len == self.buf.len() {
                    self.flush();
                }
                self.buf[self.len] = b;
                self.len += 1;
            }
            Ok(())
        }
    }

    /// Assert a syscall returned the expected error code (for EL0 negative capability self-checks).
    #[inline]
    pub fn expect_err<T>(
        res: Result<T, SysError>,
        expected: SysError,
        tag: &str,
        label: &str,
    ) -> Result<(), SysError> {
        match res {
            Err(e) if e == expected => Ok(()),
            _ => {
                crate::uprintln!("{tag}: FAIL {label} expected {expected}");
                Err(SysError::Fault)
            }
        }
    }

    /// Map a `SharedMem` capability at `target_va` and verify it is large and aligned enough for `T`.
    #[inline]
    pub fn map_shared_typed<T>(cap: CapSlot, target_va: VirtAddr) -> Result<*mut T, SysError> {
        let shm = map_shared(cap, target_va)?;
        if shm.len() < core::mem::size_of::<T>()
            || !(shm.as_ptr() as usize).is_multiple_of(core::mem::align_of::<T>())
        {
            return Err(SysError::InvalidArg);
        }
        Ok(shm.as_ptr().cast::<T>())
    }

    /// Verify a `ReadOnly`-mapped shared region rejects kernel writes (`SYS_GETRANDOM` -> `Fault`).
    #[inline]
    pub fn verify_ro_shm(tag: &str, va: VirtAddr, label: &str) -> Result<(), SysError> {
        expect_err(getrandom_raw(va, 1), SysError::Fault, tag, label)
    }

    /// Verify full 32-slot capability hygiene for an unprivileged EL0 service:
    /// - Zero `Root` (`spawn` + `new_shared` rejected with `Perm`)
    /// - Empty tail slots `first_empty_slot..MAX_CAPS` reject `map_shared`, `ipc_call`, `map_mmio`
    /// - When `expect_zero_mmio` is true, ALL `0..MAX_CAPS` reject `map_mmio` and `alloc_dma` fails
    pub fn verify_cap_hygiene(
        tag: &str,
        first_empty_slot: u64,
        expect_zero_mmio: bool,
        probe_mmio_va: VirtAddr,
        probe_shm_va: VirtAddr,
        probe_dma_va: VirtAddr,
    ) -> Result<(), SysError> {
        let mmio_start = if expect_zero_mmio { 0 } else { first_empty_slot };
        for slot in mmio_start..(MAX_CAPS as u64) {
            expect_err(
                map_mmio(CapSlot(slot), probe_mmio_va),
                SysError::Perm,
                tag,
                "map_mmio",
            )?;
        }
        for slot in first_empty_slot..(MAX_CAPS as u64) {
            expect_err(
                map_shared(CapSlot(slot), probe_shm_va),
                SysError::Perm,
                tag,
                "empty slot map_shared",
            )?;
            expect_err(
                ipc_call(CapSlot(slot), [0; 4]),
                SysError::Perm,
                tag,
                "empty slot ipc_call",
            )?;
        }
        if expect_zero_mmio {
            expect_err(alloc_dma(1, probe_dma_va), SysError::Perm, tag, "alloc_dma")?;
        }
        expect_err(spawn(ElfId::Init, 0), SysError::Perm, tag, "spawn")?;
        expect_err(
            new_shared(1, CapSlot(first_empty_slot)),
            SysError::Perm,
            tag,
            "new_shared",
        )?;
        Ok(())
    }

    pub fn print_args(args: fmt::Arguments<'_>) {
        let mut out = LogBuf::new();
        let _ = out.write_fmt(args);
        out.flush();
    }
}

#[macro_export]
macro_rules! uprint {
    ($($arg:tt)*) => {
        $crate::user::print_args(format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! uprintln {
    () => ($crate::uprint!("\n"));
    ($($arg:tt)*) => {
        $crate::user::print_args(format_args!("{}\n", format_args!($($arg)*)))
    };
}

impl fmt::Display for SysError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::InvalidArg => "InvalidArg",
            Self::Fault => "Fault",
            Self::UnknownSyscall => "UnknownSyscall",
            Self::Perm => "Perm",
            Self::NoMem => "NoMem",
            Self::NotFound => "NotFound",
            Self::OutOfBounds => "OutOfBounds",
            Self::Io => "Io",
            Self::TimedOut => "TimedOut",
        };
        f.write_str(name)
    }
}
