#![no_std]

//! Lock-free, payload-inline SPSC shared-memory rings for AlakirOS EL0 <-> EL0 async IPC.
//!
//! Security properties against a compromised peer process:
//! - **Payload-inline records:** zero external slot allocator, zero slot-lifecycle/aliasing races.
//! - **Private cursors:** Producer owns private `local_tail`, Consumer owns private `local_head`.
//!   Each side loads the peer's cursor ONCE with `Acquire`, checks `delta <= N`, and returns
//!   `Err(RingErr::CorruptPeer)` if the peer forged an out-of-range or rolled-back index.
//! - **Copy-once, zero Rust `&`/`&mut` aliasing:** entries are integer-only `#[repr(C)]` `Copy`
//!   structs with explicit padding (no enums/bools in shared RAM) copied once via raw pointers.

use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

pub const PAGE_SIZE: usize = 4096;

pub const NET_RING_CAP: usize = 16;
pub const NET_PAYLOAD_BYTES: usize = 1024;

pub const TLS_RING_CAP: usize = 16;
pub const TLS_CHUNK_BYTES: usize = 1024;

pub const BLK_RING_CAP: usize = 8;
pub const BLK_PAYLOAD_BYTES: usize = 4096;

/// Opcodes stored in `TlsNetRec::op` between `netd` (untrusted ciphertext TCP) and `tlsd`.
pub const TLS_NET_OPEN_SERVER_PEER: u32 = 2;
pub const TLS_NET_OPEN_CLIENT_PEER: u32 = 3;
pub const TLS_NET_OPEN_SERVER_ADMIN: u32 = 4;
pub const TLS_NET_RX_DATA: u32 = 5;
pub const TLS_NET_CLOSED: u32 = 6;
pub const TLS_NET_TX_DATA: u32 = 7;
pub const TLS_NET_CLOSE: u32 = 8;
pub const TLS_NET_OPEN_CLIENT_EGRESS: u32 = 9;

/// `NetCqe::status` discriminators on `SHM_TLS_WASM` CQ (`wasm-sys` -> `tlsd`).
/// Values `200..=599` are authenticated Admin mTLS HTTP responses.
pub const TLS_WASM_CQE_PEER: u16 = 0;
pub const TLS_WASM_CQE_EGRESS: u16 = 1;

/// Opcodes stored in `BlkSqe::op` (plain integers — never Rust `enum`s in shared memory).
pub const BLK_OP_READ: u32 = 1;
pub const BLK_OP_WRITE: u32 = 2;
pub const BLK_OP_FLUSH: u32 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingErr {
    Full,
    CorruptPeer,
}

/// Marker trait for shared-memory ring records that are `#[repr(C)]`, integer-only,
/// have zero uninitialized padding, and for which every bit pattern is valid.
///
/// # Safety
/// Implementing types must contain no references, enums, `bool`s, `NonZero*`, or uninitialized
/// padding bytes, so copying arbitrary bytes from untrusted shared memory cannot trigger UB.
pub unsafe trait RingRecord: Copy {}

/// Cache-line-separated lock-free SPSC ring buffer over power-of-two capacity `N`.
#[repr(C, align(64))]
pub struct RingBuf<T: RingRecord, const N: usize> {
    head: AtomicU32, // Written ONLY by consumer
    _pad0: [u8; 60],
    tail: AtomicU32, // Written ONLY by producer
    _pad1: [u8; 60],
    slots: [UnsafeCell<T>; N],
}

/// Producer endpoint holding a private cursor (never trusts shared `tail`).
pub struct Producer<T: RingRecord, const N: usize> {
    ring: *const RingBuf<T, N>,
    local_tail: u32,
}

/// Consumer endpoint holding a private cursor (never trusts shared `head`).
pub struct Consumer<T: RingRecord, const N: usize> {
    ring: *const RingBuf<T, N>,
    local_head: u32,
}

impl<T: RingRecord, const N: usize> Producer<T, N> {
    /// Construct a `Producer` over a zero-initialized `RingBuf` in mapped shared memory.
    ///
    /// # Safety
    /// - `ring` must point to a valid, properly aligned, zero-initialized `RingBuf<T, N>`
    ///   mapped for the lifetime of this handle.
    /// - At most one `Producer` may exist for `ring`.
    pub const unsafe fn new(ring: *const RingBuf<T, N>) -> Self {
        assert!(N > 0 && N.is_power_of_two() && N <= (1 << 30));
        Self {
            ring,
            local_tail: 0,
        }
    }

    /// Number of unconsumed records currently sitting in the ring (validates peer `head`).
    pub fn used_slots(&self) -> Result<usize, RingErr> {
        let head = unsafe { (*self.ring).head.load(Ordering::Acquire) };
        let used = self.local_tail.wrapping_sub(head);
        if used > N as u32 {
            return Err(RingErr::CorruptPeer);
        }
        Ok(used as usize)
    }

    /// Push one record by value. Fails cleanly with `Full` or `CorruptPeer` (never blocks).
    pub fn try_push(&mut self, val: T) -> Result<(), RingErr> {
        // Safety: `ring` is valid; `head` is an `AtomicU32` read with Acquire.
        let used = self.used_slots()?;
        if used == N {
            return Err(RingErr::Full);
        }

        let idx = (self.local_tail as usize) & (N - 1);
        unsafe {
            let dst = (*self.ring).slots[idx].get();
            // Volatile write guarantees a single store to shared memory (no store tearing/re-reads).
            ptr::write_volatile(dst, val);
            self.local_tail = self.local_tail.wrapping_add(1);
            (*self.ring).tail.store(self.local_tail, Ordering::Release);
        }
        Ok(())
    }
}

impl<T: RingRecord, const N: usize> Consumer<T, N> {
    /// Construct a `Consumer` over a zero-initialized `RingBuf` in mapped shared memory.
    ///
    /// # Safety
    /// - `ring` must point to a valid, properly aligned, zero-initialized `RingBuf<T, N>`
    ///   mapped for the lifetime of this handle.
    /// - At most one `Consumer` may exist for `ring`.
    pub const unsafe fn new(ring: *const RingBuf<T, N>) -> Self {
        assert!(N > 0 && N.is_power_of_two() && N <= (1 << 30));
        Self {
            ring,
            local_head: 0,
        }
    }

    /// Pop one record by value (copy-once into private memory). Returns `Err(CorruptPeer)` if
    /// the peer forged an invalid delta `> N`.
    pub fn try_pop(&mut self) -> Result<Option<T>, RingErr> {
        let tail = unsafe { (*self.ring).tail.load(Ordering::Acquire) };
        let avail = tail.wrapping_sub(self.local_head);
        if avail == 0 {
            return Ok(None);
        }
        if avail > N as u32 {
            return Err(RingErr::CorruptPeer);
        }

        let idx = (self.local_head as usize) & (N - 1);
        let val = unsafe {
            let src = (*self.ring).slots[idx].get() as *const T;
            // Volatile read guarantees strict copy-once into private memory even under preemption/SMP.
            let out = ptr::read_volatile(src);
            self.local_head = self.local_head.wrapping_add(1);
            (*self.ring).head.store(self.local_head, Ordering::Release);
            out
        };
        Ok(Some(val))
    }
}

/// Submission record from `netd` -> `wasm-sys` (inline `encode_http_input` payload).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NetSqe {
    pub req_id: u64,
    pub len: u32,
    pub _pad: u32,
    pub data: [u8; NET_PAYLOAD_BYTES],
}

impl NetSqe {
    #[inline]
    pub const fn zeroed(req_id: u64) -> Self {
        Self {
            req_id,
            len: 0,
            _pad: 0,
            data: [0; NET_PAYLOAD_BYTES],
        }
    }
}

/// Completion record from `wasm-sys` -> `netd` (inline HTTP response body).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NetCqe {
    pub req_id: u64,
    pub status: u16,
    pub len: u16,
    pub _pad: u32,
    pub data: [u8; NET_PAYLOAD_BYTES],
}

impl NetCqe {
    #[inline]
    pub fn from_slice(req_id: u64, status: u16, body: &[u8]) -> Self {
        let len = body.len().min(NET_PAYLOAD_BYTES);
        let mut cqe = Self {
            req_id,
            status,
            len: len as u16,
            _pad: 0,
            data: [0; NET_PAYLOAD_BYTES],
        };
        cqe.data[..len].copy_from_slice(&body[..len]);
        cqe
    }
}

/// Bidirectional shared-memory channel between `netd` and `wasm-sys`.
#[repr(C, align(4096))]
pub struct NetWasmChannel {
    pub sq: RingBuf<NetSqe, NET_RING_CAP>,
    pub cq: RingBuf<NetCqe, NET_RING_CAP>,
}

impl NetWasmChannel {
    /// Split into `(sq_producer, cq_consumer)` for the client side (`netd` / `tlsd`).
    ///
    /// # Safety
    /// `chan` must point to a mapped, zero-initialized `NetWasmChannel` with a single client/server pair.
    #[inline]
    pub unsafe fn split_client(
        chan: *const Self,
    ) -> (Producer<NetSqe, NET_RING_CAP>, Consumer<NetCqe, NET_RING_CAP>) {
        unsafe {
            (
                Producer::new(&raw const (*chan).sq),
                Consumer::new(&raw const (*chan).cq),
            )
        }
    }

    /// Split into `(sq_consumer, cq_producer)` for the server side (`wasm-sys` / `wasm-worker`).
    ///
    /// # Safety
    /// `chan` must point to a mapped, zero-initialized `NetWasmChannel` with a single client/server pair.
    #[inline]
    pub unsafe fn split_server(
        chan: *const Self,
    ) -> (Consumer<NetSqe, NET_RING_CAP>, Producer<NetCqe, NET_RING_CAP>) {
        unsafe {
            (
                Consumer::new(&raw const (*chan).sq),
                Producer::new(&raw const (*chan).cq),
            )
        }
    }
}

/// Bidirectional shared-memory channel between `netd` (raw TCP ciphertext) and `tlsd`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TlsNetRec {
    pub conn_id: u64,
    pub op: u32,
    pub arg: u32,
    pub len: u32,
    pub _pad: u32,
    pub data: [u8; TLS_CHUNK_BYTES],
}

impl TlsNetRec {
    #[inline]
    pub const fn ctrl(conn_id: u64, op: u32, arg: u32) -> Self {
        Self {
            conn_id,
            op,
            arg,
            len: 0,
            _pad: 0,
            data: [0; TLS_CHUNK_BYTES],
        }
    }

    #[inline]
    pub fn with_data(conn_id: u64, op: u32, arg: u32, payload: &[u8]) -> Self {
        let len = payload.len().min(TLS_CHUNK_BYTES);
        let mut rec = Self::ctrl(conn_id, op, arg);
        rec.len = len as u32;
        rec.data[..len].copy_from_slice(&payload[..len]);
        rec
    }
}

#[repr(C, align(4096))]
pub struct NetTlsChannel {
    pub sq: RingBuf<TlsNetRec, TLS_RING_CAP>,
    pub cq: RingBuf<TlsNetRec, TLS_RING_CAP>,
}

impl NetTlsChannel {
    /// Split into `(sq_producer, cq_consumer)` for `netd`.
    ///
    /// # Safety
    /// `chan` must point to a mapped, zero-initialized `NetTlsChannel`.
    #[inline]
    pub unsafe fn split_netd(
        chan: *const Self,
    ) -> (Producer<TlsNetRec, TLS_RING_CAP>, Consumer<TlsNetRec, TLS_RING_CAP>) {
        unsafe {
            (
                Producer::new(&raw const (*chan).sq),
                Consumer::new(&raw const (*chan).cq),
            )
        }
    }

    /// Split into `(sq_consumer, cq_producer)` for `tlsd`.
    ///
    /// # Safety
    /// `chan` must point to a mapped, zero-initialized `NetTlsChannel`.
    #[inline]
    pub unsafe fn split_tlsd(
        chan: *const Self,
    ) -> (Consumer<TlsNetRec, TLS_RING_CAP>, Producer<TlsNetRec, TLS_RING_CAP>) {
        unsafe {
            (
                Consumer::new(&raw const (*chan).sq),
                Producer::new(&raw const (*chan).cq),
            )
        }
    }
}

/// Submission record from `wasm-sys` -> `blkd` (inline 4 KiB write payload).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BlkSqe {
    pub io_id: u64,
    pub lba: u64,
    pub op: u32,
    pub _pad: u32,
    pub data: [u8; BLK_PAYLOAD_BYTES],
}

impl BlkSqe {
    #[inline]
    pub const fn new(io_id: u64, lba: u64, op: u32) -> Self {
        Self {
            io_id,
            lba,
            op,
            _pad: 0,
            data: [0; BLK_PAYLOAD_BYTES],
        }
    }
}

/// Completion record from `blkd` -> `wasm-sys` (inline 4 KiB read payload).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BlkCqe {
    pub io_id: u64,
    pub status: i64,
    pub _pad0: u64,
    pub _pad1: u64,
    pub data: [u8; BLK_PAYLOAD_BYTES],
}

impl BlkCqe {
    #[inline]
    pub const fn new(io_id: u64, status: i64) -> Self {
        Self {
            io_id,
            status,
            _pad0: 0,
            _pad1: 0,
            data: [0; BLK_PAYLOAD_BYTES],
        }
    }
}

/// Bidirectional shared-memory channel between `wasm-sys` and `blkd` (queue depth 8).
#[repr(C, align(4096))]
pub struct WasmBlkChannel {
    pub sq: RingBuf<BlkSqe, BLK_RING_CAP>,
    pub cq: RingBuf<BlkCqe, BLK_RING_CAP>,
}

impl WasmBlkChannel {
    /// Split into `(sq_producer, cq_consumer)` for `wasm-sys`.
    ///
    /// # Safety
    /// `chan` must point to a mapped, zero-initialized `WasmBlkChannel`.
    #[inline]
    pub unsafe fn split_client(
        chan: *const Self,
    ) -> (Producer<BlkSqe, BLK_RING_CAP>, Consumer<BlkCqe, BLK_RING_CAP>) {
        unsafe {
            (
                Producer::new(&raw const (*chan).sq),
                Consumer::new(&raw const (*chan).cq),
            )
        }
    }

    /// Split into `(sq_consumer, cq_producer)` for `blkd`.
    ///
    /// # Safety
    /// `chan` must point to a mapped, zero-initialized `WasmBlkChannel`.
    #[inline]
    pub unsafe fn split_server(
        chan: *const Self,
    ) -> (Consumer<BlkSqe, BLK_RING_CAP>, Producer<BlkCqe, BLK_RING_CAP>) {
        unsafe {
            (
                Consumer::new(&raw const (*chan).sq),
                Producer::new(&raw const (*chan).cq),
            )
        }
    }
}

unsafe impl RingRecord for NetSqe {}
unsafe impl RingRecord for NetCqe {}
unsafe impl RingRecord for TlsNetRec {}
unsafe impl RingRecord for BlkSqe {}
unsafe impl RingRecord for BlkCqe {}

// Exact-size assertions prove zero implicit compiler padding on all shared-memory records.
const _: () = assert!(core::mem::size_of::<NetSqe>() == 8 + 4 + 4 + NET_PAYLOAD_BYTES);
const _: () = assert!(core::mem::size_of::<NetCqe>() == 8 + 2 + 2 + 4 + NET_PAYLOAD_BYTES);
const _: () = assert!(core::mem::size_of::<TlsNetRec>() == 8 + 4 + 4 + 4 + 4 + TLS_CHUNK_BYTES);
const _: () = assert!(core::mem::size_of::<BlkSqe>() == 8 + 8 + 4 + 4 + BLK_PAYLOAD_BYTES);
const _: () = assert!(core::mem::size_of::<BlkCqe>() == 8 + 8 + 8 + 8 + BLK_PAYLOAD_BYTES);

pub const NET_WASM_PAGES: u64 = (core::mem::size_of::<NetWasmChannel>().div_ceil(PAGE_SIZE)) as u64;
pub const NET_TLS_PAGES: u64 = (core::mem::size_of::<NetTlsChannel>().div_ceil(PAGE_SIZE)) as u64;
pub const WASM_BLK_PAGES: u64 = (core::mem::size_of::<WasmBlkChannel>().div_ceil(PAGE_SIZE)) as u64;

/// Shared 2-phase seqlock deploy staging buffer (`ReadWrite` in `tlsd`, strictly `ReadOnly` in
/// every `wasm-worker`).
///
/// Seqlock + 2PC protocol:
/// - `seq` is even when stable and odd while `tlsd` is writing payload fields.
/// - `tlsd` never publishes a new phase until every non-quarantined worker has `ack_seq >= fenced_seq`.
/// - `DEPLOY_OP_PREPARE`: workers verify Ed25519 signature, anti-downgrade version, deserialize,
///   instantiate, and run `alakir_healthcheck()` into a `staged` slot without mutating live `apps`.
/// - `DEPLOY_OP_COMMIT`: workers atomically swap `staged` into `apps`.
/// - `DEPLOY_OP_ABORT`: workers drop `staged` cleanly (zero split-brain across workers).
pub const DEPLOY_SHM_MAX_BUNDLE: usize = 248 * 1024;
pub const DEPLOY_SHM_APP_NAME_CAP: usize = 32;
pub const DEPLOY_OP_PREPARE: u32 = 1;
pub const DEPLOY_OP_COMMIT: u32 = 2;
pub const DEPLOY_OP_ABORT: u32 = 3;

/// Per-worker 2PC deploy acknowledgment error codes stored in `WorkerAckShm::ack_code`.
pub const ACK_OK: u32 = 0;
pub const ACK_ERR_PARSE: u32 = 1;
pub const ACK_ERR_ABI: u32 = 2;
pub const ACK_ERR_SIG: u32 = 3;
pub const ACK_ERR_STALE_VER: u32 = 4;
pub const ACK_ERR_DOWNGRADE: u32 = 5;
pub const ACK_ERR_HEALTHCHECK: u32 = 6;
pub const ACK_ERR_BUDGET: u32 = 7;
pub const ACK_ERR_LIMITS: u32 = 8;
pub const ACK_ERR_STALE_SEQ: u32 = 9;

pub const MAX_WORKER_ACK_APPS: usize = 4;

/// Bit 62 tags internal `tlsd` -> `wasm-sys` (`/_internal/app-floor/*`) requests so external
/// `:8443` admin sessions (`conn_id < 1<<62`) can NEVER forge internal AppFloor mutations.
pub const INTERNAL_WASM_REQ_BIT: u64 = 1u64 << 62;

#[repr(C, align(4096))]
pub struct DeployShm {
    pub seq: AtomicU64,
    pub op: u32,
    pub app_len: u32,
    pub bundle_len: u32,
    /// Bitmask of workers quarantined by `tlsd` (`bit w == 1` -> `wasm-worker-{w}` must halt
    /// cleanly so `netd` observes `SysError::Fault` and stops routing `/w/*` traffic to it).
    pub quarantined_mask: AtomicU32,
    /// For `DEPLOY_OP_COMMIT` / `DEPLOY_OP_ABORT`, binds the phase to the exact `prepare_seq`
    /// and `version` being finalized (`0` on `DEPLOY_OP_PREPARE`).
    pub target_seq: u64,
    pub target_version: u64,
    pub app_name: [u8; DEPLOY_SHM_APP_NAME_CAP],
    pub bundle: [u8; DEPLOY_SHM_MAX_BUNDLE],
}

/// Atomic per-app live telemetry slot published inside `WorkerAckShm` (`ReadWrite` in worker,
/// strictly `ReadOnly` in `tlsd` for `GET /admin/apps` without new SHM channels).
/// Protected by even/odd per-slot seqlock `seq` so ARM64 SMP readers never observe ABA/torn state.
#[repr(C)]
pub struct AppSlotSummary {
    pub app_name: [core::sync::atomic::AtomicU8; DEPLOY_SHM_APP_NAME_CAP],
    pub app_len: core::sync::atomic::AtomicU8,
    pub format: core::sync::atomic::AtomicU8,
    pub object_count: core::sync::atomic::AtomicU8,
    pub active: core::sync::atomic::AtomicU8,
    pub seq: AtomicU32,
    pub version: AtomicU64,
    pub reqs: AtomicU64,
    pub traps: AtomicU64,
}

/// Per-worker isolated deploy acknowledgment + telemetry page (`ReadWrite` ONLY in that single
/// `wasm-worker`, strictly `ReadOnly` in `tlsd`). Access fields via raw pointers (`&raw const`).
#[repr(C, align(4096))]
pub struct WorkerAckShm {
    pub ack_seq: AtomicU64,
    pub ack_ok: AtomicU32,
    pub ack_code: AtomicU32,
    pub worker_id: AtomicU32,
    pub deployed_apps: AtomicU32,
    pub desynced: AtomicU32,
    pub _pad0: u32,
    pub reqs_served: AtomicU64,
    pub traps_total: AtomicU64,
    pub staged_version: AtomicU64,
    pub caps_denied_total: AtomicU64,
    pub apps: [AppSlotSummary; MAX_WORKER_ACK_APPS],
}

/// Volatile copy-once byte copy out of shared memory (never constructs `&[u8]` over SHM).
///
/// # Safety
/// `src` must be valid for `dst.len()` volatile byte reads.
#[inline]
pub unsafe fn volatile_copy_from_shm(src: *const u8, dst: &mut [u8]) {
    for (i, slot) in dst.iter_mut().enumerate() {
        *slot = unsafe { ptr::read_volatile(src.add(i)) };
    }
}

/// Volatile copy-once byte copy into shared memory (never constructs `&mut [u8]` over SHM).
///
/// # Safety
/// `dst` must be valid for `src.len()` volatile byte writes.
#[inline]
pub unsafe fn volatile_copy_to_shm(dst: *mut u8, src: &[u8]) {
    for (i, &b) in src.iter().enumerate() {
        unsafe { ptr::write_volatile(dst.add(i), b) };
    }
}

/// Consistent snapshot read from an `AppSlotSummary` under its even/odd seqlock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppSlotSnapshot {
    pub name_buf: [u8; DEPLOY_SHM_APP_NAME_CAP],
    pub name_len: usize,
    pub format: u8,
    pub object_count: u8,
    pub version: u64,
    pub reqs: u64,
    pub traps: u64,
}

impl AppSlotSnapshot {
    #[inline]
    pub fn name_bytes(&self) -> &[u8] {
        &self.name_buf[..self.name_len]
    }
}

impl AppSlotSummary {
    /// Read a tear-free active snapshot using the ARM64 even/odd per-slot seqlock.
    pub fn read_seqlock(&self) -> Option<AppSlotSnapshot> {
        for _ in 0..4 {
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) == 1 {
                continue;
            }
            let active = self.active.load(Ordering::Relaxed);
            let name_len =
                (self.app_len.load(Ordering::Relaxed) as usize).min(DEPLOY_SHM_APP_NAME_CAP);
            let mut name_buf = [0u8; DEPLOY_SHM_APP_NAME_CAP];
            for (j, slot) in name_buf[..name_len].iter_mut().enumerate() {
                *slot = self.app_name[j].load(Ordering::Relaxed);
            }
            let snap = AppSlotSnapshot {
                name_buf,
                name_len,
                format: self.format.load(Ordering::Relaxed),
                object_count: self.object_count.load(Ordering::Relaxed),
                version: self.version.load(Ordering::Relaxed),
                reqs: self.reqs.load(Ordering::Relaxed),
                traps: self.traps.load(Ordering::Relaxed),
            };
            fence(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Relaxed);
            if s1 != s2 {
                continue;
            }
            return (active == 1).then_some(snap);
        }
        None
    }
}

const _: () = assert!(core::mem::size_of::<AppSlotSummary>() == 64);

pub const DEPLOY_SHM_PAGES: u64 = (core::mem::size_of::<DeployShm>().div_ceil(PAGE_SIZE)) as u64;
pub const WORKER_ACK_PAGES: u64 =
    (core::mem::size_of::<WorkerAckShm>().div_ceil(PAGE_SIZE)) as u64;

const _: () = assert!(NET_WASM_PAGES == 9);
const _: () = assert!(NET_TLS_PAGES == 9);
const _: () = assert!(WASM_BLK_PAGES == 17);
const _: () = assert!(DEPLOY_SHM_PAGES <= 64);
const _: () = assert!(WORKER_ACK_PAGES == 1);
const _: () = assert!(NET_WASM_PAGES <= 32 && NET_TLS_PAGES <= 32 && WASM_BLK_PAGES <= 32);

#[cfg(test)]
mod tests {
    extern crate std;

    use std::boxed::Box;
    use std::vec::Vec;

    use super::*;

    unsafe impl RingRecord for u64 {}

    fn zeroed_ring<T: RingRecord, const N: usize>() -> Box<RingBuf<T, N>> {
        // Safety: `RingBuf` contains `AtomicU32`, padding, and `T` (plain integers).
        let layout = core::alloc::Layout::new::<RingBuf<T, N>>();
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) as *mut RingBuf<T, N> };
        assert!(!ptr.is_null());
        unsafe { Box::from_raw(ptr) }
    }

    #[test]
    fn spsc_fifo_full_empty_and_wraparound() {
        let ring = zeroed_ring::<u64, 8>();
        let ptr = &*ring as *const RingBuf<u64, 8>;
        let mut prod = unsafe { Producer::new(ptr) };
        let mut cons = unsafe { Consumer::new(ptr) };

        assert_eq!(cons.try_pop(), Ok(None));

        for round in 0..200u64 {
            for i in 0..8u64 {
                assert_eq!(prod.try_push(round * 100 + i), Ok(()));
            }
            assert_eq!(prod.try_push(9999), Err(RingErr::Full));

            for i in 0..8u64 {
                assert_eq!(cons.try_pop(), Ok(Some(round * 100 + i)));
            }
            assert_eq!(cons.try_pop(), Ok(None));
        }
    }

    #[test]
    fn u32_wraparound_near_max_is_sound() {
        let ring = zeroed_ring::<u64, 4>();
        let ptr = &*ring as *const RingBuf<u64, 4>;
        // Start near u32::MAX to test wrapping_sub across 0.
        ring.head.store(u32::MAX - 2, Ordering::SeqCst);
        ring.tail.store(u32::MAX - 2, Ordering::SeqCst);
        let mut prod = Producer {
            ring: ptr,
            local_tail: u32::MAX - 2,
        };
        let mut cons = Consumer {
            ring: ptr,
            local_head: u32::MAX - 2,
        };

        for v in 0..20u64 {
            assert_eq!(prod.try_push(v), Ok(()));
            assert_eq!(cons.try_pop(), Ok(Some(v)));
        }
    }

    #[test]
    fn adversarial_peer_corrupt_indices_rejected_without_oob() {
        let ring = zeroed_ring::<u64, 8>();
        let ptr = &*ring as *const RingBuf<u64, 8>;
        let mut prod = unsafe { Producer::new(ptr) };
        let mut cons = unsafe { Consumer::new(ptr) };

        // 1. Adversarial producer forges huge tail delta.
        ring.tail.store(1_000_000, Ordering::SeqCst);
        assert_eq!(cons.try_pop(), Err(RingErr::CorruptPeer));

        // 2. Adversarial producer rolls tail backward behind consumer's local_head.
        ring.tail.store(0, Ordering::SeqCst);
        assert_eq!(prod.try_push(1), Ok(()));
        assert_eq!(cons.try_pop(), Ok(Some(1)));
        ring.tail.store(0, Ordering::SeqCst);
        assert_eq!(cons.try_pop(), Err(RingErr::CorruptPeer));

        // 3. Adversarial consumer jumps head past producer's local_tail.
        ring.head.store(50, Ordering::SeqCst);
        assert_eq!(prod.try_push(2), Err(RingErr::CorruptPeer));

        // 4. Adversarial consumer rolls head far behind producer's local_tail.
        ring.head.store(u32::MAX - 100, Ordering::SeqCst);
        assert_eq!(prod.try_push(2), Err(RingErr::CorruptPeer));
    }

    #[test]
    fn randomized_interleaved_push_pop_preserves_order() {
        let ring = zeroed_ring::<u64, 16>();
        let ptr = &*ring as *const RingBuf<u64, 16>;
        let mut prod = unsafe { Producer::new(ptr) };
        let mut cons = unsafe { Consumer::new(ptr) };

        let mut model: Vec<u64> = Vec::new();
        let mut rng = 0x1234_5678_9ABC_DEF0u64;
        let mut next_val = 1u64;
        for _ in 0..5000 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            if rng % 2 == 0 {
                match prod.try_push(next_val) {
                    Ok(()) => {
                        model.push(next_val);
                        next_val += 1;
                    }
                    Err(RingErr::Full) => assert_eq!(model.len(), 16),
                    Err(RingErr::CorruptPeer) => panic!("unexpected corrupt peer"),
                }
            } else {
                match cons.try_pop() {
                    Ok(Some(v)) => assert_eq!(v, model.remove(0)),
                    Ok(None) => assert!(model.is_empty()),
                    Err(e) => panic!("unexpected pop err: {e:?}"),
                }
            }
        }
        while let Some(expected) = model.first().copied() {
            assert_eq!(cons.try_pop(), Ok(Some(expected)));
            model.remove(0);
        }
        assert_eq!(cons.try_pop(), Ok(None));
    }

    #[test]
    fn real_arm64_multithreaded_spsc_weak_memory_stress() {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        #[repr(C)]
        struct TaggedMsg {
            seq: u64,
            checksum: u64,
            payload: [u64; 4],
        }
        unsafe impl RingRecord for TaggedMsg {}

        let ring = zeroed_ring::<TaggedMsg, 16>();
        // Start head/tail right below u32::MAX so the live 2-thread ARM64 weak-memory run
        // exercises u32::MAX -> 0 index wraparound under contention.
        let start_idx = u32::MAX.wrapping_sub(32);
        ring.head.store(start_idx, Ordering::Relaxed);
        ring.tail.store(start_idx, Ordering::Relaxed);
        let addr = (&*ring as *const RingBuf<TaggedMsg, 16>) as usize;
        const COUNT: u64 = 200_000;

        std::thread::scope(|s| {
            s.spawn(move || {
                let mut prod = unsafe { Producer::new(addr as *const RingBuf<TaggedMsg, 16>) };
                prod.local_tail = start_idx;
                for seq in 1..=COUNT {
                    let msg = TaggedMsg {
                        seq,
                        checksum: seq.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A_CAFE_BABE,
                        payload: [seq, !seq, seq.rotate_left(17), seq.wrapping_add(42)],
                    };
                    loop {
                        match prod.try_push(msg) {
                            Ok(()) => break,
                            Err(RingErr::Full) => core::hint::spin_loop(),
                            Err(RingErr::CorruptPeer) => panic!("producer saw CorruptPeer"),
                        }
                    }
                }
            });

            s.spawn(move || {
                let mut cons = unsafe { Consumer::new(addr as *const RingBuf<TaggedMsg, 16>) };
                cons.local_head = start_idx;
                for expected in 1..=COUNT {
                    let msg = loop {
                        match cons.try_pop() {
                            Ok(Some(m)) => break m,
                            Ok(None) => core::hint::spin_loop(),
                            Err(RingErr::CorruptPeer) => panic!("consumer saw CorruptPeer"),
                            Err(RingErr::Full) => unreachable!(),
                        }
                    };
                    assert_eq!(msg.seq, expected, "FIFO ordering violation");
                    assert_eq!(
                        msg.checksum,
                        expected.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A_CAFE_BABE,
                        "torn payload detected under real weak memory"
                    );
                    assert_eq!(
                        msg.payload,
                        [
                            expected,
                            !expected,
                            expected.rotate_left(17),
                            expected.wrapping_add(42)
                        ]
                    );
                }
            });
        });
    }

    #[test]
    fn fuzzed_adversarial_peer_indices_never_oob_or_panic() {
        let mut rng = 0xDEAD_BEEF_1234_5678u64;
        for _ in 0..10_000 {
            let ring = zeroed_ring::<u64, 8>();
            let ptr = &*ring as *const RingBuf<u64, 8>;
            let mut prod = unsafe { Producer::new(ptr) };
            let mut cons = unsafe { Consumer::new(ptr) };
            let _ = prod.try_push(1);
            let _ = prod.try_push(2);
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let bogus_head = rng as u32;
            let bogus_tail = (rng >> 32) as u32;
            ring.head.store(bogus_head, Ordering::Relaxed);
            ring.tail.store(bogus_tail, Ordering::Relaxed);
            let _ = prod.try_push(3);
            let _ = cons.try_pop();
        }
    }
}
