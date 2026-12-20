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
pub const NET_SLAB_BYTES: usize = 32 * 1024;
pub const NET_SLAB_COUNT: usize = 8;

/// `NetSqe::flags` / `NetCqe::flags` bit indicating the payload lives in the channel's
/// out-of-line `SlabPool` and `data[0..8]` holds a `(slot: u16, gen: u32)` descriptor.
pub const RING_FLAG_SLAB: u32 = 1 << 0;
/// `NetCqe::flags` bit indicating the completion payload carries HTTP v2 response headers
/// (`[hlen:u16 | headers_wire | body]`) instead of raw plain-text body bytes.
pub const RING_FLAG_HTTP_V2: u32 = 1 << 1;
/// `NetSqe::flags` / `NetCqe::flags` bit indicating a middle (non-first, non-final) chunk of a
/// multi-chunk message (`> NET_SLAB_BYTES`, up to `MAX_NET_IPC_CHUNKED_LEN`) belonging to `req_id`.
pub const RING_FLAG_CHUNK_CONT: u32 = 1 << 2;
/// `NetSqe::flags` / `NetCqe::flags` bit indicating the final chunk of a multi-chunk message
/// belonging to `req_id`. Mutually exclusive with `RING_FLAG_CHUNK_START` and `RING_FLAG_CHUNK_CONT`.
pub const RING_FLAG_CHUNK_END: u32 = 1 << 3;
/// `NetSqe::flags` / `NetCqe::flags` bit indicating the FIRST chunk of a multi-chunk message
/// belonging to `req_id`. Only `CHUNK_START` may open a reassembly stream on the receiver.
pub const RING_FLAG_CHUNK_START: u32 = 1 << 4;
/// Mask of all chunk-framing bits (`START`, `CONT`, `END` — at most ONE may be set per frame).
pub const RING_FLAG_CHUNK_MASK: u32 =
    RING_FLAG_CHUNK_START | RING_FLAG_CHUNK_CONT | RING_FLAG_CHUNK_END;
/// Mask of all valid `NetSqe::flags` bits (`RING_FLAG_HTTP_V2` is CQ-only).
pub const RING_FLAG_SQ_VALID_MASK: u32 = RING_FLAG_SLAB | RING_FLAG_CHUNK_MASK;
/// Mask of all valid `NetCqe::flags` bits.
pub const RING_FLAG_CQ_VALID_MASK: u32 =
    RING_FLAG_SLAB | RING_FLAG_HTTP_V2 | RING_FLAG_CHUNK_MASK;
/// Backwards-compatible alias covering all valid ring flag bits.
pub const RING_FLAG_VALID_MASK: u32 = RING_FLAG_CQ_VALID_MASK;

#[inline]
const fn is_valid_frame_flags(flags: u32, valid_mask: u32, payload_len: usize) -> bool {
    if (flags & !valid_mask) != 0 {
        return false;
    }
    if (flags & RING_FLAG_CHUNK_MASK).count_ones() > 1 {
        return false;
    }
    if (flags & (RING_FLAG_CHUNK_START | RING_FLAG_CHUNK_CONT)) != 0 && payload_len == 0 {
        return false;
    }
    true
}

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
/// Per-connection TX credit replenishment from `netd` -> `tlsd` (`arg = drained_bytes`)
/// coupling `tlsd`'s ciphertext TX rate to `xarxa`'s actual TCP send window so multi-MiB TLS
/// uploads never overflow `netd`'s per-slot stash or head-of-line block sibling connections.
pub const TLS_NET_TX_ACK: u32 = 10;
/// Inbound public HTTPS `:443` stream:
/// - `netd` -> `tlsd` (`SHM_NET_TLS`): raw TCP ciphertext connection opened (`len = 0`).
/// - `tlsd` -> `ingressd` (`SHM_TLS_INGRESS`): TLS 1.3 handshake complete; `data[..len]` is
///   the negotiated lowercase ASCII SNI hostname!
pub const TLS_NET_OPEN_SERVER_PUBLIC_HTTPS: u32 = 11;
/// Inbound public HTTP `:80` stream (`netd` -> `ingressd` over `SHM_NET_INGRESS`, `len = 0`).
pub const TLS_NET_OPEN_SERVER_PUBLIC_HTTP: u32 = 12;
/// Trusted route-table sync start (`tlsd` -> `ingressd` over `SHM_TLS_INGRESS`, `conn_id = 0`):
/// `arg = expected_route_count` (0 removes all routes for `app`), `data[..len] = app_name`.
pub const INGRESS_CTL_APP_SYNC_BEGIN: u32 = 13;
/// Trusted route-table entry (`tlsd` -> `ingressd` over `SHM_TLS_INGRESS`, `conn_id = 0`):
/// `data[..len]` = `[app_len:u8 | obj_len:u8 | host_len:u8 | path_len:u8 | app | obj | host | path]`.
/// Once `expected_route_count` entries arrive, `ingressd` swaps `app`'s routes atomically.
pub const INGRESS_CTL_APP_SYNC_ROUTE: u32 = 14;
/// Trusted ACME HTTP-01 challenge update (`tlsd` -> `ingressd` over `SHM_TLS_INGRESS`, `conn_id = 0`):
/// `arg = 1` (set) or `0` (delete); `data[..len]` = `[tok_len:u8 | val_len:u16 | tok | val]`.
pub const INGRESS_CTL_SET_ACME: u32 = 15;
/// One-shot client TCP half-close / RX EOF notification (`netd` -> `tlsd` / `ingressd`, `tlsd` -> `ingressd`):
/// lets `tlsd`/`ingressd` immediately reclaim incomplete handshakes or incomplete HTTP requests
/// without aborting legitimate half-closed requests awaiting a response.
pub const TLS_NET_RX_EOF: u32 = 16;
/// Live UDP DNS `A`-record lookup request (`tlsd` -> `netd` over `SHM_NET_TLS` CQ):
/// `conn_id = query_id`, `arg = csprng_txid (u16)`, `data[..len] = lowercase ASCII hostname`.
pub const TLS_NET_DNS_QUERY: u32 = 17;
/// Live UDP DNS `A`-record lookup result (`netd` -> `tlsd` over `SHM_NET_TLS` SQ):
/// `conn_id = query_id`, `arg = min_ttl_secs` (`0` = failed/timeout), `data[..len] = 4*N IPv4 bytes` (N <= 4).
pub const TLS_NET_DNS_RESULT: u32 = 18;
/// Configure upstream UDP DNS server (`tlsd` -> `netd` over `SHM_NET_TLS` CQ, `conn_id = 0`):
/// `arg = port`, `data[..4] = ipv4` (if `len == 0`, clears override back to DHCPv4 DNS / `1.1.1.1:53`).
pub const TLS_NET_DNS_SET_SERVER: u32 = 19;

/// `NetCqe::status` discriminators on `SHM_TLS_WASM` CQ (`wasm-sys` -> `tlsd`).
/// Values `200..=599` are authenticated Admin mTLS HTTP responses.
pub const TLS_WASM_CQE_PEER: u16 = 0;
pub const TLS_WASM_CQE_EGRESS: u16 = 1;

/// Opcodes stored in `BlkSqe::op` (plain integers — never Rust `enum`s in shared memory).
pub const BLK_OP_READ: u32 = 1;
pub const BLK_OP_WRITE: u32 = 2;
pub const BLK_OP_FLUSH: u32 = 3;
/// Query usable 4 KiB block count granted to `wasm-sys` (`BlkCqe::data[0..8]` = LE `u64`).
pub const BLK_OP_CAPACITY: u32 = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingErr {
    Full,
    TooLarge,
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

/// Producer endpoint holding private cursors (never trusts shared `tail` or rolling-back `head`).
pub struct Producer<T: RingRecord, const N: usize> {
    ring: *const RingBuf<T, N>,
    local_tail: u32,
    last_head: u32,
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
            last_head: 0,
        }
    }

    /// Number of unconsumed records currently sitting in the ring (validates monotonic peer `head`).
    pub fn used_slots(&self) -> Result<usize, RingErr> {
        let head = unsafe { (*self.ring).head.load(Ordering::Acquire) };
        let advanced = head.wrapping_sub(self.last_head);
        let max_advance = self.local_tail.wrapping_sub(self.last_head);
        if advanced > max_advance {
            return Err(RingErr::CorruptPeer);
        }
        let used = self.local_tail.wrapping_sub(head);
        if used > N as u32 {
            return Err(RingErr::CorruptPeer);
        }
        Ok(used as usize)
    }

    /// Validate ring capacity ONCE (checking monotonic `head`), build the record via `build`,
    /// and publish it without re-loading `head` (eliminates TOCTOU slab leaks under peer rollback).
    pub fn try_push_with(&mut self, build: impl FnOnce() -> Result<T, RingErr>) -> Result<(), RingErr> {
        // Safety: `ring` is valid; `head` is an `AtomicU32` read with Acquire.
        let head = unsafe { (*self.ring).head.load(Ordering::Acquire) };
        let advanced = head.wrapping_sub(self.last_head);
        let max_advance = self.local_tail.wrapping_sub(self.last_head);
        if advanced > max_advance {
            return Err(RingErr::CorruptPeer);
        }
        let used = self.local_tail.wrapping_sub(head);
        if used > N as u32 {
            return Err(RingErr::CorruptPeer);
        }
        self.last_head = head;
        if used == N as u32 {
            return Err(RingErr::Full);
        }

        let val = build()?;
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

    /// Push one record by value. Fails cleanly with `Full` or `CorruptPeer` (never blocks).
    pub fn try_push(&mut self, val: T) -> Result<(), RingErr> {
        self.try_push_with(|| Ok(val))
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

/// Submission record over `NetWasmChannel` (`flags == 0`: inline `data[..len]`;
/// `flags == RING_FLAG_SLAB`: external slab descriptor in `data[0..8]`, total length in `len`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NetSqe {
    pub req_id: u64,
    pub len: u32,
    pub flags: u32,
    pub data: [u8; NET_PAYLOAD_BYTES],
}

impl NetSqe {
    #[inline]
    pub const fn zeroed(req_id: u64) -> Self {
        Self {
            req_id,
            len: 0,
            flags: 0,
            data: [0; NET_PAYLOAD_BYTES],
        }
    }
}

/// Completion record over `NetWasmChannel` (`flags == 0`: inline `data[..len]`;
/// `flags == RING_FLAG_SLAB`: external slab descriptor in `data[0..8]`, total length in `len`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NetCqe {
    pub req_id: u64,
    pub status: u16,
    pub flags: u16,
    pub len: u32,
    pub data: [u8; NET_PAYLOAD_BYTES],
}

impl NetCqe {
    #[inline]
    pub fn from_slice(req_id: u64, status: u16, body: &[u8]) -> Self {
        let len = body.len().min(NET_PAYLOAD_BYTES);
        let mut cqe = Self {
            req_id,
            status,
            flags: 0,
            len: len as u32,
            data: [0; NET_PAYLOAD_BYTES],
        };
        cqe.data[..len].copy_from_slice(&body[..len]);
        cqe
    }
}

const _: () = assert!(core::mem::size_of::<NetSqe>() == 16 + NET_PAYLOAD_BYTES);
const _: () = assert!(core::mem::size_of::<NetCqe>() == 16 + NET_PAYLOAD_BYTES);

/// Generation-checked external slab descriptor carried inline in `data[0..8]` when `RING_FLAG_SLAB` is set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlabDesc {
    pub slot: u16,
    pub generation: u32,
    pub len: u32,
}

#[inline]
fn encode_slab_desc(dst: &mut [u8; NET_PAYLOAD_BYTES], desc: SlabDesc) {
    dst[0..2].copy_from_slice(&desc.slot.to_le_bytes());
    dst[2..4].copy_from_slice(&0u16.to_le_bytes());
    dst[4..8].copy_from_slice(&desc.generation.to_le_bytes());
}

#[inline]
fn decode_slab_desc(src: &[u8; NET_PAYLOAD_BYTES], len: u32) -> SlabDesc {
    SlabDesc {
        slot: u16::from_le_bytes([src[0], src[1]]),
        generation: u32::from_le_bytes([src[4], src[5], src[6], src[7]]),
        len,
    }
}

/// Cache-line-isolated per-slot ownership word for `SlabPool`.
/// Even `state` = free (owned by producer); odd `state` = in-flight (owned by consumer).
#[repr(C, align(64))]
struct SlabSlotMeta {
    state: AtomicU32,
    _pad: [u8; 60],
}

/// Lock-free, one-way, generation-checked shared-memory slab pool for large IPC payloads (`> 1 KiB`).
#[repr(C, align(4096))]
pub struct SlabPool<const SLAB_BYTES: usize, const N: usize> {
    meta: [SlabSlotMeta; N],
    data: [UnsafeCell<[u8; SLAB_BYTES]>; N],
}

/// Single-producer handle for a `SlabPool` with a private generation mirror (never trusts shared
/// `state` without validating against `local_gen`).
pub struct SlabProducer<const SLAB_BYTES: usize, const N: usize> {
    pool: *const SlabPool<SLAB_BYTES, N>,
    local_gen: [u32; N],
    cursor: usize,
}

/// Single-consumer handle for a `SlabPool` with strict `+2` generation progression (rejects
/// both immediate and older-generation replays as well as arbitrary odd-generation forgery).
pub struct SlabConsumer<const SLAB_BYTES: usize, const N: usize> {
    pool: *const SlabPool<SLAB_BYTES, N>,
    expected_gen: [u32; N],
}

impl<const SLAB_BYTES: usize, const N: usize> SlabProducer<SLAB_BYTES, N> {
    /// # Safety
    /// `pool` must point to a valid, zero-initialized `SlabPool` mapped for this handle's lifetime,
    /// with at most one `SlabProducer`.
    pub const unsafe fn new(pool: *const SlabPool<SLAB_BYTES, N>) -> Self {
        assert!(N > 0 && N <= (u16::MAX as usize) && SLAB_BYTES > 0);
        Self {
            pool,
            local_gen: [0; N],
            cursor: 0,
        }
    }

    /// Allocate a free slab, volatile-copy `payload` into it, and hand ownership to the consumer
    /// with an odd generation published via `Release`.
    pub fn try_write(&mut self, payload: &[u8]) -> Result<SlabDesc, RingErr> {
        if payload.len() > SLAB_BYTES {
            return Err(RingErr::TooLarge);
        }
        let mut chosen: Option<(usize, u32)> = None;
        for offset in 0..N {
            let i = (self.cursor + offset) % N;
            let s = unsafe { (*self.pool).meta[i].state.load(Ordering::Acquire) };
            let g = self.local_gen[i];
            if (g & 1) == 0 {
                if s != g {
                    return Err(RingErr::CorruptPeer);
                }
                chosen = Some((i, g));
                break;
            } else if s == g {
                continue;
            } else if s == g.wrapping_add(1) {
                self.local_gen[i] = s;
                chosen = Some((i, s));
                break;
            } else {
                return Err(RingErr::CorruptPeer);
            }
        }
        let Some((slot, even_gen)) = chosen else {
            return Err(RingErr::Full);
        };
        unsafe {
            let dst = (*self.pool).data[slot].get().cast::<u8>();
            volatile_copy_to_shm(dst, payload);
            let odd_gen = even_gen.wrapping_add(1);
            (*self.pool).meta[slot].state.store(odd_gen, Ordering::Release);
            self.local_gen[slot] = odd_gen;
            self.cursor = (slot + 1) % N;
            Ok(SlabDesc {
                slot: slot as u16,
                generation: odd_gen,
                len: payload.len() as u32,
            })
        }
    }
}

impl<const SLAB_BYTES: usize, const N: usize> SlabConsumer<SLAB_BYTES, N> {
    /// # Safety
    /// `pool` must point to a valid, zero-initialized `SlabPool` mapped for this handle's lifetime,
    /// with at most one `SlabConsumer`.
    pub const unsafe fn new(pool: *const SlabPool<SLAB_BYTES, N>) -> Self {
        assert!(N > 0 && N <= (u16::MAX as usize) && SLAB_BYTES > 0);
        Self {
            pool,
            expected_gen: [1; N],
        }
    }

    /// Validate `desc` against strict `+2` expected generation, copy payload once via
    /// `volatile_copy_from_shm` into `dst`, and release the slab back to the producer by
    /// advancing `state` to the next even generation via `Release`.
    pub fn read_and_release(&mut self, desc: SlabDesc, dst: &mut [u8]) -> Result<usize, RingErr> {
        let slot = desc.slot as usize;
        let len = desc.len as usize;
        if slot >= N || len > SLAB_BYTES || desc.generation != self.expected_gen[slot] {
            return Err(RingErr::CorruptPeer);
        }
        let s = unsafe { (*self.pool).meta[slot].state.load(Ordering::Acquire) };
        if s != desc.generation {
            return Err(RingErr::CorruptPeer);
        }
        if len > dst.len() {
            // Release slab before returning `TooLarge` so caller buffer mismatch never leaks a slot.
            self.expected_gen[slot] = self.expected_gen[slot].wrapping_add(2);
            unsafe {
                (*self.pool).meta[slot]
                    .state
                    .store(desc.generation.wrapping_add(1), Ordering::Release);
            }
            return Err(RingErr::TooLarge);
        }
        unsafe {
            let src = (*self.pool).data[slot].get().cast::<u8>() as *const u8;
            volatile_copy_from_shm(src, &mut dst[..len]);
            self.expected_gen[slot] = self.expected_gen[slot].wrapping_add(2);
            (*self.pool).meta[slot]
                .state
                .store(desc.generation.wrapping_add(1), Ordering::Release);
        }
        Ok(len)
    }
}

/// Client-side (`netd` / `tlsd`) SQ producer with automatic inline (`<= 1 KiB`) + 32 KiB slab fallback.
pub struct NetSqProducer {
    sq: Producer<NetSqe, NET_RING_CAP>,
    slabs: SlabProducer<NET_SLAB_BYTES, NET_SLAB_COUNT>,
}

/// Client-side (`netd` / `tlsd`) CQ consumer decoding both inline (`<= 1 KiB`) and 32 KiB slab replies.
pub struct NetCqConsumer {
    cq: Consumer<NetCqe, NET_RING_CAP>,
    slabs: SlabConsumer<NET_SLAB_BYTES, NET_SLAB_COUNT>,
}

/// Server-side (`wasm-sys` / `wasm-worker`) SQ consumer decoding both inline and 32 KiB slab requests.
pub struct NetSqConsumer {
    sq: Consumer<NetSqe, NET_RING_CAP>,
    slabs: SlabConsumer<NET_SLAB_BYTES, NET_SLAB_COUNT>,
}

/// Server-side (`wasm-sys` / `wasm-worker`) CQ producer with automatic inline + 32 KiB slab fallback.
pub struct NetCqProducer {
    cq: Producer<NetCqe, NET_RING_CAP>,
    slabs: SlabProducer<NET_SLAB_BYTES, NET_SLAB_COUNT>,
}

impl NetSqProducer {
    #[inline]
    pub fn used_slots(&self) -> Result<usize, RingErr> {
        self.sq.used_slots()
    }

    /// Send a request payload (`<= 1 KiB` inline fast path, `<= 32 KiB` via slab pool).
    pub fn try_send(&mut self, req_id: u64, payload: &[u8]) -> Result<(), RingErr> {
        self.try_send_flags(req_id, 0, payload)
    }

    /// Send a request payload with explicit framing flags (`CHUNK_START` / `CHUNK_CONT` / `CHUNK_END`).
    pub fn try_send_flags(
        &mut self,
        req_id: u64,
        extra_flags: u32,
        payload: &[u8],
    ) -> Result<(), RingErr> {
        if (extra_flags & RING_FLAG_SLAB) != 0
            || !is_valid_frame_flags(extra_flags, RING_FLAG_SQ_VALID_MASK, payload.len())
        {
            return Err(RingErr::CorruptPeer);
        }
        if payload.len() <= NET_PAYLOAD_BYTES {
            let mut sqe = NetSqe::zeroed(req_id);
            sqe.len = payload.len() as u32;
            sqe.flags = extra_flags;
            sqe.data[..payload.len()].copy_from_slice(payload);
            self.sq.try_push(sqe)
        } else if payload.len() <= NET_SLAB_BYTES {
            let slabs = &mut self.slabs;
            self.sq.try_push_with(|| {
                let desc = slabs.try_write(payload)?;
                let mut sqe = NetSqe::zeroed(req_id);
                sqe.len = desc.len;
                sqe.flags = RING_FLAG_SLAB | extra_flags;
                encode_slab_desc(&mut sqe.data, desc);
                Ok(sqe)
            })
        } else {
            Err(RingErr::TooLarge)
        }
    }
}

impl NetCqConsumer {
    /// Receive one completion into `dst` (requiring zero extra flags), returning `Ok(Some((req_id, status, len)))`.
    pub fn try_recv(&mut self, dst: &mut [u8]) -> Result<Option<(u64, u16, usize)>, RingErr> {
        let Some((req_id, status, flags, len)) = self.try_recv_flags(dst)? else {
            return Ok(None);
        };
        if flags != 0 {
            return Err(RingErr::CorruptPeer);
        }
        Ok(Some((req_id, status, len)))
    }

    /// Receive one completion into `dst`, returning `Ok(Some((req_id, status, extra_flags, len)))`.
    pub fn try_recv_flags(
        &mut self,
        dst: &mut [u8],
    ) -> Result<Option<(u64, u16, u16, usize)>, RingErr> {
        let Some(cqe) = self.cq.try_pop()? else {
            return Ok(None);
        };
        let raw_flags = u32::from(cqe.flags);
        if !is_valid_frame_flags(raw_flags, RING_FLAG_CQ_VALID_MASK, cqe.len as usize) {
            return Err(RingErr::CorruptPeer);
        }
        let extra = (raw_flags & !RING_FLAG_SLAB) as u16;
        if (raw_flags & RING_FLAG_SLAB) == 0 {
            let len = cqe.len as usize;
            if len > NET_PAYLOAD_BYTES {
                return Err(RingErr::CorruptPeer);
            }
            if len > dst.len() {
                return Err(RingErr::TooLarge);
            }
            dst[..len].copy_from_slice(&cqe.data[..len]);
            Ok(Some((cqe.req_id, cqe.status, extra, len)))
        } else {
            let desc = decode_slab_desc(&cqe.data, cqe.len);
            let len = self.slabs.read_and_release(desc, dst)?;
            Ok(Some((cqe.req_id, cqe.status, extra, len)))
        }
    }
}

impl NetSqConsumer {
    /// Receive one request into `dst` (requiring zero extra flags), returning `Ok(Some((req_id, len)))`.
    pub fn try_recv(&mut self, dst: &mut [u8]) -> Result<Option<(u64, usize)>, RingErr> {
        let Some((req_id, flags, len)) = self.try_recv_flags(dst)? else {
            return Ok(None);
        };
        if flags != 0 {
            return Err(RingErr::CorruptPeer);
        }
        Ok(Some((req_id, len)))
    }

    /// Receive one request into `dst`, returning `Ok(Some((req_id, extra_flags, len)))`.
    pub fn try_recv_flags(&mut self, dst: &mut [u8]) -> Result<Option<(u64, u32, usize)>, RingErr> {
        let Some(sqe) = self.sq.try_pop()? else {
            return Ok(None);
        };
        let raw_flags = sqe.flags;
        if !is_valid_frame_flags(raw_flags, RING_FLAG_SQ_VALID_MASK, sqe.len as usize) {
            return Err(RingErr::CorruptPeer);
        }
        let extra = raw_flags & !RING_FLAG_SLAB;
        if (raw_flags & RING_FLAG_SLAB) == 0 {
            let len = sqe.len as usize;
            if len > NET_PAYLOAD_BYTES {
                return Err(RingErr::CorruptPeer);
            }
            if len > dst.len() {
                return Err(RingErr::TooLarge);
            }
            dst[..len].copy_from_slice(&sqe.data[..len]);
            Ok(Some((sqe.req_id, extra, len)))
        } else {
            let desc = decode_slab_desc(&sqe.data, sqe.len);
            let len = self.slabs.read_and_release(desc, dst)?;
            Ok(Some((sqe.req_id, extra, len)))
        }
    }
}

impl NetCqProducer {
    #[inline]
    pub fn used_slots(&self) -> Result<usize, RingErr> {
        self.cq.used_slots()
    }

    /// Send a completion payload (`<= 1 KiB` inline fast path, `<= 32 KiB` via slab pool).
    pub fn try_send(&mut self, req_id: u64, status: u16, payload: &[u8]) -> Result<(), RingErr> {
        self.try_send_flags(req_id, status, 0, payload)
    }

    /// Send a completion payload with explicit framing flags (`HTTP_V2`, `CHUNK_START`, `CHUNK_CONT`, `CHUNK_END`).
    pub fn try_send_flags(
        &mut self,
        req_id: u64,
        status: u16,
        extra_flags: u16,
        payload: &[u8],
    ) -> Result<(), RingErr> {
        let ef = u32::from(extra_flags);
        if (ef & RING_FLAG_SLAB) != 0
            || !is_valid_frame_flags(ef, RING_FLAG_CQ_VALID_MASK, payload.len())
        {
            return Err(RingErr::CorruptPeer);
        }
        if payload.len() <= NET_PAYLOAD_BYTES {
            let mut cqe = NetCqe::from_slice(req_id, status, payload);
            cqe.flags = extra_flags;
            self.cq.try_push(cqe)
        } else if payload.len() <= NET_SLAB_BYTES {
            let slabs = &mut self.slabs;
            self.cq.try_push_with(|| {
                let desc = slabs.try_write(payload)?;
                let mut cqe = NetCqe {
                    req_id,
                    status,
                    flags: (RING_FLAG_SLAB as u16) | extra_flags,
                    len: desc.len,
                    data: [0; NET_PAYLOAD_BYTES],
                };
                encode_slab_desc(&mut cqe.data, desc);
                Ok(cqe)
            })
        } else {
            Err(RingErr::TooLarge)
        }
    }
}

/// Bidirectional shared-memory channel between `netd`/`tlsd` and `wasm-sys`/`wasm-worker`,
/// combining inline SPSC rings (`<= 1 KiB` fast path) with per-direction 32 KiB slab pools.
#[repr(C, align(4096))]
pub struct NetWasmChannel {
    pub sq: RingBuf<NetSqe, NET_RING_CAP>,
    pub cq: RingBuf<NetCqe, NET_RING_CAP>,
    pub sq_slabs: SlabPool<NET_SLAB_BYTES, NET_SLAB_COUNT>,
    pub cq_slabs: SlabPool<NET_SLAB_BYTES, NET_SLAB_COUNT>,
}

// Each `NetWasmChannel` must fit comfortably inside the 1 MiB VA spacing used by EL0 daemons.
const _: () = assert!(NET_WASM_PAGES as usize * 4096 <= 0x10_0000);

impl NetWasmChannel {
    /// Split into `(NetSqProducer, NetCqConsumer)` for the client side (`netd` / `tlsd`).
    ///
    /// # Safety
    /// `chan` must point to a mapped, zero-initialized `NetWasmChannel` with a single client/server pair.
    #[inline]
    pub unsafe fn split_client(chan: *const Self) -> (NetSqProducer, NetCqConsumer) {
        unsafe {
            (
                NetSqProducer {
                    sq: Producer::new(&raw const (*chan).sq),
                    slabs: SlabProducer::new(&raw const (*chan).sq_slabs),
                },
                NetCqConsumer {
                    cq: Consumer::new(&raw const (*chan).cq),
                    slabs: SlabConsumer::new(&raw const (*chan).cq_slabs),
                },
            )
        }
    }

    /// Split into `(NetSqConsumer, NetCqProducer)` for the server side (`wasm-sys` / `wasm-worker`).
    ///
    /// # Safety
    /// `chan` must point to a mapped, zero-initialized `NetWasmChannel` with a single client/server pair.
    #[inline]
    pub unsafe fn split_server(chan: *const Self) -> (NetSqConsumer, NetCqProducer) {
        unsafe {
            (
                NetSqConsumer {
                    sq: Consumer::new(&raw const (*chan).sq),
                    slabs: SlabConsumer::new(&raw const (*chan).sq_slabs),
                },
                NetCqProducer {
                    cq: Producer::new(&raw const (*chan).cq),
                    slabs: SlabProducer::new(&raw const (*chan).cq_slabs),
                },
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

    #[inline]
    pub fn payload(&self) -> &[u8] {
        let len = (self.len as usize).min(TLS_CHUNK_BYTES);
        &self.data[..len]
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
/// Stream one chunk (`<= DEPLOY_SHM_MAX_BUNDLE`) of a multi-MiB deploy bundle (`> 248 KiB`,
/// up to `MAX_APP_BUNDLE_BYTES`). `target_seq` carries `chunk_offset` and `target_version`
/// carries `total_bundle_len`; once the final chunk is acked, `tlsd` publishes `DEPLOY_OP_PREPARE`
/// with `bundle_len == 0` and `target_seq == total_bundle_len`.
pub const DEPLOY_OP_CHUNK: u32 = 4;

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
/// Uses 8-byte volatile `u64` words when `src` is 8-byte aligned (such as `SlabPool::data`).
///
/// # Safety
/// `src` must be valid for `dst.len()` volatile byte reads.
#[inline]
pub unsafe fn volatile_copy_from_shm(src: *const u8, dst: &mut [u8]) {
    let mut i = 0usize;
    let len = dst.len();
    if (src as usize).is_multiple_of(8) {
        while i + 8 <= len {
            let w = unsafe { ptr::read_volatile(src.add(i).cast::<u64>()) };
            dst[i..i + 8].copy_from_slice(&w.to_ne_bytes());
            i += 8;
        }
    }
    while i < len {
        dst[i] = unsafe { ptr::read_volatile(src.add(i)) };
        i += 1;
    }
}

/// Volatile copy-once byte copy into shared memory (never constructs `&mut [u8]` over SHM).
/// Uses 8-byte volatile `u64` words when `dst` is 8-byte aligned (such as `SlabPool::data`).
///
/// # Safety
/// `dst` must be valid for `src.len()` volatile byte writes.
#[inline]
pub unsafe fn volatile_copy_to_shm(dst: *mut u8, src: &[u8]) {
    let mut i = 0usize;
    let len = src.len();
    if (dst as usize).is_multiple_of(8) {
        while i + 8 <= len {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&src[i..i + 8]);
            unsafe { ptr::write_volatile(dst.add(i).cast::<u64>(), u64::from_ne_bytes(bytes)) };
            i += 8;
        }
    }
    while i < len {
        unsafe { ptr::write_volatile(dst.add(i), src[i]) };
        i += 1;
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

const _: () = assert!(NET_WASM_PAGES <= 256);
const _: () = assert!(NET_TLS_PAGES == 9);
const _: () = assert!(WASM_BLK_PAGES == 17);
const _: () = assert!(DEPLOY_SHM_PAGES <= 64);
const _: () = assert!(WORKER_ACK_PAGES == 1);
const _: () = assert!(NET_TLS_PAGES <= 32 && WASM_BLK_PAGES <= 32);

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
            last_head: u32::MAX - 2,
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
                    Err(RingErr::TooLarge) => panic!("unexpected too large"),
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
                prod.last_head = start_idx;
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
                            Err(RingErr::TooLarge) => unreachable!(),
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
                            Err(RingErr::Full | RingErr::TooLarge) => unreachable!(),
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

    fn zeroed_net_wasm_channel() -> Box<NetWasmChannel> {
        let layout = core::alloc::Layout::new::<NetWasmChannel>();
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) as *mut NetWasmChannel };
        assert!(!ptr.is_null());
        unsafe { Box::from_raw(ptr) }
    }

    #[test]
    fn slab_pool_inline_vs_external_boundaries_and_exhaustion() {
        let ch = zeroed_net_wasm_channel();
        let ptr = &*ch as *const NetWasmChannel;
        let (mut cli_sq, mut cli_cq) = unsafe { NetWasmChannel::split_client(ptr) };
        let (mut srv_sq, mut srv_cq) = unsafe { NetWasmChannel::split_server(ptr) };
        let mut rx = std::vec![0u8; NET_SLAB_BYTES];

        // Exact boundary sizes: 0, 1, 1024 (inline), 1025 (slab), 32768 (slab), 32769 (TooLarge).
        for &len in &[0usize, 1, NET_PAYLOAD_BYTES, NET_PAYLOAD_BYTES + 1, NET_SLAB_BYTES] {
            let payload: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(31) ^ 0x5A) as u8).collect();
            assert_eq!(cli_sq.try_send(len as u64, &payload), Ok(()));
            let (rid, got_len) = srv_sq.try_recv(&mut rx).unwrap().unwrap();
            assert_eq!(rid, len as u64);
            assert_eq!(got_len, len);
            assert_eq!(&rx[..got_len], payload.as_slice());

            assert_eq!(srv_cq.try_send(rid, 200, &payload), Ok(()));
            let (crid, st, clen) = cli_cq.try_recv(&mut rx).unwrap().unwrap();
            assert_eq!((crid, st, clen), (rid, 200, len));
            assert_eq!(&rx[..clen], payload.as_slice());
        }

        let too_big = std::vec![0xABu8; NET_SLAB_BYTES + 1];
        assert_eq!(cli_sq.try_send(99, &too_big), Err(RingErr::TooLarge));
        assert_eq!(srv_cq.try_send(99, 200, &too_big), Err(RingErr::TooLarge));

        // Exhaust all NET_SLAB_COUNT (8) slabs, verify 9th returns Full, then drain and reuse.
        let big = std::vec![0x42u8; 4096];
        for i in 0..NET_SLAB_COUNT {
            assert_eq!(cli_sq.try_send(i as u64, &big), Ok(()));
        }
        assert_eq!(cli_sq.try_send(999, &big), Err(RingErr::Full));
        // Inline fast path still succeeds while slabs are full!
        assert_eq!(cli_sq.try_send(888, b"small-fast-path"), Ok(()));

        for i in 0..NET_SLAB_COUNT {
            let (rid, n) = srv_sq.try_recv(&mut rx).unwrap().unwrap();
            assert_eq!((rid, n), (i as u64, 4096));
        }
        let (rid, n) = srv_sq.try_recv(&mut rx).unwrap().unwrap();
        assert_eq!((rid, n), (888, 15));
        assert_eq!(&rx[..n], b"small-fast-path");
        // Slabs must all be reusable again.
        for i in 0..NET_SLAB_COUNT {
            assert_eq!(cli_sq.try_send(1000 + i as u64, &big), Ok(()));
            let (rid, n) = srv_sq.try_recv(&mut rx).unwrap().unwrap();
            assert_eq!((rid, n), (1000 + i as u64, 4096));
        }
    }

    #[test]
    fn adversarial_slab_peer_corruption_and_replay_rejected() {
        let mut rng = 0xCAFE_BABE_1337_9999u64;
        let mut next_rng = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        // 1. Direct deterministic attacks: bad slot, even gen, stale gen, replay, bogus len.
        {
            let ch = zeroed_net_wasm_channel();
            let ptr = &*ch as *const NetWasmChannel;
            let mut prod = unsafe { SlabProducer::new(&raw const (*ptr).sq_slabs) };
            let mut cons = unsafe { SlabConsumer::new(&raw const (*ptr).sq_slabs) };
            let mut dst = std::vec![0u8; NET_SLAB_BYTES];

            let payload = std::vec![0x77u8; 2048];
            let desc = prod.try_write(&payload).unwrap();
            assert_eq!(
                cons.read_and_release(SlabDesc { slot: NET_SLAB_COUNT as u16, ..desc }, &mut dst),
                Err(RingErr::CorruptPeer)
            );
            assert_eq!(
                cons.read_and_release(
                    SlabDesc {
                        generation: desc.generation + 1,
                        ..desc
                    },
                    &mut dst
                ),
                Err(RingErr::CorruptPeer)
            );
            assert_eq!(
                cons.read_and_release(SlabDesc { len: (NET_SLAB_BYTES + 1) as u32, ..desc }, &mut dst),
                Err(RingErr::CorruptPeer)
            );
            assert_eq!(cons.read_and_release(desc, &mut dst), Ok(2048));
            // Replay of already-consumed descriptor
            assert_eq!(cons.read_and_release(desc, &mut dst), Err(RingErr::CorruptPeer));
            // Compromised consumer corrupts free slot state -> producer catches CorruptPeer!
            ch.sq_slabs.meta[desc.slot as usize].state.store(0xDEAD, Ordering::SeqCst);
            let mut saw_corrupt = false;
            for _ in 0..=NET_SLAB_COUNT {
                if prod.try_write(&payload) == Err(RingErr::CorruptPeer) {
                    saw_corrupt = true;
                    break;
                }
            }
            assert!(saw_corrupt, "producer must detect corrupted slab meta state");
        }

        // 2. Older-generation replay, arbitrary odd-gen forgery, TooLarge slab release,
        //    u32::MAX generation wraparound, and head-rollback TOCTOU rejection.
        {
            let ch = zeroed_net_wasm_channel();
            let ptr = &*ch as *const NetWasmChannel;
            let mut prod = unsafe { SlabProducer::new(&raw const (*ptr).sq_slabs) };
            let mut cons = unsafe { SlabConsumer::new(&raw const (*ptr).sq_slabs) };
            let mut dst = std::vec![0u8; NET_SLAB_BYTES];
            let payload = std::vec![0x33u8; 2048];

            // Advance slot 0 through gen 1 -> 2 -> 3 -> 4 across full pool rotation.
            let mut first_desc = SlabDesc { slot: 0, generation: 0, len: 0 };
            for round in 0..2 {
                for s in 0..NET_SLAB_COUNT {
                    let d = prod.try_write(&payload).unwrap();
                    if round == 0 && s == 0 {
                        first_desc = d;
                    }
                    assert_eq!(cons.read_and_release(d, &mut dst), Ok(2048));
                }
            }
            // Rewind slot 0 state to earlier odd gen=1 (older-generation replay) -> rejected!
            ch.sq_slabs.meta[0].state.store(first_desc.generation, Ordering::SeqCst);
            assert_eq!(cons.read_and_release(first_desc, &mut dst), Err(RingErr::CorruptPeer));
            // Forged arbitrary odd generation -> rejected!
            ch.sq_slabs.meta[0].state.store(0xDEAD_BEE1, Ordering::SeqCst);
            assert_eq!(
                cons.read_and_release(
                    SlabDesc { slot: 0, generation: 0xDEAD_BEE1, len: 2048 },
                    &mut dst
                ),
                Err(RingErr::CorruptPeer)
            );
            // Restore slot 0 to valid even state (4) and verify TooLarge releases the slab!
            ch.sq_slabs.meta[0].state.store(4, Ordering::SeqCst);
            let d_big = prod.try_write(&payload).unwrap();
            let mut tiny = [0u8; 64];
            assert_eq!(cons.read_and_release(d_big, &mut tiny), Err(RingErr::TooLarge));
            // Slot 0 was released to even gen=6, so producer can immediately reuse all slots!
            for _ in 0..NET_SLAB_COUNT {
                let d = prod.try_write(&payload).unwrap();
                assert_eq!(cons.read_and_release(d, &mut dst), Ok(2048));
            }
        }

        // 3. u32::MAX -> 0 -> 1 slab generation wraparound + head-rollback TOCTOU rejection.
        {
            let ch = zeroed_net_wasm_channel();
            let ptr = &*ch as *const NetWasmChannel;
            let (mut cli_sq, _) = unsafe { NetWasmChannel::split_client(ptr) };
            let (mut srv_sq, _) = unsafe { NetWasmChannel::split_server(ptr) };
            let start_even = u32::MAX.wrapping_sub(3); // 0xFFFF_FFFC (even)
            for i in 0..NET_SLAB_COUNT {
                ch.sq_slabs.meta[i].state.store(start_even, Ordering::SeqCst);
                cli_sq.slabs.local_gen[i] = start_even;
                srv_sq.slabs.expected_gen[i] = start_even.wrapping_add(1);
            }
            let payload = std::vec![0x5Au8; 1500];
            let mut rx = std::vec![0u8; NET_SLAB_BYTES];
            for seq in 0..(NET_SLAB_COUNT * 4) {
                assert_eq!(cli_sq.try_send(seq as u64, &payload), Ok(()));
                let (rid, n) = srv_sq.try_recv(&mut rx).unwrap().unwrap();
                assert_eq!((rid, n), (seq as u64, 1500));
            }
            // Advance `cli_sq.sq.last_head` to `cur_head`, then roll `head` backward by 1 -> CorruptPeer!
            assert_eq!(cli_sq.try_send(998, &payload), Ok(()));
            let cur_head = ch.sq.head.load(Ordering::SeqCst);
            ch.sq.head.store(cur_head.wrapping_sub(1), Ordering::SeqCst);
            assert_eq!(cli_sq.try_send(999, &payload), Err(RingErr::CorruptPeer));
        }

        // 4. 10,000-case fuzzed slab descriptor & shared-memory mutation sweep (zero panics/OOB),
        //    plus interleaved persistent honest/corrupt validation.
        let ch = zeroed_net_wasm_channel();
        let ptr = &*ch as *const NetWasmChannel;
        let mut dst = std::vec![0u8; NET_SLAB_BYTES];
        let mut persist_prod = unsafe { SlabProducer::new(&raw const (*ptr).cq_slabs) };
        let mut persist_cons = unsafe { SlabConsumer::new(&raw const (*ptr).cq_slabs) };
        for iter in 0..10_000u64 {
            // Honest persistent traffic on cq_slabs must NEVER report CorruptPeer.
            let len = 64 + ((iter as usize * 97) % 4096);
            dst[..len].fill(iter as u8);
            let d = persist_prod.try_write(&dst[..len]).expect("honest slab write");
            let mut out = std::vec![0u8; len];
            assert_eq!(persist_cons.read_and_release(d, &mut out), Ok(len));
            assert_eq!(out[0], iter as u8);
            assert_eq!(out[len - 1], iter as u8);

            // Corrupt sweep on sq_slabs.
            let mut prod = unsafe { SlabProducer::new(&raw const (*ptr).sq_slabs) };
            let mut cons = unsafe { SlabConsumer::new(&raw const (*ptr).sq_slabs) };
            let slot_idx = (next_rng() as usize) % NET_SLAB_COUNT;
            ch.sq_slabs.meta[slot_idx]
                .state
                .store(next_rng() as u32, Ordering::Relaxed);
            let bogus_desc = SlabDesc {
                slot: next_rng() as u16,
                generation: next_rng() as u32,
                len: next_rng() as u32,
            };
            let _ = cons.read_and_release(bogus_desc, &mut dst);
            let _ = prod.try_write(&dst[..((next_rng() as usize) % 2048)]);
        }
    }

    #[test]
    fn real_arm64_multithreaded_slab_channel_weak_memory_stress() {
        let ch = zeroed_net_wasm_channel();
        let addr = (&*ch as *const NetWasmChannel) as usize;
        const ITERS: u64 = 12_000;

        std::thread::scope(|s| {
            s.spawn(move || {
                let (mut cli_sq, mut cli_cq) =
                    unsafe { NetWasmChannel::split_client(addr as *const NetWasmChannel) };
                let mut tx_buf = std::vec![0u8; 16 * 1024];
                let mut rx_buf = std::vec![0u8; NET_SLAB_BYTES];
                let mut sent = 0u64;
                let mut recvd = 0u64;
                while recvd < ITERS {
                    // Allow > NET_SLAB_COUNT (8) in-flight with 75% slab-sized payloads so real
                    // ARM64 concurrency exercises SlabPool `Full` contention + inline coexistence!
                    if sent < ITERS && sent - recvd < 14 {
                        let seq = sent + 1;
                        let len = if seq % 4 != 0 {
                            1025 + ((seq as usize * 137) % 15_000)
                        } else {
                            32 + ((seq as usize * 73) % 990)
                        };
                        let tag = (seq as u8).wrapping_mul(29) ^ 0xA5;
                        tx_buf[..len].fill(tag);
                        tx_buf[0..8].copy_from_slice(&seq.to_le_bytes());
                        tx_buf[len - 8..len].copy_from_slice(&(!seq).to_le_bytes());
                        match cli_sq.try_send(seq, &tx_buf[..len]) {
                            Ok(()) => sent += 1,
                            Err(RingErr::Full) => {}
                            Err(e) => panic!("client send err: {e:?}"),
                        }
                    }
                    match cli_cq.try_recv(&mut rx_buf) {
                        Ok(Some((rid, st, n))) => {
                            recvd += 1;
                            assert_eq!((rid, st), (recvd, 200));
                            let expected_len = if recvd % 4 != 0 {
                                1025 + ((recvd as usize * 137) % 15_000)
                            } else {
                                32 + ((recvd as usize * 73) % 990)
                            };
                            assert_eq!(n, expected_len);
                            assert_eq!(&rx_buf[0..8], &recvd.to_le_bytes());
                            assert_eq!(&rx_buf[n - 8..n], &(!recvd).to_le_bytes());
                        }
                        Ok(None) => core::hint::spin_loop(),
                        Err(e) => panic!("client recv err: {e:?}"),
                    }
                }
            });

            s.spawn(move || {
                let (mut srv_sq, mut srv_cq) =
                    unsafe { NetWasmChannel::split_server(addr as *const NetWasmChannel) };
                let mut buf = std::vec![0u8; NET_SLAB_BYTES];
                let mut done = 0u64;
                while done < ITERS {
                    match srv_sq.try_recv(&mut buf) {
                        Ok(Some((rid, n))) => {
                            done += 1;
                            assert_eq!(rid, done);
                            let tag = (done as u8).wrapping_mul(29) ^ 0xA5;
                            assert_eq!(&buf[0..8], &done.to_le_bytes());
                            assert_eq!(&buf[n - 8..n], &(!done).to_le_bytes());
                            assert_eq!(buf[n / 2], tag);
                            loop {
                                match srv_cq.try_send(rid, 200, &buf[..n]) {
                                    Ok(()) => break,
                                    Err(RingErr::Full) => core::hint::spin_loop(),
                                    Err(e) => panic!("server send err: {e:?}"),
                                }
                            }
                        }
                        Ok(None) => core::hint::spin_loop(),
                        Err(e) => panic!("server recv err: {e:?}"),
                    }
                }
            });
        });
    }

    #[test]
    fn chunked_256k_http_v2_framing_and_corrupt_flags() {
        let ch = zeroed_net_wasm_channel();
        let ptr = &*ch as *const NetWasmChannel;
        let (mut cli_sq, mut cli_cq) = unsafe { NetWasmChannel::split_client(ptr) };
        let (mut srv_sq, mut srv_cq) = unsafe { NetWasmChannel::split_server(ptr) };

        // Producer-side rejection: mutually exclusive chunk bits, unknown bits, CQ-only HTTP_V2 on SQ,
        // and zero-length START/CONT frames.
        for bad_sq in [
            RING_FLAG_CHUNK_START | RING_FLAG_CHUNK_CONT,
            RING_FLAG_CHUNK_START | RING_FLAG_CHUNK_END,
            RING_FLAG_CHUNK_CONT | RING_FLAG_CHUNK_END,
            RING_FLAG_HTTP_V2,
            RING_FLAG_SLAB,
            1 << 7,
        ] {
            assert_eq!(cli_sq.try_send_flags(1, bad_sq, b"x"), Err(RingErr::CorruptPeer));
        }
        assert_eq!(cli_sq.try_send_flags(1, RING_FLAG_CHUNK_START, b""), Err(RingErr::CorruptPeer));
        assert_eq!(cli_sq.try_send_flags(1, RING_FLAG_CHUNK_CONT, b""), Err(RingErr::CorruptPeer));
        assert_eq!(
            srv_cq.try_send_flags(1, 200, (RING_FLAG_CHUNK_START | RING_FLAG_CHUNK_END) as u16, b"x"),
            Err(RingErr::CorruptPeer)
        );
        assert_eq!(
            srv_cq.try_send_flags(1, 200, (RING_FLAG_CHUNK_CONT | RING_FLAG_CHUNK_END) as u16, b"x"),
            Err(RingErr::CorruptPeer)
        );
        assert_eq!(
            srv_cq.try_send_flags(1, 200, RING_FLAG_CHUNK_START as u16, b""),
            Err(RingErr::CorruptPeer)
        );

        // Stream a 260 KiB payload across 9 chunks (`> NET_SLAB_COUNT = 8`!) in both directions.
        let total = 260 * 1024;
        let payload: std::vec::Vec<u8> = (0..total).map(|i| ((i * 31) ^ 0xA5) as u8).collect();
        let mut sq_off = 0usize;
        let mut srv_reasm = std::vec::Vec::new();
        let mut tmp = std::vec![0u8; NET_SLAB_BYTES];
        let mut saw_sq_start = false;
        while sq_off < total {
            let take = (total - sq_off).min(NET_SLAB_BYTES);
            let is_end = sq_off + take == total;
            let fl = if sq_off == 0 {
                RING_FLAG_CHUNK_START
            } else if is_end {
                RING_FLAG_CHUNK_END
            } else {
                RING_FLAG_CHUNK_CONT
            };
            match cli_sq.try_send_flags(42, fl, &payload[sq_off..sq_off + take]) {
                Ok(()) => sq_off += take,
                Err(RingErr::Full) => {}
                Err(e) => panic!("unexpected sq send err: {e:?}"),
            }
            while let Some((rid, rfl, n)) = srv_sq.try_recv_flags(&mut tmp).unwrap() {
                assert_eq!(rid, 42);
                if srv_reasm.is_empty() {
                    assert_eq!(rfl, RING_FLAG_CHUNK_START);
                    saw_sq_start = true;
                }
                srv_reasm.extend_from_slice(&tmp[..n]);
                if (rfl & RING_FLAG_CHUNK_END) != 0 {
                    assert_eq!(srv_reasm.len(), total);
                }
            }
        }
        while let Some((rid, _rfl, n)) = srv_sq.try_recv_flags(&mut tmp).unwrap() {
            assert_eq!(rid, 42);
            srv_reasm.extend_from_slice(&tmp[..n]);
        }
        assert!(saw_sq_start);
        assert_eq!(srv_reasm, payload);

        // Stream 260 KiB HTTP v2 response back on CQ!
        let mut cq_off = 0usize;
        let mut cli_reasm = std::vec::Vec::new();
        let mut saw_cq_start = false;
        while cq_off < total {
            let take = (total - cq_off).min(NET_SLAB_BYTES);
            let is_end = cq_off + take == total;
            let fl = (RING_FLAG_HTTP_V2
                | if cq_off == 0 {
                    RING_FLAG_CHUNK_START
                } else if is_end {
                    RING_FLAG_CHUNK_END
                } else {
                    RING_FLAG_CHUNK_CONT
                }) as u16;
            match srv_cq.try_send_flags(42, 200, fl, &payload[cq_off..cq_off + take]) {
                Ok(()) => cq_off += take,
                Err(RingErr::Full) => {}
                Err(e) => panic!("unexpected cq send err: {e:?}"),
            }
            while let Some((rid, st, rfl, n)) = cli_cq.try_recv_flags(&mut tmp).unwrap() {
                assert_eq!((rid, st), (42, 200));
                assert_ne!(u32::from(rfl) & RING_FLAG_HTTP_V2, 0);
                if cli_reasm.is_empty() {
                    assert_ne!(u32::from(rfl) & RING_FLAG_CHUNK_START, 0);
                    saw_cq_start = true;
                }
                cli_reasm.extend_from_slice(&tmp[..n]);
            }
        }
        while let Some((rid, st, rfl, n)) = cli_cq.try_recv_flags(&mut tmp).unwrap() {
            assert_eq!((rid, st), (42, 200));
            assert_ne!(u32::from(rfl) & RING_FLAG_HTTP_V2, 0);
            cli_reasm.extend_from_slice(&tmp[..n]);
        }
        assert!(saw_cq_start);
        assert_eq!(cli_reasm, payload);

        // `try_recv` (legacy single-frame) MUST reject extra flags (e.g. HTTP_V2 or CHUNK_START)!
        srv_cq
            .try_send_flags(99, 200, RING_FLAG_HTTP_V2 as u16, b"v2")
            .unwrap();
        assert_eq!(cli_cq.try_recv(&mut tmp), Err(RingErr::CorruptPeer));
        cli_sq
            .try_send_flags(99, RING_FLAG_CHUNK_START, b"s")
            .unwrap();
        assert_eq!(srv_sq.try_recv(&mut tmp), Err(RingErr::CorruptPeer));

        // Consumer-side forged shared-memory flags (compromised peer mutating ring slots directly).
        for &(bad_sq_flags, bad_len) in &[
            (RING_FLAG_CHUNK_START | RING_FLAG_CHUNK_CONT, 4u32),
            (RING_FLAG_CHUNK_CONT | RING_FLAG_CHUNK_END, 4u32),
            (RING_FLAG_HTTP_V2, 4u32),
            (1 << 9, 4u32),
            (RING_FLAG_CHUNK_START, 0u32),
            (RING_FLAG_CHUNK_CONT, 0u32),
        ] {
            let fch = zeroed_net_wasm_channel();
            let fptr = &*fch as *const NetWasmChannel;
            let (mut fsrv_sq, _) = unsafe { NetWasmChannel::split_server(fptr) };
            let mut forged = NetSqe::zeroed(7);
            forged.flags = bad_sq_flags;
            forged.len = bad_len;
            unsafe {
                ptr::write_volatile(fch.sq.slots[0].get(), forged);
            }
            fch.sq.tail.store(1, Ordering::Release);
            assert_eq!(fsrv_sq.try_recv_flags(&mut tmp), Err(RingErr::CorruptPeer));
        }
        for &(bad_cq_flags, bad_len) in &[
            ((RING_FLAG_CHUNK_START | RING_FLAG_CHUNK_END) as u16, 4u32),
            ((RING_FLAG_CHUNK_CONT | RING_FLAG_CHUNK_END) as u16, 4u32),
            ((1 << 10) as u16, 4u32),
            (RING_FLAG_CHUNK_START as u16, 0u32),
            (RING_FLAG_CHUNK_CONT as u16, 0u32),
        ] {
            let fch = zeroed_net_wasm_channel();
            let fptr = &*fch as *const NetWasmChannel;
            let (_, mut fcli_cq) = unsafe { NetWasmChannel::split_client(fptr) };
            let mut forged = NetCqe::from_slice(7, 200, b"abcd");
            forged.flags = bad_cq_flags;
            forged.len = bad_len;
            unsafe {
                ptr::write_volatile(fch.cq.slots[0].get(), forged);
            }
            fch.cq.tail.store(1, Ordering::Release);
            assert_eq!(fcli_cq.try_recv_flags(&mut tmp), Err(RingErr::CorruptPeer));
        }
    }
}
