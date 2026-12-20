#![no_std]

//! Pure Elm-style WebAssembly actor for AlakirOS (`wasm32-unknown-unknown`, zero host imports).
//!
//! Exports only `memory`, `alakir_alloc`, `alakir_step`, `alakir_export_state`,
//! `alakir_import_state`, and `alakir_healthcheck`.
//! Zero ambient authority (no shutdown, no MMIO, no direct I/O).
//!
//! Concurrency & Durability (Slice 05b — Raft WAL group-commit shape):
//!   - Supports 4 independent LBA counters (`GET /` -> LBA 0, `GET /slot/<0..3>` -> LBA 0..3)
//!     plus instant non-blocking `GET /health` -> `200 ok\n`.
//!   - Each LBA holds authoritative in-memory state once loaded, keeps at most ONE Write+Flush
//!     in flight at a time, and group-commits all concurrent requests arriving during a Read or
//!     Write+Flush into the next batch — replying unique `{c+1..c+K}` only AFTER Flush completes!
//!   - Requests to DIFFERENT LBAs (`0..3`) run concurrently in parallel against `blkd`'s queue!

use core::fmt::Write;

use alakir_os_abi::guest::{GuestIoBufs, WasmCell};
use alakir_os_abi::{
    ActorInput, BLOCK_SIZE, CmdBatchWriter, FmtBuf, MAX_ACTOR_IO_LEN, decode_input,
    export_guest_alloc, wasm_trap_panic_handler,
};

const MAGIC: &[u8; 8] = b"ALKRWSM1";
const NUM_LBAS: usize = 4;
const MAX_WAITERS: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
enum LbaPhase {
    Idle,
    Reading { io_id: u64 },
    Writing { io_id: u64 },
    Flushing { io_id: u64 },
}

#[derive(Clone, Copy)]
struct LbaState {
    loaded: bool,
    value: u64,
    phase: LbaPhase,
    /// Requests queued while a Read or Write+Flush is in flight (will enter next write batch).
    queued: [u64; MAX_WAITERS],
    queued_len: usize,
    /// `(req_id, assigned_count)` covered by the currently in-flight Write+Flush.
    inflight: [(u64, u64); MAX_WAITERS],
    inflight_len: usize,
}

impl LbaState {
    const fn new() -> Self {
        Self {
            loaded: false,
            value: 0,
            phase: LbaPhase::Idle,
            queued: [0; MAX_WAITERS],
            queued_len: 0,
            inflight: [(0, 0); MAX_WAITERS],
            inflight_len: 0,
        }
    }

    fn push_queued(&mut self, req_id: u64) -> bool {
        if self.queued_len >= MAX_WAITERS {
            return false;
        }
        self.queued[self.queued_len] = req_id;
        self.queued_len += 1;
        true
    }
}

struct ActorState {
    next_io_id: u64,
    hot_swaps: u32,
    lbas: [LbaState; NUM_LBAS],
    #[cfg(feature = "test-hooks")]
    many_turns_io: Option<u64>,
}

impl ActorState {
    const fn new() -> Self {
        Self {
            next_io_id: 1,
            hot_swaps: 0,
            lbas: [LbaState::new(); NUM_LBAS],
            #[cfg(feature = "test-hooks")]
            many_turns_io: None,
        }
    }

    fn alloc_io_id(&mut self) -> u64 {
        let id = self.next_io_id;
        self.next_io_id = self.next_io_id.wrapping_add(1).max(1);
        id
    }

    /// Start a group-committed Write for all `queued` requests on `lba_idx` (must be loaded & Idle).
    fn start_write_batch(&mut self, lba_idx: usize, batch: &mut CmdBatchWriter<'_>) {
        let slot = &mut self.lbas[lba_idx];
        if slot.queued_len == 0 || !slot.loaded || slot.phase != LbaPhase::Idle {
            return;
        }
        let n = slot.queued_len;
        slot.inflight_len = n;
        for i in 0..n {
            let next_val = slot.value.saturating_add(1);
            slot.value = next_val;
            slot.inflight[i] = (slot.queued[i], next_val);
        }
        slot.queued_len = 0;

        let final_val = slot.value;
        let io_id = self.alloc_io_id();
        self.lbas[lba_idx].phase = LbaPhase::Writing { io_id };

        let mut block = [0u8; BLOCK_SIZE];
        block[0..8].copy_from_slice(MAGIC);
        block[8..16].copy_from_slice(&final_val.to_le_bytes());
        let _ = batch.push_blk_write(io_id, lba_idx as u64, &block);
    }

    fn fail_slot_waiters(&mut self, lba_idx: usize, msg: &[u8], batch: &mut CmdBatchWriter<'_>) {
        let slot = &mut self.lbas[lba_idx];
        for i in 0..slot.inflight_len {
            let _ = batch.push_reply_http(slot.inflight[i].0, 500, msg);
        }
        slot.inflight_len = 0;
        for i in 0..slot.queued_len {
            let _ = batch.push_reply_http(slot.queued[i], 500, msg);
        }
        slot.queued_len = 0;
        slot.loaded = false;
        slot.phase = LbaPhase::Idle;
    }
}

static IO: GuestIoBufs<MAX_ACTOR_IO_LEN> = GuestIoBufs::new();
static STATE: WasmCell<ActorState> = WasmCell::new(ActorState::new());

export_guest_alloc!(IO);
wasm_trap_panic_handler!();

fn parse_counter_lba(path: &[u8]) -> Option<usize> {
    match path {
        b"/" | b"/slot/0" => Some(0),
        b"/slot/1" => Some(1),
        b"/slot/2" => Some(2),
        b"/slot/3" => Some(3),
        _ => None,
    }
}

enum StepOut {
    BatchLen(usize),
    #[cfg(feature = "test-hooks")]
    RawPacked(u64),
}

fn handle_input(state: &mut ActorState, input: ActorInput<'_>, out: &mut [u8]) -> StepOut {
    let mut batch = CmdBatchWriter::new(out);

    match input {
        ActorInput::HttpReq {
            req_id,
            method,
            path,
            body: _,
        } => {
            if method == b"GET" && path == b"/health" {
                let _ = batch.push_reply_http(req_id, 200, b"ok\n");
            } else if method == b"GET"
                && let Some(lba_idx) = parse_counter_lba(path)
            {
                if !state.lbas[lba_idx].push_queued(req_id) {
                    let _ = batch.push_reply_http(req_id, 503, b"queue full\n");
                } else if state.lbas[lba_idx].phase == LbaPhase::Idle {
                    if !state.lbas[lba_idx].loaded {
                        let io_id = state.alloc_io_id();
                        state.lbas[lba_idx].phase = LbaPhase::Reading { io_id };
                        let _ = batch.push_blk_read(io_id, lba_idx as u64);
                    } else {
                        state.start_write_batch(lba_idx, &mut batch);
                    }
                }
            } else {
                #[cfg(feature = "test-hooks")]
                if method == b"GET" {
                    match path {
                        b"/loop" => {
                            let mut x = 0u64;
                            loop {
                                x = x.wrapping_add(1);
                                core::hint::black_box(x);
                            }
                        }
                        b"/trap" => core::arch::wasm32::unreachable(),
                        b"/oom" => {
                            let prev = core::arch::wasm32::memory_grow(0, 10);
                            let (st, msg): (u16, &[u8]) = if prev == usize::MAX {
                                (500, b"oom denied\n")
                            } else {
                                (200, b"oom allowed\n")
                            };
                            let _ = batch.push_reply_http(req_id, st, msg);
                            return StepOut::BatchLen(batch.finish().unwrap_or(0));
                        }
                        b"/bad-cmd" => {
                            let _ = batch.push_with(|b| {
                                b[0] = 0xFF;
                                Some(1)
                            });
                            return StepOut::BatchLen(batch.finish().unwrap_or(0));
                        }
                        b"/many-turns" => {
                            let io_id = state.alloc_io_id();
                            state.many_turns_io = Some(io_id);
                            let _ = batch.push_blk_read(io_id, 0);
                            return StepOut::BatchLen(batch.finish().unwrap_or(0));
                        }
                        b"/bad-ptr" => {
                            return StepOut::RawPacked((0xFFFF_0000u64 << 32) | 64);
                        }
                        b"/copy-dos-ok" => {
                            // Calibrated control route: runs the EXACT same loop as `/copy-dos`
                            // and returns a tiny reply, proving `step_fn` completes with positive
                            // fuel (~200-800 remaining) and only the 24 KiB copy trips `CopyOutOfFuel`.
                            let mut acc = 1u64;
                            for i in 0..26_250u64 {
                                acc = core::hint::black_box(acc.wrapping_add(i));
                            }
                            let _ = core::hint::black_box(acc);
                            let _ = batch.push_reply_http(req_id, 200, b"copy-ok\n");
                            return StepOut::BatchLen(batch.finish().unwrap_or(0));
                        }
                        b"/copy-dos" => {
                            // Exact same loop as `/copy-dos-ok`, then returns 24 KiB `out_len`
                            // (copy cost = 1536 fuel > remaining fuel) -> MUST trap `CopyOutOfFuel`!
                            let mut acc = 1u64;
                            for i in 0..26_250u64 {
                                acc = core::hint::black_box(acc.wrapping_add(i));
                            }
                            let _ = core::hint::black_box(acc);
                            return StepOut::BatchLen(24 * 1024);
                        }
                        b"/reply-flood" => {
                            for fake_id in 1..=17u64 {
                                let _ = batch.push_reply_http(fake_id, 200, b"x");
                            }
                            return StepOut::BatchLen(batch.finish().unwrap_or(0));
                        }
                        b"/bad-lba" => {
                            let block = [0xEEu8; BLOCK_SIZE];
                            let io_id = state.alloc_io_id();
                            let _ = batch.push_blk_write(io_id, 4, &block);
                            return StepOut::BatchLen(batch.finish().unwrap_or(0));
                        }
                        b"/bad-egress" => {
                            let io_id = state.alloc_io_id();
                            let _ = batch.push_egress_http(
                                io_id,
                                alakir_os_abi::EGRESS_TARGET_S3,
                                b"GET",
                                b"/stolen",
                                b"",
                            );
                            return StepOut::BatchLen(batch.finish().unwrap_or(0));
                        }
                        _ => {}
                    }
                }

                if method == b"GET" {
                    let _ = batch.push_reply_http(req_id, 404, b"not found");
                } else {
                    let _ = batch.push_reply_http(req_id, 405, b"method not allowed");
                }
            }
        }
        ActorInput::BlockReadDone { io_id, ok, data } => {
            #[cfg(feature = "test-hooks")]
            if state.many_turns_io == Some(io_id) {
                let next_io = state.alloc_io_id();
                state.many_turns_io = Some(next_io);
                let _ = batch.push_blk_read(next_io, 0);
                return StepOut::BatchLen(batch.finish().unwrap_or(0));
            }

            if let Some(lba_idx) = state
                .lbas
                .iter()
                .position(|s| s.phase == LbaPhase::Reading { io_id })
            {
                if !ok {
                    state.fail_slot_waiters(lba_idx, b"block read error", &mut batch);
                } else {
                    let prev = if &data[0..8] == MAGIC {
                        u64::from_le_bytes(data[8..16].try_into().unwrap())
                    } else {
                        0
                    };
                    state.lbas[lba_idx].loaded = true;
                    state.lbas[lba_idx].value = prev;
                    state.lbas[lba_idx].phase = LbaPhase::Idle;
                    state.start_write_batch(lba_idx, &mut batch);
                }
            }
        }
        ActorInput::BlockWriteDone { io_id, ok } => {
            if let Some(lba_idx) = state
                .lbas
                .iter()
                .position(|s| s.phase == LbaPhase::Writing { io_id })
            {
                if !ok {
                    state.fail_slot_waiters(lba_idx, b"block write error", &mut batch);
                } else {
                    let flush_io = state.alloc_io_id();
                    state.lbas[lba_idx].phase = LbaPhase::Flushing { io_id: flush_io };
                    let _ = batch.push_blk_flush(flush_io);
                }
            }
        }
        ActorInput::BlockFlushDone { io_id, ok } => {
            if let Some(lba_idx) = state
                .lbas
                .iter()
                .position(|s| s.phase == LbaPhase::Flushing { io_id })
            {
                if !ok {
                    state.fail_slot_waiters(lba_idx, b"block flush error", &mut batch);
                } else {
                    let n = state.lbas[lba_idx].inflight_len;
                    let swaps = state.hot_swaps;
                    for i in 0..n {
                        let (req_id, count) = state.lbas[lba_idx].inflight[i];
                        let mut body = FmtBuf::<80>::new();
                        #[cfg(feature = "actor-v2")]
                        {
                            if lba_idx == 0 {
                                let _ = writeln!(
                                    body,
                                    "alakir-os wasm-v2 counter={count} (swaps={swaps})"
                                );
                            } else {
                                let _ = writeln!(
                                    body,
                                    "alakir-os wasm-v2 slot{lba_idx}={count} (swaps={swaps})"
                                );
                            }
                        }
                        #[cfg(not(feature = "actor-v2"))]
                        {
                            let _ = swaps;
                            if lba_idx == 0 {
                                let _ = writeln!(body, "alakir-os wasm counter={count}");
                            } else {
                                let _ = writeln!(body, "alakir-os wasm slot{lba_idx}={count}");
                            }
                        }
                        let _ = batch.push_reply_http(req_id, 200, body.as_bytes());
                    }
                    state.lbas[lba_idx].inflight_len = 0;
                    state.lbas[lba_idx].phase = LbaPhase::Idle;
                    // Immediately start next group-commit batch if more requests queued during flush!
                    state.start_write_batch(lba_idx, &mut batch);
                }
            }
        }
        ActorInput::Tick { .. }
        | ActorInput::ClusterCfg { .. }
        | ActorInput::PeerMsg { .. }
        | ActorInput::EgressDone { .. }
        | ActorInput::PgQuery { .. }
        | ActorInput::CmdErr { .. }
        | ActorInput::HttpReqV2 { .. }
        | ActorInput::DiskCfg { .. }
        | ActorInput::UserCapDone { .. }
        | ActorInput::DoCall { .. }
        | ActorInput::UserDbQuery { .. }
        | ActorInput::DoStateOp { .. } => {}
    }

    StepOut::BatchLen(batch.finish().unwrap_or(0))
}

/// Pure state transition: validates `(ptr, len)`, decodes `ActorInput`,
/// writes framed `ActorCmd` batch into `OUT_BUF`, and returns `(out_ptr << 32) | out_len`.
#[unsafe(no_mangle)]
pub extern "C" fn alakir_step(ptr: u32, len: u32) -> u64 {
    let state = unsafe { &mut *STATE.get() };
    unsafe {
        IO.with_out_mut(|out| {
            let Some(input_bytes) = IO.validated_in(ptr, len) else {
                let mut batch = CmdBatchWriter::new(out);
                let _ = batch.push_reply_http(0, 400, b"bad input ptr");
                return IO.pack_out(batch.finish().unwrap_or(0));
            };
            let res = match decode_input(input_bytes) {
                Some(ev) => handle_input(state, ev, out),
                None => {
                    let mut batch = CmdBatchWriter::new(out);
                    let _ = batch.push_reply_http(0, 400, b"bad actor input");
                    StepOut::BatchLen(batch.finish().unwrap_or(0))
                }
            };
            match res {
                StepOut::BatchLen(out_len) => IO.pack_out(out_len),
                #[cfg(feature = "test-hooks")]
                StepOut::RawPacked(packed) => packed,
            }
        })
    }
}

/// Erlang-style live state export: writes 48-byte snapshot into `OUT_BUF`
/// `[version:u32=1 | hot_swaps:u32 | loaded_mask:u32 | reserved:u32 | values:[u64; 4]]`
/// and returns `(out_ptr << 32) | 48`.
#[unsafe(no_mangle)]
pub extern "C" fn alakir_export_state() -> u64 {
    let state = unsafe { &*STATE.get() };
    let mut loaded_mask = 0u32;
    for i in 0..NUM_LBAS {
        if state.lbas[i].loaded {
            loaded_mask |= 1u32 << i;
        }
    }
    unsafe {
        IO.with_out_mut(|out| {
            out[0..4].copy_from_slice(&1u32.to_le_bytes());
            out[4..8].copy_from_slice(&state.hot_swaps.to_le_bytes());
            out[8..12].copy_from_slice(&loaded_mask.to_le_bytes());
            out[12..16].copy_from_slice(&0u32.to_le_bytes());
            for i in 0..NUM_LBAS {
                let off = 16 + i * 8;
                out[off..off + 8].copy_from_slice(&state.lbas[i].value.to_le_bytes());
            }
        });
    }
    IO.pack_out(48)
}

/// Erlang-style live state migration: imports 48-byte snapshot from `IN_BUF`.
/// `version == 1`: live upgrade (increments `hot_swaps` by 1).
/// `version == 2`: boot/reset restore (keeps `hot_swaps` exact).
/// Returns `1` on success, `0` on invalid snapshot.
#[unsafe(no_mangle)]
pub extern "C" fn alakir_import_state(ptr: u32, len: u32) -> u32 {
    if len != 48 {
        return 0;
    }
    let Some(buf) = (unsafe { IO.validated_in(ptr, len) }) else {
        return 0;
    };
    let version = u32::from_le_bytes(buf[0..4].try_into().unwrap());
    let prev_swaps = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    let loaded_mask = u32::from_le_bytes(buf[8..12].try_into().unwrap());
    if (loaded_mask >> NUM_LBAS) != 0 {
        return 0;
    }

    let state = unsafe { &mut *STATE.get() };
    state.hot_swaps = match version {
        1 => prev_swaps.saturating_add(1),
        2 => prev_swaps,
        _ => return 0,
    };
    for i in 0..NUM_LBAS {
        let off = 16 + i * 8;
        state.lbas[i].loaded = (loaded_mask & (1u32 << i)) != 0;
        state.lbas[i].value = u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
        state.lbas[i].phase = LbaPhase::Idle;
        state.lbas[i].queued_len = 0;
        state.lbas[i].inflight_len = 0;
    }
    1
}

/// Post-migration watchdog healthcheck called before committing a hot upgrade.
/// Returns `1` when healthy; `actor-v3-broken` traps to verify automatic rollback.
#[unsafe(no_mangle)]
pub extern "C" fn alakir_healthcheck() -> u32 {
    #[cfg(feature = "actor-v3-broken")]
    {
        core::arch::wasm32::unreachable();
    }
    #[cfg(not(feature = "actor-v3-broken"))]
    {
        1
    }
}
