#![no_std]

//! Shared EL0 Wasmtime Pulley64 host runtime used by both `alakir-wasm-sys` and `alakir-wasm-worker`.
//!
//! Centralizes:
//! - Single-threaded EL0 `wasmtime_tls_get` / `wasmtime_tls_set` shims (`aarch64`)
//! - `build_engine()` backed by `alakir_pulley_cfg::build_pulley_config()`
//! - Zero-import `GuestInstance` (`StoreLimits`, fuel metering, `healthcheck`, `step_turn`,
//!   `step_with_fuel`, and optional Erlang-style state snapshot `export_state` / `import_state`)
//!
//! Having a single host runtime ensures Slice `16b-2` (dynamic guest I/O ABI, fuel-metered host
//! copies, off-stack scratch) upgrades both system actors and user workers in lockstep.

use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use alakir_os_abi::MAX_ACTOR_IO_LEN;
use alakir_syscall::SysError;
use wasmtime::{Engine, Instance, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, Trap, TypedFunc};

/// Fuel charged per 16 bytes copied across the host<->guest linear-memory boundary.
/// Prevents zero-fuel DoS where a hostile guest with 1 remaining fuel forces multi-KiB host memcpys.
pub const COPY_FUEL_BYTES_PER_UNIT: usize = 16;

/// Compute the maximum single-step I/O buffer size allowed for an instance with `max_memory_bytes`,
/// capped strictly at `min(cap, max_memory_bytes / 4)`.
#[inline]
pub const fn max_io_bytes_for_memory_capped(max_memory_bytes: usize, cap: usize) -> usize {
    let quarter = max_memory_bytes / 4;
    if quarter < cap { quarter } else { cap }
}

/// Compute the maximum single-step I/O buffer size allowed for an instance with `max_memory_bytes`:
/// capped strictly at `min(MAX_ACTOR_IO_LEN, max_memory_bytes / 4)`.
#[inline]
pub const fn max_io_bytes_for_memory(max_memory_bytes: usize) -> usize {
    max_io_bytes_for_memory_capped(max_memory_bytes, MAX_ACTOR_IO_LEN)
}

/// Fuel cost charged for copying `bytes` across the host<->guest boundary.
#[inline]
pub const fn copy_fuel_cost(bytes: usize) -> u64 {
    if bytes == 0 {
        0
    } else {
        bytes.div_ceil(COPY_FUEL_BYTES_PER_UNIT) as u64
    }
}

/// Unpack a guest `(out_ptr << 32) | out_len` return value without truncation/overflow.
#[inline]
pub const fn unpack_out_ptr_len(packed: u64) -> (u32, usize) {
    ((packed >> 32) as u32, (packed & 0xFFFF_FFFF) as usize)
}

/// Strictly validate that `(ptr, len)` is non-null (when `len > 0` or `require_non_null`),
/// does not exceed 32-bit Wasm linear address space (`<= 4 GiB`), and lies completely inside `mem_len`.
#[inline]
pub const fn validate_guest_slice(ptr: u32, len: usize, mem_len: usize) -> bool {
    if ptr == 0 {
        return false;
    }
    let Some(end) = (ptr as u64).checked_add(len as u64) else {
        return false;
    };
    let max_wasm32 = 1u64 << 32;
    let bound = if (mem_len as u64) < max_wasm32 {
        mem_len as u64
    } else {
        max_wasm32
    };
    end <= bound
}

/// Pure fuel-accounting helper: deduct `copy_fuel_cost(bytes)` from `remaining_fuel`, returning
/// `None` (OutOfFuel) if insufficient.
#[inline]
pub const fn deduct_copy_fuel(remaining_fuel: u64, bytes: usize) -> Option<u64> {
    remaining_fuel.checked_sub(copy_fuel_cost(bytes))
}

#[cfg(target_arch = "aarch64")]
static WASMTIME_TLS: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());

// Safety: Each EL0 Wasm host process (`alakir-wasm-sys`, `alakir-wasm-worker`) executes
// strictly single-threaded with zero signal/upcall re-entrancy.
#[cfg(target_arch = "aarch64")]
#[unsafe(no_mangle)]
pub extern "C" fn wasmtime_tls_get() -> *mut u8 {
    WASMTIME_TLS.load(Ordering::Relaxed)
}

#[cfg(target_arch = "aarch64")]
#[unsafe(no_mangle)]
pub extern "C" fn wasmtime_tls_set(p: *mut u8) {
    WASMTIME_TLS.store(p, Ordering::Relaxed);
}

/// Build the canonical zero-JIT Pulley64 Wasmtime `Engine`.
pub fn build_engine() -> Result<Engine, SysError> {
    let cfg = alakir_pulley_cfg::build_pulley_config().map_err(|_| SysError::Io)?;
    Engine::new(&cfg).map_err(|_| SysError::Io)
}

/// Classification of abnormal guest step outcomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepError {
    Trap(Option<Trap>),
    /// Remaining step fuel was insufficient for a host<->guest memory copy (`charge_copy_fuel`).
    CopyOutOfFuel,
    /// Input exceeded instance's dynamic I/O cap or guest cleanly declined via `alloc == 0`.
    /// Callers should return `413 Payload Too Large` WITHOUT resetting the guest `Store` (on turn 0).
    InputTooLarge,
    Bounds,
    Host,
}

/// Isolated zero-import Wasmtime Pulley64 guest `Store` + typed ABI exports.
pub struct GuestInstance {
    store: Store<StoreLimits>,
    memory: Memory,
    max_io_bytes: usize,
    alloc_fn: TypedFunc<u32, u32>,
    io_free_fn: Option<TypedFunc<(u32, u32), ()>>,
    step_fn: TypedFunc<(u32, u32), u64>,
    health_fn: TypedFunc<(), u32>,
    export_fn: Option<TypedFunc<(), u64>>,
    import_fn: Option<TypedFunc<(u32, u32), u32>>,
}

impl GuestInstance {
    /// Instantiate a zero-import Wasm module with strict `StoreLimits`, fuel budget, and
    /// named `step_export` / `health_export` functions (default `MAX_ACTOR_IO_LEN` cap).
    pub fn instantiate(
        engine: &Engine,
        module: &Module,
        max_memory_bytes: usize,
        init_fuel: u64,
        step_export: &str,
        health_export: &str,
        require_snapshots: bool,
    ) -> Result<Self, SysError> {
        Self::instantiate_with_max_io(
            engine,
            module,
            max_memory_bytes,
            init_fuel,
            step_export,
            health_export,
            require_snapshots,
            MAX_ACTOR_IO_LEN,
        )
    }

    /// Instantiate a zero-import Wasm module with an explicit upper single-step I/O ceiling
    /// `max_io_cap` (still strictly bounded by `max_memory_bytes / 4`).
    #[allow(clippy::too_many_arguments)]
    pub fn instantiate_with_max_io(
        engine: &Engine,
        module: &Module,
        max_memory_bytes: usize,
        init_fuel: u64,
        step_export: &str,
        health_export: &str,
        require_snapshots: bool,
        max_io_cap: usize,
    ) -> Result<Self, SysError> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(max_memory_bytes)
            .memories(1)
            .tables(4)
            .table_elements(1024)
            .instances(1)
            .build();
        let mut store = Store::new(engine, limits);
        store.limiter(|l| l);
        store.set_fuel(init_fuel).map_err(|_| SysError::Io)?;

        // Zero host imports (`&[]`): Wasm guests have zero ambient I/O authority.
        let instance = Instance::new(&mut store, module, &[]).map_err(|_| SysError::Io)?;
        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or(SysError::InvalidArg)?;
        // Prefer dynamic `alakir_io_alloc` (Slice 16b-2); fall back to static `alakir_alloc`.
        let alloc_fn = instance
            .get_typed_func::<u32, u32>(&mut store, "alakir_io_alloc")
            .or_else(|_| instance.get_typed_func::<u32, u32>(&mut store, "alakir_alloc"))
            .map_err(|_| SysError::InvalidArg)?;
        let io_free_fn = instance
            .get_typed_func::<(u32, u32), ()>(&mut store, "alakir_io_free")
            .ok();
        let step_fn = instance
            .get_typed_func::<(u32, u32), u64>(&mut store, step_export)
            .map_err(|_| SysError::InvalidArg)?;
        let health_fn = instance
            .get_typed_func::<(), u32>(&mut store, health_export)
            .map_err(|_| SysError::InvalidArg)?;

        let (export_fn, import_fn) = if require_snapshots {
            let exp = instance
                .get_typed_func::<(), u64>(&mut store, "alakir_export_state")
                .map_err(|_| SysError::InvalidArg)?;
            let imp = instance
                .get_typed_func::<(u32, u32), u32>(&mut store, "alakir_import_state")
                .map_err(|_| SysError::InvalidArg)?;
            (Some(exp), Some(imp))
        } else {
            (None, None)
        };

        Ok(Self {
            store,
            memory,
            max_io_bytes: max_io_bytes_for_memory_capped(max_memory_bytes, max_io_cap),
            alloc_fn,
            io_free_fn,
            step_fn,
            health_fn,
            export_fn,
            import_fn,
        })
    }

    #[inline]
    pub fn max_io_bytes(&self) -> usize {
        self.max_io_bytes
    }

    fn charge_copy_fuel(&mut self, bytes: usize) -> Result<(), StepError> {
        let rem = self.store.get_fuel().map_err(|_| StepError::Host)?;
        let Some(next) = deduct_copy_fuel(rem, bytes) else {
            let _ = self.store.set_fuel(0);
            return Err(StepError::CopyOutOfFuel);
        };
        self.store.set_fuel(next).map_err(|_| StepError::Host)
    }

    /// Set the remaining fuel budget for the next step or multi-turn request.
    #[inline]
    pub fn set_fuel(&mut self, fuel: u64) -> Result<(), StepError> {
        self.store.set_fuel(fuel).map_err(|_| StepError::Host)
    }

    /// Invoke the guest healthcheck export under `fuel`; succeeds iff it returns `1`.
    pub fn healthcheck(&mut self, fuel: u64) -> Result<(), SysError> {
        self.store.set_fuel(fuel).map_err(|_| SysError::Io)?;
        let ok = self
            .health_fn
            .call(&mut self.store, ())
            .map_err(|_| SysError::Fault)?;
        if ok == 1 { Ok(()) } else { Err(SysError::Fault) }
    }

    /// Export a fixed-size state snapshot into `dst` (for Erlang-style live upgrades).
    pub fn export_state<const N: usize>(&mut self, fuel: u64) -> Result<[u8; N], SysError> {
        if N > self.max_io_bytes {
            return Err(SysError::InvalidArg);
        }
        let export_fn = self.export_fn.clone().ok_or(SysError::InvalidArg)?;
        self.store.set_fuel(fuel).map_err(|_| SysError::Io)?;
        let packed = export_fn
            .call(&mut self.store, ())
            .map_err(|_| SysError::Fault)?;
        let (ptr, len) = unpack_out_ptr_len(packed);
        if len != N
            || !validate_guest_slice(ptr, len, self.memory.data_size(&self.store))
        {
            return Err(SysError::Fault);
        }
        self.charge_copy_fuel(len).map_err(|_| SysError::Fault)?;
        let mut snap = [0u8; N];
        self.memory
            .read(&self.store, ptr as usize, &mut snap)
            .map_err(|_| SysError::Fault)?;
        if let Some(ref free_fn) = self.io_free_fn {
            free_fn
                .call(&mut self.store, (ptr, len as u32))
                .map_err(|_| SysError::Fault)?;
        }
        Ok(snap)
    }

    /// Import a fixed-size state snapshot from `snap` into a candidate instance.
    pub fn import_state(&mut self, fuel: u64, snap: &[u8]) -> Result<(), SysError> {
        let import_fn = self.import_fn.clone().ok_or(SysError::InvalidArg)?;
        let len_u32 = u32::try_from(snap.len()).map_err(|_| SysError::InvalidArg)?;
        if snap.len() > self.max_io_bytes {
            return Err(SysError::InvalidArg);
        }
        self.store.set_fuel(fuel).map_err(|_| SysError::Io)?;
        self.charge_copy_fuel(snap.len()).map_err(|_| SysError::Fault)?;
        let ptr = self
            .alloc_fn
            .call(&mut self.store, len_u32)
            .map_err(|_| SysError::Fault)?;
        if ptr == 0 {
            return Err(SysError::NoMem);
        }
        if !validate_guest_slice(ptr, snap.len(), self.memory.data_size(&self.store)) {
            return Err(SysError::Fault);
        }
        self.memory
            .write(&mut self.store, ptr as usize, snap)
            .map_err(|_| SysError::Fault)?;
        let ok = import_fn
            .call(&mut self.store, (ptr, len_u32))
            .map_err(|_| SysError::Fault)?;
        if let Some(ref free_fn) = self.io_free_fn {
            free_fn
                .call(&mut self.store, (ptr, len_u32))
                .map_err(|_| SysError::Fault)?;
        }
        if ok == 1 { Ok(()) } else { Err(SysError::Fault) }
    }

    /// Execute one turn without resetting fuel (fuel is set per-request on Turn 1).
    ///
    /// Enforces `<= min(MAX_ACTOR_IO_LEN, max_memory_bytes / 4)` dynamic I/O bounds, meters BOTH
    /// host->guest and guest->host copies against step fuel (returning `StepError::CopyOutOfFuel`),
    /// and releases oversized dynamic guest input buffers via `alakir_io_free` when exported.
    pub fn step_turn(&mut self, in_buf: &[u8], out_buf: &mut [u8]) -> Result<usize, StepError> {
        if in_buf.len() > self.max_io_bytes {
            return Err(StepError::InputTooLarge);
        }
        let len_u32 = u32::try_from(in_buf.len()).map_err(|_| StepError::InputTooLarge)?;

        let in_ptr = self
            .alloc_fn
            .call(&mut self.store, len_u32)
            .map_err(|e| StepError::Trap(e.downcast_ref::<Trap>().copied()))?;
        if in_ptr == 0 {
            return Err(StepError::InputTooLarge);
        }
        if !validate_guest_slice(in_ptr, in_buf.len(), self.memory.data_size(&self.store)) {
            return Err(StepError::Bounds);
        }
        // Meter host->guest copy immediately before writing linear memory (after `alloc == 0` check).
        self.charge_copy_fuel(in_buf.len())?;
        self.memory
            .write(&mut self.store, in_ptr as usize, in_buf)
            .map_err(|_| StepError::Bounds)?;

        let packed = self
            .step_fn
            .call(&mut self.store, (in_ptr, len_u32))
            .map_err(|e| StepError::Trap(e.downcast_ref::<Trap>().copied()))?;
        let (out_ptr, out_len) = unpack_out_ptr_len(packed);
        if out_len > self.max_io_bytes || out_len > out_buf.len() {
            return Err(StepError::Bounds);
        }
        // Allow `(0, 0)` empty output for legacy guests; any non-empty output must be non-null and in-bounds.
        if out_len > 0 {
            if !validate_guest_slice(out_ptr, out_len, self.memory.data_size(&self.store)) {
                return Err(StepError::Bounds);
            }
            // Meter guest->host copy BEFORE touching guest linear memory (blocks zero-fuel copy DoS).
            self.charge_copy_fuel(out_len)?;
            self.memory
                .read(&self.store, out_ptr as usize, &mut out_buf[..out_len])
                .map_err(|_| StepError::Bounds)?;
        }

        // Reclaim oversized (> 4 KiB) dynamic `in_buf` right away when fuel headroom exists
        // (avoids spurious post-step OOF resets; normal alloc also reclaims on next turn).
        if in_buf.len() > 4096
            && let Some(ref free_fn) = self.io_free_fn
            && self.store.get_fuel().unwrap_or(0) >= 2048
        {
            let _ = free_fn.call(&mut self.store, (in_ptr, len_u32));
        }
        Ok(out_len)
    }

    /// Reset fuel to `step_fuel` and execute one step turn.
    #[inline]
    pub fn step_with_fuel(
        &mut self,
        step_fuel: u64,
        in_buf: &[u8],
        out_buf: &mut [u8],
    ) -> Result<usize, StepError> {
        self.set_fuel(step_fuel)?;
        self.step_turn(in_buf, out_buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_io_cap_and_copy_fuel_boundaries() {
        assert_eq!(max_io_bytes_for_memory(0), 0);
        assert_eq!(max_io_bytes_for_memory(64 * 1024), 16 * 1024);
        assert_eq!(max_io_bytes_for_memory(128 * 1024), 32 * 1024);
        assert_eq!(max_io_bytes_for_memory(512 * 1024), MAX_ACTOR_IO_LEN);
        assert_eq!(max_io_bytes_for_memory(2 * 1024 * 1024), MAX_ACTOR_IO_LEN);
        assert_eq!(max_io_bytes_for_memory(usize::MAX), MAX_ACTOR_IO_LEN);

        assert_eq!(copy_fuel_cost(0), 0);
        assert_eq!(copy_fuel_cost(1), 1);
        assert_eq!(copy_fuel_cost(16), 1);
        assert_eq!(copy_fuel_cost(17), 2);
        assert_eq!(copy_fuel_cost(MAX_ACTOR_IO_LEN), (MAX_ACTOR_IO_LEN / 16) as u64);

        // Zero-fuel giant-output copy DoS MUST be rejected cleanly.
        assert_eq!(deduct_copy_fuel(0, 1), None);
        assert_eq!(deduct_copy_fuel(100, 1601), None);
        assert_eq!(deduct_copy_fuel(101, 1601), Some(0));
        assert_eq!(deduct_copy_fuel(0, 0), Some(0));
    }

    #[test]
    fn adversarial_guest_slice_and_packed_ptr_fuzzer() {
        // Explicit wraparound, null, exact 4 GiB, and exact-end edge cases.
        assert!(!validate_guest_slice(0, 0, 65536));
        assert!(!validate_guest_slice(0, 16, 65536));
        assert!(validate_guest_slice(u32::MAX, 1, 1usize << 32));
        assert!(!validate_guest_slice(u32::MAX, 2, usize::MAX));
        assert!(validate_guest_slice(65536, 0, 65536));
        assert!(!validate_guest_slice(65536, 1, 65536));
        assert!(validate_guest_slice(65520, 16, 65536));
        assert!(!validate_guest_slice(65521, 16, 65536));

        // 10,000-case randomized adversarial (packed, mem_len, max_mem, fuel) sweep.
        let mut rng = 0xBEEF_CAFE_2026_16B2u64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for _ in 0..10_000 {
            let max_mem = ((next() as usize % 64) + 1) * 65536;
            let mem_len = ((next() as usize % 64) + 1) * 65536;
            let cap = max_io_bytes_for_memory(max_mem);
            assert!(cap <= MAX_ACTOR_IO_LEN && cap <= max_mem / 4);

            let packed = next();
            let (ptr, len) = unpack_out_ptr_len(packed);
            let ok_slice = validate_guest_slice(ptr, len, mem_len);
            if ok_slice {
                assert!(ptr != 0);
                assert!((ptr as usize).checked_add(len).unwrap() <= mem_len);
            }

            let fuel = next() % 4096;
            let bytes = (next() as usize) % (MAX_ACTOR_IO_LEN * 2);
            let cost = copy_fuel_cost(bytes);
            match deduct_copy_fuel(fuel, bytes) {
                Some(rem) => assert_eq!(rem + cost, fuel),
                None => assert!(fuel < cost),
            }
        }
    }
}
