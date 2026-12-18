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
#[derive(Clone, Copy, Debug)]
pub enum StepError {
    Trap(Option<Trap>),
    Bounds,
    Host,
}

/// Isolated zero-import Wasmtime Pulley64 guest `Store` + typed ABI exports.
pub struct GuestInstance {
    store: Store<StoreLimits>,
    memory: Memory,
    alloc_fn: TypedFunc<u32, u32>,
    step_fn: TypedFunc<(u32, u32), u64>,
    health_fn: TypedFunc<(), u32>,
    export_fn: Option<TypedFunc<(), u64>>,
    import_fn: Option<TypedFunc<(u32, u32), u32>>,
}

impl GuestInstance {
    /// Instantiate a zero-import Wasm module with strict `StoreLimits`, fuel budget, and
    /// named `step_export` / `health_export` functions (user workers & multi-object apps).
    pub fn instantiate(
        engine: &Engine,
        module: &Module,
        max_memory_bytes: usize,
        init_fuel: u64,
        step_export: &str,
        health_export: &str,
        require_snapshots: bool,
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
        let alloc_fn = instance
            .get_typed_func::<u32, u32>(&mut store, "alakir_alloc")
            .map_err(|_| SysError::InvalidArg)?;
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
            alloc_fn,
            step_fn,
            health_fn,
            export_fn,
            import_fn,
        })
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
        let export_fn = self.export_fn.as_ref().ok_or(SysError::InvalidArg)?;
        self.store.set_fuel(fuel).map_err(|_| SysError::Io)?;
        let packed = export_fn
            .call(&mut self.store, ())
            .map_err(|_| SysError::Fault)?;
        let ptr = (packed >> 32) as usize;
        let len = (packed & 0xFFFF_FFFF) as usize;
        if len != N {
            return Err(SysError::Fault);
        }
        let mut snap = [0u8; N];
        self.memory
            .read(&self.store, ptr, &mut snap)
            .map_err(|_| SysError::Fault)?;
        Ok(snap)
    }

    /// Import a fixed-size state snapshot from `snap` into a candidate instance.
    pub fn import_state(&mut self, fuel: u64, snap: &[u8]) -> Result<(), SysError> {
        let import_fn = self.import_fn.as_ref().ok_or(SysError::InvalidArg)?;
        let len_u32 = u32::try_from(snap.len()).map_err(|_| SysError::InvalidArg)?;
        self.store.set_fuel(fuel).map_err(|_| SysError::Io)?;
        let ptr = self
            .alloc_fn
            .call(&mut self.store, len_u32)
            .map_err(|_| SysError::Fault)?;
        if ptr == 0 {
            return Err(SysError::NoMem);
        }
        self.memory
            .write(&mut self.store, ptr as usize, snap)
            .map_err(|_| SysError::Fault)?;
        let ok = import_fn
            .call(&mut self.store, (ptr, len_u32))
            .map_err(|_| SysError::Fault)?;
        if ok == 1 { Ok(()) } else { Err(SysError::Fault) }
    }

    /// Execute one turn without resetting fuel (fuel is set per-request on Turn 1).
    pub fn step_turn(
        &mut self,
        in_buf: &[u8],
        out_buf: &mut [u8; MAX_ACTOR_IO_LEN],
    ) -> Result<usize, StepError> {
        let len_u32 = u32::try_from(in_buf.len()).map_err(|_| StepError::Host)?;
        let in_ptr = self
            .alloc_fn
            .call(&mut self.store, len_u32)
            .map_err(|e| StepError::Trap(e.downcast_ref::<Trap>().copied()))?;
        if in_ptr == 0 {
            return Err(StepError::Bounds);
        }
        self.memory
            .write(&mut self.store, in_ptr as usize, in_buf)
            .map_err(|_| StepError::Bounds)?;
        let packed = self
            .step_fn
            .call(&mut self.store, (in_ptr, len_u32))
            .map_err(|e| StepError::Trap(e.downcast_ref::<Trap>().copied()))?;
        let out_ptr = (packed >> 32) as usize;
        let out_len = (packed & 0xFFFF_FFFF) as usize;
        if out_len > MAX_ACTOR_IO_LEN {
            return Err(StepError::Bounds);
        }
        self.memory
            .read(&self.store, out_ptr, &mut out_buf[..out_len])
            .map_err(|_| StepError::Bounds)?;
        Ok(out_len)
    }

    /// Reset fuel to `step_fuel` and execute one step turn.
    #[inline]
    pub fn step_with_fuel(
        &mut self,
        step_fuel: u64,
        in_buf: &[u8],
        out_buf: &mut [u8; MAX_ACTOR_IO_LEN],
    ) -> Result<usize, StepError> {
        self.set_fuel(step_fuel)?;
        self.step_turn(in_buf, out_buf)
    }
}
