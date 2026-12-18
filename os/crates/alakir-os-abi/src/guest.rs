//! Zero-`alloc` Wasm guest ABI trampoline shared by all `wasm32-unknown-unknown` AlakirOS actors.
//!
//! Centralizes the single-threaded `WasmCell<T>`, static `GuestIoBufs`, `(ptr, len)` validation,
//! `ActorInput` decoding, `CmdBatchWriter` framing, and packed `(out_ptr << 32) | out_len` returns
//! so Slice `16b-2` (dynamic guest I/O ABI) upgrades all actors from a single module.

use core::cell::UnsafeCell;

use crate::{ActorInput, CmdBatchWriter, MAX_ACTOR_IO_LEN, decode_input};

/// Single-threaded interior-mutability cell for `wasm32-unknown-unknown` actor globals.
pub struct WasmCell<T>(UnsafeCell<T>);

// Safety: Wasmtime executes each actor `Store` single-threaded with zero shared linear memory.
unsafe impl<T> Sync for WasmCell<T> {}

impl<T> WasmCell<T> {
    #[inline]
    pub const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }

    #[inline]
    pub const fn get(&self) -> *mut T {
        self.0.get()
    }
}

/// Static input + output linear-memory scratch buffers for a Wasm guest actor.
pub struct GuestIoBufs {
    in_buf: WasmCell<[u8; MAX_ACTOR_IO_LEN]>,
    out_buf: WasmCell<[u8; MAX_ACTOR_IO_LEN]>,
}

impl Default for GuestIoBufs {
    fn default() -> Self {
        Self::new()
    }
}

impl GuestIoBufs {
    pub const fn new() -> Self {
        Self {
            in_buf: WasmCell::new([0; MAX_ACTOR_IO_LEN]),
            out_buf: WasmCell::new([0; MAX_ACTOR_IO_LEN]),
        }
    }

    /// Implementation of `alakir_alloc(len) -> u32`.
    #[inline]
    pub fn alloc(&self, len: u32) -> u32 {
        if (len as usize) > MAX_ACTOR_IO_LEN {
            return 0;
        }
        self.in_buf.get() as usize as u32
    }

    /// Pack `(out_ptr << 32) | out_len` for returning from `alakir_step*` or `alakir_export_state`.
    #[inline]
    pub fn pack_out(&self, out_len: usize) -> u64 {
        ((self.out_buf.get() as usize as u64) << 32) | (out_len as u64)
    }

    /// Raw pointer to `IN_BUF` for custom snapshot importers (`alakir_import_state`).
    #[inline]
    pub fn in_ptr(&self) -> u32 {
        self.in_buf.get() as usize as u32
    }

    /// Access `IN_BUF` bytes after validating `(ptr, len)`.
    ///
    /// # Safety
    /// Caller must ensure single-threaded non-reentrant access (guaranteed for Wasm guest exports).
    #[inline]
    pub unsafe fn validated_in(&self, ptr: u32, len: u32) -> Option<&[u8]> {
        let len_usize = len as usize;
        if ptr != self.in_ptr() || len_usize > MAX_ACTOR_IO_LEN {
            return None;
        }
        Some(unsafe { &(&*self.in_buf.get())[..len_usize] })
    }

    /// Run `f` with exclusive mutable access to `OUT_BUF` (for custom snapshot exporters).
    ///
    /// # Safety
    /// Caller must ensure single-threaded non-reentrant access (guaranteed for Wasm guest exports).
    #[inline]
    pub unsafe fn with_out_mut<R>(&self, f: impl FnOnce(&mut [u8; MAX_ACTOR_IO_LEN]) -> R) -> R {
        f(unsafe { &mut *self.out_buf.get() })
    }

    /// Standard `alakir_step*` trampoline: validates `(ptr, len)`, decodes `ActorInput`, invokes
    /// `handler(input, &mut CmdBatchWriter)`, and packs `(out_ptr << 32) | out_len`.
    ///
    /// # Safety
    /// Caller must ensure single-threaded non-reentrant invocation from a Wasm export.
    #[inline]
    pub unsafe fn step(
        &self,
        ptr: u32,
        len: u32,
        handler: impl FnOnce(ActorInput<'_>, &mut CmdBatchWriter<'_>),
    ) -> u64 {
        let Some(in_bytes) = (unsafe { self.validated_in(ptr, len) }) else {
            return self.pack_out(0);
        };
        let Some(input) = decode_input(in_bytes) else {
            return self.pack_out(0);
        };
        let out_len = unsafe {
            self.with_out_mut(|out| {
                let mut writer = CmdBatchWriter::new(out);
                handler(input, &mut writer);
                writer.finish().unwrap_or(0)
            })
        };
        self.pack_out(out_len)
    }
}

/// Export standard `alakir_alloc` backed by a static `GuestIoBufs` (`$io`).
#[macro_export]
macro_rules! export_guest_alloc {
    ($io:ident) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn alakir_alloc(len: u32) -> u32 {
            $io.alloc(len)
        }
    };
}

/// Export minimal 48-byte no-op snapshot & healthcheck ABI symbols (`alakir_export_state`,
/// `alakir_import_state`, `alakir_healthcheck`) for WAL-backed system actors (`core-raft`, `mini-neon`).
#[macro_export]
macro_rules! export_noop_snapshot_and_health {
    ($io:ident) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn alakir_export_state() -> u64 {
            unsafe {
                $io.with_out_mut(|out| {
                    out[0..48].fill(0);
                    out[0..4].copy_from_slice(&1u32.to_le_bytes());
                });
            }
            $io.pack_out(48)
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn alakir_import_state(ptr: u32, len: u32) -> u32 {
            u32::from(ptr == $io.in_ptr() && len == 48)
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn alakir_healthcheck() -> u32 {
            1
        }
    };
}

/// Define a minimal `wasm32` `#[panic_handler]` that traps cleanly via `core::arch::wasm32::unreachable()`.
#[macro_export]
macro_rules! wasm_trap_panic_handler {
    () => {
        #[cfg(target_arch = "wasm32")]
        #[panic_handler]
        fn panic(_: &core::panic::PanicInfo) -> ! {
            core::arch::wasm32::unreachable()
        }
    };
}
