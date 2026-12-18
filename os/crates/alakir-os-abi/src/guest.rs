//! Zero-`alloc` Wasm guest ABI trampoline shared by all `wasm32-unknown-unknown` AlakirOS actors.
//!
//! Centralizes the single-threaded `WasmCell<T>`, static `GuestIoBufs`, `(ptr, len)` validation,
//! `ActorInput` decoding, `CmdBatchWriter` framing, and packed `(out_ptr << 32) | out_len` returns
//! so Slice `16b-2` (dynamic guest I/O ABI) upgrades all actors from a single module.

use core::cell::UnsafeCell;

use crate::{ActorInput, CmdBatchWriter, decode_input};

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

/// Static input + output linear-memory scratch buffers for zero-`alloc` Wasm guest actors.
/// Defaults to `CAP = 8192` so small-memory objects (`max_memory_kib == 128`) stay compact;
/// larger workers opt in via `GuestIoBufs<MAX_ACTOR_IO_LEN>` (32 KiB).
pub struct GuestIoBufs<const CAP: usize = 8192> {
    in_buf: WasmCell<[u8; CAP]>,
    out_buf: WasmCell<[u8; CAP]>,
}

impl<const CAP: usize> Default for GuestIoBufs<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> GuestIoBufs<CAP> {
    pub const fn new() -> Self {
        Self {
            in_buf: WasmCell::new([0; CAP]),
            out_buf: WasmCell::new([0; CAP]),
        }
    }

    /// Implementation of `alakir_alloc(len) -> u32`.
    #[inline]
    pub fn alloc(&self, len: u32) -> u32 {
        if (len as usize) > CAP {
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
        if ptr != self.in_ptr() || len_usize > CAP {
            return None;
        }
        Some(unsafe { &(&*self.in_buf.get())[..len_usize] })
    }

    /// Run `f` with exclusive mutable access to `OUT_BUF`.
    ///
    /// # Safety
    /// Caller must ensure single-threaded non-reentrant access (guaranteed for Wasm guest exports).
    #[inline]
    pub unsafe fn with_out_mut<R>(&self, f: impl FnOnce(&mut [u8]) -> R) -> R {
        f(unsafe { &mut (&mut *self.out_buf.get())[..] })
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

/// Define a heap-backed dynamic guest I/O state (`$name`) and export `alakir_io_alloc`,
/// `alakir_io_free`, and `alakir_alloc` for `std` Wasm actors (`core-raft`, `mini-neon`).
///
/// Uses TWO disjoint `WasmCell`s (`in_state` and `out_buf`) so `validated_in` and `with_out_mut`
/// never alias the same `UnsafeCell`. `out_buf` is allocated once and reused across steps (zero
/// per-step 32 KiB malloc/free churn); `in_buf` grows on demand via fallible `try_reserve_exact`
/// (returning `0` on OOM) and shrinks back to `<= 4096` bytes when released or before the next alloc.
#[macro_export]
macro_rules! define_dynamic_guest_io {
    ($name:ident, $cap:expr) => {
        struct DynamicInState {
            buf: std::vec::Vec<u8>,
            len: usize,
            active: bool,
        }

        struct DynamicGuestIo {
            in_state: $crate::guest::WasmCell<DynamicInState>,
            out_buf: $crate::guest::WasmCell<std::vec::Vec<u8>>,
        }

        impl DynamicGuestIo {
            const fn new() -> Self {
                Self {
                    in_state: $crate::guest::WasmCell::new(DynamicInState {
                        buf: std::vec::Vec::new(),
                        len: 0,
                        active: false,
                    }),
                    out_buf: $crate::guest::WasmCell::new(std::vec::Vec::new()),
                }
            }

            fn alloc(&self, len: u32) -> u32 {
                let len_usize = len as usize;
                if len_usize > $cap {
                    return 0;
                }
                let st = unsafe { &mut *self.in_state.get() };
                st.active = false;
                st.len = 0;
                st.buf.clear();
                // Always reserve >= 1 byte so the returned linear-memory pointer is never dangling.
                let backing = len_usize.max(1);
                // Reclaim previously oversized `in_buf` when dropping back to normal-sized requests.
                if st.buf.capacity() > 4096 && backing <= 4096 {
                    st.buf = std::vec::Vec::new();
                }
                if backing > st.buf.capacity() {
                    st.buf = std::vec::Vec::new();
                    if st.buf.try_reserve_exact(backing).is_err() {
                        return 0;
                    }
                }
                st.buf.resize(backing, 0);
                st.len = len_usize;
                st.active = true;
                st.buf.as_mut_ptr() as usize as u32
            }

            fn free(&self, ptr: u32, _len: u32) {
                let st = unsafe { &mut *self.in_state.get() };
                if !st.buf.is_empty() && (st.buf.as_ptr() as usize as u32) == ptr {
                    st.active = false;
                    st.len = 0;
                    st.buf.clear();
                    if st.buf.capacity() > 4096 {
                        st.buf = std::vec::Vec::new();
                    }
                }
            }

            unsafe fn validated_in(&self, ptr: u32, len: u32) -> Option<&[u8]> {
                let st = unsafe { &*self.in_state.get() };
                let len_usize = len as usize;
                if !st.active
                    || len_usize != st.len
                    || len_usize > $cap
                    || (st.buf.as_ptr() as usize as u32) != ptr
                {
                    return None;
                }
                Some(&st.buf[..len_usize])
            }

            unsafe fn with_out_mut<R>(&self, f: impl FnOnce(&mut [u8]) -> R) -> R {
                let out = unsafe { &mut *self.out_buf.get() };
                if out.len() < $cap {
                    out.resize($cap, 0);
                }
                f(&mut out[..$cap])
            }

            fn pack_out(&self, out_len: usize) -> u64 {
                let out = unsafe { &mut *self.out_buf.get() };
                if out.is_empty() {
                    out.resize(1, 0);
                }
                let clamped = out_len.min(out.len());
                ((out.as_ptr() as usize as u64) << 32) | (clamped as u64)
            }
        }

        static $name: DynamicGuestIo = DynamicGuestIo::new();

        #[unsafe(no_mangle)]
        pub extern "C" fn alakir_io_alloc(len: u32) -> u32 {
            $name.alloc(len)
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn alakir_alloc(len: u32) -> u32 {
            $name.alloc(len)
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn alakir_io_free(ptr: u32, len: u32) {
            $name.free(ptr, len);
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
            u32::from(unsafe { $io.validated_in(ptr, len) }.is_some_and(|b| b.len() == 48))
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
