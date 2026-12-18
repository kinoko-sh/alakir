//! Fair ticket spinlock for EL1 SMP synchronization.
//!
//! In AlakirOS, EL1 ALWAYS executes with `DAIF.I` masked (never nested/preempted by IRQs),
//! so spinlocks cannot deadlock with interrupt handlers on the same core.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, Ordering};

#[inline(always)]
fn assert_irq_masked() {
    let daif: u64;
    unsafe { asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack)) };
    debug_assert!(
        (daif & (1 << 7)) != 0,
        "EL1 SpinLock acquired with DAIF.I unmasked"
    );
}

pub struct SpinLock<T> {
    next_ticket: AtomicU32,
    serving: AtomicU32,
    data: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for SpinLock<T> {}
unsafe impl<T: Send> Send for SpinLock<T> {}

pub struct SpinLockGuard<'a, T> {
    lock: &'a SpinLock<T>,
}

impl<T> SpinLock<T> {
    pub const fn new(val: T) -> Self {
        Self {
            next_ticket: AtomicU32::new(0),
            serving: AtomicU32::new(0),
            data: UnsafeCell::new(val),
        }
    }

    #[inline]
    pub fn lock(&self) -> SpinLockGuard<'_, T> {
        assert_irq_masked();
        let my_ticket = self.next_ticket.fetch_add(1, Ordering::Relaxed);
        while self.serving.load(Ordering::Acquire) != my_ticket {
            unsafe { asm!("yield", options(nomem, nostack)) };
        }
        SpinLockGuard { lock: self }
    }

    /// Bounded try-lock used only on fatal panic/trap paths so a panic while holding
    /// the UART lock never deadlocks diagnostics.
    #[inline]
    pub fn try_lock_bounded(&self, spins: usize) -> Option<SpinLockGuard<'_, T>> {
        for _ in 0..spins {
            let cur = self.serving.load(Ordering::Acquire);
            if self
                .next_ticket
                .compare_exchange(cur, cur.wrapping_add(1), Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return Some(SpinLockGuard { lock: self });
            }
            unsafe { asm!("yield", options(nomem, nostack)) };
        }
        None
    }

    /// Force-reset lock state strictly on unrecoverable panic/fault paths after bounded try fails.
    ///
    /// # Safety
    /// Only safe when the system is immediately halting on a fatal kernel panic/trap.
    pub unsafe fn force_unlock(&self) {
        let next = self.next_ticket.load(Ordering::Relaxed);
        self.serving.store(next, Ordering::Release);
    }
}

impl<T> Deref for SpinLockGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        unsafe { &*self.lock.data.get() }
    }
}

impl<T> DerefMut for SpinLockGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.lock.data.get() }
    }
}

impl<T> Drop for SpinLockGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.lock.serving.fetch_add(1, Ordering::Release);
        unsafe { asm!("sev", options(nomem, nostack)) };
    }
}
