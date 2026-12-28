//! `WiredLock<T>`: a lock whose whole state is one atomic word
//! beside the value, so it can live in wired memory (an arena block), with no OS mutex behind it (std's `Mutex` boxes
//! its pthread mutex lazily on this platform: heap memory, unwired, allocated on first use).
//!
//! - The realtime side only [`WiredLock::try_lock`]s: one compare-exchange, no allocation, no syscall, never a wait.
//!   The guard's drop is one release store.
//! - A non-realtime caller may [`WiredLock::lock`]: spin briefly, then `yield_now` between tries (a debug assertion
//!   keeps it off realtime threads). It is fair to nobody; it serves short holds (the plugin handover's take), not
//!   contention.
//! - **A miss synchronises with the holder.** A successful acquisition is
//!   AcqRel and a failed one Acquire, so a thread whose `try_lock` misses happens-after the acquisition of the holder
//!   it observed: it sees every write the holder made before it locked (the handover's forced take, which the chain thread's
//!   re-read must see). On arm64 that is one `casal` for `casa` (about 2 ns); on x86 `lock cmpxchg` either way.
//! - Poisoning: none. A panic while holding a guard releases the word in the guard's drop; the value is whatever the
//!   holder left (as the handover's `try_lock` already treated a poisoned `Mutex`: the processor is still the slot's).
//!
//! The atomics and the cell come from `loom` under `cfg(loom)`, so a loom model checks this code
//! (`tests/loom_rt_lock.rs`).
//!
//! SAFETY contract of this module: the word is 0 (free) or 1 (held). A guard exists only after this thread's successful
//! compare-exchange 0 -> 1 (Acquire is what the contract needs), so at most one guard exists at a
//! time; only the guard dereferences the cell, and its drop stores 0 (Release) once, after its last access. So every
//! access to the value happens-after the previous holder's last access, and `WiredLock<T>` is `Sync` whenever
//! `T: Send` (as `Mutex<T>`).

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU32, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU32, Ordering};

/// The orderings of an acquisition: AcqRel when it takes the lock, Acquire when it misses
/// (module docs). `--cfg mutant_rt_lock_acquire_only` restores (Acquire, Relaxed): the loom
/// model of summoner-plugin's handover must fail its two forced-take models under it. Never in a normal build.
#[cfg(not(mutant_rt_lock_acquire_only))]
const TAKE: Ordering = Ordering::AcqRel;
#[cfg(not(mutant_rt_lock_acquire_only))]
const MISS: Ordering = Ordering::Acquire;
#[cfg(mutant_rt_lock_acquire_only)]
const TAKE: Ordering = Ordering::Acquire;
#[cfg(mutant_rt_lock_acquire_only)]
const MISS: Ordering = Ordering::Relaxed;

const FREE: u32 = 0;
const HELD: u32 = 1;
/// Spins before each yield in [`WiredLock::lock`].
#[cfg(not(loom))]
const SPINS: u32 = 64;

/// A one-word lock around a `T` (module docs).
pub struct WiredLock<T> {
    word: AtomicU32,
    #[cfg(not(loom))]
    value: core::cell::UnsafeCell<T>,
    #[cfg(loom)]
    value: loom::cell::UnsafeCell<T>,
}

// SAFETY: module contract: the value moves between threads only behind the word, as `Mutex<T>`'s.
unsafe impl<T: Send> Send for WiredLock<T> {}
// SAFETY: as above: one guard at a time, each access ordered by the word.
unsafe impl<T: Send> Sync for WiredLock<T> {}

impl<T: core::fmt::Debug> core::fmt::Debug for WiredLock<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WiredLock")
            .field("held", &self.is_locked())
            .finish()
    }
}

/// Holds a [`WiredLock`]; releases it on drop.
pub struct WiredLockGuard<'a, T> {
    lock: &'a WiredLock<T>,
    /// Loom's tracked access, dropped before the release store.
    #[cfg(loom)]
    ptr: Option<loom::cell::MutPtr<T>>,
}

impl<T> WiredLock<T> {
    /// A free lock holding `value`.
    pub fn new(value: T) -> WiredLock<T> {
        WiredLock {
            word: AtomicU32::new(FREE),
            #[cfg(not(loom))]
            value: core::cell::UnsafeCell::new(value),
            #[cfg(loom)]
            value: loom::cell::UnsafeCell::new(value),
        }
    }

    fn guard(&self) -> WiredLockGuard<'_, T> {
        WiredLockGuard {
            lock: self,
            #[cfg(loom)]
            ptr: Some(self.value.get_mut()),
        }
    }

    /// The realtime side's only entry: one compare-exchange; None when another holds it (and then this call
    /// happens-after that holder's acquisition: module docs). No allocation, no syscall, no wait. `--cfg
    /// mutant_rt_lock_blocks` makes it wait (the blocking path), `--cfg mutant_rt_lock_allocates` makes it
    /// allocate: `tests/rt_lock.rs` must fail under each.
    #[inline]
    pub fn try_lock(&self) -> Option<WiredLockGuard<'_, T>> {
        #[cfg(mutant_rt_lock_allocates)]
        drop(core::hint::black_box(alloc::boxed::Box::new(0u8)));
        #[cfg(mutant_rt_lock_blocks)]
        return Some(self.lock());
        #[allow(unreachable_code)]
        self.word
            .compare_exchange(FREE, HELD, TAKE, MISS)
            .ok()
            .map(|_| self.guard())
    }

    /// A non-realtime caller's wait: spin, then yield between tries. Never on a realtime thread (debug-asserted).
    pub fn lock(&self) -> WiredLockGuard<'_, T> {
        debug_assert!(
            !crate::scope::on_realtime_thread() || cfg!(mutant_rt_lock_blocks),
            "WiredLock::lock on a realtime thread: the realtime side only try_locks"
        );
        loop {
            #[cfg(not(loom))]
            for _ in 0..SPINS {
                if self
                    .word
                    .compare_exchange_weak(FREE, HELD, TAKE, MISS)
                    .is_ok()
                {
                    return self.guard();
                }
                core::hint::spin_loop();
            }
            #[cfg(loom)]
            if self.word.compare_exchange(FREE, HELD, TAKE, MISS).is_ok() {
                return self.guard();
            }
            #[cfg(all(not(loom), feature = "std"))]
            std::thread::yield_now();
            #[cfg(all(not(loom), not(feature = "std")))]
            core::hint::spin_loop();
            #[cfg(loom)]
            loom::thread::yield_now();
        }
    }

    /// Whether a guard exists now (a racy read: diagnostics and tests).
    pub fn is_locked(&self) -> bool {
        self.word.load(Ordering::Relaxed) == HELD
    }

    /// The value, with the lock gone (no guard can exist: `self` is owned).
    #[cfg(not(loom))]
    pub fn into_inner(self) -> T {
        self.value.into_inner()
    }

    /// The value, with the lock gone (loom's cell has no `into_inner`: the value is moved out under `with_mut`).
    #[cfg(loom)]
    pub fn into_inner(self) -> T {
        let me = core::mem::ManuallyDrop::new(self);
        // SAFETY: `self` is owned, so no guard exists; the value is read out once and `me` is never dropped (its
        // cell is forgotten after the read), so the value is neither dropped twice nor used again.
        me.value.with(|p| unsafe { core::ptr::read(p) })
    }

    /// The value, by `&mut` (no guard can exist).
    #[cfg(not(loom))]
    pub fn get_mut(&mut self) -> &mut T {
        self.value.get_mut()
    }
}

impl<T> core::ops::Deref for WiredLockGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        #[cfg(not(loom))]
        // SAFETY: module contract: this guard is the only one; the value lives as long as the lock it borrows.
        unsafe {
            &*self.lock.value.get()
        }
        #[cfg(loom)]
        // SAFETY: as above; loom tracks the access through the guard's pointer.
        unsafe {
            &*self.ptr.as_ref().expect("a live guard").deref()
        }
    }
}

impl<T> core::ops::DerefMut for WiredLockGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        #[cfg(not(loom))]
        // SAFETY: as `deref`, and `&mut self` makes this borrow unique.
        unsafe {
            &mut *self.lock.value.get()
        }
        #[cfg(loom)]
        // SAFETY: as above.
        unsafe {
            self.ptr.as_ref().expect("a live guard").deref()
        }
    }
}

impl<T> Drop for WiredLockGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        #[cfg(loom)]
        drop(self.ptr.take());
        self.lock.word.store(FREE, Ordering::Release);
    }
}

impl<T: core::fmt::Debug> core::fmt::Debug for WiredLockGuard<'_, T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("WiredLockGuard").field(&**self).finish()
    }
}
