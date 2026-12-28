//! Which threads are running realtime code: the marker the audio callback sets, and what reads it. The allocation guard in
//! `runecraft-rt` uses it to catch an allocation inside the callback. One thread-local flag under `std` (or an atomic
//! fallback under `no_std`); no operating-system call.

#[cfg(feature = "std")]
use core::cell::Cell;
#[cfg(not(feature = "std"))]
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(feature = "std")]
std::thread_local! {
    static IN_REALTIME: Cell<bool> = const { Cell::new(false) };
    /// This thread has run [`prime_thread`].
    static PRIMED: Cell<bool> = const { Cell::new(false) };
    /// [`leave_realtime_for_unwind`] ran on this thread and the outermost [`RealtimeScope`] has not ended
    /// yet: the thread is still a realtime thread, unwinding.
    static RT_UNWINDING: Cell<bool> = const { Cell::new(false) };
}

#[cfg(not(feature = "std"))]
static IN_REALTIME: AtomicBool = AtomicBool::new(false);
#[cfg(not(feature = "std"))]
static PRIMED: AtomicBool = AtomicBool::new(false);
#[cfg(not(feature = "std"))]
static RT_UNWINDING: AtomicBool = AtomicBool::new(false);

/// Marks the current thread as running realtime code until dropped (the audio callback wraps its body in one).
pub struct RealtimeScope {
    was: bool,
}

impl RealtimeScope {
    /// Enters the scope on this thread (nested scopes restore the outer state on drop).
    pub fn enter() -> RealtimeScope {
        #[cfg(feature = "std")]
        let was = IN_REALTIME.with(|f| f.replace(true));
        #[cfg(all(not(feature = "std"), target_has_atomic = "8"))]
        let was = IN_REALTIME.swap(true, Ordering::Relaxed);
        #[cfg(all(not(feature = "std"), not(target_has_atomic = "8")))]
        let was = {
            let prev = IN_REALTIME.load(Ordering::Relaxed);
            IN_REALTIME.store(true, Ordering::Relaxed);
            prev
        };
        RealtimeScope { was }
    }
}

impl Drop for RealtimeScope {
    fn drop(&mut self) {
        #[cfg(feature = "std")]
        {
            // SAS-059: if we are unwinding after `leave_realtime_for_unwind()` cleared IN_REALTIME, do NOT restore
            // IN_REALTIME = true in a nested scope's drop — doing so would abort GuardedAlloc on panic-payload drop.
            let unwinding_out =
                std::thread::panicking() && RT_UNWINDING.try_with(|f| f.get()).unwrap_or(false);
            if !unwinding_out {
                IN_REALTIME.with(|f| f.set(self.was));
            }
            if !self.was {
                // The outermost scope ended: an unwind out of it (if any) has left the realtime code.
                let _ = RT_UNWINDING.try_with(|f| f.set(false));
            }
        }
        #[cfg(not(feature = "std"))]
        {
            if !RT_UNWINDING.load(Ordering::Relaxed) {
                IN_REALTIME.store(self.was, Ordering::Relaxed);
            }
            if !self.was {
                RT_UNWINDING.store(false, Ordering::Relaxed);
            }
        }
    }
}

/// Touches every thread-local the realtime path reads ([`RealtimeScope`]'s flag, this marker) on the calling thread,
/// outside any realtime scope. On a thread the process did not create (the HAL's IO thread), the first touch of a
/// thread-local is dyld's TLV bootstrap, which allocates with the system `malloc`; a priming call takes it, so the
/// callback window itself never does. Idempotent.
pub fn prime_thread() {
    #[cfg(feature = "std")]
    {
        let _ = IN_REALTIME.try_with(|f| f.get());
        let _ = RT_UNWINDING.try_with(|f| f.get());
        let _ = PRIMED.try_with(|p| p.set(true));
    }
    #[cfg(not(feature = "std"))]
    {
        PRIMED.store(true, Ordering::Relaxed);
    }
}

/// Whether [`prime_thread`] has run on this thread. Its first call on a new thread is itself the TLV touch, so call it
/// only outside the realtime scope (the IOProc checks it before it enters the scope).
pub fn thread_primed() -> bool {
    #[cfg(feature = "std")]
    {
        PRIMED.try_with(|p| p.get()).unwrap_or(false)
    }
    #[cfg(not(feature = "std"))]
    {
        PRIMED.load(Ordering::Relaxed)
    }
}

/// Whether this thread is inside a [`RealtimeScope`] now (false during thread teardown).
pub fn in_realtime() -> bool {
    #[cfg(feature = "std")]
    {
        IN_REALTIME.try_with(|f| f.get()).unwrap_or(false)
    }
    #[cfg(not(feature = "std"))]
    {
        IN_REALTIME.load(Ordering::Relaxed)
    }
}

/// Whether this thread is running realtime code: inside a [`RealtimeScope`] ([`in_realtime`]), or
/// unwinding out of one after the crash log's hook called [`leave_realtime_for_unwind`] (which clears
/// [`in_realtime`] so the unwind's own allocations pass N1's guard, but leaves the thread a realtime thread until the
/// outermost scope ends). The arena's handles read it in `Drop`: on such a thread a block goes to the orphan ring,
/// never to the free list (`runecraft-rt`'s arena).
pub fn on_realtime_thread() -> bool {
    #[cfg(feature = "std")]
    {
        in_realtime() || RT_UNWINDING.try_with(|f| f.get()).unwrap_or(false)
    }
    #[cfg(not(feature = "std"))]
    {
        in_realtime() || RT_UNWINDING.load(Ordering::Relaxed)
    }
}

/// Ends this thread's realtime scope for the
/// rest of an unwind: the crash log's panic hook calls it on a realtime thread (after its one `write(2)` and its count)
/// and returns, so the unwind's own allocations (the payload's box) reach the callback boundary's `catch_unwind` (the
/// HAL trampoline, the dummy device) instead of N1's abort. The block then plays silence. The enclosing
/// [`RealtimeScope`]'s drop restores the flag it found, as always.
pub fn leave_realtime_for_unwind() {
    #[cfg(feature = "std")]
    {
        let _ = IN_REALTIME.try_with(|f| {
            if f.replace(false) {
                let _ = RT_UNWINDING.try_with(|u| u.set(true));
            }
        });
    }
    #[cfg(not(feature = "std"))]
    {
        #[cfg(target_has_atomic = "8")]
        let was = IN_REALTIME.swap(false, Ordering::Relaxed);
        #[cfg(not(target_has_atomic = "8"))]
        let was = {
            let prev = IN_REALTIME.load(Ordering::Relaxed);
            IN_REALTIME.store(false, Ordering::Relaxed);
            prev
        };
        if was {
            RT_UNWINDING.store(true, Ordering::Relaxed);
        }
    }
}

#[cfg(all(test, feature = "std"))]
mod sas059_tests {
    use super::*;

    #[test]
    fn nested_scope_unwind_after_leave_realtime_stays_non_realtime() {
        let result = std::panic::catch_unwind(|| {
            let _outer = RealtimeScope::enter();
            let _inner = RealtimeScope::enter();
            assert!(in_realtime());
            leave_realtime_for_unwind();
            assert!(!in_realtime());
            panic!("simulated rt panic");
        });
        assert!(result.is_err());
        assert!(!in_realtime());
        assert!(!on_realtime_thread());
    }
}
