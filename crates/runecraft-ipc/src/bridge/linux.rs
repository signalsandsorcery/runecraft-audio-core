//! The Linux bodies of the doorbell and its waits: a shared futex on the low 32 bits of each 64-bit word.
//!
//! A Linux futex word is 32 bits and the doorbell's words are 64, so the futex addresses the word's low half: its
//! first four bytes on a little-endian target. The shared layout is unchanged.
//! - The waits compare all 64 bits before they sleep; the kernel compares the low half. So **a doorbell word must
//!   change in its low 32 bits whenever it changes**. The words are counters that step by small amounts, so it holds,
//!   and [`super::Waker::ring`] checks it in debug builds. A word that changed only in its high half while a waiter
//!   slept would not end that sleep until the next wake.
//! - The futexes are shared (no `FUTEX_PRIVATE_FLAG`): the waiter and the ringer are different processes on one
//!   shared mapping, and a private futex is keyed by the process's own address space.
//! - A wake is one `FUTEX_WAKE`: it never sleeps the caller, allocates nothing and takes only the kernel's futex hash
//!   bucket lock while it makes the waiters runnable.
//!   That is the shared-memory doorbell N1 excepts (`docs/realtime-rules.md`): the one call the audio callback makes,
//!   the same class of call as the macOS `os_sync_wake_by_address_all`.

#[cfg(target_endian = "big")]
compile_error!(
    "the Linux doorbell addresses the low half of a 64-bit word: little-endian targets only"
);

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::sync::{WaitError, Waited};

/// The operation with its flags: shared, so no `FUTEX_PRIVATE_FLAG`.
#[inline]
fn op(base: libc::c_int) -> libc::c_int {
    // The mutation check (never in a normal build): a private futex, which never wakes another process.
    if cfg!(mutant_futex_private) {
        base | libc::FUTEX_PRIVATE_FLAG
    } else {
        base
    }
}

/// The futex address of `word`: its low half.
#[inline]
fn low(word: &AtomicU64) -> *const u32 {
    word.as_ptr().cast::<u32>().cast_const()
}

#[inline]
fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// `FUTEX_WAIT` on `word`'s low half while it holds `expected`'s, for at most `timeout` (`None`: until a wake).
/// `Ok` on a wake, `Err(errno)` otherwise (`EAGAIN`: the low half no longer held it; `EINTR`; `ETIMEDOUT`).
fn futex_wait(
    word: &AtomicU64,
    expected: u64,
    timeout: Option<&libc::timespec>,
) -> Result<(), i32> {
    futex_wait_op(word, expected, timeout, op(libc::FUTEX_WAIT))
}

/// [`futex_wait`] with the operation given (a test passes one the kernel refuses).
fn futex_wait_op(
    word: &AtomicU64,
    expected: u64,
    timeout: Option<&libc::timespec>,
    op: libc::c_int,
) -> Result<(), i32> {
    let ts = timeout.map_or(std::ptr::null(), |t| t as *const libc::timespec);
    // SAFETY: the address is the first four bytes of a live, 8-aligned 64-bit word, so 4-aligned and valid for the
    // call; the kernel only reads it. `ts` is null or points to a timespec that outlives the call. The trailing
    // arguments are unused by FUTEX_WAIT.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_futex,
            low(word),
            op,
            expected as u32,
            ts,
            std::ptr::null::<u32>(),
            0u32,
        )
    };
    if rc == 0 { Ok(()) } else { Err(errno()) }
}

/// `FUTEX_WAKE` of at most `n` waiters on `word`'s low half. `Ok` when it woke someone or there was no waiter;
/// `Err(errno)` otherwise. No allocation, no panic, never sleeps.
#[inline]
fn wake(word: &AtomicU64, n: i32) -> Result<(), i32> {
    // The mutation check (never in a normal build): the polling stub's no-op wake.
    if cfg!(mutant_futex_poll) {
        return Ok(());
    }
    // SAFETY: as `futex_wait`; FUTEX_WAKE reads only the address and the count.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_futex,
            low(word),
            op(libc::FUTEX_WAKE),
            n,
            std::ptr::null::<libc::timespec>(),
            std::ptr::null::<u32>(),
            0u32,
        )
    };
    if rc >= 0 { Ok(()) } else { Err(errno()) }
}

/// A failed futex wait, read from its errno: a changed word (`EAGAIN`) or an interruption (`EINTR`) is a wake (the
/// caller re-checks), the timeout is a timeout, any other errno is [`Waited::Failed`].
#[inline]
fn failed(e: i32, timed: bool) -> Option<Waited> {
    match e {
        libc::EAGAIN | libc::EINTR => Some(Waited::Woken),
        libc::ETIMEDOUT if timed => None,
        _ if cfg!(mutant_wait_failed_ignored) => Some(Waited::Woken),
        e => Some(Waited::Failed(WaitError(e))),
    }
}

/// Block while `word == expected`. `Woken` at once if the word already differs.
pub(super) fn wait(word: &AtomicU64, expected: u64) -> Waited {
    if word.load(Ordering::Acquire) != expected {
        return Waited::Woken;
    }
    if cfg!(mutant_futex_poll) {
        std::thread::sleep(Duration::from_millis(1));
        return Waited::Woken;
    }
    match futex_wait(word, expected, None) {
        Ok(()) => Waited::Woken,
        Err(e) => failed(e, false).unwrap_or(Waited::Woken),
    }
}

/// Block while `word == expected`, until `timeout` has passed (`TimedOut`).
/// Never `TimedOut` before the deadline. A timeout too large for the clock waits until a wake.
pub(super) fn wait_timeout(word: &AtomicU64, expected: u64, timeout: Duration) -> Waited {
    if cfg!(mutant_poll_timeout_early) {
        // The stub before an earlier fix: one poll, then TimedOut whatever the timeout.
        if word.load(Ordering::Acquire) == expected {
            std::thread::sleep(timeout.min(Duration::from_millis(1)));
            return Waited::TimedOut;
        }
        return Waited::Woken;
    }
    let deadline = Instant::now().checked_add(timeout);
    loop {
        if word.load(Ordering::Acquire) != expected {
            return Waited::Woken;
        }
        let ts = match deadline {
            Some(d) => {
                let left = d.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Waited::TimedOut;
                }
                Some(libc::timespec {
                    tv_sec: left.as_secs().min(libc::time_t::MAX as u64) as libc::time_t,
                    tv_nsec: libc::c_long::from(left.subsec_nanos() as i32),
                })
            }
            None => None,
        };
        if cfg!(mutant_futex_poll) {
            std::thread::sleep(Duration::from_millis(1));
            continue;
        }
        match futex_wait(word, expected, ts.as_ref()) {
            Ok(()) => return Waited::Woken,
            // A timeout loops: the deadline check above decides, so it is never TimedOut early.
            Err(e) => match failed(e, true) {
                Some(Waited::Woken) if e == libc::EINTR => continue,
                Some(w) => return w,
                None => continue,
            },
        }
    }
}

/// `shm_open(name, O_CREAT | O_EXCL | O_RDWR, 0600)`: a descriptor nothing else owns, or -1 with errno set.
pub(super) fn shm_create(name: &std::ffi::CStr) -> libc::c_int {
    // SAFETY: name is NUL-terminated and live; Linux takes a mode_t.
    unsafe {
        libc::shm_open(
            name.as_ptr(),
            libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
            0o600,
        )
    }
}

/// Wake every waiter of `word`. `Ok` when it woke someone or there was no waiter; `Err(errno)` otherwise. No allocation,
/// no panic.
#[inline]
pub(super) fn wake_all(word: &AtomicU64) -> Result<(), i32> {
    wake(word, i32::MAX)
}

/// Wake one waiter on `word` (a parked chain's `seq`, a render set's `seq` or `ack`).
pub(super) fn wake_one(word: &AtomicU64) -> Result<(), i32> {
    wake(word, 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Nanoseconds on one monotonic clock shared by the test's threads.
    fn now_ns() -> u64 {
        static BASE: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        BASE.get_or_init(Instant::now).elapsed().as_nanos() as u64
    }

    /// A ring: the store, then the wake (a store alone is not a ring).
    fn ring(w: &AtomicU64, v: u64) {
        w.store(v, Ordering::Release);
        wake(w, i32::MAX).expect("wake");
    }

    /// A wait with no ring lasts its whole timeout, short and long, and is `TimedOut` only then (`--cfg
    /// mutant_poll_timeout_early` fails this).
    #[test]
    fn an_unrung_wait_lasts_its_timeout() {
        let w = AtomicU64::new(7);
        for ms in [5u64, 60] {
            let t0 = Instant::now();
            assert_eq!(
                wait_timeout(&w, 7, Duration::from_millis(ms)),
                Waited::TimedOut
            );
            let took = t0.elapsed();
            assert!(
                took >= Duration::from_millis(ms),
                "{ms} ms: returned after {took:?}"
            );
            assert!(
                took < Duration::from_millis(ms + 500),
                "{ms} ms: overslept to {took:?}"
            );
        }
    }

    /// A ring during a long wait is `Woken`, promptly after the ring, never `TimedOut` first.
    #[test]
    fn a_ring_during_a_long_wait_wakes_it_promptly() {
        let w = Arc::new(AtomicU64::new(0));
        let w2 = w.clone();
        // One origin for both sides: the ring comes 80 ms after it, and the waiter's time is measured from it.
        let t0 = Instant::now();
        let t = std::thread::spawn(move || {
            (wait_timeout(&w2, 0, Duration::from_secs(5)), t0.elapsed())
        });
        std::thread::sleep(Duration::from_millis(80));
        ring(&w, 1);
        let (got, took) = t.join().unwrap();
        assert_eq!(got, Waited::Woken);
        assert!(
            took >= Duration::from_millis(80) && took < Duration::from_millis(600),
            "{took:?}"
        );
    }

    /// A word that already changed is `Woken` at once; a zero timeout on an unchanged word is `TimedOut` at once.
    #[test]
    fn a_changed_word_and_a_zero_timeout_return_at_once() {
        let w = AtomicU64::new(3);
        let t0 = Instant::now();
        assert_eq!(wait_timeout(&w, 2, Duration::from_secs(5)), Waited::Woken);
        assert_eq!(wait_timeout(&w, 3, Duration::ZERO), Waited::TimedOut);
        assert!(t0.elapsed() < Duration::from_millis(100));
    }

    /// A word that differs from `expected` only in its high half is `Woken` at once: the 64-bit check runs before the
    /// kernel's 32-bit one.
    #[test]
    fn a_high_half_difference_is_seen_before_any_sleep() {
        let w = AtomicU64::new(5 | (1 << 32));
        let t0 = Instant::now();
        assert_eq!(wait(&w, 5), Waited::Woken);
        assert_eq!(wait_timeout(&w, 5, Duration::from_secs(5)), Waited::Woken);
        assert!(t0.elapsed() < Duration::from_millis(100));
    }

    /// A wait the kernel refuses is `Failed` with its errno, never a wake (an unknown futex command: `ENOSYS`); a
    /// changed word and a timeout are not failures. `--cfg mutant_wait_failed_ignored` (a failure read as a wake) fails
    /// this.
    #[test]
    fn a_wait_the_kernel_refuses_is_failed_with_its_errno() {
        let w = AtomicU64::new(0);
        let e = futex_wait_op(&w, 0, None, 0x7f).expect_err("an unknown command is refused");
        assert_eq!(e, libc::ENOSYS);
        assert_eq!(
            failed(e, false),
            Some(Waited::Failed(WaitError(libc::ENOSYS)))
        );
        assert_eq!(failed(libc::EAGAIN, false), Some(Waited::Woken));
        assert_eq!(failed(libc::ETIMEDOUT, true), None);
    }

    /// A ring wakes a waiter within a fraction of a millisecond: the median ring-to-wake time over 400 rings is under
    /// 200 µs, where polling once a millisecond takes about 500 µs (`--cfg mutant_futex_poll` fails this). The median,
    /// because on a busy computer a few wakes wait for a processor, however they were rung.
    #[test]
    fn a_ring_wakes_its_waiter_promptly() {
        const N: usize = 400;
        let w = Arc::new(AtomicU64::new(0));
        let rung = Arc::new(AtomicU64::new(0));
        let (w2, rung2) = (w.clone(), rung.clone());
        let waiter = std::thread::spawn(move || {
            let mut lat = Vec::with_capacity(N);
            for i in 0..N as u64 {
                while w2.load(Ordering::Acquire) == i {
                    let _ = wait_timeout(&w2, i, Duration::from_secs(2));
                }
                let at = rung2.load(Ordering::Acquire);
                lat.push(now_ns().saturating_sub(at));
            }
            lat
        });
        for i in 1..=N as u64 {
            // Let the waiter go to sleep first, so the wake is what is timed. Some of a poll's periods long, so that a
            // ring falls anywhere in one.
            std::thread::sleep(Duration::from_millis(3));
            rung.store(now_ns(), Ordering::Release);
            ring(&w, i);
        }
        let mut lat = waiter.join().unwrap();
        lat.sort_unstable();
        let p50 = lat[N / 2];
        assert!(
            p50 < 200_000,
            "ring-to-wake p50 {p50} ns (p99 {} ns)",
            lat[N * 99 / 100]
        );
    }

    /// A ring in one process wakes a waiter in another on a shared mapping (`--cfg mutant_futex_private` fails this:
    /// a private futex is keyed by the process's own address space).
    #[test]
    fn a_ring_wakes_a_waiter_in_another_process() {
        let (m, _t) = super::super::Mapping::create(4096).expect("mapping");
        let w = m.u64(0);
        // SAFETY: the child only waits on the shared word and exits with `_exit`, calling nothing that is not
        // async-signal-safe beyond the futex syscall and a monotonic clock read.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork");
        if pid == 0 {
            let r = wait_timeout(w, 0, Duration::from_secs(3));
            // SAFETY: _exit ends the forked child at once, running no handlers.
            unsafe {
                libc::_exit(if r == Waited::Woken && w.load(Ordering::Acquire) == 1 {
                    0
                } else {
                    1
                })
            };
        }
        std::thread::sleep(Duration::from_millis(100));
        let t0 = Instant::now();
        ring(w, 1);
        let mut status = 0;
        // SAFETY: pid is our own child; status is a live local.
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(rc, pid);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "the other process was not woken by the ring (status {status})"
        );
        assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
    }

    /// A wake with no waiter is `Ok`, and costs one short syscall: p99 under 20 µs over 10,000 wakes.
    #[test]
    fn a_wake_with_no_waiter_is_ok_and_cheap() {
        let w = AtomicU64::new(0);
        let mut lat = Vec::with_capacity(10_000);
        for _ in 0..10_000 {
            let t0 = Instant::now();
            assert_eq!(wake(&w, i32::MAX), Ok(()));
            lat.push(t0.elapsed());
        }
        lat.sort_unstable();
        assert!(
            lat[9_900] < Duration::from_micros(20),
            "p99 {:?}",
            lat[9_900]
        );
    }
}
