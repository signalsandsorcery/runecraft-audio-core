//! The macOS bodies of what [`super`] does differently on each unix: the doorbell's wakes and waits (`os_sync`) and
//! `shm_open`.
//!
//! SAFETY contract: the parent module's.

use super::sync::{WaitError, Waited};
use std::io;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

mod os_sync {
    pub const WAIT_SHARED: u32 = 1;
    pub const WAKE_SHARED: u32 = 1;
    pub const OS_CLOCK_MACH_ABSOLUTE_TIME: u32 = 32;
    unsafe extern "C" {
        pub fn os_sync_wait_on_address(
            addr: *mut libc::c_void,
            value: u64,
            size: usize,
            flags: u32,
        ) -> libc::c_int;
        pub fn os_sync_wait_on_address_with_timeout(
            addr: *mut libc::c_void,
            value: u64,
            size: usize,
            flags: u32,
            clockid: u32,
            timeout_ns: u64,
        ) -> libc::c_int;
        pub fn os_sync_wake_by_address_any(
            addr: *mut libc::c_void,
            size: usize,
            flags: u32,
        ) -> libc::c_int;
        pub fn os_sync_wake_by_address_all(
            addr: *mut libc::c_void,
            size: usize,
            flags: u32,
        ) -> libc::c_int;
    }
}

/// `shm_open(name, O_CREAT | O_EXCL | O_RDWR, 0600)`: a descriptor nothing else owns, or -1 with errno set.
pub(super) fn shm_create(name: &std::ffi::CStr) -> libc::c_int {
    // SAFETY: name is NUL-terminated and live; macOS's variadic shm_open takes the mode promoted to c_uint.
    unsafe {
        libc::shm_open(
            name.as_ptr(),
            libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
            0o600 as libc::c_uint,
        )
    }
}

#[inline]
fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Wake every waiter of `word`. `Ok` when it woke someone or there was no waiter (`ENOENT`); `Err(errno)` otherwise.
/// No allocation, no panic.
#[inline]
pub(super) fn wake_all(word: &AtomicU64) -> Result<(), i32> {
    // SAFETY: word is a live, 8-aligned u64 (the borrow); size 8 and the SHARED flag match every waiter's.
    let rc = unsafe {
        os_sync::os_sync_wake_by_address_all(word.as_ptr().cast(), 8, os_sync::WAKE_SHARED)
    };
    if rc >= 0 {
        return Ok(());
    }
    match errno() {
        libc::ENOENT => Ok(()),
        e => Err(e),
    }
}

/// A wait call's failure, read from errno: an interruption is a (spurious) wake, the timeout is a timeout, any
/// other errno is [`Waited::Failed`]. No allocation (errno is a thread-local read).
#[inline]
fn failed_wait(timed: bool) -> Waited {
    match errno() {
        libc::EINTR => Waited::Woken,
        libc::ETIMEDOUT if timed => Waited::TimedOut,
        // The mutation check (never in a normal build): a failed wait reads as a wake.
        _ if cfg!(mutant_wait_failed_ignored) => Waited::Woken,
        e => Waited::Failed(WaitError(e)),
    }
}

/// Wake one waiter on `word` (a parked chain's `seq`, a render set's `seq` or `ack`).
pub(super) fn wake_one(word: &AtomicU64) -> Result<(), i32> {
    // SAFETY: as `wake_all`.
    let rc = unsafe {
        os_sync::os_sync_wake_by_address_any(word.as_ptr().cast(), 8, os_sync::WAKE_SHARED)
    };
    if rc >= 0 || errno() == libc::ENOENT {
        Ok(())
    } else {
        Err(errno())
    }
}

/// Block while `word == expected` (returns at once if it already differs). Spurious returns are possible; the
/// caller re-checks its condition.
pub(super) fn wait(word: &AtomicU64, expected: u64) -> Waited {
    wait_flags(word, expected, os_sync::WAIT_SHARED)
}

/// [`wait`]'s body with its flags: the shared flag in every caller; the unit test's seam passes an invalid one to
/// make the OS call fail.
fn wait_flags(word: &AtomicU64, expected: u64, flags: u32) -> Waited {
    // SAFETY: word is a live, 8-aligned u64 (the borrow) for the whole call; size and flag match the wakers'
    // (an invalid flag is refused by the call with EINVAL, nothing else).
    let rc = unsafe { os_sync::os_sync_wait_on_address(word.as_ptr().cast(), expected, 8, flags) };
    if rc >= 0 {
        Waited::Woken
    } else {
        failed_wait(false)
    }
}

/// As [`wait`], at most `timeout` (rounded up to 1 µs).
pub(super) fn wait_timeout(word: &AtomicU64, expected: u64, timeout: Duration) -> Waited {
    let ns = (timeout.as_nanos() as u64).max(1000);
    // SAFETY: as `wait`; the clock id is the documented mach absolute clock and the timeout is non-zero.
    let rc = unsafe {
        os_sync::os_sync_wait_on_address_with_timeout(
            word.as_ptr().cast(),
            expected,
            8,
            os_sync::WAIT_SHARED,
            os_sync::OS_CLOCK_MACH_ABSOLUTE_TIME,
            ns,
        )
    };
    if rc >= 0 {
        Waited::Woken
    } else {
        failed_wait(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wait the OS refuses is `Failed` with its errno, never a wake (the seam passes an invalid flag: EINVAL);
    /// an interrupted or timed-out wait is not a failure. `--cfg mutant_wait_failed_ignored` (a failure read as a
    /// wake) must fail this.
    #[test]
    fn a_wait_the_os_refuses_is_failed_with_its_errno() {
        let w = AtomicU64::new(0);
        match wait_flags(&w, 0, 0xffff_0000) {
            Waited::Failed(e) => {
                assert_eq!(e.errno(), libc::EINVAL, "{e}");
                assert_eq!(
                    e.to_string(),
                    format!("the doorbell's wait failed (errno {})", libc::EINVAL)
                );
            }
            other => panic!("an OS-refused wait is Failed, got {other:?}"),
        }
        assert_eq!(
            wait_timeout(&w, 0, Duration::from_millis(2)),
            Waited::TimedOut
        );
    }
}
