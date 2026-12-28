//! The bodies of [`crate::os`] that macOS and Linux share: the page size and the fault count, a region's mapping and
//! wiring (`mmap`, `mlock`, `mincore`), the resource limits, the QoS classes' grants, the raw stderr write.
//!
//! SAFETY contract: the parent module's.

use super::{
    Granted, NofileLimit, NofileRaise, QosClass, RoleDenied, RoleGrant, ThreadClass, platform,
};
use platform::RlimitResource;
use std::ptr::NonNull;

/// The code an error carries when the OS gave none: no memory.
pub(super) const ERR_NOMEM: i32 = libc::ENOMEM;
/// The code an error carries when the OS gave none: an invalid argument.
pub(super) const ERR_INVAL: i32 = libc::EINVAL;

/// [`super::write_stderr_raw`]: `write(2)` to fd 2.
pub(super) fn write_stderr(bytes: &[u8]) {
    // SAFETY: the buffer is a live slice passed with its real length; fd 2 may be closed (the call then fails).
    unsafe {
        let _ = libc::write(2, bytes.as_ptr().cast(), bytes.len());
    }
}

/// [`super::minor_faults`].
pub(super) fn minor_faults() -> u64 {
    let mut ru = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: `ru` is a valid, writable rusage; getrusage writes it whole on success.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, ru.as_mut_ptr()) } != 0 {
        return 0;
    }
    // SAFETY: getrusage returned 0, so it initialised `ru` (and it was zeroed before).
    unsafe { ru.assume_init() }.ru_minflt.max(0) as u64
}

/// [`super::page_size`].
pub(super) fn page_size() -> usize {
    // SAFETY: sysconf has no memory preconditions.
    let p = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if p > 0 { p as usize } else { 4096 }
}

/// A fresh private anonymous mapping of `len` bytes (whole pages), zero-filled; the errno when the kernel refused it.
pub(super) fn map(len: usize) -> Result<NonNull<u8>, i32> {
    // SAFETY: a fresh private anonymous mapping at an address of the kernel's choosing touches no existing memory.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::ENOMEM));
    }
    NonNull::new(p.cast::<u8>()).ok_or(libc::ENOMEM)
}

/// Release a mapping of [`map`].
///
/// # Safety
/// `p` and `len` are one live mapping of [`map`]; nothing uses its memory after this.
pub(super) unsafe fn unmap(p: *mut u8, len: usize) {
    // SAFETY: the caller's contract.
    unsafe { libc::munmap(p.cast(), len) };
}

/// `mlock` of a range the caller owns; the errno when it is refused. It changes no contents.
pub(super) fn lock(p: *const u8, len: usize) -> Result<(), i32> {
    // SAFETY: a range of this process's own memory (the parent module's contracts); mlock changes no contents, and a
    // range that is not mapped is an error, never a fault.
    if unsafe { libc::mlock(p.cast(), len) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EAGAIN))
    }
}

/// `munlock` of a range the caller locked.
pub(super) fn unlock(p: *const u8, len: usize) {
    // SAFETY: as in [`lock`]; munlock changes no contents.
    unsafe { libc::munlock(p.cast(), len) };
}

/// [`unlock`], with the errno when it is refused.
pub(super) fn unlock_checked(p: *const u8, len: usize) -> Result<(), i32> {
    // SAFETY: as in [`lock`]; munlock changes no contents.
    if unsafe { libc::munlock(p.cast(), len) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
}

/// How many of the `page`-sized pages of `[base, base + mapped)` are resident (`mincore`); 0 when it fails.
pub(super) fn resident_pages(base: *const u8, mapped: usize, page: usize) -> usize {
    let mut v = vec![0u8; mapped / page];
    // SAFETY: the caller's own mapping; v holds one byte per page of it.
    let rc = unsafe { libc::mincore(base.cast_mut().cast(), mapped, v.as_mut_ptr().cast()) };
    if rc != 0 {
        return 0;
    }
    v.iter().filter(|b| **b & 1 != 0).count()
}

/// Nothing to do: a unix stack's pages are there on first use (Windows commits them).
pub(super) fn commit_stack_down_to(_lo: usize) {}

/// [`super::set_memlock_soft_limit`]: the soft `RLIMIT_MEMLOCK`, the hard one kept.
pub(super) fn set_memlock_soft_limit(bytes: u64) -> bool {
    // SAFETY: an all-zero rlimit is a valid out-parameter; both calls take a live rlimit.
    unsafe {
        let mut lim: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut lim) != 0 {
            return false;
        }
        lim.rlim_cur = libc::rlim_t::try_from(bytes)
            .unwrap_or(libc::rlim_t::MAX)
            .min(lim.rlim_max);
        libc::setrlimit(libc::RLIMIT_MEMLOCK, &lim) == 0
    }
}

/// `rlim_t` is `u64` on 64-bit targets and `u32` on 32-bit targets without 64-bit file offsets; `RLIM_INFINITY`
/// (macOS: `2^63 - 1`) reads as `u64::MAX`.
#[allow(clippy::unnecessary_cast)]
fn rlim_u64(v: libc::rlim_t) -> u64 {
    if v == libc::RLIM_INFINITY {
        u64::MAX
    } else {
        v as u64
    }
}

/// [`super::nofile_limit`].
pub(super) fn nofile_limit() -> Option<NofileLimit> {
    rlimit(libc::RLIMIT_NOFILE)
}

/// [`super::memlock_limit`].
pub(super) fn memlock_limit() -> Option<NofileLimit> {
    rlimit(libc::RLIMIT_MEMLOCK)
}

fn rlimit(resource: RlimitResource) -> Option<NofileLimit> {
    // SAFETY: an all-zero rlimit is a valid out-parameter; the call takes a live rlimit and keeps no pointer.
    unsafe {
        let mut lim: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(resource, &mut lim) != 0 {
            return None;
        }
        Some(NofileLimit {
            soft: rlim_u64(lim.rlim_cur),
            hard: rlim_u64(lim.rlim_max),
        })
    }
}

/// [`super::raise_nofile_soft_limit`].
pub(super) fn raise_nofile_soft_limit(ceiling: u64) -> Option<NofileRaise> {
    raise_soft_limit(libc::RLIMIT_NOFILE, ceiling)
}

/// [`super::raise_memlock_soft_limit`].
pub(super) fn raise_memlock_soft_limit() -> Option<NofileRaise> {
    raise_soft_limit(libc::RLIMIT_MEMLOCK, u64::MAX)
}

fn raise_soft_limit(resource: RlimitResource, ceiling: u64) -> Option<NofileRaise> {
    let before = rlimit(resource)?;
    let target = before.hard.min(ceiling);
    let mut refused = None;
    if target > before.soft {
        // SAFETY: as in nofile_limit: a live local rlimit for each call, no pointer kept. `target` is at most
        // `ceiling` and at most the hard limit, so `rlim_cur <= rlim_max` holds and no bit of the hard limit changes.
        let rc = unsafe {
            let mut lim: libc::rlimit = std::mem::zeroed();
            if libc::getrlimit(resource, &mut lim) == 0 {
                // `u64::MAX` (an infinite hard limit) goes back as the kernel's `RLIM_INFINITY`.
                lim.rlim_cur = if target == u64::MAX {
                    lim.rlim_max
                } else {
                    libc::rlim_t::try_from(target)
                        .unwrap_or(libc::rlim_t::MAX)
                        .min(lim.rlim_max)
                };
                libc::setrlimit(resource, &lim)
            } else {
                -1
            }
        };
        if rc != 0 {
            refused = Some(std::io::Error::last_os_error().raw_os_error().unwrap_or(0));
        }
    }
    Some(NofileRaise {
        before,
        after: rlimit(resource)?,
        target,
        refused,
    })
}

/// [`super::promote_current`]: the QoS classes here, a deadline by the system's own `promote_deadline`.
pub(super) fn promote(class: ThreadClass) -> Result<RoleGrant, RoleDenied> {
    match class {
        ThreadClass::Realtime {
            period,
            computation,
            constraint,
        } => platform::promote_deadline(class, period, computation, constraint),
        ThreadClass::Interactive => granted(
            class,
            platform::set_thread_qos_user_interactive(),
            Granted::Class(QosClass::UserInteractive),
        ),
        ThreadClass::UserInitiated => granted(
            class,
            platform::set_thread_qos_user_initiated(),
            Granted::Class(QosClass::UserInitiated),
        ),
        ThreadClass::Utility => match platform::set_thread_qos_utility() {
            Ok(()) => Ok(grant(Granted::Class(QosClass::Utility))),
            Err(e) => Err(RoleDenied {
                class,
                error: e.raw_os_error(),
            }),
        },
    }
}

fn grant(got: Granted) -> RoleGrant {
    RoleGrant {
        got,
        _thread_bound: std::marker::PhantomData,
    }
}

/// The grant when `ok`, else a refusal without an error code. `--cfg mutant_role_always_granted` (never in a normal
/// build): every class reads as granted; the_role_api_reports_what_the_calls_report fails.
pub(super) fn granted(class: ThreadClass, ok: bool, got: Granted) -> Result<RoleGrant, RoleDenied> {
    if ok || cfg!(mutant_role_always_granted) {
        Ok(grant(got))
    } else {
        Err(RoleDenied { class, error: None })
    }
}
