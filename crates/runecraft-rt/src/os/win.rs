//! The Windows bodies of [`crate::os`]: memory queries, the wired memory (`VirtualAlloc` + `VirtualLock`), the stack,
//! the memlock limit's counterpart, a thread's role (MMCSS and thread priorities) and the raw stderr write.
//!
//! **The memlock limit.** Windows has no `RLIMIT_MEMLOCK`. What bounds `VirtualLock` is the process's minimum working
//! set, 200 KiB by default, so with the defaults not even 1 MiB can be locked (`ERROR_WORKING_SET_QUOTA`, 1453;
//! measured on Windows 11). The floor keeps the unix contract with two pieces:
//! - a soft limit on the bytes this process locks through the floor, `u64::MAX` (unlimited) unless a test lowers it
//!   ([`set_memlock_soft`]); the hard limit is always unlimited. A lock past the soft limit is refused with 1453 before
//!   any call, as `mlock` past `RLIMIT_MEMLOCK` is refused with `EAGAIN`/`ENOMEM`;
//! - under that limit, a lock that the working set refuses (1453) raises the working-set minimum to cover every byte
//!   the floor holds locked, plus a 1 MiB margin, and is tried once more. The minimum goes back down as locks are
//!   released (to the starting minimum when none is left). Both limits stay soft (`QUOTA_LIMITS_HARDWS_*_DISABLE`): the
//!   memory manager may still trim unlocked pages under pressure. The maximum is raised with the first of these calls to
//!   most of the machine's memory and stays there, because each such call takes every unlocked page over the maximum
//!   away from the process at once, the running code of a callback included (measured with the default maximum, about
//!   1.4 MiB: 64 MiB of plain memory gone at each raise and at each lowering, 16,000 page faults to have it back). How much is wired is the callers' budget, as on
//!   macOS (the arena's soft cap), never this module's.
//!
//! **A thread's role.** A deadline is MMCSS's "Pro Audio" task at `AVRT_PRIORITY_CRITICAL` (no privilege needed:
//! measured from a medium-integrity token, thread priority 0 -> 18 -> 0 across the grant and its revert), with the
//! thread opted out of execution-speed power throttling ("HighQoS"): MMCSS alone leaves that to the power plan, and a
//! throttled deadline thread comes back from each idle period slower (measured: a block's p99 render time 333 us with
//! MMCSS alone, 261 us with HighQoS too). The classes are thread priorities (interactive above normal, user-initiated
//! normal, utility below normal with EcoQoS). Every
//! grant is undone by [`Revert`]'s drop, on the thread that took it: MMCSS's revert is per thread, and the priority
//! calls name the calling thread, so the grant is neither `Send` nor `Sync`.
//!
//! SAFETY contract of this module, in addition to `crate::os`'s: every Win32 call takes the current process or thread
//! pseudo-handle (valid for the call, never closed), a handle this module opened and closes on every path, or live
//! locals and buffers passed with their real sizes; nothing returned borrows OS memory. The wired memory follows
//! `LockedRegion`'s contract: [`map`] returns a fresh committed private region of whole pages (zero-filled,
//! page-aligned) that only [`unmap`] releases, and [`lock`] / [`unlock`] name ranges the caller owns.

use super::{
    Granted, ImageSegment, NofileLimit, NofileRaise, ProcessMemory, QosClass, RoleDenied,
    RoleGrant, ThreadClass, VmRegionInfo,
};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_INVALID_PARAMETER, ERROR_NOT_ENOUGH_MEMORY, ERROR_WORKING_SET_QUOTA,
    GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::WriteFile;
use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE};
use windows_sys::Win32::System::Memory::{
    GetProcessWorkingSetSizeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
    QUOTA_LIMITS_HARDWS_MAX_DISABLE, QUOTA_LIMITS_HARDWS_MIN_DISABLE, SetProcessWorkingSetSizeEx,
    VirtualAlloc, VirtualFree, VirtualLock, VirtualUnlock,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32GetProcessMemoryInfo, K32QueryWorkingSetEx, PROCESS_MEMORY_COUNTERS,
    PROCESS_MEMORY_COUNTERS_EX, PSAPI_WORKING_SET_EX_BLOCK, PSAPI_WORKING_SET_EX_INFORMATION,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemInfo, GlobalMemoryStatusEx, MEMORYSTATUSEX, SYSTEM_INFO,
};
use windows_sys::Win32::System::Threading::{
    AVRT_PRIORITY_CRITICAL, AvRevertMmThreadCharacteristics, AvSetMmThreadCharacteristicsW,
    AvSetMmThreadPriority, GetCurrentProcess, GetCurrentThread, GetCurrentThreadStackLimits,
    GetThreadPriority, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, SetThreadInformation,
    SetThreadPriority, THREAD_POWER_THROTTLING_CURRENT_VERSION,
    THREAD_POWER_THROTTLING_EXECUTION_SPEED, THREAD_POWER_THROTTLING_STATE,
    THREAD_PRIORITY_ABOVE_NORMAL, THREAD_PRIORITY_BELOW_NORMAL, THREAD_PRIORITY_NORMAL,
    ThreadPowerThrottling,
};

/// `GetThreadPriority`'s failure value (`MAXLONG`, winbase.h).
const THREAD_PRIORITY_ERROR_RETURN: i32 = 0x7FFF_FFFF;

/// `ERROR_NOT_ENOUGH_MEMORY`: the code a map error carries when the OS gave none.
pub(super) const ERR_NOMEM: i32 = ERROR_NOT_ENOUGH_MEMORY as i32;
/// `ERROR_INVALID_PARAMETER`: a range that overflows, or a stack whose bounds cannot be read.
pub(super) const ERR_INVAL: i32 = ERROR_INVALID_PARAMETER as i32;
/// `ERROR_WORKING_SET_QUOTA`: a lock refused (by the working set, or by the soft limit).
pub(super) const ERR_QUOTA: i32 = ERROR_WORKING_SET_QUOTA as i32;

fn last_error() -> i32 {
    // SAFETY: no preconditions; reads the calling thread's last-error value.
    unsafe { GetLastError() as i32 }
}

/// `WriteFile` of `bytes` to the stderr handle: no allocation, no lock. Nothing when there is no stderr handle.
pub(super) fn write_stderr(bytes: &[u8]) {
    // SAFETY: no preconditions; returns the process's stderr handle (not owned: never closed), null or invalid.
    let h = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
    if h.is_null() || h == INVALID_HANDLE_VALUE {
        return;
    }
    let mut written = 0u32;
    // SAFETY: the buffer is a live slice passed with its length (clamped to u32); `written` is a live local; no
    // OVERLAPPED (a synchronous write). A closed or broken handle only makes the call fail.
    unsafe {
        WriteFile(
            h,
            bytes.as_ptr(),
            bytes.len().min(u32::MAX as usize) as u32,
            &mut written,
            std::ptr::null_mut(),
        )
    };
}

fn memory_counters(process: HANDLE) -> Option<PROCESS_MEMORY_COUNTERS_EX> {
    // SAFETY: an all-zero PROCESS_MEMORY_COUNTERS_EX (plain integers) is a valid out-parameter.
    let mut c: PROCESS_MEMORY_COUNTERS_EX = unsafe { std::mem::zeroed() };
    c.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32;
    // SAFETY: `process` is a live handle with query rights (contract); `c` is live and `cb` holds its size. The
    // extended structure begins with the basic one, and `cb` tells the call which of the two it was given.
    let ok = unsafe {
        K32GetProcessMemoryInfo(
            process,
            (&mut c as *mut PROCESS_MEMORY_COUNTERS_EX).cast::<PROCESS_MEMORY_COUNTERS>(),
            c.cb,
        )
    };
    (ok != 0).then_some(c)
}

/// The process's page faults so far (`PageFaultCount`: soft and hard faults together; Windows counts no minor faults
/// apart). 0 on error.
pub(super) fn minor_faults() -> u64 {
    // SAFETY: the current-process pseudo-handle (contract).
    memory_counters(unsafe { GetCurrentProcess() }).map_or(0, |c| u64::from(c.PageFaultCount))
}

fn memory_status() -> Option<MEMORYSTATUSEX> {
    // SAFETY: an all-zero MEMORYSTATUSEX (plain integers) is a valid out-parameter.
    let mut m: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    m.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    // SAFETY: `m` is live and `dwLength` holds its size.
    (unsafe { GlobalMemoryStatusEx(&mut m) } != 0).then_some(m)
}

/// `GlobalMemoryStatusEx.ullTotalPhys`.
pub(super) fn physical_memory() -> Option<u64> {
    memory_status().map(|m| m.ullTotalPhys).filter(|v| *v > 0)
}

/// `GlobalMemoryStatusEx.ullAvailPhys`: the free, zeroed and standby lists, the pages the system can hand out without
/// paging anything (the standby list being the counterpart of macOS's inactive pages).
pub(super) fn available_memory() -> Option<u64> {
    memory_status().map(|m| m.ullAvailPhys)
}

/// `resident` is the working set, which the system trims: pages not touched for a while leave it, so it can fall
/// while memory stays allocated. `footprint` is the commit charge (`PrivateUsage`): the private memory the process
/// holds, touched or not, which trimming does not move; a leak raises it.
fn process_memory_from(c: PROCESS_MEMORY_COUNTERS_EX) -> ProcessMemory {
    ProcessMemory {
        resident: c.WorkingSetSize as u64,
        // `--cfg mutant_footprint_is_resident` (never in a normal build) reports the working set, as before.
        footprint: if cfg!(mutant_footprint_is_resident) {
            c.WorkingSetSize as u64
        } else {
            c.PrivateUsage as u64
        },
        wired: 0,
    }
}

/// The current process's working set, and its commit charge as `footprint`.
pub(super) fn process_memory() -> Option<ProcessMemory> {
    // SAFETY: the current-process pseudo-handle (contract).
    memory_counters(unsafe { GetCurrentProcess() }).map(process_memory_from)
}

/// Another process's working set: `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`, which a medium-integrity parent
/// holds over its own children (an AppContainer child included). None when it cannot be opened or read.
pub(super) fn process_memory_of(pid: u32) -> Option<ProcessMemory> {
    if pid == 0 {
        return None;
    }
    // SAFETY: no pointers; returns a new handle or null.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        return None;
    }
    let c = memory_counters(h);
    // SAFETY: the handle opened above, closed once.
    unsafe { CloseHandle(h) };
    c.map(process_memory_from)
}

/// `GetSystemInfo.dwPageSize` (4 KiB on x86_64 and arm64 Windows).
pub(super) fn page_size() -> usize {
    // SAFETY: an all-zero SYSTEM_INFO is a valid out-parameter; the call writes it whole.
    let mut si: SYSTEM_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: `si` is live.
    unsafe { GetSystemInfo(&mut si) };
    if si.dwPageSize > 0 {
        si.dwPageSize as usize
    } else {
        4096
    }
}

/// A fresh committed private region of `len` bytes (a whole number of pages): zero-filled, page-aligned.
pub(super) fn map(len: usize) -> Result<NonNull<u8>, i32> {
    // SAFETY: a new region at an address of the system's choosing touches no existing memory.
    let p = unsafe {
        VirtualAlloc(
            std::ptr::null(),
            len,
            MEM_RESERVE | MEM_COMMIT,
            PAGE_READWRITE,
        )
    };
    NonNull::new(p.cast::<u8>()).ok_or_else(|| match last_error() {
        0 => ERR_NOMEM,
        e => e,
    })
}

/// Release a region [`map`] returned.
///
/// # Safety
/// `p` is a region's base from [`map`], released once, and nothing borrowed from it outlives the call.
pub(super) unsafe fn unmap(p: *mut u8, _len: usize) {
    // SAFETY: the caller's contract; `MEM_RELEASE` with size 0 releases the whole region `map` reserved.
    unsafe { VirtualFree(p.cast(), 0, MEM_RELEASE) };
}

/// Pages of `[base, base + mapped)` in the working set now (`QueryWorkingSetEx`, the `Valid` bit). 0 on error.
pub(super) fn resident_pages(base: *const u8, mapped: usize, page: usize) -> usize {
    let n = mapped / page;
    if n == 0 {
        return 0;
    }
    let mut v: Vec<PSAPI_WORKING_SET_EX_INFORMATION> = (0..n)
        .map(|i| PSAPI_WORKING_SET_EX_INFORMATION {
            VirtualAddress: base.wrapping_add(i * page) as *mut core::ffi::c_void,
            VirtualAttributes: PSAPI_WORKING_SET_EX_BLOCK { Flags: 0 },
        })
        .collect();
    let bytes = n * std::mem::size_of::<PSAPI_WORKING_SET_EX_INFORMATION>();
    let Ok(bytes) = u32::try_from(bytes) else {
        return 0;
    };
    // SAFETY: the current-process pseudo-handle; `v` holds `n` live entries, `bytes` long, each naming an address
    // the call only reads the attributes of.
    if unsafe { K32QueryWorkingSetEx(GetCurrentProcess(), v.as_mut_ptr().cast(), bytes) } == 0 {
        return 0;
    }
    v.iter()
        // SAFETY: the call wrote each entry's attributes; `Flags` is the whole union as one integer.
        .filter(|e| unsafe { e.VirtualAttributes.Flags } & 1 != 0)
        .count()
}

// ---------- The memlock limit (see the module doc) ----------

/// The soft limit on the bytes the floor holds locked; `u64::MAX` is unlimited.
static MEMLOCK_SOFT: AtomicU64 = AtomicU64::new(u64::MAX);

/// What the floor holds locked, and the working-set minimum it started from (read at the first raise).
struct Ws {
    locked: u64,
    base: Option<(usize, usize)>,
}

static WS: Mutex<Ws> = Mutex::new(Ws {
    locked: 0,
    base: None,
});

/// The margin over the locked bytes the working-set minimum is raised by.
const WS_MARGIN: usize = 1 << 20;
/// A minimum this far above what the locked bytes need is lowered on an unlock.
const WS_SHRINK_SLACK: usize = 16 << 20;

fn working_set() -> Option<(usize, usize)> {
    let (mut min, mut max, mut flags) = (0usize, 0usize, 0u32);
    // SAFETY: the current-process pseudo-handle; three live out-parameters.
    let ok =
        unsafe { GetProcessWorkingSetSizeEx(GetCurrentProcess(), &mut min, &mut max, &mut flags) };
    (ok != 0).then_some((min, max))
}

/// The maximum given with every new minimum: seven eighths of the machine's memory. The maximum is soft, so it holds no
/// memory; it only has to be above what the process has, or the call itself takes the rest away (see the module doc).
fn roomy_max() -> usize {
    // `--cfg mutant_ws_max_low` (never in a normal build): tests/windows_lock_keeps_pages.rs fails.
    if cfg!(mutant_ws_max_low) {
        return 0;
    }
    physical_memory().map_or(0, |b| usize::try_from(b / 8 * 7).unwrap_or(usize::MAX))
}

/// A new minimum, under the roomy maximum. When the system refuses that one (a job's limit), under the lowest one that
/// can carry `min`: the lock matters more.
fn set_ws_min(min: usize, cur_max: usize, low_max: usize) -> Result<(), i32> {
    set_working_set(min, cur_max.max(roomy_max()).max(low_max))
        .or_else(|_| set_working_set(min, cur_max.max(low_max)))
}

fn set_working_set(min: usize, max: usize) -> Result<(), i32> {
    // SAFETY: the current-process pseudo-handle; plain values. Both limits soft (the system default).
    let ok = unsafe {
        SetProcessWorkingSetSizeEx(
            GetCurrentProcess(),
            min,
            max,
            QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE,
        )
    };
    if ok != 0 { Ok(()) } else { Err(last_error()) }
}

/// The soft limit, and the hard one (always unlimited).
fn memlock_soft_and_hard() -> (u64, u64) {
    (MEMLOCK_SOFT.load(Ordering::SeqCst), u64::MAX)
}

/// Set the soft limit (`u64::MAX`: unlimited). Locks already held are kept, as `setrlimit` keeps them.
pub(super) fn set_memlock_soft(bytes: u64) {
    MEMLOCK_SOFT.store(bytes, Ordering::SeqCst);
}

/// `VirtualLock` `[p, p + len)` under the soft limit, raising the working-set minimum once when the working set refuses
/// it. `Err` is the Win32 code (1453 for the soft limit). Never on a realtime thread.
///
/// The caller names a committed range it owns (module contract).
pub(super) fn lock(p: *const u8, len: usize) -> Result<(), i32> {
    let mut ws = WS.lock().unwrap_or_else(PoisonError::into_inner);
    let soft = MEMLOCK_SOFT.load(Ordering::SeqCst);
    // `--cfg mutant_memlock_soft_ignored` (never in a normal build): the soft limit is not enforced;
    // tests/locked_region_refused.rs and tests/arena_unwired.rs fail.
    if !cfg!(mutant_memlock_soft_ignored) && ws.locked.saturating_add(len as u64) > soft {
        return Err(ERR_QUOTA);
    }
    // SAFETY: the caller's range (module contract); VirtualLock changes no contents.
    if unsafe { VirtualLock(p.cast(), len) } == 0 {
        let e = last_error();
        if e != ERR_QUOTA {
            return Err(e);
        }
        let (cur_min, cur_max) = working_set().ok_or_else(last_error)?;
        let (base_min, base_max) = *ws.base.get_or_insert((cur_min, cur_max));
        let want = base_min
            .saturating_add(ws.locked as usize)
            .saturating_add(len)
            .saturating_add(WS_MARGIN);
        let raised = want > cur_min;
        if raised {
            let gap = base_max.saturating_sub(base_min);
            set_ws_min(want, cur_max, want.saturating_add(gap))?;
        }
        // SAFETY: as above.
        if unsafe { VirtualLock(p.cast(), len) } == 0 {
            let e = last_error();
            if raised {
                // The raise bought nothing: put the working set back as it was (best effort; a minimum left high
                // only keeps pages resident).
                let _ = set_ws_min(cur_min, cur_max, cur_max);
            }
            return Err(e);
        }
    }
    ws.locked = ws.locked.saturating_add(len as u64);
    Ok(())
}

/// `VirtualUnlock` a range [`lock`] locked, and lower a raised working-set minimum the floor no longer needs.
pub(super) fn unlock(p: *const u8, len: usize) {
    let mut ws = WS.lock().unwrap_or_else(PoisonError::into_inner);
    // SAFETY: a range the caller locked (module contract); VirtualUnlock changes no contents.
    if unsafe { VirtualUnlock(p.cast(), len) } == 0 {
        // Not unlocked: the ledger keeps the bytes, so the soft limit errs on the refusing side.
        return;
    }
    ws.locked = ws.locked.saturating_sub(len as u64);
    let Some((base_min, _)) = ws.base else {
        return;
    };
    let Some((cur_min, cur_max)) = working_set() else {
        return;
    };
    let want = if ws.locked == 0 {
        base_min
    } else {
        base_min
            .saturating_add(ws.locked as usize)
            .saturating_add(WS_MARGIN)
    };
    if cur_min > want.saturating_add(WS_SHRINK_SLACK) || (ws.locked == 0 && cur_min > base_min) {
        // Best effort: a minimum left high only keeps pages resident.
        let _ = set_ws_min(want, cur_max, want);
    }
}

// ---------- The stack ----------

/// The bottom of the stack reservation the floor never names: the guard page, and the stack-overflow guarantee
/// region the runtime reserves above it (`SetThreadStackGuarantee`); touching it raises a stack overflow.
const STACK_BOTTOM_KEEP: usize = 64 * 1024;

/// The calling thread's stack: its top and the size from the top down to [`STACK_BOTTOM_KEEP`] above the bottom of
/// its reservation (`GetCurrentThreadStackLimits`).
pub(super) fn stack_bounds() -> Option<(usize, usize)> {
    let (mut lo, mut hi) = (0usize, 0usize);
    // SAFETY: two live out-parameters; reads the calling thread's own limits.
    unsafe { GetCurrentThreadStackLimits(&mut lo, &mut hi) };
    let usable = hi.checked_sub(lo)?.checked_sub(STACK_BOTTOM_KEEP)?;
    (hi > 0 && usable > 0).then_some((hi, usable))
}

/// Commit the calling thread's stack from below this frame down to the page holding `lo` (inside the bounds
/// [`stack_bounds`] gives): a read of each page in turn, from the top down, as the compiler's stack probes do, so each
/// read meets the guard page and the system grows the stack by one page. A Windows stack is committed lazily, and
/// `VirtualLock` and a paint need committed pages.
#[inline(never)]
pub(super) fn commit_stack_down_to(lo: usize) {
    let here = 0u8;
    let page = page_size();
    let end = lo & !(page - 1);
    let mut p = (std::ptr::addr_of!(here) as usize) & !(page - 1);
    while p > end {
        p -= page;
        // SAFETY: `p` is inside this thread's stack reservation, above its bottom guard region (the caller's bound),
        // below every live frame (so the read sees no live data), and the page above it is committed (the walk goes
        // down one page at a time); a read changes nothing.
        let _ = unsafe { std::ptr::read_volatile(p as *const u8) };
    }
}

// ---------- A thread's role ----------

const fn wide<const N: usize>(s: &[u8; N]) -> [u16; N] {
    let mut out = [0u16; N];
    let mut i = 0;
    while i < N {
        out[i] = s[i] as u16;
        i += 1;
    }
    out
}

/// MMCSS's task name, NUL-terminated UTF-16.
const PRO_AUDIO: [u16; 10] = wide(b"Pro Audio\0");

#[derive(Debug, PartialEq, Eq)]
enum Undo {
    Nothing,
    /// The MMCSS handle `AvSetMmThreadCharacteristicsW` returned, and whether HighQoS was set.
    Mmcss {
        handle: usize,
        high: bool,
    },
    /// The priority before the grant, and whether EcoQoS was set.
    Priority {
        before: i32,
        eco: bool,
    },
}

/// Undoes a role grant on drop, on the thread that took it: the `RoleGrant` that holds it is neither `Send` nor
/// `Sync` (on every OS), so the drop runs there.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Revert {
    undo: Undo,
}

impl Revert {
    fn new(undo: Undo) -> Revert {
        Revert { undo }
    }

    /// A grant with nothing to undo (the mutation's forged grants).
    pub(super) fn nothing() -> Revert {
        Revert::new(Undo::Nothing)
    }
}

impl Drop for Revert {
    fn drop(&mut self) {
        match self.undo {
            Undo::Nothing => {}
            // SAFETY: the handle this thread's grant returned, reverted once, on this thread (`Revert` is !Send).
            Undo::Mmcss { handle, high } => {
                // SAFETY: as above.
                unsafe { AvRevertMmThreadCharacteristics(handle as HANDLE) };
                if high {
                    let _ = set_throttle(Throttle::System);
                }
            }
            Undo::Priority { before, eco } => {
                if eco {
                    let _ = set_throttle(Throttle::System);
                }
                // SAFETY: the calling thread's pseudo-handle; a plain value (the priority it had).
                unsafe { SetThreadPriority(GetCurrentThread(), before) };
            }
        }
    }
}

/// A thread's execution-speed power throttling (`ThreadPowerThrottling`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Throttle {
    /// The system decides (the power plan's heuristics): the state of a new thread.
    System,
    /// Throttled (EcoQoS): efficiency over speed.
    Eco,
    /// Never throttled (HighQoS).
    High,
}

/// Sets the calling thread's execution-speed throttling.
fn set_throttle(t: Throttle) -> bool {
    let (control, state) = match t {
        Throttle::System => (0, 0),
        Throttle::Eco => (
            THREAD_POWER_THROTTLING_EXECUTION_SPEED,
            THREAD_POWER_THROTTLING_EXECUTION_SPEED,
        ),
        Throttle::High => (THREAD_POWER_THROTTLING_EXECUTION_SPEED, 0),
    };
    let state = THREAD_POWER_THROTTLING_STATE {
        Version: THREAD_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: control,
        StateMask: state,
    };
    // SAFETY: the calling thread's pseudo-handle; `state` is a live struct of the class's type, passed with its size.
    unsafe {
        SetThreadInformation(
            GetCurrentThread(),
            ThreadPowerThrottling,
            (&state as *const THREAD_POWER_THROTTLING_STATE).cast(),
            std::mem::size_of::<THREAD_POWER_THROTTLING_STATE>() as u32,
        ) != 0
    }
}

/// The calling thread's execution-speed throttling, as `GetThreadInformation` reads it back (the role test's check).
#[cfg(test)]
pub(super) fn thread_throttle() -> Option<Throttle> {
    use windows_sys::Win32::System::Threading::GetThreadInformation;
    let mut state = THREAD_POWER_THROTTLING_STATE {
        Version: THREAD_POWER_THROTTLING_CURRENT_VERSION,
        ControlMask: 0,
        StateMask: 0,
    };
    // SAFETY: the calling thread's pseudo-handle; `state` is a live, writable struct of the class's type, passed with
    // its size.
    let ok = unsafe {
        GetThreadInformation(
            GetCurrentThread(),
            ThreadPowerThrottling,
            (&mut state as *mut THREAD_POWER_THROTTLING_STATE).cast(),
            std::mem::size_of::<THREAD_POWER_THROTTLING_STATE>() as u32,
        ) != 0
    };
    let speed = THREAD_POWER_THROTTLING_EXECUTION_SPEED;
    ok.then_some(match (state.ControlMask & speed, state.StateMask & speed) {
        (0, _) => Throttle::System,
        (_, 0) => Throttle::High,
        _ => Throttle::Eco,
    })
}

/// The calling thread's priority (`GetThreadPriority`).
pub(super) fn thread_priority() -> Option<i32> {
    // SAFETY: the calling thread's pseudo-handle.
    let p = unsafe { GetThreadPriority(GetCurrentThread()) };
    (p != THREAD_PRIORITY_ERROR_RETURN).then_some(p)
}

fn with_priority(priority: i32, eco: bool, got: Granted) -> Result<(Granted, Revert), Option<i32>> {
    let before = thread_priority().ok_or_else(|| Some(last_error()))?;
    // SAFETY: the calling thread's pseudo-handle; a plain value.
    if unsafe { SetThreadPriority(GetCurrentThread(), priority) } == 0 {
        return Err(Some(last_error()));
    }
    let mut revert = Revert::new(Undo::Priority { before, eco: false });
    // EcoQoS is a refinement of the class, never its condition: if the system refuses it (an older Windows), the
    // priority grant stands without it.
    if eco && set_throttle(Throttle::Eco) {
        revert.undo = Undo::Priority { before, eco: true };
    }
    Ok((got, revert))
}

/// The calling thread's role for `class`: `Err` carries the Win32 code when the OS gave one. A deadline whose
/// computation is zero or exceeds its constraint is refused here (`Err(None)`), as the Mach kernel refuses it; MMCSS
/// takes no period, so the numbers are checked, never passed.
fn take_role(class: ThreadClass) -> Result<(Granted, Revert), Option<i32>> {
    match class {
        ThreadClass::Realtime {
            period: _,
            computation,
            constraint,
        } => {
            if computation.is_zero() || computation > constraint {
                return Err(None);
            }
            let mut index = 0u32;
            // SAFETY: a NUL-terminated UTF-16 task name and a live out-parameter; returns a handle or null.
            let h = unsafe { AvSetMmThreadCharacteristicsW(PRO_AUDIO.as_ptr(), &mut index) };
            if h.is_null() {
                return Err(Some(last_error()));
            }
            let mut revert = Revert::new(Undo::Mmcss {
                handle: h as usize,
                high: false,
            });
            // SAFETY: the handle just returned, live until the revert.
            if unsafe { AvSetMmThreadPriority(h, AVRT_PRIORITY_CRITICAL) } == 0 {
                // The revert's drop undoes the task.
                return Err(Some(last_error()));
            }
            // HighQoS: never throttled while the role is held. A system without the call (before Windows 10 1709)
            // keeps the role without it. `--cfg mutant_deadline_throttled` (never in a normal build) skips the call;
            // the_windows_role_api_grants_reverts_and_refuses fails.
            if !cfg!(mutant_deadline_throttled) && set_throttle(Throttle::High) {
                revert.undo = Undo::Mmcss {
                    handle: h as usize,
                    high: true,
                };
            }
            Ok((Granted::Deadline, revert))
        }
        ThreadClass::Interactive => with_priority(
            THREAD_PRIORITY_ABOVE_NORMAL,
            false,
            Granted::Class(QosClass::UserInteractive),
        ),
        ThreadClass::UserInitiated => with_priority(
            THREAD_PRIORITY_NORMAL,
            false,
            Granted::Class(QosClass::UserInitiated),
        ),
        ThreadClass::Utility => with_priority(
            THREAD_PRIORITY_BELOW_NORMAL,
            true,
            Granted::Class(QosClass::Utility),
        ),
    }
}

/// The process-wide error mode of the floor: no critical-error box, no fault box, no open-file box. A load that
/// fails (a bad image, a missing DLL) then returns its error instead of blocking on a dialog nobody answers. Set
/// once at start-up by the host and as a child's first call; a spawned child inherits it (the spawn never passes
/// `CREATE_DEFAULT_ERROR_MODE`). Returns the mode now in force (which `GetErrorMode` reads back).
pub fn set_error_mode() -> u32 {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        GetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX,
        SetErrorMode,
    };
    // The mutation check (never in a normal build): the mode is not set, so a refused load blocks on its dialog.
    // `the_error_mode_is_set_and_read_back` must fail.
    if !cfg!(mutant_error_mode_unset) {
        // SAFETY: SetErrorMode has no memory preconditions.
        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX)
        };
    }
    // SAFETY: no preconditions.
    unsafe { GetErrorMode() }
}

/// [`super::set_memlock_soft_limit`].
pub(super) fn set_memlock_soft_limit(bytes: u64) -> bool {
    set_memlock_soft(bytes);
    true
}

/// [`unlock`], which has no refusal to report.
pub(super) fn unlock_checked(p: *const u8, len: usize) -> Result<(), i32> {
    unlock(p, len);
    Ok(())
}

/// [`super::nofile_limit`].
pub(super) fn nofile_limit() -> Option<NofileLimit> {
    None
}

/// [`super::memlock_limit`].
pub(super) fn memlock_limit() -> Option<NofileLimit> {
    let (soft, hard) = memlock_soft_and_hard();
    Some(NofileLimit { soft, hard })
}

/// [`super::raise_nofile_soft_limit`].
pub(super) fn raise_nofile_soft_limit(_ceiling: u64) -> Option<NofileRaise> {
    None
}

/// [`super::raise_memlock_soft_limit`].
pub(super) fn raise_memlock_soft_limit() -> Option<NofileRaise> {
    let before = memlock_limit()?;
    if before.hard > before.soft {
        set_memlock_soft(before.hard);
    }
    Some(NofileRaise {
        before,
        after: memlock_limit()?,
        target: before.hard,
        refused: None,
    })
}

/// [`super::memory_pressure_level`].
pub(super) fn memory_pressure_level() -> Option<u32> {
    None
}

/// [`super::user_wire_limits`].
pub(super) fn user_wire_limits() -> (Option<u64>, Option<u64>) {
    (None, None)
}

/// [`super::image_segments`].
pub(super) fn image_segments() -> Vec<ImageSegment> {
    Vec::new()
}

/// [`super::vm_region_info`].
pub(super) fn vm_region_info(_addr: usize) -> Option<VmRegionInfo> {
    None
}

/// [`super::set_thread_qos_user_initiated`].
pub(super) fn set_thread_qos_user_initiated() -> bool {
    false
}

/// [`super::set_thread_qos_user_interactive`].
pub(super) fn set_thread_qos_user_interactive() -> bool {
    false
}

/// [`super::set_thread_qos_utility`].
pub(super) fn set_thread_qos_utility() -> std::io::Result<()> {
    Err(std::io::ErrorKind::Unsupported.into())
}

/// [`super::thread_qos_class`].
pub(super) fn thread_qos_class() -> Option<QosClass> {
    None
}

/// [`super::set_time_constraint`].
pub(super) fn set_time_constraint(
    _period: Duration,
    _computation: Duration,
    _constraint: Duration,
) -> bool {
    false
}

/// [`super::demote_current`].
pub(super) fn demote_current() -> bool {
    false
}

/// [`super::promote_current`].
pub(super) fn promote(class: ThreadClass) -> Result<RoleGrant, RoleDenied> {
    match take_role(class) {
        Ok((got, revert)) => Ok(RoleGrant {
            got,
            revert,
            _thread_bound: std::marker::PhantomData,
        }),
        // `--cfg mutant_role_always_granted` (never in a normal build): a refusal reads as granted;
        // the_windows_role_api_grants_reverts_and_refuses fails.
        Err(_) if cfg!(mutant_role_always_granted) => Ok(RoleGrant {
            got: match class {
                ThreadClass::Realtime { .. } => Granted::Deadline,
                ThreadClass::Interactive => Granted::Class(QosClass::UserInteractive),
                ThreadClass::UserInitiated => Granted::Class(QosClass::UserInitiated),
                ThreadClass::Utility => Granted::Class(QosClass::Utility),
            },
            revert: Revert::nothing(),
            _thread_bound: std::marker::PhantomData,
        }),
        Err(error) => Err(RoleDenied { class, error }),
    }
}

#[cfg(test)]
mod error_mode_tests {
    /// The floor's error mode is the three flags, set and read back. `--cfg mutant_error_mode_unset` must fail this.
    #[test]
    fn the_error_mode_is_set_and_read_back() {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX,
        };
        let want = SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX;
        assert_eq!(super::set_error_mode() & want, want);
    }
}

#[cfg(test)]
mod role_tests {
    use super::*;
    use crate::os::promote_current;

    /// Windows: each class is granted and changes the thread's priority, the drop puts it back, a deadline is
    /// MMCSS (priority 18 while held, as measured) and never power-throttled while held (HighQoS; utility is EcoQoS),
    /// the drop returns throttling to the system's choice, and a time constraint whose computation exceeds its
    /// constraint is refused (`error: None`), as on macOS. Another thread's priority is untouched.
    #[test]
    fn the_windows_role_api_grants_reverts_and_refuses() {
        std::thread::spawn(|| {
            let start = thread_priority().expect("priority");
            assert_eq!(thread_throttle(), Some(Throttle::System), "a new thread");
            let other = std::thread::spawn(|| {
                let p0 = thread_priority();
                std::thread::sleep(Duration::from_millis(200));
                (p0, thread_priority())
            });
            for (class, qos, prio) in [
                (ThreadClass::UserInitiated, QosClass::UserInitiated, 0),
                (ThreadClass::Interactive, QosClass::UserInteractive, 1),
                (ThreadClass::Utility, QosClass::Utility, -1),
            ] {
                let g = promote_current(class).expect("granted");
                assert_eq!(g.got(), Granted::Class(qos));
                assert_eq!(thread_priority(), Some(prio), "{class:?}");
                let throttle = if class == ThreadClass::Utility {
                    Throttle::Eco
                } else {
                    Throttle::System
                };
                assert_eq!(thread_throttle(), Some(throttle), "{class:?}");
                drop(g);
                assert_eq!(thread_priority(), Some(start), "{class:?} reverted");
                assert_eq!(
                    thread_throttle(),
                    Some(Throttle::System),
                    "{class:?} reverted"
                );
            }
            let ms = Duration::from_millis;
            let bad = ThreadClass::Realtime {
                period: ms(10),
                computation: ms(20),
                constraint: ms(5),
            };
            assert_eq!(
                promote_current(bad).map(|g| g.got()),
                Err(RoleDenied {
                    class: bad,
                    error: None
                })
            );
            assert_eq!(thread_priority(), Some(start));
            let ok = promote_current(ThreadClass::Realtime {
                period: ms(10),
                computation: ms(5),
                constraint: ms(10),
            })
            .expect("a sane time constraint");
            assert_eq!(ok.got(), Granted::Deadline);
            let held = thread_priority();
            assert!(
                held.is_some_and(|p| p > start),
                "MMCSS raises the thread: {held:?}"
            );
            assert_eq!(
                thread_throttle(),
                Some(Throttle::High),
                "a deadline thread is never throttled"
            );
            drop(ok);
            assert_eq!(thread_priority(), Some(start), "MMCSS reverted");
            assert_eq!(
                thread_throttle(),
                Some(Throttle::System),
                "HighQoS reverted"
            );
            let kept = promote_current(ThreadClass::Interactive).expect("granted");
            kept.keep_for_thread();
            assert_eq!(thread_priority(), Some(1), "a kept grant stays");
            let (p0, p1) = other.join().unwrap();
            assert_eq!(p0, p1, "another thread is untouched");
        })
        .join()
        .unwrap();
    }
}
