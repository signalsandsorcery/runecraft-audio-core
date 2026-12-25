//! The Windows bodies of [`super`] (the spawn, the child and its exit) and the Windows extension.
//!
//! - **A child is `{pid, handle, job}`.** Its own job (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`,
//!   `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION`) is given at creation (`PROC_THREAD_ATTRIBUTE_JOB_LIST`), so the child is in it before its first instruction and nests in
//!   any job this process runs in (a lab's). `kill` terminates the job with the private [`KILLED_EXIT`], which ends
//!   anything the child started too; `Drop` kills unless the exit was seen (the reaped flag, under a lock).
//! - **Exits:** [`KILLED_EXIT`] is [`ChildExit::Killed`] (matched first); an NTSTATUS error code (`>= 0xC000_0000`)
//!   is [`ChildExit::Exception`]; anything else is [`ChildExit::Exited`].
//! - **The spawn order:** the child's job (owned at creation); the attribute list (the job, the mitigations, a guard
//!   that deletes it on every path); `CreateProcessW(CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT |
//!   CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW)` with no inherited handle and no standard handles, never
//!   `CREATE_DEFAULT_ERROR_MODE`; the thread handle owned at once; the job membership verified; then `ResumeThread`.
//!   Any failure after `CreateProcessW` terminates the child before it runs.
//!
//! # SAFETY contract of this module
//! Every handle is owned (`OwnedHandle`) from the call that returns it. The attribute list lives in a heap buffer
//! that outlives `CreateProcessW` and is deleted by its guard; every pointer the list holds (the job handle's value,
//! the mitigation word) points into locals that outlive the call. The command line and the environment block are
//! NUL-terminated UTF-16 buffers that outlive the call.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsHandle, BorrowedHandle, OwnedHandle};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_MORE_DATA, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_BREAKAWAY_OK,
    JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicProcessIdList, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::PeekNamedPipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, PROCESS_INFORMATION,
    ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use super::{ChildExit, GroupKillError, Spawn};

mod sandbox;
use crate::channel::windows::{ChildEndExt, PeerIdentity};
use crate::win::{ms_until, own, raw, wide};
pub use sandbox::{
    Cleanup, Grant, MAX_NAME, STALE_PROFILE, Sandbox, acl_mentions, all_application_packages, sweep,
};

/// The private exit code of our own kill: the customer bit (29) set and severity "success" (bits 31-30 clear), so it
/// is below the NTSTATUS error range and never reads as a crash. Matched first ([`exit_of`]), and only when we
/// killed: a child can exit with any code, this one included.
pub const KILLED_EXIT: u32 = 0x2000_0A51;

/// How an exit code reads: [`KILLED_EXIT`] when `we_killed` (our own job kill; the twin of the unix rule that only a
/// SIGKILL we sent is `Killed`), then an NTSTATUS error code, then a plain exit status. A child that exits with
/// [`KILLED_EXIT`] itself is `Exited` with that code: it never hides a crash as our kill.
pub fn exit_of(code: u32, we_killed: bool) -> ChildExit {
    // The mutation check (never in a normal build): any exit with the code reads as our kill.
    // `a_child_exiting_with_the_kill_code_is_not_killed` must fail.
    if code == KILLED_EXIT && (we_killed || cfg!(mutant_killed_any_exit)) {
        ChildExit::Killed
    } else if code >= 0xC000_0000 {
        ChildExit::Exception(code)
    } else {
        ChildExit::Exited(code as i32)
    }
}

/// The exit as the logs spell it on Windows (`Killed` for our own kill; there is no signal to name).
impl std::fmt::Display for ChildExit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChildExit::Exited(n) => write!(f, "Exited({n})"),
            ChildExit::Signaled(s) => write!(f, "Signaled({s})"),
            ChildExit::Exception(c) => write!(f, "Exception({c:#x})"),
            ChildExit::Killed => f.write_str("Killed"),
        }
    }
}

impl std::fmt::Display for GroupKillError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GroupKillError::Refused { pgid } => {
                write!(f, "a group id of {pgid} is never signalled")
            }
            GroupKillError::NotOurChild { pid } => {
                write!(
                    f,
                    "{pid} has exited and was reaped: its job is not terminated"
                )
            }
            GroupKillError::Os(e) => write!(
                f,
                "TerminateJobObject: {}",
                io::Error::from_raw_os_error(*e)
            ),
        }
    }
}

impl std::error::Error for GroupKillError {}

// ---------------------------------------------------------------------------------------------------------------------
// The lab job
// ---------------------------------------------------------------------------------------------------------------------

static LAB_JOB: Mutex<Option<OwnedHandle>> = Mutex::new(None);

/// Register the lab job (a lab build's: the job the host itself runs in). From then on the channel's peer check
/// also requires the child to be in it.
pub fn set_lab_job(job: OwnedHandle) {
    *LAB_JOB
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(job);
}

/// A duplicate of the registered lab job, if any.
pub(crate) fn lab_job() -> Option<OwnedHandle> {
    LAB_JOB
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .and_then(|j| j.try_clone().ok())
}

/// Terminate a child's job with [`KILLED_EXIT`] as our kill (the channel's refusal of a peer): `killed` is set
/// first, so the child's exit reads `Killed`.
pub(crate) fn terminate_job(job: BorrowedHandle<'_>, killed: &AtomicBool) -> bool {
    killed.store(true, Ordering::Release);
    // SAFETY: a live job handle.
    unsafe { TerminateJobObject(job.as_raw_handle_value(), KILLED_EXIT) != 0 }
}

trait RawValue {
    fn as_raw_handle_value(&self) -> HANDLE;
}

impl RawValue for BorrowedHandle<'_> {
    fn as_raw_handle_value(&self) -> HANDLE {
        use std::os::windows::io::AsRawHandle;
        self.as_raw_handle() as HANDLE
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The child
// ---------------------------------------------------------------------------------------------------------------------

/// A spawned child: its pid, its process handle and its own job. Drop kills it (its job) unless its exit was seen.
#[derive(Debug)]
pub struct Child {
    pub(super) pid: u32,
    handle: OwnedHandle,
    job: OwnedHandle,
    /// Whether [`Child::wait`] (or `Drop`) saw the exit: from then on nothing is terminated.
    reaped: Mutex<bool>,
    /// Whether [`Child::kill`] terminated the job (shared with the stderr pump, whose refusal of a peer kills too).
    killed: std::sync::Arc<AtomicBool>,
    /// The bytes of the child's stderr the pump dropped (its bounded queue was full).
    stderr_dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// The sandbox's AppContainer SID, for a sandboxed child (the peer check compares it).
    appcontainer: Option<Vec<u8>>,
}

/// The exit of `process` if it has ended within `ms`; `we_killed` reads [`KILLED_EXIT`] as our kill.
fn exit_within(
    process: &OwnedHandle,
    ms: u32,
    we_killed: &AtomicBool,
) -> io::Result<Option<ChildExit>> {
    // SAFETY: a live process handle.
    match unsafe { WaitForSingleObject(raw(process), ms) } {
        WAIT_OBJECT_0 => {
            let mut code = 0u32;
            // SAFETY: a live process handle and a live out-parameter.
            if unsafe { GetExitCodeProcess(raw(process), &mut code) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Some(exit_of(code, we_killed.load(Ordering::Acquire))))
        }
        WAIT_TIMEOUT => Ok(None),
        _ => Err(io::Error::last_os_error()),
    }
}

impl Child {
    /// The child's pid.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    fn state(&self) -> std::sync::MutexGuard<'_, bool> {
        self.reaped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Wait for the exit until `deadline` (`None`: block): `Ok(None)` while it runs. The first exit seen marks the
    /// child reaped (later kills are refused; drop terminates nothing).
    pub fn wait(&self, deadline: Option<Instant>) -> io::Result<Option<ChildExit>> {
        let ms = deadline.map_or(INFINITE, ms_until);
        let r = exit_within(&self.handle, ms, &self.killed)?;
        if r.is_some() {
            *self.state() = true;
        }
        Ok(r)
    }

    /// Terminate the child's job with [`KILLED_EXIT`] (the child and anything it started). False once the exit was
    /// seen (nothing is signalled after it) or when the call fails.
    pub fn kill(&self) -> bool {
        let reaped = self.state();
        // The mutation check (never in a normal build): the reaped flag ignored. `a_reaped_child_is_never_killed`
        // must fail.
        if *reaped && !cfg!(mutant_child_reaped_ignored) {
            return false;
        }
        // The flag first: a waiter that sees the exit then reads it as our kill.
        self.killed.store(true, Ordering::Release);
        // SAFETY: our own job handle.
        let ok = unsafe { TerminateJobObject(raw(&self.job), KILLED_EXIT) } != 0;
        if !ok {
            self.killed.store(false, Ordering::Release);
        }
        ok
    }

    /// The child's own job (a caller's process listing: `QueryInformationJobObject`).
    pub fn job(&self) -> BorrowedHandle<'_> {
        self.job.as_handle()
    }

    /// The bytes of the child's stderr dropped because the pump's bounded queue was full, the oldest first (`childStderrDropped`):
    /// stderr never blocks the child, nor a control frame.
    pub fn stderr_dropped(&self) -> u64 {
        self.stderr_dropped.load(Ordering::Acquire)
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        // The mutation check (never in a normal build): drop neither kills nor waits.
        // `a_dropped_child_is_killed_unless_reaped` must fail.
        if cfg!(mutant_child_drop_no_kill) {
            return;
        }
        if !*self.state() {
            // SAFETY: our own job handle; then our own process handle, waited (bounded) for the exit.
            unsafe {
                TerminateJobObject(raw(&self.job), KILLED_EXIT);
                WaitForSingleObject(raw(&self.handle), 5_000);
            }
        }
    }
}

/// A scan child leading its own job (the group of unix): its pid, process handle and job.
#[derive(Debug)]
pub struct GroupLeader {
    pub(super) pid: u32,
    handle: OwnedHandle,
    job: OwnedHandle,
    reaped: bool,
    killed: std::sync::Arc<AtomicBool>,
    stderr_dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
}

/// Another thread's waiter of a [`GroupLeader`]'s exit (it does not reap).
#[derive(Debug)]
pub struct ExitWaiter {
    handle: OwnedHandle,
    killed: std::sync::Arc<AtomicBool>,
}

impl ExitWaiter {
    /// Block until the leader exits; its exit ([`ChildExit::Killed`] after our job kill).
    pub fn wait(&self) -> io::Result<ChildExit> {
        Ok(exit_within(&self.handle, INFINITE, &self.killed)?
            .expect("an infinite wait ends with the exit"))
    }
}

impl GroupLeader {
    /// The leader's pid.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The group's id: on Windows the leader's pid (its job is the group).
    pub fn pgid(&self) -> u32 {
        self.pid
    }

    /// The leader's exit if it has exited; `None` while it runs.
    pub fn has_exited(&self) -> io::Result<Option<ChildExit>> {
        exit_within(&self.handle, 0, &self.killed)
    }

    /// A waiter of the leader's exit, for another thread.
    pub fn exit_waiter(&self) -> ExitWaiter {
        ExitWaiter {
            handle: self
                .handle
                .try_clone()
                .expect("a process handle duplicates"),
            killed: self.killed.clone(),
        }
    }

    /// Terminate the group (the leader's job: every process in it) with [`KILLED_EXIT`]. Refused once reaped.
    pub fn kill_group(&self) -> Result<(), GroupKillError> {
        if self.reaped {
            return Err(GroupKillError::NotOurChild { pid: self.pid });
        }
        // The flag first: a waiter that sees the exit then reads it as our kill.
        self.killed.store(true, Ordering::Release);
        // SAFETY: our own job handle.
        if unsafe { TerminateJobObject(raw(&self.job), KILLED_EXIT) } == 0 {
            self.killed.store(false, Ordering::Release);
            return Err(GroupKillError::Os(
                io::Error::last_os_error().raw_os_error().unwrap_or(0),
            ));
        }
        Ok(())
    }

    /// Wait for the leader's exit and consume the handle.
    pub fn reap(mut self) -> io::Result<ChildExit> {
        let e = exit_within(&self.handle, INFINITE, &self.killed)?
            .expect("an infinite wait ends with the exit");
        self.reaped = true;
        Ok(e)
    }

    /// The group's job.
    pub fn job(&self) -> BorrowedHandle<'_> {
        self.job.as_handle()
    }

    /// The bytes of the leader's stderr the pump dropped (its bounded queue was full).
    pub fn stderr_dropped(&self) -> u64 {
        self.stderr_dropped.load(Ordering::Acquire)
    }

    /// The ids of the processes in the group's job now (the leader too, while it runs): the job's process list. No
    /// process leaves the job (it allows no breakaway), so these are every live process the leader started, at any
    /// depth: unix's process group and its descendants in one list.
    pub fn member_pids(&self) -> io::Result<Vec<u32>> {
        job_pids(&self.job)
    }
}

/// The ids of the processes in `job` (`JobObjectBasicProcessIdList`), the buffer grown to the job's count when it
/// was too small (a process started between two calls is retried, a bounded number of times).
fn job_pids(job: &OwnedHandle) -> io::Result<Vec<u32>> {
    const HEADER: usize =
        std::mem::size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>() - std::mem::size_of::<usize>();
    let mut cap = 64usize;
    for _ in 0..8 {
        // usize words: the structure's alignment; the header (two u32) then `cap` ids.
        let words = HEADER.div_ceil(std::mem::size_of::<usize>()) + cap;
        let mut buf = vec![0usize; words];
        let bytes = (words * std::mem::size_of::<usize>()) as u32;
        // SAFETY: our own job handle; `buf` is a live, writable, usize-aligned buffer of `bytes` bytes, the size
        // passed; the call writes at most that many and keeps no pointer.
        let ok = unsafe {
            QueryInformationJobObject(
                raw(job),
                JobObjectBasicProcessIdList,
                buf.as_mut_ptr().cast(),
                bytes,
                std::ptr::null_mut(),
            )
        };
        // SAFETY: the buffer starts with the structure's header, written by the call (or zero), and is aligned for it.
        let list = unsafe { &*(buf.as_ptr() as *const JOBOBJECT_BASIC_PROCESS_ID_LIST) };
        if ok == 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(ERROR_MORE_DATA as i32) {
                return Err(e);
            }
            cap = (list.NumberOfAssignedProcesses as usize).max(cap) + 16;
            continue;
        }
        let n = (list.NumberOfProcessIdsInList as usize).min(cap);
        let first = HEADER.div_ceil(std::mem::size_of::<usize>());
        return Ok(buf[first..first + n].iter().map(|&p| p as u32).collect());
    }
    Err(io::Error::other("the job's process list kept growing"))
}

/// How long [`poll_readable`] sleeps between two peeks.
const PEEK_SLICE: Duration = Duration::from_millis(5);

/// Whether the pipe read end `h` has bytes to read, or is at its end, within `timeout_ms` (0: look once): the Windows
/// counterpart of unix's `poll_readable`, for an anonymous pipe (which has no readiness wait). It peeks
/// (`PeekNamedPipe`, which never blocks) every 5 ms until then. A broken pipe (every write end closed) is ready:
/// the read that follows returns end of file.
pub fn poll_readable(h: BorrowedHandle<'_>, timeout_ms: i32) -> io::Result<bool> {
    use std::os::windows::io::AsRawHandle;
    let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms.max(0) as u32));
    loop {
        let mut avail: u32 = 0;
        // SAFETY: a live pipe handle, borrowed for the call; no buffer (size 0: only the count is read); `avail` is a
        // live out-parameter; the other out-parameters are null (not wanted).
        let ok = unsafe {
            PeekNamedPipe(
                h.as_raw_handle() as HANDLE,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut avail,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let e = io::Error::last_os_error();
            // The mutation check (never in a normal build): a broken pipe is not ready, so its reader never sees the
            // end. `a_broken_pipe_is_ready` must fail.
            if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32)
                && !cfg!(mutant_peek_broken_not_ready)
            {
                return Ok(true);
            }
            if e.raw_os_error() != Some(ERROR_BROKEN_PIPE as i32) {
                return Err(e);
            }
        } else if avail > 0 {
            return Ok(true);
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(false);
        }
        std::thread::sleep((deadline - now).min(PEEK_SLICE));
    }
}

impl Drop for GroupLeader {
    fn drop(&mut self) {
        if !self.reaped {
            // SAFETY: our own job handle; then our process handle, waited (bounded).
            unsafe {
                TerminateJobObject(raw(&self.job), KILLED_EXIT);
                WaitForSingleObject(raw(&self.handle), 5_000);
            }
        }
    }
}

impl Child {
    pub(super) fn identity(&self) -> PeerIdentity<'_> {
        PeerIdentity {
            pid: self.pid,
            process: self.handle.as_handle(),
            job: self.job.as_handle(),
            appcontainer: self.appcontainer.as_deref(),
            killed: &self.killed,
        }
    }
}

impl GroupLeader {
    pub(super) fn identity(&self) -> PeerIdentity<'_> {
        PeerIdentity {
            pid: self.pid,
            process: self.handle.as_handle(),
            job: self.job.as_handle(),
            appcontainer: None,
            killed: &self.killed,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The spawn
// ---------------------------------------------------------------------------------------------------------------------

/// A new job for one child: killed when its last handle closes, an unhandled exception ends its process (no
/// error-reporting box holds a crashed child), and no process leaves it (no breakaway limit: a process the child
/// starts with `CREATE_BREAKAWAY_FROM_JOB` is refused).
fn child_job() -> io::Result<OwnedHandle> {
    // SAFETY: an anonymous job with the default security; owned at once.
    let job = own(unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) })?;
    // SAFETY: an all-zero JOBOBJECT_EXTENDED_LIMIT_INFORMATION is valid; only the limit flags are set.
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    // The mutation check (never in a normal build): the job allows breakaway.
    // `a_process_of_the_job_cannot_break_away` must fail.
    let breakaway = if cfg!(mutant_job_breakaway_ok) {
        JOB_OBJECT_LIMIT_BREAKAWAY_OK
    } else {
        0
    };
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        | breakaway;
    // SAFETY: our job and a live structure of the class's size.
    if unsafe {
        SetInformationJobObject(
            raw(&job),
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(job)
}

/// One argument quoted for the C runtime's parser (`CommandLineToArgvW` rules): quotes around any argument with a
/// space, tab or quote (or an empty one), each quote escaped, backslashes before a quote (or the closing quote)
/// doubled.
fn quote_into(out: &mut Vec<u16>, arg: &OsStr) {
    let a: Vec<u16> = arg.encode_wide().collect();
    let needs = a.is_empty()
        || a.iter()
            .any(|&c| c == b' ' as u16 || c == b'\t' as u16 || c == b'"' as u16);
    if !needs {
        out.extend_from_slice(&a);
        return;
    }
    out.push(b'"' as u16);
    let mut slashes = 0usize;
    for &c in &a {
        if c == b'\\' as u16 {
            slashes += 1;
            continue;
        }
        if c == b'"' as u16 {
            out.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2 + 1));
        } else {
            out.extend(std::iter::repeat_n(b'\\' as u16, slashes));
        }
        slashes = 0;
        out.push(c);
    }
    out.extend(std::iter::repeat_n(b'\\' as u16, slashes * 2));
    out.push(b'"' as u16);
}

/// The command line: the program, then each argument, quoted.
fn command_line(program: &OsStr, args: &[OsString]) -> Vec<u16> {
    let mut v = Vec::new();
    quote_into(&mut v, program);
    for a in args {
        v.push(b' ' as u16);
        quote_into(&mut v, a);
    }
    v.push(0);
    v
}

/// The environment block: `k=v\0` per entry, then a final `\0` (an empty block is two NULs). A key with `=` or a NUL
/// anywhere is refused.
fn env_block(env: &[(OsString, OsString)]) -> io::Result<Vec<u16>> {
    let mut v = Vec::new();
    for (k, val) in env {
        let kw: Vec<u16> = k.encode_wide().collect();
        let vw: Vec<u16> = val.encode_wide().collect();
        // A key may begin with `=` (Windows' hidden per-drive current folders, `=C:=C:\dir`), never hold one
        // after its first character, never be empty, and nothing holds a NUL.
        let eq = b'=' as u16;
        if kw.is_empty()
            || kw.len() == 1 && kw[0] == eq
            || kw[1..].contains(&eq)
            || kw.contains(&0)
            || vw.contains(&0)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an environment entry Windows cannot carry",
            ));
        }
        v.extend(kw);
        v.push(b'=' as u16);
        v.extend(vw);
        v.push(0);
    }
    if v.is_empty() {
        v.push(0);
    }
    v.push(0);
    Ok(v)
}

/// The attribute list's buffer, deleted on every path.
struct AttrList(Vec<u8>);

impl AttrList {
    fn new(count: u32) -> io::Result<AttrList> {
        let mut size = 0usize;
        // SAFETY: the documented size query (a null list).
        unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), count, 0, &mut size) };
        let mut buf = vec![0u8; size];
        // SAFETY: a buffer of the size the query returned.
        if unsafe {
            InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), count, 0, &mut size)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(AttrList(buf))
    }

    fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }

    /// Add `attr` pointing at `value` (`size` bytes), which the caller keeps alive past `CreateProcessW`.
    fn set(&mut self, attr: usize, value: *const core::ffi::c_void, size: usize) -> io::Result<()> {
        // SAFETY: an initialized list; `value` lives past the spawn (the module contract).
        if unsafe {
            UpdateProcThreadAttribute(
                self.ptr(),
                0,
                attr,
                value,
                size,
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for AttrList {
    fn drop(&mut self) {
        // SAFETY: the list this guard initialized, deleted once.
        unsafe { DeleteProcThreadAttributeList(self.ptr()) };
    }
}

/// The mitigations of a plugin-hosting child (the image-load policy): no images from remote or low-label files, and
/// System32 first. The Microsoft-signed-only policy is not set: a plugin is not Microsoft-signed.
const CHILD_MITIGATIONS: u64 = (1 << 52) /* IMAGE_LOAD_NO_REMOTE_ALWAYS_ON */
    | (1 << 56) /* IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON */
    | (1 << 60) /* IMAGE_LOAD_PREFER_SYSTEM32_ALWAYS_ON */;

/// The most stderr bytes that wait for the caller ([`StderrQueue`]).
const STDERR_QUEUE: usize = 256 * 1024;

/// The child's stderr between the pump's two threads: at most [`STDERR_QUEUE`] bytes, however small the child's writes
/// are. When it is full the oldest bytes go: a program's last words say why it failed.
#[derive(Default)]
struct StderrQueue {
    /// The bytes, and whether the child's end has closed.
    waiting: std::sync::Mutex<(std::collections::VecDeque<u8>, bool)>,
    more: std::sync::Condvar,
}

impl StderrQueue {
    fn lock(&self) -> std::sync::MutexGuard<'_, (std::collections::VecDeque<u8>, bool)> {
        self.waiting.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Add `chunk` (at most [`STDERR_QUEUE`] bytes) and return how many older bytes had to go. Never blocks on the
    /// caller's reader.
    fn push(&self, chunk: &[u8]) -> u64 {
        let mut g = self.lock();
        // The mutation check (never in a normal build): a full queue blocks the pump (so the child's stderr, and then
        // the child, block). The flood test must fail.
        while cfg!(mutant_stderr_blocks) && g.0.len() + chunk.len() > STDERR_QUEUE {
            drop(g);
            std::thread::sleep(std::time::Duration::from_millis(1));
            g = self.lock();
        }
        let over = (g.0.len() + chunk.len()).saturating_sub(STDERR_QUEUE);
        g.0.drain(..over);
        g.0.extend(chunk);
        self.more.notify_one();
        over as u64
    }

    /// The child's end has closed: [`StderrQueue::take`] gives what is left, then nothing.
    fn close(&self) {
        self.lock().1 = true;
        self.more.notify_one();
    }

    /// Everything that waits, into `out`; waits for some. False once the queue is closed and empty.
    fn take(&self, out: &mut Vec<u8>) -> bool {
        out.clear();
        let g = self.lock();
        let mut g = self
            .more
            .wait_while(g, |(bytes, closed)| bytes.is_empty() && !*closed)
            .unwrap_or_else(|p| p.into_inner());
        out.extend(g.0.drain(..));
        !out.is_empty()
    }
}

/// The spawn: `s` with `end`'s pipe name as its first argument, in a job of its own, suspended until its job
/// membership is verified. Every failure after the process exists terminates it before it runs.
/// The child's stderr, pumped: connect the stderr pipe, run the channel's peer check (a refusal terminates the
/// child's job, as our kill), then read it into a bounded queue ([`StderrQueue`]) that a second thread writes to `sink`.
/// A full queue drops its oldest bytes and counts them in `dropped`: the child's stderr never blocks the child, nor any
/// control frame. Both threads end when the child's end closes.
#[allow(clippy::too_many_arguments)]
fn pump_stderr(
    server: OwnedHandle,
    pid: u32,
    process: OwnedHandle,
    job: OwnedHandle,
    appcontainer: Option<Vec<u8>>,
    killed: std::sync::Arc<AtomicBool>,
    mut sink: Box<dyn std::io::Write + Send>,
    dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
) {
    use crate::channel::windows::{REGISTRATION, connect, peer_check};
    std::thread::Builder::new()
        .name("child-stderr".into())
        .spawn(move || {
            if connect(
                &server,
                Some(process.as_handle()),
                Instant::now() + REGISTRATION,
            )
            .is_err()
            {
                return; // the child never opened its stderr: nothing to pump
            }
            let who = PeerIdentity {
                pid,
                process: process.as_handle(),
                job: job.as_handle(),
                appcontainer: appcontainer.as_deref(),
                killed: &killed,
            };
            // The channel's own peer check (its squatter test and mutant cover this function).
            if peer_check(&server, Some(who)).is_err() {
                terminate_job(job.as_handle(), &killed);
                return;
            }
            let pipe = match crate::channel::windows::pump_pipe(server) {
                Ok(p) => p,
                Err(_) => return,
            };
            let queue = std::sync::Arc::new(StderrQueue::default());
            let taken = queue.clone();
            let writer = std::thread::spawn(move || {
                let mut out = Vec::new();
                while taken.take(&mut out) {
                    if sink.write_all(&out).is_err() {
                        break;
                    }
                }
            });
            let mut buf = vec![0u8; 4096];
            loop {
                match pipe.read_chunk(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        dropped.fetch_add(queue.push(&buf[..n]), Ordering::AcqRel);
                    }
                }
            }
            queue.close();
            let _ = writer.join();
        })
        .map(|_| ())
        .unwrap_or(());
}

fn spawn_into_job(
    s: &Spawn<'_>,
    end: crate::channel::ChildEnd,
    stderr_name: &OsStr,
    sandbox: Option<(&[u8], &std::path::Path)>,
) -> io::Result<(u32, OwnedHandle, OwnedHandle)> {
    if !s.program.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the program's path is not absolute",
        ));
    }
    let job = child_job()?;
    let mut args = Vec::with_capacity(s.args.len() + 1);
    args.push(end.pipe_name().to_owned());
    args.push(stderr_name.to_owned());
    args.extend(s.args.iter().cloned());
    let mut cmd = command_line(s.program.as_os_str(), &args);
    let env = env_block(s.env)?;
    let app = wide(s.program.as_os_str());

    let job_value: HANDLE = raw(&job);
    let mitigations: u64 = CHILD_MITIGATIONS;
    // The sandbox's SECURITY_CAPABILITIES: its AppContainer SID and **no capability**. The mutation check (never in
    // a normal build) grants one (internetClient); `a_sandboxed_child_has_no_capability` must fail.
    // internetClient's SID: authority 15, sub-authorities 3 and 1.
    let mut cap_sid: Vec<u8> = vec![1, 2, 0, 0, 0, 0, 0, 15, 3, 0, 0, 0, 1, 0, 0, 0];
    let mut cap = windows_sys::Win32::Security::SID_AND_ATTRIBUTES {
        Sid: cap_sid.as_mut_ptr().cast(),
        Attributes: windows_sys::Win32::System::SystemServices::SE_GROUP_ENABLED as u32,
    };
    let caps = sandbox.map(
        |(sid, _)| windows_sys::Win32::Security::SECURITY_CAPABILITIES {
            AppContainerSid: sid.as_ptr() as *mut _,
            Capabilities: if cfg!(mutant_sandbox_capability) {
                &mut cap
            } else {
                std::ptr::null_mut()
            },
            CapabilityCount: u32::from(cfg!(mutant_sandbox_capability)),
            Reserved: 0,
        },
    );
    let cwd = sandbox.map(|(_, dir)| wide(dir.as_os_str()));
    let mut attrs = AttrList::new(if caps.is_some() { 3 } else { 2 })?;
    if let Some(c) = caps.as_ref() {
        attrs.set(
            windows_sys::Win32::System::Threading::PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES
                as usize,
            (c as *const windows_sys::Win32::Security::SECURITY_CAPABILITIES).cast(),
            std::mem::size_of::<windows_sys::Win32::Security::SECURITY_CAPABILITIES>(),
        )?;
    }
    // The mutation check (never in a normal build): the job is not given, so the child runs outside it; the
    // membership check below is skipped too. `a_child_runs_inside_its_own_job` must fail.
    if !cfg!(mutant_spawn_outside_job) {
        attrs.set(
            PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
            (&job_value as *const HANDLE).cast(),
            std::mem::size_of::<HANDLE>(),
        )?;
    }
    attrs.set(
        PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY as usize,
        (&mitigations as *const u64).cast(),
        std::mem::size_of::<u64>(),
    )?;

    // SAFETY: an all-zero STARTUPINFOEXW is valid; its size, the attribute list and null standard handles are set.
    let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.lpAttributeList = attrs.ptr();
    // SAFETY: an all-zero PROCESS_INFORMATION is a valid out-parameter.
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: NUL-terminated application name, a mutable command line, an environment block and the startup info,
    // all alive past the call; no handle is inherited.
    let ok = unsafe {
        CreateProcessW(
            app.as_ptr(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_SUSPENDED
                | EXTENDED_STARTUPINFO_PRESENT
                | CREATE_UNICODE_ENVIRONMENT
                | CREATE_NO_WINDOW,
            env.as_ptr().cast(),
            cwd.as_ref().map_or(std::ptr::null(), |c| c.as_ptr()),
            &si.StartupInfo,
            &mut pi,
        )
    };
    drop(attrs);
    if ok == 0 {
        // The mutation check (never in a normal build): the child's job leaks on this failure.
        // `a_failed_spawn_leaks_no_handle` must fail.
        if cfg!(mutant_spawn_leaks_job) {
            std::mem::forget(job);
        }
        return Err(io::Error::last_os_error());
    }
    // The handles, owned at once (each wrapped as it is returned; a failure to own the process closes the thread).
    let thread = own(pi.hThread);
    let process = own(pi.hProcess)?;
    let fail = |e: io::Error| {
        // SAFETY: our process handle; the child has not run (still suspended).
        unsafe { TerminateProcess(raw(&process), KILLED_EXIT) };
        e
    };
    let thread = thread.map_err(fail)?;
    let mut in_job = 0;
    // SAFETY: our process and job handles and a live out-parameter.
    let checked = unsafe { IsProcessInJob(raw(&process), raw(&job), &mut in_job) } != 0;
    if !cfg!(mutant_spawn_outside_job) && (!checked || in_job == 0) {
        // The attribute was refused (an old build): assign it now, before it runs.
        // SAFETY: our job and process handles.
        if unsafe { AssignProcessToJobObject(raw(&job), raw(&process)) } == 0 {
            return Err(fail(io::Error::last_os_error()));
        }
    }
    // SAFETY: our thread handle of the suspended child.
    if unsafe { ResumeThread(raw(&thread)) } == u32::MAX {
        return Err(fail(io::Error::last_os_error()));
    }
    Ok((pi.dwProcessId, process, job))
}

/// The spawn and its stderr pump: the child's job, process and pid, with the pump started on `sink`.
#[allow(clippy::type_complexity)]
fn spawn_pumped(
    s: &Spawn<'_>,
    end: crate::channel::ChildEnd,
    sink: Box<dyn std::io::Write + Send>,
    sandbox: Option<(&[u8], &std::path::Path)>,
) -> io::Result<(
    u32,
    OwnedHandle,
    OwnedHandle,
    std::sync::Arc<AtomicBool>,
    std::sync::Arc<std::sync::atomic::AtomicU64>,
)> {
    let (server, name) = crate::channel::windows::stderr_pipe(
        crate::channel::windows::DEFAULT_PREFIX,
        sandbox.map(|(sid, _)| sid),
    )?;
    let (pid, handle, job) = spawn_into_job(s, end, &name, sandbox)?;
    let killed = std::sync::Arc::new(AtomicBool::new(false));
    let dropped = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    pump_stderr(
        server,
        pid,
        handle.try_clone()?,
        job.try_clone()?,
        sandbox.map(|(sid, _)| sid.to_vec()),
        killed.clone(),
        sink,
        dropped.clone(),
    );
    Ok((pid, handle, job, killed, dropped))
}

/// The portable spawn on Windows: `s` with `end`'s pipe name as its first argument and its stderr pipe's name as
/// the second, in its own job, no handle inherited (no standard handles), suspended until its job is verified. The
/// child's stderr (once it calls `channel::windows::redirect_stderr`) is pumped to this process's stderr.
#[allow(clippy::disallowed_methods)] // stderr is the pump's sink, written on its own thread, never a realtime one
pub fn spawn_child(s: &Spawn<'_>, end: crate::channel::ChildEnd) -> io::Result<Child> {
    let (pid, handle, job, killed, stderr_dropped) =
        spawn_pumped(s, end, Box::new(std::io::stderr()), None)?;
    Ok(Child {
        pid,
        handle,
        job,
        reaped: Mutex::new(false),
        killed,
        stderr_dropped,
        appcontainer: None,
    })
}

/// The portable group spawn on Windows: as [`spawn_child`], the job being the group; its stderr is pumped to
/// `stderr` (a pipe's write end, for the capture) or to this process's stderr.
#[allow(clippy::disallowed_methods)] // stderr is the pump's sink, written on its own thread, never a realtime one
pub fn spawn_group(
    s: &Spawn<'_>,
    end: crate::channel::ChildEnd,
    stderr: Option<&std::io::PipeWriter>,
) -> io::Result<GroupLeader> {
    let sink: Box<dyn std::io::Write + Send> = match stderr {
        Some(w) => Box::new(w.try_clone()?),
        None => Box::new(std::io::stderr()),
    };
    let (pid, handle, job, killed, stderr_dropped) = spawn_pumped(s, end, sink, None)?;
    Ok(GroupLeader {
        pid,
        handle,
        job,
        reaped: false,
        killed,
        stderr_dropped,
    })
}

/// The sandboxed spawn: as [`spawn_child`], inside `sandbox`'s AppContainer with **no capability**, `cwd` (the
/// child's own folder, inside the sandbox's root) as its current directory, and its stderr pipe granted to the
/// sandbox's SID. The channel must be made for the same sandbox (`channel::windows::channel_pair_with(prefix,
/// Some(sandbox.sid()))`), and its bind then also requires the child's token to be this AppContainer. The program
/// (and any plugin) must be granted to the sandbox ([`Sandbox::grant`]) before the spawn.
#[allow(clippy::disallowed_methods)] // stderr is the pump's sink, written on its own thread, never a realtime one
pub fn spawn_sandboxed_child(
    s: &Spawn<'_>,
    end: crate::channel::ChildEnd,
    sandbox: &Sandbox,
    cwd: &std::path::Path,
) -> io::Result<Child> {
    // Windows derives an AppContainer's own folders from these two: without them `CreateProcessW` fails with 203
    // (`ERROR_ENVVAR_NOT_FOUND`), measured. Refused here, with the reason.
    for k in ["USERPROFILE", "LOCALAPPDATA"] {
        if !s.env.iter().any(|(n, _)| n.eq_ignore_ascii_case(k)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a sandboxed child's environment needs {k} (Windows derives its AppContainer folders from it)"
                ),
            ));
        }
    }
    let (pid, handle, job, killed, stderr_dropped) = spawn_pumped(
        s,
        end,
        Box::new(std::io::stderr()),
        Some((sandbox.sid(), cwd)),
    )?;
    Ok(Child {
        pid,
        handle,
        job,
        reaped: Mutex::new(false),
        killed,
        stderr_dropped,
        appcontainer: Some(sandbox.sid().to_vec()),
    })
}

// ---------------------------------------------------------------------------------------------------------------------
// The log's folder and file calls (the twins of `process::unix`'s)
// ---------------------------------------------------------------------------------------------------------------------

/// Open a folder by absolute path as a held folder (`dirfd`'s access), refusing a reparse point at its last component.
fn open_dir_path(path: &std::path::Path) -> io::Result<OwnedHandle> {
    open_dir_path_as(
        path,
        crate::dirfd::DIR_ACCESS | windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE,
    )
}

/// The access a folder the caller only passes through is opened with: list, traverse, read attributes, synchronize.
/// No write right: [`open_read_nofollow_nonblocking`] reads one file of its parent, which a standard user may not
/// write (`C:\Program Files`).
const WALK_ACCESS: u32 = windows_sys::Win32::Storage::FileSystem::FILE_LIST_DIRECTORY
    | windows_sys::Win32::Storage::FileSystem::FILE_TRAVERSE
    | windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES
    | windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;

#[cfg(test)]
thread_local! {
    /// The test seam: while it holds a list, the access mask each folder open by path of this thread asks for.
    static DIR_OPENS: std::cell::RefCell<Option<Vec<u32>>> = const { std::cell::RefCell::new(None) };
}

/// Report one folder open's access mask to the test seam.
#[cfg(test)]
fn note_dir_access(access: u32) {
    DIR_OPENS.with(|r| {
        if let Some(v) = r.borrow_mut().as_mut() {
            v.push(access);
        }
    });
}

/// Outside tests nothing is recorded.
#[cfg(not(test))]
#[inline]
fn note_dir_access(_access: u32) {}

/// Open a folder by absolute path with `access`, refusing a reparse point at its last component.
fn open_dir_path_as(path: &std::path::Path, access: u32) -> io::Result<OwnedHandle> {
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileAttributesW, OPEN_EXISTING,
    };
    note_dir_access(access);
    let w = wide(path.as_os_str());
    // SAFETY: a NUL-terminated path; owned at once.
    let h = own(unsafe {
        CreateFileW(
            w.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    })?;
    // SAFETY: a NUL-terminated path.
    let a = unsafe { GetFileAttributesW(w.as_ptr()) };
    if a == u32::MAX || a & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(io::Error::new(io::ErrorKind::NotADirectory, "not a folder"));
    }
    if a & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::from_raw_os_error(
            windows_sys::Win32::Foundation::ERROR_STOPPED_ON_SYMLINK as i32,
        ));
    }
    Ok(h)
}

/// An explicit log folder (the app's choice, never derived from the user's folders): absolute, existing, with no
/// link anywhere on it (its canonical path is itself), opened as a held folder. Nothing is created: the app owns it.
pub fn resolve_explicit_dir(
    dir: &std::path::Path,
) -> Result<(OwnedHandle, std::path::PathBuf), crate::Error> {
    let refused = |why: String| crate::Error::Refused(why);
    if !dir.is_absolute() {
        return Err(refused(format!(
            "{} is not an absolute path",
            dir.display()
        )));
    }
    let canon =
        std::fs::canonicalize(dir).map_err(|e| refused(format!("{}: {e}", dir.display())))?;
    // `canonicalize` answers in the extended form; compare both sides without it, case-insensitively (NTFS names
    // are), and without a trailing separator.
    let plain = |p: &std::path::Path| {
        p.to_string_lossy()
            .trim_start_matches(r"\\?\")
            .trim_end_matches('\\')
            .to_lowercase()
    };
    if plain(&canon) != plain(dir) {
        return Err(refused(format!(
            "{} is not canonical (a link, a short name or a relative part on it): {}",
            dir.display(),
            canon.display()
        )));
    }
    let h = open_dir_path(dir).map_err(|e| refused(format!("{}: {e}", dir.display())))?;
    Ok((h, dir.to_path_buf()))
}

/// The log folder derived from a home (`%LOCALAPPDATA%\<app>\Logs`): **not yet on Windows**. Until the Windows guard
/// (the live folders and the lab home) is settled, a Windows log takes an explicit folder only
/// ([`resolve_explicit_dir`]).
pub fn resolve_dir(
    home: &std::path::Path,
) -> Result<(OwnedHandle, std::path::PathBuf), crate::Error> {
    let _ = home;
    Err(crate::Error::Refused(
        "a log folder derived from a home is not available on Windows yet (an explicit folder only)".into(),
    ))
}

/// Open the folder `name` in `parent` (or the absolute `name`), not following a link.
pub fn open_dir_nofollow(
    parent: Option<BorrowedHandle<'_>>,
    name: &std::path::Path,
) -> io::Result<OwnedHandle> {
    match parent {
        Some(p) => {
            let n = name.to_str().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "a folder name that is not UTF-8",
                )
            })?;
            crate::dirfd::open_dir(p, n)
        }
        None => open_dir_path(name),
    }
}

/// The byte the `flock` twin locks: the last of the 64-bit range, far past any data. Windows byte-range locks are
/// mandatory, so a lock on real data would stop every other handle from reading it (a viewer tailing the live log);
/// a lock past the end still reads busy to another handle and blocks no read.
const LOCK_OFFSET: u64 = u64::MAX - 1;

/// The `flock(LOCK_EX | LOCK_NB)` twin: `LockFileEx(EXCLUSIVE | FAIL_IMMEDIATELY)` on [`LOCK_OFFSET`]. True when this
/// handle now holds it (another handle holding it reads busy).
pub fn flock_exclusive_nonblocking(f: BorrowedHandle<'_>) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
    };
    // SAFETY: an all-zero OVERLAPPED is valid; its offset is set to the lock's byte.
    let mut ov: windows_sys::Win32::System::IO::OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.Anonymous.Anonymous.Offset = LOCK_OFFSET as u32;
    ov.Anonymous.Anonymous.OffsetHigh = (LOCK_OFFSET >> 32) as u32;
    // The mutation check (never in a normal build): the lock always reads free.
    // `a_held_file_reads_busy_to_another_handle` must fail.
    if cfg!(mutant_flock_always_free) {
        return true;
    }
    // SAFETY: a live file handle and a live OVERLAPPED; the call does not complete asynchronously (a synchronous
    // handle, FAIL_IMMEDIATELY).
    unsafe {
        LockFileEx(
            f.as_raw_handle_value(),
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut ov,
        ) != 0
    }
}

/// The `flock(LOCK_UN)` twin: release the lock's byte.
pub fn flock_unlock(f: BorrowedHandle<'_>) {
    use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
    // SAFETY: an all-zero OVERLAPPED is valid; its offset is set to the lock's byte.
    let mut ov: windows_sys::Win32::System::IO::OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.Anonymous.Anonymous.Offset = LOCK_OFFSET as u32;
    ov.Anonymous.Anonymous.OffsetHigh = (LOCK_OFFSET >> 32) as u32;
    // SAFETY: a live file handle and a live OVERLAPPED.
    unsafe { UnlockFileEx(f.as_raw_handle_value(), 0, 1, 0, &mut ov) };
}

/// `getentropy`'s twin: `buf` filled from the system's preferred random source.
pub fn getentropy(buf: &mut [u8]) -> Result<(), crate::Error> {
    for chunk in buf.chunks_mut(8) {
        let v = crate::win::random_u64().map_err(crate::Error::Os)?;
        chunk.copy_from_slice(&v.to_le_bytes()[..chunk.len()]);
    }
    Ok(())
}

/// Open an absolute path for reading, refusing a reparse point (the tests' read of a held file). The parent folder is
/// opened with walk access only (list, traverse, read attributes, synchronize): reading one file asks no write right
/// of its folder, so a file in a folder the caller can't write (`C:\Program Files`) opens.
pub fn open_read_nofollow_nonblocking(path: &std::path::Path) -> io::Result<std::fs::File> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    // The mutation check (never in a normal build): the parent asks the held-folder access.
    // `the_read_parent_is_opened_with_walk_access_only` must fail.
    let access = if cfg!(mutant_read_parent_full_access) {
        crate::dirfd::DIR_ACCESS | windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE
    } else {
        WALK_ACCESS
    };
    let dir = open_dir_path_as(parent, access)?;
    crate::dirfd::open_read(dir.as_handle(), name)
}

/// `TerminateProcess` of this process with `code` (the unix `sigkill_self`).
pub fn terminate_self(code: u32) -> ! {
    // SAFETY: the pseudo-handle of this process.
    unsafe {
        TerminateProcess(
            windows_sys::Win32::System::Threading::GetCurrentProcess(),
            code,
        )
    };
    unreachable!("TerminateProcess of this process returned")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handle_count() -> u32 {
        let mut n = 0u32;
        // SAFETY: the pseudo-handle of this process and a live out-parameter.
        unsafe {
            windows_sys::Win32::System::Threading::GetProcessHandleCount(
                windows_sys::Win32::System::Threading::GetCurrentProcess(),
                &mut n,
            )
        };
        n
    }

    /// The spawn's failure paths leak no handle: a program that does not exist fails `CreateProcessW` after the
    /// job, the attribute list and the channel exist, 50 times, and the process's handle count is where it was.
    /// `--cfg mutant_spawn_leaks_job` must fail this.
    #[test]
    fn a_failed_spawn_leaks_no_handle() {
        let missing = std::env::temp_dir().join("runecraft-ipc-no-such-program.exe");
        let warm = |n: usize| {
            for _ in 0..n {
                let (_p, c) = crate::channel::channel_pair().unwrap();
                let r = spawn_child(&Spawn::new(&missing, &[], &[]), c);
                assert!(r.is_err());
            }
        };
        warm(5); // the first calls load what they load once
        let before = handle_count();
        warm(50);
        let after = handle_count();
        // The count is process-wide and other tests run beside this one: a slack of 10 absorbs them, and the mutant's
        // leak (one job per spawn, 50) still turns this red.
        assert!(after <= before + 10, "handles leaked: {before} -> {after}");
    }

    #[test]
    fn the_exit_codes_map_killed_first() {
        assert_eq!(exit_of(KILLED_EXIT, true), ChildExit::Killed);
        assert_eq!(
            exit_of(KILLED_EXIT, false),
            ChildExit::Exited(KILLED_EXIT as i32),
            "not ours: an exit"
        );
        assert_eq!(
            exit_of(0xC000_0409, true),
            ChildExit::Exception(0xC000_0409)
        );
        assert_eq!(
            exit_of(0xC000_0005, false),
            ChildExit::Exception(0xC000_0005)
        );
        assert_eq!(exit_of(0, false), ChildExit::Exited(0));
        assert_eq!(exit_of(3, true), ChildExit::Exited(3));
        const { assert!(KILLED_EXIT < 0xC000_0000 && KILLED_EXIT & (1 << 29) != 0) };
    }

    #[test]
    fn arguments_quote_as_the_c_runtime_parses_them() {
        let q = |s: &str| {
            let mut v = Vec::new();
            quote_into(&mut v, OsStr::new(s));
            String::from_utf16(&v).unwrap()
        };
        assert_eq!(q("plain"), "plain");
        assert_eq!(q(""), "\"\"");
        assert_eq!(q("a b"), "\"a b\"");
        assert_eq!(q(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(q(r"C:\dir with space\"), r#""C:\dir with space\\""#);
        assert_eq!(q(r"\\.\pipe\x"), r"\\.\pipe\x");
    }

    #[test]
    fn an_environment_block_is_exact_and_refuses_what_windows_cannot_carry() {
        let e = [
            (OsString::from("A"), OsString::from("1")),
            (OsString::from("B"), OsString::from("")),
        ];
        let b = env_block(&e).unwrap();
        assert_eq!(String::from_utf16(&b).unwrap(), "A=1\0B=\0\0");
        assert_eq!(env_block(&[]).unwrap(), vec![0, 0]);
        assert!(env_block(&[(OsString::from("A=B"), OsString::from("1"))]).is_err());
        // the per-drive current folder entries an Explorer-launched process carries
        let drive = [(OsString::from("=C:"), OsString::from(r"C:\dir"))];
        assert_eq!(
            String::from_utf16(&env_block(&drive).unwrap()).unwrap(),
            "=C:=C:\\dir\0\0"
        );
        assert!(env_block(&[(OsString::from("="), OsString::from("1"))]).is_err());
        assert!(env_block(&[(OsString::from(""), OsString::from("1"))]).is_err());
    }

    /// Runs `f` with the folder-open test seam on: what it returns, and the access mask each folder open by path asked
    /// for.
    fn recorded<T>(f: impl FnOnce() -> T) -> (T, Vec<u32>) {
        DIR_OPENS.with(|r| *r.borrow_mut() = Some(Vec::new()));
        let out = f();
        let got = DIR_OPENS
            .with(|r| r.borrow_mut().take())
            .unwrap_or_default();
        (out, got)
    }

    /// The parent of the file `open_read_nofollow_nonblocking` reads is opened with the walk mask only (read through
    /// the test seam, so it holds elevated too, where nothing is denied). `--cfg mutant_read_parent_full_access` must
    /// fail this.
    #[test]
    fn the_read_parent_is_opened_with_walk_access_only() {
        use std::io::Read;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_TRAVERSE, SYNCHRONIZE,
        };
        assert_eq!(
            WALK_ACCESS,
            FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE
        );
        let d = std::env::temp_dir().join(format!("rc-read-parent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let d = std::fs::canonicalize(&d).unwrap();
        std::fs::write(d.join("f.txt"), b"abc").unwrap();
        let (f, got) = recorded(|| open_read_nofollow_nonblocking(&d.join("f.txt")));
        assert_eq!(got, [WALK_ACCESS], "{got:#x?}");
        let mut s = String::new();
        f.unwrap().read_to_string(&mut s).unwrap();
        assert_eq!(s, "abc");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A read-only file in a folder a standard user can't write (`%SystemRoot%\System32`) opens for reading, where the
    /// machine has one. It passes elevated too; the test above is the one that guards the fix.
    #[test]
    fn a_file_in_a_folder_the_caller_cannot_write_opens_for_reading() {
        use std::io::Read;
        let Some(root) = std::env::var_os("SystemRoot") else {
            return;
        };
        let dll = std::path::PathBuf::from(root)
            .join("System32")
            .join("kernel32.dll");
        if !dll.exists() {
            return;
        }
        let mut head = [0u8; 2];
        open_read_nofollow_nonblocking(&dll)
            .unwrap()
            .read_exact(&mut head)
            .unwrap();
        assert_eq!(&head, b"MZ");
    }
}
