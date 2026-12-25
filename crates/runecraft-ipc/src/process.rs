//! POSIX / Darwin process calls of the cross-process floor: the parent watch and signals, a child's spawn (with the
//! mach registration window) and its exit, the process group of a scan child and its kill, process listings, `poll`,
//! descriptor 3 of a supervised child.
//!
//! SAFETY contract of this module: every function takes only owned Rust values or borrowed file descriptors that the
//! caller keeps open for the duration of the call; every buffer passed to the C side is a live Rust allocation whose
//! length is passed with it; nothing returned to the caller borrows C memory (strings are copied out before the call's
//! buffer goes away); no function retains a pointer after it returns.

#[cfg(all(unix, not(loom)))]
use std::os::fd::AsFd;
use std::path::Path;
#[cfg(unix)]
use std::sync::atomic::AtomicBool;

/// The unix-only calls (the spawn by descriptor, the raw-pid waits, descriptor 3, the log's file calls) and the unix
/// extension of [`GroupLeader`].
#[cfg(unix)]
pub mod unix;
#[cfg(all(unix, not(loom)))]
use unix::{spawn_stdio_only, spawn_stdio_only_in_group};
/// The bodies that macOS and Linux share.
#[cfg(unix)]
mod posix;
#[cfg(any(test, feature = "test-ledger"))]
#[cfg(unix)]
use posix::ledger;
#[cfg(unix)]
use posix::signal_pid;
/// The macOS extension of the spawn: route B's mach registration window.
#[cfg(all(target_os = "macos", not(loom)))]
pub mod macos;
/// The spawn that they share.
#[cfg(all(unix, not(loom)))]
mod spawn;
/// What each of the two does its own way: the spawn's descriptors, the process queries.
#[cfg_attr(target_os = "macos", path = "process/darwin.rs")]
#[cfg_attr(target_os = "linux", path = "process/linux.rs")]
#[cfg(unix)]
mod sys;

#[cfg(unix)]
/// This process's parent pid now (`getppid`; 1 once the parent died and launchd adopted us).
pub fn parent_pid() -> u32 {
    // SAFETY: getppid has no preconditions and cannot fail.
    unsafe { libc::getppid() as u32 }
}

#[cfg(unix)]
/// The parent a process was started by, read once, on the first line of `main`: a parent read after set-up
/// is wrong when the parent died during it (the kernel has reparented us by then, so the read returns the new parent
/// and an exit-with-parent watch on it never fires). Only for a process that must exit with its parent (a supervised
/// child, or a program under its exit-with-parent mode): [`EntryParent::gone`] also counts launchd (pid 1) as gone,
/// which is wrong for a process launchd itself started.
///
/// On Linux an orphan is adopted by the nearest subreaper (such as `systemd --user`) or `init`, not always pid 1, so
/// [`EntryParent::read`] also records whether this process was adopted before it ran: its entry parent is in another
/// session and it leads no session of its own (a live parent shares its child's session; an adopter is in its own).
/// [`EntryParent::gone`] counts that as gone. Any `/proc` read or parse error is "not adopted". The false positive,
/// accepted as launchd's is: a live parent that moved itself to another session after the spawn reads as gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryParent(u32, #[cfg(target_os = "linux")] bool);

#[cfg(unix)]
impl EntryParent {
    /// Read the parent now. Call it before any set-up the parent could die during.
    pub fn read() -> EntryParent {
        sys::entry_parent(parent_pid())
    }

    /// The pid read at entry.
    pub fn pid(self) -> u32 {
        self.0
    }

    /// The parent is gone ([`parent_gone`] of the entry read and our parent now; on Linux, also adopted at entry).
    pub fn gone(self) -> bool {
        sys::adopted_at_entry(self) || parent_gone(self.0, parent_pid())
    }

    /// Our parent now differs from the entry read (launchd as the entry parent is not taken as gone). Only for a
    /// caller's own mutation checks, which switch the launchd rule of [`EntryParent::gone`] off.
    #[doc(hidden)]
    pub fn changed(self) -> bool {
        parent_pid() != self.0
    }
}

#[cfg(unix)]
/// Whether a parent read as `at_entry` is gone when our parent is `now`: it changed, or it is launchd (pid 1). macOS
/// reparents every orphan to launchd, so a process orphaned before `main` ran starts with 1 as its parent: no later
/// change shows that death. For an exit-with-parent process only (see [`EntryParent`]).
pub fn parent_gone(at_entry: u32, now: u32) -> bool {
    // The mutation check (never in a normal build): `--cfg mutant_entry_parent_launchd_alive` drops the launchd
    // rule; this module's `a_parent_is_gone_once_changed_or_launchd` and the callers' orphan tests must fail.
    now != at_entry || (now == 1 && !cfg!(mutant_entry_parent_launchd_alive))
}

#[cfg(unix)]
/// Whether a process with this pid exists now (`kill(pid, 0)`: no signal is delivered). A probe of a pid this process
/// did not spawn (a supervised child's watch of its parent); the answer may be stale by the time it returns.
///
/// ```
/// assert!(runecraft_ipc::process::pid_exists(std::process::id()));
/// ```
///
/// The raw signals stay inside the crate: none of them compiles outside it.
///
/// ```compile_fail
/// runecraft_ipc::process::sigkill(std::process::id());
/// ```
///
/// ```compile_fail
/// runecraft_ipc::process::signal_pid(std::process::id(), 0);
/// ```
///
/// ```compile_fail
/// runecraft_ipc::process::sigterm(std::process::id());
/// ```
pub fn pid_exists(pid: u32) -> bool {
    signal_pid(pid, 0)
}

/// How a child ended (`waitpid`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChildExit {
    /// Exited with this status.
    Exited(i32),
    /// Ended by this signal.
    Signaled(i32),
    /// Ended by an unhandled exception with this code (Windows' NTSTATUS). Never produced on macOS or Linux; every
    /// caller reads it as a crash.
    Exception(u32),
    /// Ended by our own kill: on unix a `SIGKILL` exit of a [`Child`] that [`Child::kill`] signalled,
    /// or of a [`GroupLeader`] whose group [`GroupLeader::kill_group`] SIGKILLed while it ran. A SIGKILL this process
    /// did not send stays [`ChildExit::Signaled`]. Windows maps its private kill exit code here, never an NTSTATUS.
    Killed,
}

/// The Windows bodies (the Windows port's file; not built until it is written).
#[cfg(windows)]
pub mod windows;
#[cfg(windows)]
pub use windows::{Child, ExitWaiter, GroupLeader, spawn_child, spawn_group};

/// What to spawn: the program, its arguments and its whole environment (nothing is inherited).
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Spawn<'a> {
    /// The program's absolute path.
    pub program: &'a Path,
    /// Its arguments (argv[1..]).
    pub args: &'a [std::ffi::OsString],
    /// Its environment, exactly.
    pub env: &'a [(std::ffi::OsString, std::ffi::OsString)],
}

impl<'a> Spawn<'a> {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(
        program: &'a Path,
        args: &'a [std::ffi::OsString],
        env: &'a [(std::ffi::OsString, std::ffi::OsString)],
    ) -> Spawn<'a> {
        Spawn { program, args, env }
    }
}

/// Who a channel end may be bound to: a process this process spawned and still owns, a [`Child`] or a
/// [`GroupLeader`]. Sealed: a pid alone never binds (`ParentEnd::bind`), so a channel is only ever bound to our child.
///
/// ```compile_fail
/// let (p, _c) = runecraft_ipc::channel::channel_pair().unwrap();
/// let _ = p.bind(&4242u32);
/// ```
pub trait ChildIdentity: sealed::Sealed {
    /// The child's pid.
    fn child_pid(&self) -> u32;
    /// What the Windows peer check knows of the child (its handle, its job, its sandbox); `None` for a made-up peer,
    /// which therefore never passes the check.
    #[cfg(windows)]
    #[doc(hidden)]
    fn peer_identity(&self) -> Option<crate::channel::windows::PeerIdentity<'_>> {
        None
    }
}

mod sealed {
    /// The seal of [`super::ChildIdentity`].
    pub trait Sealed {}
}

impl sealed::Sealed for Child {}
impl ChildIdentity for Child {
    fn child_pid(&self) -> u32 {
        self.pid
    }
    #[cfg(windows)]
    fn peer_identity(&self) -> Option<crate::channel::windows::PeerIdentity<'_>> {
        Some(self.identity())
    }
}

impl sealed::Sealed for GroupLeader {}
impl ChildIdentity for GroupLeader {
    fn child_pid(&self) -> u32 {
        self.pid
    }
    #[cfg(windows)]
    fn peer_identity(&self) -> Option<crate::channel::windows::PeerIdentity<'_>> {
        Some(self.identity())
    }
}

/// A test's stand-in identity (test builds and the `test-peer` feature only): a pid with no process of ours behind it,
/// for the tests that bind a channel to a hand-made peer. Never in a shipped build; on Windows it fails the peer check
/// by construction.
#[cfg(any(test, feature = "test-peer"))]
#[doc(hidden)]
pub mod testing {
    /// A made-up peer pid.
    #[derive(Clone, Copy, Debug)]
    pub struct Unspawned(pub u32);

    impl super::sealed::Sealed for Unspawned {}
    impl super::ChildIdentity for Unspawned {
        fn child_pid(&self) -> u32 {
            self.0
        }
    }
}

#[cfg(unix)]
/// The portable spawn: `s`, with `end` as the child's end of the control channel (on unix its
/// descriptor 3; the parent's copy closes when this returns), no process group of its own and the caller's stderr:
/// the live child's spawn. The unix body is [`spawn_stdio_only`]'s.
#[cfg(not(loom))]
pub fn spawn_child(s: &Spawn<'_>, end: crate::channel::ChildEnd) -> std::io::Result<Child> {
    spawn_stdio_only(s.program, s.args, s.env, end.as_fd(), None).map(Child::from_spawned)
}

#[cfg(unix)]
/// The portable group spawn (the scan's): `s` leading a process group of its own, `end` as its channel end, and its
/// stderr on `stderr` (a pipe's write end, for the capture) or the caller's. The unix body is
/// [`spawn_stdio_only_in_group`]'s.
#[cfg(not(loom))]
pub fn spawn_group(
    s: &Spawn<'_>,
    end: crate::channel::ChildEnd,
    stderr: Option<&std::io::PipeWriter>,
) -> std::io::Result<GroupLeader> {
    spawn_stdio_only_in_group(
        s.program,
        s.args,
        s.env,
        end.as_fd(),
        None,
        stderr.map(|w| w.as_fd()),
    )
}

#[cfg(unix)]
/// A child this process spawned and owns: its pid stays pinned (no reuse) until a [`Child::wait`] reaps it. Only
/// [`spawn_child`] makes one: a pid this process did not spawn cannot become a `Child` (whose `wait` and `kill` would
/// then reach a stranger).
///
/// **No signal after the reap.** The handle is shared (the supervisor keeps it, its reaper
/// thread waits on it), so the reap and every signal are serialised by one lock:
/// - [`Child::wait`] reaps only under the lock, and sets `reaped` in the same critical section. The blocking wait first
///   waits WITHOUT reaping (`waitid(WEXITED | WNOWAIT)`): the exited child stays an unreaped zombie, so its pid cannot
///   be handed to another process, until the locked `waitpid` takes it.
/// - [`Child::kill`] and `Drop` take the lock and send nothing once `reaped` is set. So a signal reaches our process or
///   our zombie (harmless), never a process that was given the freed pid.
/// - The contract this rests on, as [`GroupLeader`]'s: nothing else in the process reaps the pid (no `waitpid(-1)`, no
///   `wait()`, no `SIGCHLD` set to `SIG_IGN`; [`wait_child`](unix::wait_child) is never called on a `Child`'s pid).
///
/// Dropped unreaped, it is killed and reaped (fail closed): no child outlives a handle nobody waits on (the
/// supervisor's spawn error paths after the spawn). The supervisor's reaper holds a clone until it has reaped, so in
/// normal operation the last drop comes after the reap and sends nothing.
///
/// ```compile_fail
/// let _stranger = runecraft_ipc::process::Child::from_spawned(1);
/// ```
#[derive(Debug)]
pub struct Child {
    pid: u32,
    /// Whether [`Child::wait`] (or `Drop`) has reaped the pid: from then on it is not ours, and no signal is sent.
    reaped: std::sync::Mutex<bool>,
    /// Whether [`Child::kill`] sent its SIGKILL ([`ChildExit::Killed`]).
    killed: AtomicBool,
}

#[cfg(unix)]
/// The ledger's count of signals this module sent to a pid after a [`Child`] reaped it (test builds and the
/// `test-ledger` feature only). Every test must see 0.
#[cfg(any(test, feature = "test-ledger"))]
#[doc(hidden)]
pub fn signals_after_reap() -> u64 {
    ledger::after_reap()
}

#[cfg(unix)]
/// The ledger's count of [`Child::kill`] calls refused because the child was already reaped (test builds and the
/// `test-ledger` feature only).
#[cfg(any(test, feature = "test-ledger"))]
#[doc(hidden)]
pub fn kills_refused_after_reap() -> u64 {
    ledger::refused_count()
}

// ---------- GroupLeader (the scan child's process group) ----------
//
// SAFETY / soundness contract of the group calls, in addition to the module's (none of them touches memory the caller
// owns beyond a live local out-parameter; what they must guarantee is that a signal reaches only OUR processes):
// - A `GroupLeader` exists only as the value [`spawn_stdio_only_in_group`] returned: its `pid` is a child of this
//   process that leads its own group (`POSIX_SPAWN_SETPGROUP`, pgroup 0), so its pgid is its pid.
// - The leader is reaped only by [`GroupLeader::reap`] (which consumes it) or its `Drop`. Nothing else in the process
//   reaps it: the host application waits only by pid (`wait_child` names another child's pid), never `waitpid(-1)` or `wait()`,
//   and never sets SIGCHLD to SIG_IGN (which would reap it behind our back). [`wait_exit_nowait`] and
//   [`GroupLeader::has_exited`] read the exit with `WNOWAIT`, which leaves the zombie in place.
// - So while a `GroupLeader` exists its pid is a live process or an unreaped zombie of ours, the pid cannot be reused,
//   and no other group can have that id: `killpg(pgid, …)` reaches only the processes of the group we made (the
//   leader, and anything it started that stayed in its group). Every signal goes through [`group_target`] first,
//   which refuses an id ≤ 1 before any syscall (`kill(-1, …)` / `killpg(1, …)` reach every process the user may
//   signal; `killpg(0, …)` the caller's own group), and then through a `WNOHANG | WNOWAIT` probe that the leader is
//   still our unreaped child (`ECHILD` refuses).

/// Why a group signal was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GroupKillError {
    /// The id is ≤ 1 (or not a valid `pid_t`): refused before any syscall.
    Refused {
        /// The group id refused.
        pgid: u32,
    },
    /// The leader is not (or no longer) an unreaped child of this process (`waitid` said `ECHILD`): nothing sent.
    NotOurChild {
        /// The leader's pid.
        pid: u32,
    },
    /// `killpg` failed with this errno (`ESRCH`: no member of the group is left to signal).
    Os(i32),
}

#[cfg(unix)]
/// The leader of a process group this process spawned ([`spawn_stdio_only_in_group`]), not yet reaped. Not `Clone`:
/// one owner, and the group can be signalled only through it, so only while the leader is still ours. Dropped
/// without [`GroupLeader::reap`], it SIGKILLs the group and reaps the leader (fail-closed: no scan child outlives its
/// owner).
#[derive(Debug)]
pub struct GroupLeader {
    pid: u32,
    reaped: bool,
    /// Whether [`GroupLeader::kill_group`] SIGKILLed the group while the leader still ran ([`ChildExit::Killed`]);
    /// shared with its [`ExitWaiter`].
    killed: std::sync::Arc<AtomicBool>,
}

#[cfg(unix)]
/// A scan supervisor's waiter of a [`GroupLeader`]'s exit, for another thread: it reads the exit without reaping it
/// (the leader stays ours until [`GroupLeader::reap`]).
#[derive(Debug)]
pub struct ExitWaiter {
    pid: u32,
    killed: std::sync::Arc<AtomicBool>,
}

#[cfg(unix)]
/// `getpgid(pid)`: the process group of `pid` (0: this process). None when it fails (`ESRCH`).
pub fn process_group_of(pid: u32) -> Option<u32> {
    // SAFETY: getpgid has no memory preconditions.
    let g = unsafe { libc::getpgid(pid as libc::pid_t) };
    (g >= 0).then_some(g as u32)
}

#[cfg(unix)]
/// One process as the kernel describes it (macOS `proc_pidinfo(PROC_PIDTBSDINFO)`): what the scan supervisor needs to
/// count a group's leftovers and a scan's escapees. Read only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProcInfo {
    /// The process id.
    pub pid: u32,
    /// Its parent's pid.
    pub ppid: u32,
    /// Its process group id.
    pub pgid: u32,
    /// The process's start time, in microseconds since the epoch: with the pid, its identity (a reused pid has
    /// another start).
    pub start_us: u64,
    /// An exited, unreaped process (`SZOMB`).
    pub zombie: bool,
}

#[cfg(unix)]
impl ProcInfo {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(pid: u32, ppid: u32, pgid: u32, start_us: u64, zombie: bool) -> ProcInfo {
        ProcInfo {
            pid,
            ppid,
            pgid,
            start_us,
            zombie,
        }
    }
}

#[cfg(unix)]
/// The kernel's description of `pid` (None: no such process, or not readable). On Linux, from `/proc/<pid>/stat` read
/// bounded, with the start time on `/proc/stat`'s boot time (`btime`, whole seconds, read once per process) plus the
/// start ticks; a malformed line is None.
pub fn proc_info(pid: u32) -> Option<ProcInfo> {
    sys::proc_info(pid)
}

#[cfg(unix)]
/// The most pids one listing returns (a scan's tree or group larger than this is reported truncated at it).
pub const PID_LIST_MAX: usize = 4096;

#[cfg(unix)]
/// The children of `pid` (macOS `proc_listchildpids`; on Linux a scan of `/proc` by parent pid, ascending; empty on
/// failure).
pub fn child_pids(pid: u32) -> Vec<u32> {
    sys::child_pids(pid)
}

#[cfg(unix)]
/// The members of process group `pgid`, zombies included (macOS `proc_listpgrppids`; on Linux a scan of `/proc` by
/// process group, ascending; empty on failure and on other
/// targets). Read only: nothing is signalled.
pub fn group_pids(pgid: u32) -> Vec<u32> {
    sys::group_pids(pgid)
}
