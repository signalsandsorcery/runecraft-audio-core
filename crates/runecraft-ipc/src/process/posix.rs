//! The bodies of [`super`] that macOS and Linux share: the signals, a child's wait, reap and kill, the group leader's
//! exit and its kill, and the test builds' seams.
//!
//! SAFETY contract: the parent module's, and its section on the group calls.

use std::sync::atomic::{AtomicBool, Ordering};

use super::unix::{wait_child, wait_exit_nowait};
use super::{Child, ChildExit, ExitWaiter, GroupKillError, GroupLeader, sys};

/// Send `sig` to `pid` (a process this program started). True on success. Crate-private: a raw pid may have been
/// reaped and reused, so a caller outside the crate signals only through an owned handle ([`Child::kill`],
/// [`GroupLeader::kill_group`]).
pub(crate) fn signal_pid(pid: u32, sig: libc::c_int) -> bool {
    #[cfg(any(test, feature = "test-ledger"))]
    ledger::signalled(pid);
    // SAFETY: kill has no memory preconditions; the caller names its own child.
    unsafe { libc::kill(pid as libc::pid_t, sig) == 0 }
}

/// [`signal_pid`] with SIGKILL.
pub(crate) fn sigkill(pid: u32) -> bool {
    signal_pid(pid, libc::SIGKILL)
}

/// The exit as the logs and the events have always spelled it (the `Debug` form of before `Killed`): on unix our own
/// kill reads `Signaled(9)`, so every log line and golden that names an exit keeps its bytes.
impl std::fmt::Display for ChildExit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ChildExit::Exited(n) => write!(f, "Exited({n})"),
            ChildExit::Signaled(s) => write!(f, "Signaled({s})"),
            ChildExit::Exception(c) => write!(f, "Exception({c})"),
            ChildExit::Killed => write!(f, "Signaled({})", libc::SIGKILL),
        }
    }
}

/// `exit`, as [`ChildExit::Killed`] when it is a SIGKILL exit and this process sent it.
pub(super) fn ours(exit: ChildExit, we_killed: bool) -> ChildExit {
    // The mutation check (never in a normal build): every SIGKILL exit is ours.
    // `a_sigkill_we_did_not_send_stays_signaled` must fail.
    match exit {
        ChildExit::Signaled(libc::SIGKILL) if we_killed || cfg!(mutant_killed_any_sigkill) => {
            ChildExit::Killed
        }
        e => e,
    }
}

/// `waitpid(pid, WNOHANG)`, `EINTR` retried: `Ok(Some(exit))` when it reaped, `Ok(None)` while the child runs.
fn reap_nohang(pid: u32) -> std::io::Result<Option<ChildExit>> {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: status is a live out-parameter; pid is a child of this process.
        let r = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
        if r == pid as libc::pid_t {
            return Ok(Some(if libc::WIFSIGNALED(status) {
                ChildExit::Signaled(libc::WTERMSIG(status))
            } else {
                ChildExit::Exited(libc::WEXITSTATUS(status))
            }));
        }
        if r == 0 {
            return Ok(None);
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// How many times [`Child::wait`]'s blocking wait goes back to `waitid` when `waitpid` reaps nothing after it (1 ms
/// apart), before it returns the error.
const REAP_MISSES: u32 = 1000;

/// The locked reap of the blocking wait: [`reap_nohang`], with the unit tests' miss seam in front of it.
fn reap_locked(pid: u32) -> std::io::Result<Option<ChildExit>> {
    #[cfg(test)]
    if misses::take(pid) {
        return Ok(None);
    }
    reap_nohang(pid)
}

impl Child {
    /// The child `pid`, which this process spawned ([`spawn_stdio_only`]) and has not reaped.
    pub(crate) fn from_spawned(pid: u32) -> Child {
        Child {
            pid,
            reaped: std::sync::Mutex::new(false),
            killed: AtomicBool::new(false),
        }
    }

    /// Its pid.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    fn state(&self) -> std::sync::MutexGuard<'_, bool> {
        self.reaped.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Wait for its exit and reap it. `deadline` None: block until it exits; Some: return `Ok(None)` once the deadline
    /// passes with the child still running (polled every millisecond). `EINTR` is retried. Once reaped (by this call or
    /// an earlier one) it answers `ECHILD`, as `waitpid` of a pid that is no child does.
    /// A `SIGKILL` exit after [`Child::kill`] sent it is [`ChildExit::Killed`].
    pub fn wait(&self, deadline: Option<std::time::Instant>) -> std::io::Result<Option<ChildExit>> {
        let we_killed =
            |e: Option<ChildExit>| e.map(|e| ours(e, self.killed.load(Ordering::Acquire)));
        self.wait_reaping(deadline).map(we_killed)
    }

    /// [`Child::wait`]'s reap (the reaping body).
    fn wait_reaping(
        &self,
        deadline: Option<std::time::Instant>,
    ) -> std::io::Result<Option<ChildExit>> {
        let Some(deadline) = deadline else {
            return self.wait_blocking().map(Some);
        };
        loop {
            {
                let mut reaped = self.state();
                if *reaped {
                    return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
                }
                if let Some(exit) = reap_nohang(self.pid)? {
                    *reaped = true;
                    #[cfg(any(test, feature = "test-ledger"))]
                    ledger::reaped(self.pid);
                    return Ok(Some(exit));
                }
            }
            if std::time::Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// The blocking wait: wait for the exit without reaping, then reap under the lock.
    fn wait_blocking(&self) -> std::io::Result<ChildExit> {
        // The mutation check (never in a normal build): the old order, a blocking reap and the flag set
        // after it, outside the lock. `a_kill_racing_the_reaper_never_follows_the_reap` must fail.
        #[cfg(mutant_child_reap_outside_lock)]
        {
            let exit = wait_child(self.pid)?;
            #[cfg(any(test, feature = "test-ledger"))]
            ledger::reaped(self.pid); // the kernel has reaped it: the ledger records the truth
            #[cfg(test)]
            hold::arrive(self.pid);
            *self.state() = true;
            return Ok(exit);
        }
        #[cfg(not(mutant_child_reap_outside_lock))]
        {
            let mut misses = 0u32;
            loop {
                if *self.state() {
                    return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
                }
                // Exited, not reaped: the zombie keeps the pid ours until the reap below.
                waitid_exit(self.pid, libc::WNOWAIT)?;
                #[cfg(test)]
                hold::arrive(self.pid);
                let mut reaped = self.state();
                if *reaped {
                    return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
                }
                if let Some(exit) = reap_locked(self.pid)? {
                    *reaped = true;
                    #[cfg(any(test, feature = "test-ledger"))]
                    ledger::reaped(self.pid);
                    return Ok(exit);
                }
                drop(reaped);
                // waitid saw an exit that waitpid did not reap (never seen; the kernel answers both from one
                // zombie): wait again rather than give up on a child that is still ours, but never spin. Each miss
                // sleeps 1 ms, and after REAP_MISSES (about 1 s) the error is returned; the handle stays unreaped,
                // so its drop still kills and reaps it.
                misses += 1;
                // The mutation check (never in a normal build): the first miss is returned at once (as before).
                // `a_reap_that_misses_waits_again_and_is_bounded` must fail.
                if misses >= REAP_MISSES || cfg!(mutant_reap_miss_returns) {
                    return Err(std::io::Error::other(
                        "waitid saw an exit that waitpid did not reap, REAP_MISSES times",
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        }
    }

    /// SIGKILL it, unless it has been reaped. False when it has been reaped (no signal is sent: the pid may be another
    /// process's by now) or the signal could not be sent.
    pub fn kill(&self) -> bool {
        let reaped = self.state();
        // The mutation check (never in a normal build): the flag is ignored, so a kill after the reap signals the
        // pid. `a_reaped_child_is_never_signalled` and the bridge's `a_child_reaped_before_its_death_is_handled_is_
        // not_signalled` must fail.
        if *reaped && !cfg!(mutant_child_reaped_ignored) {
            #[cfg(any(test, feature = "test-ledger"))]
            ledger::refused();
            return false;
        }
        let sent = sigkill(self.pid);
        if sent {
            self.killed.store(true, Ordering::Release);
        }
        sent
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        // The mutation check (never in a normal build): today's drop, which neither kills nor reaps.
        // `a_dropped_unreaped_child_is_killed_and_reaped` must fail.
        if cfg!(mutant_child_drop_no_kill) {
            return;
        }
        let reaped = *self.reaped.get_mut().unwrap_or_else(|p| p.into_inner());
        if reaped && !cfg!(mutant_child_reaped_ignored) {
            return;
        }
        let _ = sigkill(self.pid);
        if !reaped {
            let _ = wait_child(self.pid);
            #[cfg(any(test, feature = "test-ledger"))]
            ledger::reaped(self.pid);
        }
    }
}

/// The signal ledger (test builds and the `test-ledger` feature only, never a shipped binary): which pids a [`Child`]
/// has reaped, and every `kill(2)` this module sent to one of them afterwards. A test reads
/// [`signals_after_reap`] (must stay 0 in every test) and [`kills_refused_after_reap`] (the guard was exercised). A
/// spawn through this module takes its pid out of the reaped set (the kernel handed it to OUR new child).
#[cfg(any(test, feature = "test-ledger"))]
pub(super) mod ledger {
    use std::sync::Mutex;

    struct Ledger {
        reaped: Vec<u32>,
        after_reap: u64,
        refused: u64,
    }

    static LEDGER: Mutex<Ledger> = Mutex::new(Ledger {
        reaped: Vec::new(),
        after_reap: 0,
        refused: 0,
    });

    fn with<T>(f: impl FnOnce(&mut Ledger) -> T) -> T {
        f(&mut LEDGER.lock().unwrap_or_else(|p| p.into_inner()))
    }

    pub(in crate::process) fn spawned(pid: u32) {
        with(|l| l.reaped.retain(|p| *p != pid));
    }

    pub(super) fn reaped(pid: u32) {
        with(|l| {
            if !l.reaped.contains(&pid) {
                l.reaped.push(pid);
            }
        });
    }

    pub(super) fn signalled(pid: u32) {
        with(|l| {
            if l.reaped.contains(&pid) {
                l.after_reap += 1;
            }
        });
    }

    pub(super) fn refused() {
        with(|l| l.refused += 1);
    }

    pub(in crate::process) fn after_reap() -> u64 {
        with(|l| l.after_reap)
    }

    pub(in crate::process) fn refused_count() -> u64 {
        with(|l| l.refused)
    }
}

/// The unit tests' miss seam: the next `n` locked reaps of one pid report "nothing reaped" (the waitid / waitpid
/// mismatch, which the kernel never produces on demand).
#[cfg(test)]
mod misses {
    use std::sync::Mutex;

    static MISSES: Mutex<Option<(u32, u32)>> = Mutex::new(None);

    pub(super) fn set(pid: u32, n: u32) {
        *MISSES.lock().unwrap() = Some((pid, n));
    }

    pub(super) fn take(pid: u32) -> bool {
        let mut m = MISSES.lock().unwrap();
        match m.as_mut() {
            Some((p, n)) if *p == pid && *n > 0 => {
                *n -= 1;
                true
            }
            _ => false,
        }
    }

    pub(super) fn left(pid: u32) -> u32 {
        match *MISSES.lock().unwrap() {
            Some((p, n)) if p == pid => n,
            _ => 0,
        }
    }
}

/// The unit tests' hold seam: a test parks the blocking wait of one pid right after it has seen the exit (and, under
/// the reap-outside-the-lock mutant, after its reap), and releases it.
#[cfg(test)]
mod hold {
    use std::sync::Mutex;
    use std::sync::mpsc::{Receiver, Sender};

    /// One hold: the pid, "arrived" to the test, "release" from the test.
    type Hold = (u32, Sender<()>, Receiver<()>);

    static HOLD: Mutex<Option<Hold>> = Mutex::new(None);

    pub(super) fn set(pid: u32, arrived: Sender<()>, release: Receiver<()>) {
        *HOLD.lock().unwrap() = Some((pid, arrived, release));
    }

    pub(super) fn arrive(pid: u32) {
        let taken = {
            let mut h = HOLD.lock().unwrap();
            match h.as_ref() {
                Some((p, _, _)) if *p == pid => h.take(),
                _ => None,
            }
        };
        if let Some((_, arrived, release)) = taken {
            let _ = arrived.send(());
            let _ = release.recv();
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
                    "{pid} is not an unreaped child of this process: its group is not signalled"
                )
            }
            GroupKillError::Os(e) => write!(f, "killpg: {}", std::io::Error::from_raw_os_error(*e)),
        }
    }
}

impl std::error::Error for GroupKillError {}

/// The pure check every group signal passes through BEFORE any syscall: a group id ≤ 1, or one that is no valid
/// `pid_t`, is refused. Returns the id as a `pid_t`.
pub(crate) fn group_target(pgid: u32) -> Result<libc::pid_t, GroupKillError> {
    // The mutation check (never in a normal build): ids ≤ 1 pass. `a_group_at_or_below_one_is_refused_…` must fail.
    #[cfg(mutant_group_unrefused)]
    if pgid <= 1 {
        return Ok(pgid as libc::pid_t);
    }
    if pgid <= 1 || pgid > libc::pid_t::MAX as u32 {
        return Err(GroupKillError::Refused { pgid });
    }
    Ok(pgid as libc::pid_t)
}

thread_local! {
    /// The `waitid` / `killpg` syscalls [`GroupLeader::kill_group`] made on this thread (a test reads it to prove a
    /// refusal made none). Per thread, so a parallel test's kills never move another test's count.
    static GROUP_SYSCALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The group syscalls [`GroupLeader::kill_group`] has made on the calling thread.
#[cfg(test)]
pub(crate) fn group_syscalls_on_this_thread() -> u64 {
    GROUP_SYSCALLS.with(|c| c.get())
}

fn count_group_syscall() {
    GROUP_SYSCALLS.with(|c| c.set(c.get() + 1));
}

impl ExitWaiter {
    /// Block until the leader has exited, without reaping it ([`wait_exit_nowait`]); a SIGKILL exit after the owner's
    /// `kill_group(SIGKILL)` is [`ChildExit::Killed`].
    pub fn wait(&self) -> std::io::Result<ChildExit> {
        wait_exit_nowait(self.pid).map(|e| ours(e, self.killed.load(Ordering::Acquire)))
    }
}

/// `waitid(P_PID, pid, WEXITED | flags)` on a live local siginfo. `Ok(None)`: not exited yet (only with `WNOHANG`).
pub(super) fn waitid_exit(pid: u32, flags: libc::c_int) -> std::io::Result<Option<ChildExit>> {
    loop {
        // SAFETY: an all-zero siginfo_t (integers and a null pointer) is a valid out-parameter.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a live, writable local for the call; waitid writes only into it and keeps no pointer.
        let r = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | flags,
            )
        };
        if r == 0 {
            return Ok(siginfo_exit(&info));
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// The exit a `waitid` wrote: None when it wrote none (`WNOHANG`, still running: `si_pid` stays 0).
fn siginfo_exit(info: &libc::siginfo_t) -> Option<ChildExit> {
    let (pid, status) = sys::siginfo_pid_status(info);
    if pid == 0 {
        return None;
    }
    Some(if info.si_code == libc::CLD_EXITED {
        ChildExit::Exited(status)
    } else {
        ChildExit::Signaled(status)
    })
}

impl GroupLeader {
    /// The leader's pid.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// The group's id, recorded at the spawn: the leader's pid (pgroup 0).
    pub fn pgid(&self) -> u32 {
        self.pid
    }

    /// The leader's exit if it has exited, read without reaping it (`WNOHANG | WNOWAIT`); None while it runs.
    pub fn has_exited(&self) -> std::io::Result<Option<ChildExit>> {
        let killed = self.killed.load(Ordering::Acquire);
        waitid_exit(self.pid, libc::WNOHANG | libc::WNOWAIT).map(|e| e.map(|e| ours(e, killed)))
    }

    /// A waiter of the leader's exit, for another thread (the pid-only [`wait_exit_nowait`], with [`ChildExit::Killed`]).
    pub fn exit_waiter(&self) -> ExitWaiter {
        ExitWaiter {
            pid: self.pid,
            killed: self.killed.clone(),
        }
    }

    /// SIGKILL every process of the group (`killpg`). `group_target` refuses an id ≤ 1 first, with no syscall; then a
    /// `WNOHANG | WNOWAIT` probe refuses a leader that is not an unreaped child of ours (the contract above makes that
    /// a bug, not a race). A group whose only member is the exited leader may answer `Os(ESRCH)`. Any other signal:
    /// [`unix::GroupLeaderExt::signal_group`](super::unix::GroupLeaderExt::signal_group).
    pub fn kill_group(&self) -> Result<(), GroupKillError> {
        // The mutation check (never in a normal build): the kill sends SIGTERM.
        // `a_group_spawn_leads_its_own_group_and_its_exit_is_read_without_reaping` must fail (a SIGTERM exit).
        let sig = if cfg!(mutant_kill_group_not_sigkill) {
            libc::SIGTERM
        } else {
            libc::SIGKILL
        };
        self.signal_group_raw(sig)
    }

    /// The one group signal: [`GroupLeader::kill_group`]'s and the unix extension's.
    pub(super) fn signal_group_raw(&self, sig: libc::c_int) -> Result<(), GroupKillError> {
        let pgid = group_target(self.pgid())?;
        count_group_syscall();
        let running = match waitid_exit(self.pid, libc::WNOHANG | libc::WNOWAIT) {
            Ok(exit) => exit.is_none(),
            Err(e) => {
                return Err(match e.raw_os_error() {
                    Some(libc::ECHILD) => GroupKillError::NotOurChild { pid: self.pid },
                    other => GroupKillError::Os(other.unwrap_or(libc::EIO)),
                });
            }
        };
        let r = killpg_raw(pgid, sig);
        // Our kill ended the leader only if it still ran when we sent it (the sweep after an exit is not its death).
        if r.is_ok() && running && sig == libc::SIGKILL {
            self.killed.store(true, Ordering::Release);
        }
        r
    }

    /// Reap the leader (`waitpid`, blocking until it exits; `EINTR` retried). Consumes the handle, so the group can
    /// never be signalled after its id may have been released.
    pub fn reap(mut self) -> std::io::Result<ChildExit> {
        self.reaped = true;
        let killed = self.killed.load(Ordering::Acquire);
        wait_child(self.pid).map(|e| ours(e, killed))
    }
}

impl Drop for GroupLeader {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.kill_group();
            let _ = wait_child(self.pid);
        }
    }
}

/// The one `killpg` of the module, reached only from [`GroupLeader`]'s group signal after [`group_target`].
fn killpg_raw(pgid: libc::pid_t, sig: libc::c_int) -> Result<(), GroupKillError> {
    // The unit tests' fence: should a mutation ever let an id ≤ 1 through, the test binary panics here instead of
    // signalling every process of the user (or cargo's own group).
    #[cfg(test)]
    assert!(pgid > 1, "test fence: killpg({pgid}) reached the syscall");
    count_group_syscall();
    // SAFETY: killpg has no memory preconditions; `pgid` passed group_target (> 1) and names a group we lead (the
    // contract above).
    if unsafe { libc::killpg(pgid, sig) } == 0 {
        Ok(())
    } else {
        Err(GroupKillError::Os(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO),
        ))
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::process::unix::*;
    use crate::process::*;
    use std::os::unix::io::BorrowedFd;

    /// The tests' spawn of a [`Child`] by descriptor: the unix body of the portable [`crate::process::spawn_child`] (which takes
    /// a channel end), for the tests that hand the child a plain socket.
    fn spawn_child(
        program: &Path,
        args: &[std::ffi::OsString],
        env: &[(std::ffi::OsString, std::ffi::OsString)],
        fd3: BorrowedFd<'_>,
        register: Option<&crate::bridge::MachSend>,
    ) -> std::io::Result<Child> {
        spawn_stdio_only(program, args, env, fd3, register).map(Child::from_spawned)
    }

    /// The portable spawn takes the channel's child end (consumed: the parent's copy is closed when it
    /// returns, so the child's exit is the parent's EOF), and the group spawn takes a std pipe for stderr.
    #[test]
    fn the_portable_spawns_take_a_channel_end() {
        let s = Spawn {
            program: Path::new("/usr/bin/true"),
            args: &[],
            env: &[],
        };
        let (_p, c) = crate::channel::channel_pair().unwrap();
        let child = crate::process::spawn_child(&s, c).unwrap();
        assert_eq!(child.wait(None).unwrap(), Some(ChildExit::Exited(0)));
        let (_p, c) = crate::channel::channel_pair().unwrap();
        let (_r, w) = std::io::pipe().unwrap();
        let leader = spawn_group(&s, c, Some(&w)).unwrap();
        assert_eq!(leader.pgid(), leader.pid());
        assert_eq!(leader.reap().unwrap(), ChildExit::Exited(0));
    }

    /// A SIGKILL this process did not send through the Child stays `Signaled(9)`; ours is `Killed`,
    /// and both display as `Signaled(9)` (the logs' bytes). `--cfg mutant_killed_any_sigkill` must fail this.
    #[test]
    fn a_sigkill_we_did_not_send_stays_signaled() {
        let (ours_, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let c = spawn_child(
            Path::new("/bin/sleep"),
            &["30".into()],
            &[],
            ours_.as_fd(),
            None,
        )
        .unwrap();
        assert!(sigkill(c.pid()), "a raw kill, not the Child's");
        let exit = c.wait(None).unwrap().unwrap();
        assert_eq!(exit, ChildExit::Signaled(libc::SIGKILL));
        assert_eq!(exit.to_string(), "Signaled(9)");
        assert_eq!(ChildExit::Killed.to_string(), "Signaled(9)");
        assert_eq!(
            ChildExit::Exited(3).to_string(),
            format!("{:?}", ChildExit::Exited(3))
        );
        assert_eq!(
            ChildExit::Signaled(6).to_string(),
            format!("{:?}", ChildExit::Signaled(6))
        );
        assert_eq!(
            ChildExit::Exception(0xC000_0005).to_string(),
            format!("{:?}", ChildExit::Exception(0xC000_0005))
        );
    }
    use std::os::fd::AsFd;

    /// a parent is gone once it changed, or once it is launchd (pid 1), even when pid 1 was the entry read (an
    /// orphan before `main`); the same live parent is not gone.
    #[test]
    fn a_parent_is_gone_once_changed_or_launchd() {
        assert!(!parent_gone(4242, 4242));
        assert!(parent_gone(4242, 1), "reparented to launchd");
        assert!(parent_gone(4242, 4343), "reparented elsewhere");
        assert!(parent_gone(1, 1), "orphaned before main");
        let here = EntryParent::read();
        assert_eq!(here.pid(), parent_pid());
        assert!(!here.gone(), "the test runner's parent is alive");
        assert!(!here.changed(), "and unchanged");
    }

    /// A Child is waited with a deadline (still running: None), killed, then reaped once with its signal.
    #[test]
    fn a_child_is_waited_killed_and_reaped() {
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let c = spawn_child(
            Path::new("/bin/sleep"),
            &["30".into()],
            &[],
            ours.as_fd(),
            None,
        )
        .unwrap();
        assert!(c.pid() > 1);
        let soon = std::time::Instant::now() + std::time::Duration::from_millis(20);
        assert_eq!(c.wait(Some(soon)).unwrap(), None, "still running");
        assert!(c.kill());
        let later = std::time::Instant::now() + std::time::Duration::from_secs(10);
        assert_eq!(
            c.wait(Some(later)).unwrap(),
            Some(ChildExit::Killed),
            "our own kill"
        );
        assert!(
            c.wait(None).is_err(),
            "reaped once: the pid is no child any more"
        );
    }

    /// Once `wait` has reaped a Child, neither `kill` nor its drop sends a signal (the pid may be
    /// another process's by now). Pid reuse is never staged with a real stranger: the ledger records every `kill(2)` to
    /// a pid a Child reaped, and it must stay 0. `--cfg mutant_child_reaped_ignored` must fail this.
    #[test]
    fn a_reaped_child_is_never_signalled() {
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let c = spawn_child(Path::new("/usr/bin/true"), &[], &[], ours.as_fd(), None).unwrap();
        assert_eq!(c.wait(None).unwrap(), Some(ChildExit::Exited(0)));
        let refused = kills_refused_after_reap();
        assert!(!c.kill(), "a reaped child is not signalled");
        assert!(
            kills_refused_after_reap() > refused,
            "the refusal was counted"
        );
        drop(c);
        assert_eq!(signals_after_reap(), 0, "no signal reached a reaped pid");
    }

    /// The supervisor's shape (an `Arc<Child>`, a reaper thread in `wait(None)`, kills from another thread). The
    /// reaper is held right after it has seen the exit: a kill then reaches our zombie (the pid is still ours), and
    /// once the reaper is released and has reaped, a kill sends nothing. Deterministic: the hold seam, no sleeps.
    /// `--cfg mutant_child_reap_outside_lock` (the reap before the lock, as before the flag) must fail this.
    #[test]
    fn a_kill_racing_the_reaper_never_follows_the_reap() {
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let c = std::sync::Arc::new(
            spawn_child(
                Path::new("/bin/sleep"),
                &["30".into()],
                &[],
                ours.as_fd(),
                None,
            )
            .unwrap(),
        );
        let (arrived_tx, arrived) = std::sync::mpsc::channel();
        let (release, release_rx) = std::sync::mpsc::channel();
        hold::set(c.pid(), arrived_tx, release_rx);
        let reaper = {
            let c = c.clone();
            std::thread::spawn(move || c.wait(None))
        };
        assert!(c.kill(), "alive: killed");
        arrived
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the reaper saw the exit");
        // Held between seeing the exit and the reap.
        let _ = c.kill();
        assert_eq!(
            signals_after_reap(),
            0,
            "a kill while the reaper is held reached our zombie, not a freed pid"
        );
        release.send(()).unwrap();
        assert_eq!(reaper.join().unwrap().unwrap(), Some(ChildExit::Killed));
        assert!(!c.kill(), "reaped: nothing is sent");
        drop(c);
        assert_eq!(signals_after_reap(), 0);
    }

    /// When `waitid` reports the exit but `waitpid` reaps nothing (the miss seam: the kernel never
    /// does this on demand), the blocking wait goes back to `waitid` and reaps on a later pass; past `REAP_MISSES` it
    /// returns the error rather than spin, and the handle, still unreaped, is killed and reaped by its drop.
    /// `--cfg mutant_reap_miss_returns` (the first miss returned, as before) must fail this.
    #[test]
    fn a_reap_that_misses_waits_again_and_is_bounded() {
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let c = spawn_child(Path::new("/usr/bin/true"), &[], &[], ours.as_fd(), None).unwrap();
        misses::set(c.pid(), 3);
        assert_eq!(
            c.wait(None).unwrap(),
            Some(ChildExit::Exited(0)),
            "reaped after 3 misses"
        );
        assert_eq!(misses::left(c.pid()), 0);
        drop(c);

        let c = spawn_child(Path::new("/usr/bin/true"), &[], &[], ours.as_fd(), None).unwrap();
        let pid = c.pid();
        misses::set(pid, REAP_MISSES);
        let e = c.wait(None).unwrap_err();
        assert!(e.to_string().contains("REAP_MISSES"), "{e}");
        assert_eq!(misses::left(pid), 0, "exactly REAP_MISSES passes");
        misses::set(pid, 0);
        drop(c); // unreaped: the drop kills (a zombie) and reaps it
        let mut status: libc::c_int = 0;
        // SAFETY: status is a live out-parameter.
        let r = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
        assert!(r < 0, "the drop reaped it");
        assert_eq!(signals_after_reap(), 0);
    }

    /// The deliberate change: a Child dropped unreaped is killed and reaped (fail closed), so no child outlives a
    /// handle nobody waits on. `--cfg mutant_child_drop_no_kill` must fail this.
    #[test]
    fn a_dropped_unreaped_child_is_killed_and_reaped() {
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let c = spawn_child(
            Path::new("/bin/sleep"),
            &["60".into()],
            &[],
            ours.as_fd(),
            None,
        )
        .unwrap();
        let pid = c.pid();
        drop(c);
        let mut status: libc::c_int = 0;
        // SAFETY: status is a live out-parameter.
        let r = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, libc::WNOHANG) };
        let gone = r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD);
        if !gone {
            // Clean up before failing (the mutant's run): never leave the sleeper behind.
            sigkill(pid);
            let _ = wait_child(pid);
        }
        assert!(
            gone,
            "the dropped child was killed and reaped (waitpid answered {r})"
        );
        assert_eq!(signals_after_reap(), 0);
    }

    // ---- The scan child's process group ----

    pub(in crate::process) fn sleeper(
        secs: &str,
    ) -> (std::os::unix::net::UnixStream, Vec<std::ffi::OsString>) {
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        (ours, vec![secs.into()])
    }

    /// A group id ≤ 1 is refused by the pure check, and `kill_group` on such a leader returns `Refused` having made
    /// no syscall (the per-thread count does not move). `--cfg mutant_group_unrefused` fails the first assert,
    /// before any kill is tried (and the fence in `killpg_raw` would stop it there anyway).
    #[test]
    fn a_group_at_or_below_one_is_refused_before_any_syscall() {
        for g in [0u32, 1, libc::pid_t::MAX as u32 + 1, u32::MAX] {
            assert_eq!(
                group_target(g),
                Err(GroupKillError::Refused { pgid: g }),
                "group {g}"
            );
        }
        assert_eq!(group_target(2), Ok(2));
        for g in [0u32, 1] {
            let leader = GroupLeader {
                pid: g,
                reaped: true, // a hand-made handle: its Drop must not wait on it
                killed: Default::default(),
            };
            let before = group_syscalls_on_this_thread();
            assert_eq!(
                leader.kill_group(),
                Err(GroupKillError::Refused { pgid: g })
            );
            assert_eq!(
                group_syscalls_on_this_thread(),
                before,
                "no syscall for {g}"
            );
        }
    }

    /// The opt-in spawn: the child leads its own group (pgid = pid), not ours; `wait_exit_nowait` sees its exit and
    /// leaves it unreaped (still visible to the `WNOWAIT` probe); `reap` then reaps it.
    #[test]
    fn a_group_spawn_leads_its_own_group_and_its_exit_is_read_without_reaping() {
        let (sock, args) = sleeper("10");
        let leader = spawn_stdio_only_in_group(
            Path::new("/bin/sleep"),
            &args,
            &[],
            sock.as_fd(),
            None,
            None,
        )
        .unwrap();
        let pid = leader.pid();
        assert_eq!(leader.pgid(), pid);
        assert_eq!(process_group_of(pid), Some(pid), "pgid = pid");
        assert_ne!(process_group_of(pid), process_group_of(0), "not our group");
        assert_eq!(leader.has_exited().unwrap(), None, "still running");
        let before = group_syscalls_on_this_thread();
        leader.kill_group().unwrap();
        assert_eq!(
            group_syscalls_on_this_thread(),
            before + 2,
            "the probe, then killpg"
        );
        assert_eq!(
            wait_exit_nowait(pid).unwrap(),
            ChildExit::Signaled(libc::SIGKILL),
            "the raw pid wait knows no owner"
        );
        assert_eq!(
            leader.exit_waiter().wait().unwrap(),
            ChildExit::Killed,
            "the waiter shares the leader's kill"
        );
        assert_eq!(
            leader.has_exited().unwrap(),
            Some(ChildExit::Killed),
            "WNOWAIT left it unreaped"
        );
        assert_eq!(leader.reap().unwrap(), ChildExit::Killed);
        assert!(wait_child(pid).is_err(), "reaped once, by reap");
    }

    /// The default spawn is unchanged: the child stays in the caller's group.
    #[test]
    fn the_default_spawn_keeps_the_callers_group() {
        let (sock, args) = sleeper("10");
        let pid =
            spawn_stdio_only(Path::new("/bin/sleep"), &args, &[], sock.as_fd(), None).unwrap();
        assert_eq!(process_group_of(pid), process_group_of(0));
        assert!(sigkill(pid));
        assert_eq!(wait_child(pid).unwrap(), ChildExit::Signaled(libc::SIGKILL));
    }

    /// The group is signalled only while its leader is an unreaped child of ours: a process that is not our child
    /// (our parent) and a leader already reaped are refused by the probe, and no `killpg` is made (signal 0 even so).
    #[test]
    fn a_group_is_signalled_only_while_its_leader_is_our_unreaped_child() {
        let not_ours = GroupLeader {
            pid: parent_pid(),
            reaped: true,
            killed: Default::default(),
        };
        let before = group_syscalls_on_this_thread();
        assert_eq!(
            unix::GroupLeaderExt::signal_group(&not_ours, 0),
            Err(GroupKillError::NotOurChild { pid: parent_pid() })
        );
        assert_eq!(
            group_syscalls_on_this_thread(),
            before + 1,
            "the probe only"
        );
        let (sock, args) = sleeper("10");
        let leader = spawn_stdio_only_in_group(
            Path::new("/bin/sleep"),
            &args,
            &[],
            sock.as_fd(),
            None,
            None,
        )
        .unwrap();
        let pid = leader.pid();
        leader.kill_group().unwrap();
        leader.reap().unwrap();
        let reaped = GroupLeader {
            pid,
            reaped: true,
            killed: Default::default(),
        };
        assert_eq!(
            unix::GroupLeaderExt::signal_group(&reaped, 0),
            Err(GroupKillError::NotOurChild { pid })
        );
    }

    /// A leader dropped without `reap` takes its group down and is reaped (fail-closed).
    #[test]
    fn a_dropped_leader_kills_its_group_and_is_reaped() {
        let (sock, args) = sleeper("10");
        let leader = spawn_stdio_only_in_group(
            Path::new("/bin/sleep"),
            &args,
            &[],
            sock.as_fd(),
            None,
            None,
        )
        .unwrap();
        let pid = leader.pid();
        drop(leader);
        let e = wait_child(pid).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ECHILD), "already reaped");
    }

    /// The stderr opt-in: the child's descriptor 2 is the given pipe; `poll_readable` sees the bytes, then EOF.
    #[test]
    fn the_stderr_opt_in_puts_a_pipe_on_descriptor_2() {
        use std::io::Read;
        let (mut r, w) = std::io::pipe().unwrap();
        let (sock, _) = sleeper("0");
        assert!(!poll_readable(r.as_fd(), 0).unwrap(), "nothing yet");
        let args: Vec<std::ffi::OsString> = vec!["-c".into(), "echo to-stderr >&2".into()];
        let leader = spawn_stdio_only_in_group(
            Path::new("/bin/sh"),
            &args,
            &[],
            sock.as_fd(),
            None,
            Some(w.as_fd()),
        )
        .unwrap();
        drop(w);
        assert!(poll_readable(r.as_fd(), 5_000).unwrap());
        let mut got = String::new();
        r.read_to_string(&mut got).unwrap();
        assert_eq!(got, "to-stderr\n");
        assert_eq!(leader.reap().unwrap(), ChildExit::Exited(0));
        // A stderr that is fd3 itself is refused before any spawn.
        let e = spawn_stdio_only_in_group(
            Path::new("/bin/sh"),
            &args,
            &[],
            sock.as_fd(),
            None,
            Some(sock.as_fd()),
        )
        .unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EINVAL));
    }
}
