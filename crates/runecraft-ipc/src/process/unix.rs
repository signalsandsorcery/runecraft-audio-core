//! The unix-only process calls of the floor: the spawn by descriptor and raw pid (for tests and tools that play a
//! supervisor; the supervisors use the portable [`spawn_child`] / [`spawn_group`]), the raw-pid waits,
//! descriptor 3, `poll`, `setsid`, this process's own SIGKILL, and the file calls a diagnostic log needs (an advisory
//! lock, entropy, a directory made through its opened parent, a non-following read, a contained `Library/Logs`).
//!
//! No call here signals another process: the raw `kill(2)` stays inside the crate, reached only through the owned
//! handles ([`Child::kill`], [`GroupLeader::kill_group`], [`GroupLeaderExt::signal_group`]), which never
//! signal a pid after its reap.
//!
//! SAFETY contract: the parent module's.
//!
//! [`spawn_child`]: crate::process::spawn_child
//! [`spawn_group`]: crate::process::spawn_group
//! [`Child::kill`]: crate::process::Child::kill
//! [`GroupLeader::kill_group`]: crate::process::GroupLeader::kill_group
//! [`GroupLeaderExt::signal_group`]: crate::process::unix::GroupLeaderExt::signal_group

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use super::posix::{sigkill, waitid_exit};
#[cfg(not(loom))]
use super::spawn::{SpawnOptions, spawn_impl};
use super::*;
use crate::Error;

/// The unix signals of a [`GroupLeader`] other than its kill: [`GroupLeader::kill_group`] sends SIGKILL only.
pub trait GroupLeaderExt: sealed::Sealed {
    /// Send `sig` to every process of the group (`killpg`), through the same checks as
    /// [`GroupLeader::kill_group`] (a group id at or below 1 refused before any syscall, a leader that is not our
    /// unreaped child refused). A SIGKILL sent here marks the leader's exit [`ChildExit::Killed`] as `kill_group`'s.
    fn signal_group(&self, sig: libc::c_int) -> Result<(), GroupKillError>;
}

impl GroupLeaderExt for GroupLeader {
    fn signal_group(&self, sig: libc::c_int) -> Result<(), GroupKillError> {
        self.signal_group_raw(sig)
    }
}

pub(crate) fn cpath(path: &Path) -> Option<CString> {
    CString::new(path.as_os_str().as_bytes()).ok()
}

/// `openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` (`parent` None: `name` is an
/// absolute path, opened the same way): a directory, never through a link at its last component.
pub fn open_dir_nofollow(parent: Option<BorrowedFd<'_>>, name: &Path) -> std::io::Result<OwnedFd> {
    let c = cpath(name).ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let at = parent.map_or(libc::AT_FDCWD, |p| p.as_raw_fd());
    // SAFETY: c is NUL-terminated and live; `at` is AT_FDCWD or a borrowed open descriptor.
    let fd = unsafe {
        libc::openat(
            at,
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh descriptor this call owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// The reason a folder was refused, as text: only ever carried by [`Error::Refused`].
pub(crate) fn refusal(at: &Path, e: &std::io::Error) -> String {
    // The message only: O_NOFOLLOW | O_DIRECTORY on a link answers ENOTDIR on macOS (ELOOP elsewhere).
    if std::fs::symlink_metadata(at).is_ok_and(|m| m.file_type().is_symlink()) {
        return format!("{} is a symlink (refused)", at.display());
    }
    match e.raw_os_error() {
        Some(libc::ELOOP) => format!("{} is a symlink (refused)", at.display()),
        Some(libc::ENOTDIR) => format!("{} is not a folder (refused)", at.display()),
        _ => format!("{}: {e}", at.display()),
    }
}

/// An explicit log folder (production's `--crash-log <dir>`, the app's choice; never derived
/// from `$HOME`): absolute, canonical (no link anywhere on it), existing, and opened with `O_DIRECTORY | O_NOFOLLOW`.
/// Nothing is created: the app owns the folder. Its descriptor is held as [`resolve_dir`]'s is.
pub fn resolve_explicit_dir(dir: &Path) -> Result<(OwnedFd, PathBuf), Error> {
    resolve_explicit_dir_why(dir).map_err(Error::Refused)
}

fn resolve_explicit_dir_why(dir: &Path) -> Result<(OwnedFd, PathBuf), String> {
    if !dir.is_absolute() {
        return Err(format!("{} is not an absolute path", dir.display()));
    }
    let canon = std::fs::canonicalize(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if canon != dir {
        return Err(format!(
            "the folder {} is not canonical (it resolves to {})",
            dir.display(),
            canon.display()
        ));
    }
    let fd = open_dir_nofollow(None, dir).map_err(|e| refusal(dir, &e))?;
    Ok((fd, dir.to_path_buf()))
}

/// SIGKILL this process (crash injection): exactly a `kill -9`, no unwinding, no crash report.
pub fn sigkill_self() -> ! {
    sigkill(std::process::id());
    // The signal is on its way (kill(2) to self delivers before or soon after it returns): wait for it, never abort.
    loop {
        std::thread::park();
    }
}

/// `posix_spawn` of `program` with `POSIX_SPAWN_CLOEXEC_DEFAULT`, so the child inherits only
/// stdin, stdout, stderr and `fd3` (dup'ed to descriptor 3), and the environment given. When `register` is given, its
/// send right is registered with `mach_ports_register` just before the spawn and unregistered just after, on every
/// return path (route B); the caller is the only thread that spawns, so no other child inherits it. Returns the pid.
///
/// The live child's spawn: no process group of its own and the caller's stderr, exactly as before the scan
/// supervisor's opt-ins ([`spawn_stdio_only_in_group`]), which this function never sets.
///
/// The unix spawn by descriptor and raw pid, for tests and tools that play the host application: the supervisors use the portable
/// [`spawn_child`] / [`spawn_group`], which name no descriptor and return an owned handle.
#[cfg(not(loom))] // the bridge module (its mach types) is not built under loom
pub fn spawn_stdio_only(
    program: &Path,
    args: &[std::ffi::OsString],
    env: &[(std::ffi::OsString, std::ffi::OsString)],
    fd3: BorrowedFd<'_>,
    register: Option<&crate::bridge::MachSend>,
) -> std::io::Result<u32> {
    spawn_impl(program, args, env, fd3, register, SpawnOptions::default())
}

/// The scan supervisor's spawn: [`spawn_stdio_only`] with two opt-ins.
/// - `POSIX_SPAWN_SETPGROUP` with pgroup 0: the child leads a new process group whose id is its pid, recorded here as
///   the returned [`GroupLeader`]'s `pgid` (set by the kernel before the child's exec, so no code of the child runs
///   in the caller's group).
/// - `stderr`: when given, that descriptor is dup'ed onto the child's descriptor 2 (a pipe's write end, for the
///   capture), instead of the caller's stderr being passed through. `None` passes the caller's stderr, as ever.
///
/// Refused with `EINVAL` before any spawn: a `stderr` that is `fd3` itself, or an `fd3` that is descriptor 2.
#[cfg(not(loom))]
pub fn spawn_stdio_only_in_group(
    program: &Path,
    args: &[std::ffi::OsString],
    env: &[(std::ffi::OsString, std::ffi::OsString)],
    fd3: BorrowedFd<'_>,
    register: Option<&crate::bridge::MachSend>,
    stderr: Option<BorrowedFd<'_>>,
) -> std::io::Result<GroupLeader> {
    if let Some(e) = stderr
        && (e.as_raw_fd() == fd3.as_raw_fd() || fd3.as_raw_fd() == 2)
    {
        return Err(std::io::Error::from_raw_os_error(libc::EINVAL));
    }
    let opts = SpawnOptions {
        own_group: true,
        stderr: stderr.map(|e| e.as_raw_fd()),
    };
    let pid = spawn_impl(program, args, env, fd3, register, opts)?;
    Ok(GroupLeader {
        pid,
        reaped: false,
        killed: Default::default(),
    })
}

/// Block in `waitpid(pid)` until the child ends (the reaper thread). `EINTR` is retried.
pub fn wait_child(pid: u32) -> std::io::Result<ChildExit> {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: status is a live out-parameter; pid is a child of this process.
        let r = unsafe { libc::waitpid(pid as libc::pid_t, &mut status, 0) };
        if r == pid as libc::pid_t {
            return Ok(if libc::WIFSIGNALED(status) {
                ChildExit::Signaled(libc::WTERMSIG(status))
            } else {
                ChildExit::Exited(libc::WEXITSTATUS(status))
            });
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Block until child `pid` has exited, WITHOUT reaping it (`waitid(WEXITED | WNOWAIT)`): it stays an unreaped zombie,
/// so its pid (and a group it leads) cannot be reused until its owner reaps it. For the scan supervisor's waiter
/// thread; the owner then signals what is left of the group and reaps the leader ([`GroupLeader::reap`]). `EINTR` is
/// retried.
pub fn wait_exit_nowait(pid: u32) -> std::io::Result<ChildExit> {
    waitid_exit(pid, libc::WNOWAIT)?.ok_or_else(|| std::io::Error::other("waitid wrote no exit"))
}

/// `setsid()`: make the calling process the leader of a new session and group (a test double's escapee, which
/// the scan supervisor's group kill must still reach). Returns the new session id.
pub fn setsid() -> std::io::Result<u32> {
    // SAFETY: setsid has no memory preconditions.
    let r = unsafe { libc::setsid() };
    if r < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(r as u32)
    }
}

/// `poll(fd, POLLIN)` for at most `timeout_ms` (negative: no limit): true when a read would not block (data, EOF or
/// an error to read). `EINTR` reads as false (the caller loops).
pub fn poll_readable(fd: BorrowedFd<'_>, timeout_ms: i32) -> std::io::Result<bool> {
    let mut p = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `p` is one live pollfd and nfds is 1; fd is open for the call (the borrow).
    let r = unsafe { libc::poll(&mut p, 1, timeout_ms) };
    if r < 0 {
        let e = std::io::Error::last_os_error();
        return if e.kind() == std::io::ErrorKind::Interrupted {
            Ok(false)
        } else {
            Err(e)
        };
    }
    Ok(r > 0 && p.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0)
}

/// The child side of the spawn: claim descriptor 3 (the socketpair end `spawn_stdio_only` dup'ed there), once per
/// process, close-on-exec. `None` when descriptor 3 is not open or was already claimed.
pub fn take_fd3() -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    static TAKEN: AtomicBool = AtomicBool::new(false);
    if TAKEN.swap(true, Ordering::SeqCst) {
        return None;
    }
    // SAFETY: F_GETFD on any int is defined (EBADF when closed).
    if unsafe { libc::fcntl(3, libc::F_GETFD) } < 0 {
        return None;
    }
    // SAFETY: descriptor 3 is open, and the TAKEN swap makes this the only owner this process ever creates for it.
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(3) };
    // SAFETY: fd is open; F_SETFD takes an int flag.
    unsafe { libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC) };
    Some(fd)
}

/// `flock(fd, LOCK_EX | LOCK_NB)`: true when the lock was taken.
pub fn flock_exclusive_nonblocking(fd: BorrowedFd<'_>) -> bool {
    // SAFETY: fd is a borrowed, open descriptor for the duration of the call.
    unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

/// `flock(fd, LOCK_UN)`: releases this descriptor's advisory lock (an error is ignored).
pub fn flock_unlock(fd: BorrowedFd<'_>) {
    // SAFETY: as above.
    unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_UN) };
}

/// `mkdirat(parent, name, 0755)`.
pub fn mkdir_at(parent: BorrowedFd<'_>, name: &str) -> std::io::Result<()> {
    let c =
        CString::new(name).map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // SAFETY: c is NUL-terminated and live; parent is a borrowed open descriptor.
    if unsafe { libc::mkdirat(parent.as_raw_fd(), c.as_ptr(), 0o755) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// The most bytes one `getentropy(2)` call returns (the call fails with EIO / EINVAL above it).
pub const GETENTROPY_MAX: usize = 256;

/// `getentropy(2)`: fill `buf` with bytes from the kernel's CSPRNG (for instance the 16 bytes of
/// a v4 uuid, made on a control thread). At most
/// [`GETENTROPY_MAX`] bytes; a longer buffer is refused with `EINVAL` before the call. Never called from the audio
/// callback (it is a syscall). Fails with [`Error::Os`] and the errno.
pub fn getentropy(buf: &mut [u8]) -> Result<(), Error> {
    if buf.len() > GETENTROPY_MAX {
        return Err(Error::Os(libc::EINVAL));
    }
    // SAFETY: buf is a live, writable Rust slice for the duration of the call and its exact length (at most 256, the
    // call's limit) is passed with it; getentropy writes at most that many bytes into it and retains no pointer.
    let rc = unsafe { libc::getentropy(buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(Error::Os(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO),
        ))
    }
}

/// `open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)` (std adds
/// `O_CLOEXEC`). A symlink at the last component is refused (`ELOOP`) instead of followed; a FIFO with no writer, or a
/// device, returns at once instead of blocking. The caller `fstat`s the descriptor and refuses anything that is not a
/// regular file with its `lstat`'s (dev, ino). Safe code over std; here so that every flag of the digest's open is in
/// one module, beside the import's.
pub fn open_read_nofollow_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

/// `<home>/Library/Logs`, contained (the home canonical, each level opened with `O_DIRECTORY | O_NOFOLLOW`, a missing
/// one made with `mkdirat` in its opened parent): its descriptor and its path. Never through a symlink, never outside
/// `home`.
pub fn resolve_dir(home: &Path) -> Result<(OwnedFd, PathBuf), Error> {
    resolve_dir_why(home).map_err(Error::Refused)
}

fn resolve_dir_why(home: &Path) -> Result<(OwnedFd, PathBuf), String> {
    let canon = std::fs::canonicalize(home).map_err(|e| format!("{}: {e}", home.display()))?;
    if canon != home {
        return Err(format!(
            "the home {} is not canonical (it resolves to {})",
            home.display(),
            canon.display()
        ));
    }
    let mut fd = open_dir_nofollow(None, home).map_err(|e| refusal(home, &e))?;
    let mut path = home.to_path_buf();
    for part in ["Library", "Logs"] {
        path.push(part);
        let next = match open_dir_nofollow(Some(fd.as_fd()), Path::new(part)) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                mkdir_at(fd.as_fd(), part).map_err(|e| format!("mkdir {}: {e}", path.display()))?;
                open_dir_nofollow(Some(fd.as_fd()), Path::new(part))
                    .map_err(|e| refusal(&path, &e))?
            }
            Err(e) => return Err(refusal(&path, &e)),
        };
        fd = next;
    }
    Ok((fd, path))
}
