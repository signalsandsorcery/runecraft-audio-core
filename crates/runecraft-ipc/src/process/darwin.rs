//! The macOS bodies of what [`super`] does differently on each unix: the spawn's descriptors and flags, the fields of a
//! `siginfo_t`, and the process queries (`proc_pidinfo`, `proc_listchildpids`, `proc_listpgrppids`).

#[cfg(not(loom))]
use super::spawn::SpawnOptions;
use super::{EntryParent, PID_LIST_MAX, ProcInfo};

/// The entry read of `parent`: the pid says it all (launchd adopts every orphan).
pub(super) fn entry_parent(parent: u32) -> EntryParent {
    EntryParent(parent)
}

/// Never known apart from the pid.
pub(super) fn adopted_at_entry(_: EntryParent) -> bool {
    false
}

/// The child's descriptors (0..3 inherited, `opts.stderr` as 2, `raw3` as 3, every other closed) and its own group. Not 0:
/// refused.
///
/// # Safety
/// `fa` and `attr` are initialised, `raw3` and `opts.stderr` are open for the call and until the spawn.
#[cfg(not(loom))]
pub(super) unsafe fn child_descriptors(
    fa: &mut libc::posix_spawn_file_actions_t,
    attr: &mut libc::posix_spawnattr_t,
    raw3: libc::c_int,
    opts: SpawnOptions,
) -> libc::c_int {
    let mut rc = 0;
    unsafe extern "C" {
        fn posix_spawn_file_actions_addinherit_np(
            fa: *mut libc::posix_spawn_file_actions_t,
            fd: libc::c_int,
        ) -> libc::c_int;
    }
    for fd in 0..3 {
        rc |= match (fd, opts.stderr) {
            // SAFETY: fa is initialised; `e` is open for the call (the public function's borrow). The dup2 runs
            // before descriptor 3's action below, so an `e` that is 3 itself is read before 3 is replaced.
            (2, Some(e)) => unsafe { libc::posix_spawn_file_actions_adddup2(fa, e, 2) },
            // SAFETY: fa is initialised; 0..3 are the standard descriptors.
            _ => unsafe { posix_spawn_file_actions_addinherit_np(fa, fd) },
        };
    }
    rc |= if raw3 == 3 {
        // SAFETY: fa is initialised; fd 3 is open (the borrow).
        unsafe { posix_spawn_file_actions_addinherit_np(fa, 3) }
    } else {
        // SAFETY: fa is initialised; raw3 is open for the call (the borrow).
        unsafe { libc::posix_spawn_file_actions_adddup2(fa, raw3, 3) }
    };
    let mut flags = libc::POSIX_SPAWN_CLOEXEC_DEFAULT;
    if opts.own_group {
        flags |= libc::POSIX_SPAWN_SETPGROUP;
        // SAFETY: attr is initialised; pgroup 0 means "a new group whose id is the child's pid" (posix_spawn(2)).
        rc |= unsafe { libc::posix_spawnattr_setpgroup(attr, 0) };
    }
    // SAFETY: attr is initialised; both flags are documented Darwin flags.
    rc |= unsafe { libc::posix_spawnattr_setflags(attr, flags as libc::c_short) };
    rc
}

/// The pid and the status of what `waitid` wrote.
pub(super) fn siginfo_pid_status(info: &libc::siginfo_t) -> (libc::pid_t, libc::c_int) {
    (info.si_pid, info.si_status)
}

/// `pbi_status` of a zombie (`<sys/proc.h>` `SZOMB`).
const SZOMB: u32 = 5;

/// [`super::proc_info`].
pub(super) fn proc_info(pid: u32) -> Option<ProcInfo> {
    // SAFETY: an all-zero proc_bsdinfo (integers and byte arrays) is a valid out-parameter.
    let mut bi: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    // SAFETY: `bi` is a live, writable local of exactly `size` bytes, the size passed; the call keeps no pointer.
    let n = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut bi as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    (n == size).then_some(ProcInfo {
        pid: bi.pbi_pid,
        ppid: bi.pbi_ppid,
        pgid: bi.pbi_pgid,
        start_us: bi.pbi_start_tvsec * 1_000_000 + bi.pbi_start_tvusec,
        zombie: bi.pbi_status == SZOMB,
    })
}

/// `proc_listchildpids` / `proc_listpgrppids` into a fixed buffer.
fn list_pids(group: bool, id: u32) -> Vec<u32> {
    let mut buf = vec![0 as libc::pid_t; PID_LIST_MAX];
    let bytes = (buf.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
    // SAFETY: `buf` is a live, writable buffer of `bytes` bytes, the size passed; the call writes at most that many and
    // keeps no pointer. Both return the number of pids written, or -1.
    let n = unsafe {
        if group {
            libc::proc_listpgrppids(id as libc::pid_t, buf.as_mut_ptr().cast(), bytes)
        } else {
            libc::proc_listchildpids(id as libc::pid_t, buf.as_mut_ptr().cast(), bytes)
        }
    };
    if n <= 0 {
        return Vec::new();
    }
    buf.truncate((n as usize).min(PID_LIST_MAX));
    buf.into_iter()
        .filter(|p| *p > 0)
        .map(|p| p as u32)
        .collect()
}

/// [`super::child_pids`].
pub(super) fn child_pids(pid: u32) -> Vec<u32> {
    list_pids(false, pid)
}

/// [`super::group_pids`].
pub(super) fn group_pids(pgid: u32) -> Vec<u32> {
    list_pids(true, pgid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::posix::tests::sleeper;
    use crate::process::unix::{spawn_stdio_only_in_group, wait_exit_nowait};
    use std::os::fd::AsFd;
    use std::path::Path;

    /// The process listings: a spawned group leader is its own group's member and our child, with its start time;
    /// `proc_info` of a pid that is gone is None.
    #[test]
    fn the_process_listings_see_a_group_leader() {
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
        let me = std::process::id();
        let info = proc_info(pid).expect("its info");
        assert_eq!(
            (info.pid, info.ppid, info.pgid, info.zombie),
            (pid, me, pid, false)
        );
        assert!(info.start_us > 0);
        assert!(child_pids(me).contains(&pid));
        assert_eq!(group_pids(pid), vec![pid]);
        leader.kill_group().unwrap();
        wait_exit_nowait(pid).unwrap();
        assert!(
            proc_info(pid).is_none_or(|i| i.zombie),
            "a zombie, not yet reaped"
        );
        leader.reap().unwrap();
        assert!(proc_info(pid).is_none(), "gone");
        assert!(group_pids(pid).is_empty());
    }
}
