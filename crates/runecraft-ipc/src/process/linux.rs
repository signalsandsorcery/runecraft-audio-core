//! The Linux bodies of the process queries: `/proc/<pid>/stat` and `/proc/stat`'s `btime`, each read bounded and
//! parsed strictly. A file over its bound, a malformed line or an out-of-range field is no answer (`None`), never a
//! panic and never a guess.

use std::io::Read;
use std::sync::OnceLock;

#[cfg(not(loom))]
use super::spawn::SpawnOptions;
use super::{EntryParent, PID_LIST_MAX, ProcInfo};

/// The most bytes read from one `/proc/<pid>/stat`: the line is a few hundred bytes (its command name is at most 64).
const STAT_MAX: u64 = 4096;

/// The most bytes read from `/proc/stat` while looking for `btime` (the `intr` line before it grows with the
/// interrupt count).
const PROC_STAT_MAX: u64 = 1 << 20;

/// The fields of one `/proc/<pid>/stat` line this module uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stat {
    pub pid: u32,
    pub state: u8,
    pub ppid: u32,
    pub pgrp: u32,
    pub session: u32,
    /// Field 22: the start, in clock ticks after boot.
    pub start_ticks: u64,
}

/// At most `max` bytes of `path`; `None` when it cannot be read or is longer.
pub(crate) fn read_bounded(path: &str, max: u64) -> Option<Vec<u8>> {
    let f = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    let cap = if cfg!(mutant_proc_read_unbounded) {
        u64::MAX
    } else {
        max + 1
    };
    f.take(cap).read_to_end(&mut buf).ok()?;
    (buf.len() as u64 <= max || cfg!(mutant_proc_read_unbounded)).then_some(buf)
}

/// Parse a `/proc/<pid>/stat` line. The command name (field 2) is in parentheses and may itself hold spaces and
/// parentheses, so the fields after it start at the LAST `)`.
pub(crate) fn parse_stat(line: &[u8]) -> Option<Stat> {
    let open = line.iter().position(|&b| b == b'(')?;
    let close = if cfg!(mutant_proc_stat_first_paren) {
        line.iter().position(|&b| b == b')')?
    } else {
        line.iter().rposition(|&b| b == b')')?
    };
    if close < open {
        return None;
    }
    let pid = std::str::from_utf8(&line[..open]).ok()?.trim_end();
    let pid: u32 = number(pid)?;
    let rest = std::str::from_utf8(line.get(close + 1..)?).ok()?;
    let mut f = rest.split_ascii_whitespace();
    let state = match f.next()?.as_bytes() {
        [s] if s.is_ascii_alphabetic() => *s,
        _ => return None,
    };
    let ppid = number(f.next()?)?;
    let pgrp = number(f.next()?)?;
    let session = number(f.next()?)?;
    // Fields 7 to 21 (tty_nr .. itrealvalue), then field 22, starttime.
    let start_ticks = number(f.nth(15)?)?;
    Some(Stat {
        pid,
        state,
        ppid,
        pgrp,
        session,
        start_ticks,
    })
}

/// A decimal field: ASCII digits only (no sign, no space), in range.
fn number<T: std::str::FromStr>(s: &str) -> Option<T> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// `/proc/<pid>/stat`, parsed, when it names `pid` (`pid` 0 is never a process here).
pub(crate) fn stat_of(pid: u32) -> Option<Stat> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    let s = parse_stat(&read_bounded(&format!("/proc/{pid}/stat"), STAT_MAX)?)?;
    (s.pid == pid).then_some(s)
}

/// This process's own `/proc/self/stat`, parsed.
pub(crate) fn stat_of_self() -> Option<Stat> {
    let s = parse_stat(&read_bounded("/proc/self/stat", STAT_MAX)?)?;
    (s.pid == std::process::id()).then_some(s)
}

/// The boot time, in seconds since the epoch (`/proc/stat`'s `btime`), read once per process: every start time this
/// process reports is on the same base. A wall-clock step between two processes' reads (`settimeofday`) moves the
/// base for the later one; slewing does not.
fn boot_time_s() -> Option<u64> {
    static BOOT: OnceLock<Option<u64>> = OnceLock::new();
    *BOOT.get_or_init(|| parse_btime(&read_bounded("/proc/stat", PROC_STAT_MAX)?))
}

/// The `btime <seconds>` line of a `/proc/stat` text.
pub(crate) fn parse_btime(text: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(text).ok()?;
    text.lines()
        .find_map(|l| l.strip_prefix("btime "))
        .and_then(|v| number(v.trim_end()))
}

/// Clock ticks per second (`sysconf(_SC_CLK_TCK)`), the unit of `starttime`.
fn ticks_per_second() -> Option<u64> {
    // SAFETY: sysconf has no memory preconditions; it returns -1 for an unknown name.
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    (hz > 0).then_some(hz as u64)
}

/// The start in microseconds since the epoch: `btime` plus the start ticks, in exact integer arithmetic.
pub(crate) fn start_us(boot_s: u64, start_ticks: u64, hz: u64) -> Option<u64> {
    let us = u128::from(boot_s) * 1_000_000 + u128::from(start_ticks) * 1_000_000 / u128::from(hz);
    u64::try_from(us).ok()
}

/// [`super::proc_info`] on Linux.
pub(crate) fn proc_info(pid: u32) -> Option<ProcInfo> {
    let s = stat_of(pid)?;
    Some(ProcInfo::new(
        s.pid,
        s.ppid,
        s.pgrp,
        start_us(boot_time_s()?, s.start_ticks, ticks_per_second()?)?,
        s.state == b'Z',
    ))
}

/// Every process whose stat line `keep` accepts, ascending, at most [`PID_LIST_MAX`] (a scan of `/proc`'s numeric
/// entries: processes, not threads). A process that ends during the scan is skipped.
pub(crate) fn pids_where(keep: impl Fn(&Stat) -> bool) -> Vec<u32> {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut out: Vec<u32> = dir
        .flatten()
        .filter_map(|e| number::<u32>(e.file_name().to_str()?))
        .filter_map(stat_of)
        .filter(|s| keep(s))
        .map(|s| s.pid)
        .take(PID_LIST_MAX)
        .collect();
    out.sort_unstable();
    out
}

/// *(The entry-parent rule, Linux only)* Whether this process was adopted before `main` ran: its parent is in another
/// session, and it does not lead a session of its own. Fork keeps the session, and the spawns here change only the
/// process group, so a live parent shares its child's session. An orphan's adopter (`init`, or the nearest subreaper,
/// such as `systemd --user`) is in its own. A process that leads its own session (spawned with `setsid`) is never
/// judged by this rule. Any read or parse error is "not adopted", the safe direction.
///
/// The shapes this covers: a parent that died after the fork and before the child's exec or `main` (`sh -c '(...)
/// &'`, a supervisor killed mid-spawn), adopted by a subreaper or by `init`. Not covered: an adopter in the orphan's
/// own session (a subreaper that is the session leader the orphan descends from). The false positive: a live parent
/// that moved to another session after the spawn (it called `setsid` itself) reads as gone.
pub(crate) fn adopted_by(parent: u32) -> bool {
    let (Some(me), Some(p)) = (stat_of_self(), stat_of(parent)) else {
        return false;
    };
    adopted(&me, &p)
}

/// The rule of [`adopted_by`] on two stat lines.
pub(crate) fn adopted(me: &Stat, parent: &Stat) -> bool {
    let leads_session = me.session == me.pid && !cfg!(mutant_adoption_leader_ignored);
    me.ppid == parent.pid && parent.session != me.session && !leads_session
}

/// The entry read of `parent`, with whether it had adopted this process by then ([`adopted_by`]).
pub(super) fn entry_parent(parent: u32) -> EntryParent {
    EntryParent(parent, adopted_by(parent))
}

/// Whether this process was adopted before its entry read. The mutation check (never in a normal build): `--cfg
/// mutant_entry_parent_adoption_ignored` drops the rule; the callers' orphaned-before-main tests must fail.
pub(super) fn adopted_at_entry(p: EntryParent) -> bool {
    p.1 && !cfg!(mutant_entry_parent_adoption_ignored)
}

/// The child's descriptors (`opts.stderr` as 2, `raw3` as 3) and its own group. Not 0: refused.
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
    // Linux has no CLOEXEC_DEFAULT: the caller's descriptors are close-on-exec (std and this crate set it).
    if let Some(e) = opts.stderr {
        // SAFETY: fa is initialised; `e` is open for the call (the public function's borrow).
        rc |= unsafe { libc::posix_spawn_file_actions_adddup2(fa, e, 2) };
    }
    // SAFETY: fa is initialised; raw3 is open for the call.
    rc |= unsafe { libc::posix_spawn_file_actions_adddup2(fa, raw3, 3) };
    if opts.own_group {
        // SAFETY: attr is initialised; pgroup 0 is a new group led by the child.
        rc |= unsafe { libc::posix_spawnattr_setpgroup(attr, 0) };
        // SAFETY: attr is initialised; the flag is POSIX.
        rc |= unsafe {
            libc::posix_spawnattr_setflags(attr, libc::POSIX_SPAWN_SETPGROUP as libc::c_short)
        };
    }
    rc
}

/// The pid and the status of what `waitid` wrote.
pub(super) fn siginfo_pid_status(info: &libc::siginfo_t) -> (libc::pid_t, libc::c_int) {
    // SAFETY: waitid wrote a SIGCHLD siginfo (or left it zeroed), for which these union reads are the defined fields.
    unsafe { (info.si_pid(), info.si_status()) }
}

/// [`super::child_pids`].
pub(super) fn child_pids(pid: u32) -> Vec<u32> {
    pids_where(|s| s.ppid == pid)
}

/// [`super::group_pids`].
pub(super) fn group_pids(pgid: u32) -> Vec<u32> {
    pids_where(|s| s.pgrp == pgid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(
        pid: u32,
        comm: &str,
        state: char,
        ppid: u32,
        pgrp: u32,
        sid: u32,
        start: u64,
    ) -> Vec<u8> {
        format!(
            "{pid} ({comm}) {state} {ppid} {pgrp} {sid} 34816 1234 4194304 90 0 0 0 1 2 0 0 20 0 1 0 {start} 8720384 253 \
             18446744073709551615 1 1 0 0 0 0 0 0 0 0 0 0 17 3 0 0 0 0 0"
        )
        .into_bytes()
    }

    #[test]
    fn a_stat_line_is_read_from_the_last_paren() {
        let s = parse_stat(&line(42, "a) (b ) c", 'S', 7, 42, 9, 1_942_018)).unwrap();
        assert_eq!(
            s,
            Stat {
                pid: 42,
                state: b'S',
                ppid: 7,
                pgrp: 42,
                session: 9,
                start_ticks: 1_942_018
            }
        );
        let mut odd = b"5 (\xff\xfe) Z 1 5 5".to_vec();
        odd.extend_from_slice(&b" 0".repeat(15));
        odd.extend_from_slice(b" 77");
        assert_eq!(
            parse_stat(&odd).map(|s| (s.state, s.start_ticks)),
            Some((b'Z', 77))
        );
    }

    #[test]
    fn a_malformed_stat_line_is_no_answer() {
        let good = line(42, "x", 'R', 7, 42, 9, 100);
        for bad in [
            b"".to_vec(),
            b"42 x R 7 42 9".to_vec(),
            b"42 (x R 7 42 9".to_vec(),
            b"42 )x( R 7 42 9".to_vec(),
            good[..good.len() / 3].to_vec(),
            line(42, "x", '?', 7, 42, 9, 100),
            String::from_utf8(good.clone())
                .unwrap()
                .replace(" 7 42 ", " -7 42 ")
                .into_bytes(),
            String::from_utf8(good.clone())
                .unwrap()
                .replace(" 7 42 ", " 99999999999 42 ")
                .into_bytes(),
            String::from_utf8(good.clone())
                .unwrap()
                .replace("42 (", "+42 (")
                .into_bytes(),
            String::from_utf8(good.clone())
                .unwrap()
                .replace(" 100 ", " 1e3 ")
                .into_bytes(),
        ] {
            assert_eq!(
                parse_stat(&bad),
                None,
                "{:?}",
                String::from_utf8_lossy(&bad)
            );
        }
    }

    #[test]
    fn btime_and_the_start_arithmetic() {
        assert_eq!(
            parse_btime(b"cpu  1 2 3\nintr 5 6\nbtime 1764200000\nprocesses 9\n"),
            Some(1_764_200_000)
        );
        assert_eq!(parse_btime(b"cpu 1\nbtime x\n"), None);
        assert_eq!(parse_btime(b"cpu 1\n"), None);
        assert_eq!(start_us(1_000, 250, 100), Some(1_002_500_000));
        assert_eq!(
            start_us(u64::MAX, 1, 100),
            None,
            "out of range is no answer"
        );
    }

    /// A file over the bound is no answer (`--cfg mutant_proc_read_unbounded` must fail this).
    #[test]
    fn a_proc_file_over_its_bound_is_no_answer() {
        let d = std::env::temp_dir().join(format!("runecraft-proc-bound-{}", std::process::id()));
        std::fs::write(&d, vec![b'1'; 5000]).unwrap();
        let p = d.to_str().unwrap();
        assert_eq!(read_bounded(p, 4096), None);
        assert_eq!(read_bounded(p, 5000).map(|b| b.len()), Some(5000));
        let _ = std::fs::remove_file(&d);
    }

    #[test]
    fn this_process_reads_as_itself() {
        let me = std::process::id();
        let a = super::super::proc_info(me).expect("our own stat");
        // SAFETY: getppid and getpgid(0) have no preconditions.
        let (ppid, pgid) = unsafe { (libc::getppid() as u32, libc::getpgid(0) as u32) };
        assert_eq!((a.pid, a.ppid, a.pgid, a.zombie), (me, ppid, pgid, false));
        let now_us = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        assert!(
            a.start_us <= now_us + 1_000_000,
            "{} > {now_us}",
            a.start_us
        );
        assert!(
            a.start_us + 24 * 3600 * 1_000_000 > now_us,
            "started within a day"
        );
        assert_eq!(
            super::super::proc_info(me),
            Some(a),
            "the identity is stable"
        );
        assert_eq!(super::super::proc_info(0), None);
        assert_eq!(super::super::proc_info(u32::MAX), None);
    }

    /// A child: listed among our children and in its own group (spawned in a new one), read as a zombie once it has
    /// exited unreaped, and gone once reaped.
    #[test]
    fn a_child_is_listed_then_a_zombie_then_gone() {
        use std::os::unix::process::CommandExt;
        let mut c = std::process::Command::new("/bin/sh")
            .args(["-c", "read x"])
            .stdin(std::process::Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = c.id();
        assert!(super::super::child_pids(std::process::id()).contains(&pid));
        assert_eq!(super::super::group_pids(pid), vec![pid]);
        let me = super::super::proc_info(pid).unwrap();
        assert_eq!(
            (me.ppid, me.pgid, me.zombie),
            (std::process::id(), pid, false)
        );
        drop(c.stdin.take());
        let t0 = std::time::Instant::now();
        while !super::super::proc_info(pid).is_some_and(|p| p.zombie) {
            assert!(
                t0.elapsed() < std::time::Duration::from_secs(10),
                "never a zombie"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(
            super::super::group_pids(pid),
            vec![pid],
            "a zombie is still a member"
        );
        c.wait().unwrap();
        assert_eq!(super::super::proc_info(pid), None);
        assert!(super::super::group_pids(pid).is_empty());
    }

    fn stat(pid: u32, ppid: u32, session: u32) -> Stat {
        Stat {
            pid,
            state: b'S',
            ppid,
            pgrp: pid,
            session,
            start_ticks: 1,
        }
    }

    /// The adoption rule: a parent in another session adopted us, unless we lead our own session; a parent in our
    /// session never did. `--cfg mutant_adoption_leader_ignored` must fail the session-leader case.
    #[test]
    fn adoption_is_another_session_unless_we_lead_one() {
        let adopter = stat(2820, 1, 2820);
        assert!(
            adopted(&stat(500, 2820, 400), &adopter),
            "an orphan in the old session"
        );
        assert!(
            !adopted(&stat(500, 300, 400), &stat(300, 1, 400)),
            "a live parent in our session"
        );
        assert!(
            !adopted(&stat(500, 2820, 500), &adopter),
            "we lead our own session"
        );
        assert!(!adopted(&stat(500, 301, 400), &adopter), "not our parent");
    }

    /// The live case end to end: a child we spawn (same session) reads its parent, us, as not adopted.
    #[test]
    fn a_live_parent_in_our_session_is_never_adoption() {
        // Judged on a child of ours, which shares our session (this test process's own parent may lead another).
        let me = stat_of_self().unwrap();
        let mut c = std::process::Command::new("/bin/sh")
            .args(["-c", "read x"])
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let child = stat_of(c.id()).unwrap();
        assert_eq!(child.session, me.session);
        assert!(!adopted(&child, &me));
        drop(c.stdin.take());
        c.wait().unwrap();
    }
}
