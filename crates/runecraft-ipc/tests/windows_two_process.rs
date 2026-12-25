//! The Windows floor across two processes (the channel, the region, the doorbells and the spawn): the test binary spawns itself as the child
//! (`RUNECRAFT_IPC_CHILD` names its part; the pipe name is its first argument, as the spawn passes it).
//!
//! - the spawn puts the child in its own job and the bind's peer check admits it; a squatter connected first is
//!   refused (`--cfg mutant_peer_pid_unchecked` must fail `a_squatter_is_refused_and_its_childs_job_ends`), and a
//!   child outside its job is refused (`--cfg mutant_spawn_outside_job` must fail `a_child_runs_inside_its_own_job`);
//! - a section and a doorbell's event pushed into the child, mapped and rung there;
//! - the exits: `Exited`, `Exception` (an abort's NTSTATUS), `Killed` (our job kill); a reaped child is never killed
//!   (`--cfg mutant_child_reaped_ignored`), a dropped one is (`--cfg mutant_child_drop_no_kill`);
//! - FanOut across processes: three waiters in the child, each its own slot, no lost wake over many rounds.
#![cfg(all(windows, not(loom)))]
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::ffi::OsString;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use runecraft_ipc::bridge::{Doorbell, DoorbellKind, FanOutEndpoint, Mapping, PAGE};
use runecraft_ipc::channel::windows::{ChildEndExt, take_child_end, take_child_stderr};
use runecraft_ipc::channel::{RecvStatus, Transferable, channel_pair};
use runecraft_ipc::process::{Child, ChildExit, Spawn, spawn_child, spawn_group};

const PART: &str = "RUNECRAFT_IPC_CHILD";

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

/// Spawn this test binary as the child playing `part`, with the channel's child end.
fn spawn_part(part: &str, end: runecraft_ipc::channel::ChildEnd) -> Child {
    spawn_part_with(part, end, &[])
}

fn spawn_part_with(
    part: &str,
    end: runecraft_ipc::channel::ChildEnd,
    extra: &[(&str, String)],
) -> Child {
    let exe = std::env::current_exe().unwrap();
    let args: Vec<OsString> = [
        "--exact",
        "child_entry",
        "--nocapture",
        "--test-threads=1",
        "--quiet",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    let mut env: Vec<(OsString, OsString)> =
        std::env::vars_os().filter(|(k, _)| k != PART).collect();
    env.push((PART.into(), part.into()));
    env.extend(
        extra
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v))),
    );
    spawn_child(&Spawn::new(&exe, &args, &env), end).unwrap()
}

/// Receive one whole message of `n` bytes (and its objects).
fn recv_exact(
    rx: &mut runecraft_ipc::channel::ChanRx,
    n: usize,
    objs: &mut Vec<Transferable>,
) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 4096];
    while out.len() < n {
        match rx.recv(&mut buf, objs, Some(soon())).unwrap() {
            RecvStatus::Data(k) => out.extend_from_slice(&buf[..k]),
            s => panic!("{s:?} after {} of {n} bytes", out.len()),
        }
    }
    out
}

/// The child's side of every part.
#[test]
fn child_entry() {
    let Ok(part) = std::env::var(PART) else {
        return; // the parent's own run of this entry: nothing to play
    };
    let end = take_child_end().expect("the pipe name is the first argument");
    match part.as_str() {
        "stderr-lines" => {
            runecraft_ipc::channel::windows::redirect_stderr(&take_child_stderr().unwrap())
                .unwrap();
            for i in 0..3 {
                eprintln!("child stderr line {i}");
            }
            let (mut tx, _rx) = end.connect(0).unwrap();
            tx.send(b"done", &[], soon()).unwrap();
            std::thread::sleep(Duration::from_secs(5));
        }
        "stderr-small" => {
            runecraft_ipc::channel::windows::redirect_stderr(&take_child_stderr().unwrap())
                .unwrap();
            for i in 0..3000 {
                eprintln!("small line {i}");
            }
            let (mut tx, _rx) = end.connect(0).unwrap();
            tx.send(b"done", &[], soon()).unwrap();
            std::thread::sleep(Duration::from_secs(5));
        }
        "stderr-flood" => {
            runecraft_ipc::channel::windows::redirect_stderr(&take_child_stderr().unwrap())
                .unwrap();
            let line = vec![b'x'; 4095];
            let mut err = std::io::stderr();
            for _ in 0..2048 {
                // 8 MiB, far more than any pipe holds while nobody drains the caller's end
                let _ = std::io::Write::write_all(&mut err, &line);
                let _ = std::io::Write::write_all(&mut err, b"\n");
            }
            eprintln!("the last words");
            let (mut tx, _rx) = end.connect(0).unwrap();
            tx.send(b"aftr", &[], soon()).unwrap();
            std::thread::sleep(Duration::from_secs(5));
        }
        "tree" => {
            // A grandchild (it inherits the job), then wait to be killed: the job's kill ends it, never waited here.
            #[allow(clippy::zombie_processes)]
            let _g = std::process::Command::new("cmd")
                .args(["/C", "ping", "-n", "60", "127.0.0.1"])
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap();
            std::thread::sleep(Duration::from_secs(60));
        }
        "breakaway" => {
            // Try to leave the job: exit 0 when refused (access denied), 1 when it worked (the escapee is killed).
            use std::os::windows::process::CommandExt;
            const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
            match std::process::Command::new("cmd")
                .args(["/C", "exit", "0"])
                .creation_flags(CREATE_BREAKAWAY_FROM_JOB)
                .spawn()
            {
                Err(e) if e.raw_os_error() == Some(5) => std::process::exit(0),
                Err(_) => std::process::exit(2),
                Ok(mut escapee) => {
                    let _ = escapee.kill();
                    std::process::exit(1)
                }
            }
        }
        "exit3" => std::process::exit(3),
        "exit-kill-code" => std::process::exit(runecraft_ipc::process::windows::KILLED_EXIT as i32),
        "abort" => std::process::abort(),
        "sleep" => std::thread::sleep(Duration::from_secs(60)),
        "squat" => {
            // connect to a pipe that is not ours to bind, then sleep
            let _halves = end.connect(0).unwrap();
            std::thread::sleep(Duration::from_secs(60));
        }
        "map-and-ring" => {
            let (mut tx, mut rx) = end.connect(0).unwrap();
            let mut objs = Vec::new();
            let _ = recv_exact(&mut rx, 4, &mut objs);
            assert_eq!(objs.len(), 2, "the section and the event");
            let page = Mapping::from_transferable(objs.remove(0), PAGE).unwrap();
            let bell = Doorbell::from_transferables(DoorbellKind::One, &mut objs).unwrap();
            let seen = page.u64(0).load(Ordering::Acquire);
            bell.waker(page.u64(8)).ring(seen + 1).unwrap();
            tx.send(b"done", &[], soon()).unwrap();
            std::thread::sleep(Duration::from_secs(5));
        }
        "fan-out" => {
            // N waiters (`FAN_N`, default 3), each its own slot; per round, each acks its slot's word once it sees
            // the hub move.
            let n: usize = std::env::var("FAN_N").map_or(3, |v| v.parse().unwrap());
            let (mut tx, mut rx) = end.connect(0).unwrap();
            let mut objs = Vec::new();
            let mut buf = vec![0u8; 64];
            while objs.len() < 1 + 2 * n {
                match rx.recv(&mut buf, &mut objs, Some(soon())).unwrap() {
                    RecvStatus::Data(_) => {}
                    st => panic!("{st:?} with {} objects", objs.len()),
                }
            }
            let page =
                std::sync::Arc::new(Mapping::from_transferable(objs.remove(0), PAGE).unwrap());
            let mut eps = Vec::new();
            for slot in 0..n as u8 {
                eps.push(FanOutEndpoint::from_transferables(slot, &mut objs).unwrap());
            }
            let ts: Vec<_> = eps
                .into_iter()
                .enumerate()
                .map(|(i, ep)| {
                    let page = page.clone();
                    std::thread::spawn(move || {
                        let mut seen = 0u64;
                        loop {
                            let hub = page.u64(0);
                            while hub.load(Ordering::Acquire) == seen {
                                ep.wait(hub, seen, Some(Instant::now() + Duration::from_secs(5)));
                            }
                            seen = hub.load(Ordering::Acquire);
                            if seen == u64::MAX {
                                return;
                            }
                            page.u64(64 + 8 * i).store(seen, Ordering::Release);
                        }
                    })
                })
                .collect();
            tx.send(b"redy", &[], soon()).unwrap();
            for t in ts {
                t.join().unwrap();
            }
        }
        p => panic!("no part {p}"),
    }
}

/// The spawn puts the child in its own job; the bind's peer check admits our child; a section and an event pushed
/// into the child are mapped and rung there. `--cfg mutant_spawn_outside_job` must fail this (the check refuses).
#[test]
fn a_child_runs_inside_its_own_job() {
    let (p, c) = channel_pair().unwrap();
    let child = spawn_part("map-and-ring", c);
    let (mut tx, mut rx) = p.bind(&child).expect("our child passes the peer check");
    assert_eq!(tx.peer(), child.pid());
    let (page, t) = Mapping::create(PAGE).unwrap();
    let bell = Doorbell::create(DoorbellKind::One).unwrap();
    page.u64(0).store(41, Ordering::Release);
    let ev = bell.transferables().unwrap().remove(0);
    tx.send(b"page", &[&t, &ev], soon()).unwrap();
    let w = bell.waker(page.u64(8));
    assert_eq!(
        w.wait(0, Some(soon())),
        runecraft_ipc::bridge::sync::Waited::Woken
    );
    assert_eq!(page.u64(8).load(Ordering::Acquire), 42);
    let mut objs = Vec::new();
    assert_eq!(recv_exact(&mut rx, 4, &mut objs), b"done");
    assert!(objs.is_empty());
    assert!(child.kill());
    assert_eq!(child.wait(Some(soon())).unwrap(), Some(ChildExit::Killed));
}

/// A child that ends before it connects (a refused option, a missing DLL) fails the bind at once, not when the
/// registration window closes; its exit is still there to read. `--cfg mutant_connect_child_unwatched` must fail this.
#[test]
fn a_child_that_ends_before_it_connects_is_told_at_once() {
    let (p, c) = channel_pair().unwrap();
    let child = spawn_part("exit3", c);
    let t0 = Instant::now();
    let e = p.bind(&child).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
    assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
    assert_eq!(
        child.wait(Some(soon())).unwrap(),
        Some(ChildExit::Exited(3))
    );
}

/// A squatter that connects first is refused before it gets a byte, and the child we meant to bind has its job
/// terminated. `--cfg mutant_peer_pid_unchecked` must fail this.
#[test]
fn a_squatter_is_refused_and_its_childs_job_ends() {
    let (p, c) = channel_pair().unwrap();
    let name = c.pipe_name().to_owned();
    let squatter = spawn_part("squat", c);
    let (_p2, c2) = channel_pair().unwrap();
    let meant = spawn_part("sleep", c2);
    // The squatter holds `p`'s pipe; bind it as if it were `meant`'s.
    let _ = name;
    let e = p.bind(&meant).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{e}");
    assert!(e.to_string().starts_with("CHANNEL_PEER_REFUSED"), "{e}");
    assert_eq!(
        meant.wait(Some(soon())).unwrap(),
        Some(ChildExit::Killed),
        "its job was terminated"
    );
    assert!(squatter.kill());
}

/// The exits: a plain exit status, an abort's NTSTATUS (an exception, read as a crash), our own kill.
#[test]
fn the_exits_are_exited_exception_and_killed() {
    let (_p, c) = channel_pair().unwrap();
    let ch = spawn_part("exit3", c);
    assert_eq!(ch.wait(Some(soon())).unwrap(), Some(ChildExit::Exited(3)));
    let (_p, c) = channel_pair().unwrap();
    let ch = spawn_part("abort", c);
    assert!(
        matches!(ch.wait(Some(soon())).unwrap(), Some(ChildExit::Exception(c)) if c >= 0xC000_0000)
    );
    let (_p, c) = channel_pair().unwrap();
    let ch = spawn_part("sleep", c);
    assert_eq!(
        ch.wait(Some(Instant::now() + Duration::from_millis(100)))
            .unwrap(),
        None
    );
    assert!(ch.kill());
    assert_eq!(ch.wait(Some(soon())).unwrap(), Some(ChildExit::Killed));
}

/// Spawn this test binary as a group leader playing `part`, its stderr pumped into `stderr`.
fn spawn_group_part(
    part: &str,
    end: runecraft_ipc::channel::ChildEnd,
    stderr: &std::io::PipeWriter,
) -> runecraft_ipc::process::GroupLeader {
    let exe = std::env::current_exe().unwrap();
    let args: Vec<OsString> = [
        "--exact",
        "child_entry",
        "--nocapture",
        "--test-threads=1",
        "--quiet",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    let mut env: Vec<(OsString, OsString)> =
        std::env::vars_os().filter(|(k, _)| k != PART).collect();
    env.push((PART.into(), part.into()));
    spawn_group(&Spawn::new(&exe, &args, &env), end, Some(stderr)).unwrap()
}

/// The child's stderr pipe: a child that redirects its stderr to the pipe it was given reaches the caller's capture
/// (the scan's stderr), line for line, through the checked pipe and the pump.
#[test]
fn a_child_stderr_reaches_the_caller() {
    let (mut r, w) = std::io::pipe().unwrap();
    let (p, c) = channel_pair().unwrap();
    let leader = spawn_group_part("stderr-lines", c, &w);
    drop(w);
    let (_tx, mut rx) = p.bind(&leader).unwrap();
    let mut objs = Vec::new();
    assert_eq!(recv_exact(&mut rx, 4, &mut objs), b"done");
    let mut got = Vec::new();
    let mut buf = [0u8; 256];
    let until = soon();
    while !String::from_utf8_lossy(&got).contains("child stderr line 2") && Instant::now() < until {
        let n = std::io::Read::read(&mut r, &mut buf).unwrap();
        got.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&got);
    for i in 0..3 {
        assert!(text.contains(&format!("child stderr line {i}")), "{text}");
    }
    assert_eq!(leader.stderr_dropped(), 0);
    leader.kill_group().unwrap();
}

/// What `r` gives until it ends with `last`, or until the child has gone.
fn read_until(r: &mut std::io::PipeReader, last: &str) -> String {
    let mut got = Vec::new();
    let mut buf = [0u8; 4096];
    let until = soon();
    while !got.ends_with(last.as_bytes()) && Instant::now() < until {
        let n = std::io::Read::read(r, &mut buf).unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(got).unwrap()
}

/// Many small lines written at once, before the caller reads any: every one arrives and none is counted as dropped. The
/// pump's queue is bounded in bytes, not in writes.
#[test]
fn many_small_stderr_lines_all_reach_the_caller() {
    let (mut r, w) = std::io::pipe().unwrap();
    let (p, c) = channel_pair().unwrap();
    let leader = spawn_group_part("stderr-small", c, &w);
    drop(w);
    let (_tx, mut rx) = p.bind(&leader).unwrap();
    assert_eq!(recv_exact(&mut rx, 4, &mut Vec::new()), b"done");
    let text = read_until(&mut r, "small line 2999\n");
    let missing = (0..3000).find(|i| !text.contains(&format!("small line {i}\n")));
    assert_eq!((missing, leader.stderr_dropped()), (None, 0));
    leader.kill_group().unwrap();
}

/// The group's members are the job's process list: the leader and what it started (a grandchild too), and none
/// once the group is killed and the leader reaped.
#[test]
fn the_groups_members_are_its_jobs_processes() {
    let (_r, w) = std::io::pipe().unwrap();
    let (_p, c) = channel_pair().unwrap();
    let leader = spawn_group_part("tree", c, &w);
    let until = soon();
    let mut members = leader.member_pids().unwrap();
    while members.len() < 3 && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
        members = leader.member_pids().unwrap();
    }
    assert!(members.contains(&leader.pid()), "{members:?}");
    assert!(members.len() >= 3, "the leader, cmd and ping: {members:?}");
    leader.kill_group().unwrap();
    let until = soon();
    while !leader.member_pids().unwrap().is_empty() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        leader.member_pids().unwrap(),
        Vec::<u32>::new(),
        "the kill ended them all"
    );
    assert_eq!(leader.reap().unwrap(), ChildExit::Killed);
}

/// No process leaves the group: a process of the job that asks to start one outside it (`CREATE_BREAKAWAY_FROM_JOB`)
/// is refused, so a scan's descendant is always in its job. `--cfg mutant_job_breakaway_ok` must fail this.
#[test]
fn a_process_of_the_job_cannot_break_away() {
    let (_r, w) = std::io::pipe().unwrap();
    let (_p, c) = channel_pair().unwrap();
    let leader = spawn_group_part("breakaway", c, &w);
    assert_eq!(
        leader.reap().unwrap(),
        ChildExit::Exited(0),
        "the breakaway was refused"
    );
}

/// The pipe poll: an empty pipe is not ready (within its timeout), one with bytes is, and one whose every write end
/// is closed is (its read returns end of file). `--cfg mutant_peek_broken_not_ready` must fail this.
#[test]
fn a_broken_pipe_is_ready() {
    use runecraft_ipc::process::windows::poll_readable;
    use std::os::windows::io::AsHandle;
    let (mut r, mut w) = std::io::pipe().unwrap();
    let t = Instant::now();
    assert!(!poll_readable(r.as_handle(), 30).unwrap(), "empty");
    assert!(
        t.elapsed() >= Duration::from_millis(30),
        "it waited its timeout"
    );
    std::io::Write::write_all(&mut w, b"x").unwrap();
    assert!(poll_readable(r.as_handle(), 0).unwrap(), "a byte");
    let mut b = [0u8; 1];
    assert_eq!(std::io::Read::read(&mut r, &mut b).unwrap(), 1);
    drop(w);
    assert!(poll_readable(r.as_handle(), 1000).unwrap(), "broken: ready");
    assert_eq!(
        std::io::Read::read(&mut r, &mut b).unwrap(),
        0,
        "end of file"
    );
}

/// A flood of stderr that nobody drains never blocks the child nor its control frame: the pump's bounded queue drops
/// what does not fit, the oldest first, and counts it: the child's last words reach a caller that reads late. `--cfg mutant_stderr_blocks` (a full queue blocks the pump) must fail this.
#[test]
fn a_stderr_flood_never_blocks_the_child() {
    let (mut capture, w) = std::io::pipe().unwrap(); // not read before the control frame is here
    let (p, c) = channel_pair().unwrap();
    let leader = spawn_group_part("stderr-flood", c, &w);
    drop(w);
    let (_tx, mut rx) = p.bind(&leader).unwrap();
    let mut buf = [0u8; 8];
    let mut objs = Vec::new();
    let r = rx
        .recv(
            &mut buf,
            &mut objs,
            Some(Instant::now() + Duration::from_secs(20)),
        )
        .unwrap();
    assert_eq!(
        r,
        RecvStatus::Data(4),
        "the control frame after the flood arrived"
    );
    assert_eq!(&buf[..4], b"aftr");
    assert!(
        leader.stderr_dropped() > 0,
        "the flood was dropped with a count"
    );
    let text = read_until(&mut capture, "the last words\n");
    assert!(text.ends_with("the last words\n"), "{} bytes", text.len());
    leader.kill_group().unwrap();
}

/// A child that exits with the private kill code itself is `Exited` with that code, never our `Killed` (it cannot
/// hide a crash as our kill). `--cfg mutant_killed_any_exit` must fail this.
#[test]
fn a_child_exiting_with_the_kill_code_is_not_killed() {
    let (_p, c) = channel_pair().unwrap();
    let ch = spawn_part("exit-kill-code", c);
    assert_eq!(
        ch.wait(Some(soon())).unwrap(),
        Some(ChildExit::Exited(
            runecraft_ipc::process::windows::KILLED_EXIT as i32
        ))
    );
}

/// A reaped child is never killed again (`--cfg mutant_child_reaped_ignored` must fail this); a dropped, unreaped
/// child is killed (`--cfg mutant_child_drop_no_kill` must fail this).
#[test]
fn a_reaped_child_is_never_killed_and_a_dropped_one_is() {
    let (_p, c) = channel_pair().unwrap();
    let ch = spawn_part("exit3", c);
    assert_eq!(ch.wait(Some(soon())).unwrap(), Some(ChildExit::Exited(3)));
    assert!(!ch.kill(), "the exit was seen: nothing is terminated");
    let (_p, c) = channel_pair().unwrap();
    let ch = spawn_part("sleep", c);
    let job = ch.job().try_clone_to_owned().unwrap();
    let pid = ch.pid();
    drop(ch);
    // The job is empty once its child is gone.
    // JOBOBJECT_BASIC_PROCESS_ID_LIST: the assigned count, the listed count, then one ULONG_PTR of room.
    let mut info = [0u32; 4];
    // SAFETY: `job` is an owned duplicate of the child's job handle that lives to the end of this function, so the raw
    // handle names an open job object for the whole call. `info` is a live, exclusively borrowed 16-byte buffer and
    // the length passed is exactly its size, so the call writes inside it only (the list's two counts and room for one
    // id on a 64-bit target); the return-length pointer may be null. Only the `u32` counts are read back.
    let ok = unsafe {
        windows_sys::Win32::System::JobObjects::QueryInformationJobObject(
            std::os::windows::io::AsRawHandle::as_raw_handle(&job) as _,
            windows_sys::Win32::System::JobObjects::JobObjectBasicProcessIdList,
            info.as_mut_ptr().cast(),
            std::mem::size_of_val(&info) as u32,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(ok, 0);
    assert_eq!(
        info[0], 0,
        "the dropped child {pid} was killed: its job holds no process"
    );
}

/// Drive `rounds` rings of a hub with `n` waiters in a child: the ring calls' and the ring-to-last-ack times (µs,
/// sorted), and the stalls (an ack later than 50 ms: a lost wake waits to the waiter's 5 s deadline).
fn drive_fan_out(n: usize, rounds: u64) -> (Vec<f64>, Vec<f64>, u32) {
    let (p, c) = channel_pair().unwrap();
    let child = spawn_part_with("fan-out", c, &[("FAN_N", n.to_string())]);
    let (mut tx, mut rx) = p.bind(&child).unwrap();
    let (page, t) = Mapping::create(PAGE).unwrap();
    let hub = Doorbell::create(DoorbellKind::FanOut).unwrap();
    let mut eps: Vec<Transferable> = Vec::new();
    for slot in 0..n as u8 {
        eps.extend(hub.endpoint(slot).unwrap().1);
    }
    // MAX_OBJECTS is 4 a record: the page and the first endpoint, then two endpoints a record.
    tx.send(b"fan0", &[&t, &eps[0], &eps[1]], soon()).unwrap();
    for pair in eps[2..].chunks(4) {
        let refs: Vec<&Transferable> = pair.iter().collect();
        tx.send(b"fanN", &refs, soon()).unwrap();
    }
    let mut got = Vec::new();
    assert_eq!(recv_exact(&mut rx, 4, &mut got), b"redy");
    let (mut ring_us, mut ack_us, mut stalls) = (Vec::new(), Vec::new(), 0);
    let w = hub.waker(page.u64(0));
    for r in 1..=rounds {
        let t0 = Instant::now();
        w.ring(r).unwrap();
        ring_us.push(t0.elapsed().as_secs_f64() * 1e6);
        for i in 0..n {
            while page.u64(64 + 8 * i).load(Ordering::Acquire) != r {
                std::hint::spin_loop();
                assert!(
                    t0.elapsed() < Duration::from_secs(10),
                    "round {r}: waiter {i} never acked"
                );
            }
        }
        let took = t0.elapsed();
        ack_us.push(took.as_secs_f64() * 1e6);
        if took > Duration::from_millis(50) {
            stalls += 1;
        }
    }
    w.ring(u64::MAX).unwrap();
    assert_eq!(
        child.wait(Some(soon())).unwrap(),
        Some(ChildExit::Exited(0))
    );
    ring_us.sort_by(f64::total_cmp);
    ack_us.sort_by(f64::total_cmp);
    (ring_us, ack_us, stalls)
}

/// FanOut across processes: three waiters in the child, each its own slot and event; every ring waits for all three
/// acks, and none stalls.
#[test]
fn a_fan_out_across_processes_loses_no_wake() {
    let (_, _, stalls) = drive_fan_out(3, 20_000);
    assert_eq!(stalls, 0, "a stalled round is a lost wake");
}

/// The ring's cost with 3, 24 and 64 waiters (the design's cost table), and no stall. A measurement, not a gate:
/// `cargo test --release -p runecraft-ipc --test windows_two_process -- --ignored --nocapture fan_out_cost`.
#[test]
#[ignore]
fn fan_out_cost() {
    let pct = |v: &[f64], p: f64| v[((v.len() - 1) as f64 * p) as usize];
    for (n, rounds) in [(3usize, 20_000u64), (24, 5_000), (64, 5_000)] {
        let (ring, ack, stalls) = drive_fan_out(n, rounds);
        println!(
            "fan_out_cost waiters={n} rounds={rounds} ring_us p50={:.1} p99={:.1} ring_to_last_ack_us p50={:.1} p99={:.1} stalls={stalls}",
            pct(&ring, 0.5),
            pct(&ring, 0.99),
            pct(&ack, 0.5),
            pct(&ack, 0.99)
        );
        assert_eq!(stalls, 0);
    }
}
