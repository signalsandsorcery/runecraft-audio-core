//! The Linux realtime grant for the calling thread, in order:
//! 1. **SCHED_FIFO** directly (`sched_setscheduler` with `SCHED_RESET_ON_FORK`, so a child process never inherits
//!    it), where `RLIMIT_RTPRIO` allows it (the `audio` group, root);
//! 2. else **RealtimeKit** (`org.freedesktop.RealtimeKit1.MakeThreadRealtime`, which grants `SCHED_RR` with
//!    `SCHED_RESET_ON_FORK`) over the system bus. rtkit refuses a process without an `RLIMIT_RTTIME` within its cap, so
//!    once the bus has answered a connection the process's `RLIMIT_RTTIME` is lowered to `RTTIME_SOFT_US` /
//!    `RTTIME_HARD_US` first. **That limit is process-wide and permanent** (it is not restored, even when rtkit then
//!    refuses), and it applies to every realtime thread of the process: a realtime thread that runs `RTTIME_SOFT_US`
//!    of CPU without blocking gets `SIGXCPU`, whose default action **kills the whole process** (and `SIGKILL` at
//!    `RTTIME_HARD_US`). So a stuck realtime thread cannot starve the machine; a callback that blocks every period
//!    never comes near it. An application that cannot accept this does not ask for a realtime class;
//! 3. else denied: the caller reports it (`EPERM`), and the thread runs at its normal priority.
//!
//! rtkit is asked by the thread's id in this process's PID namespace; inside a separate PID namespace (a container)
//! that id means nothing to rtkit, which refuses: the grant is then denied.
//!
//! The D-Bus client is minimal and bounded: one connection per grant (at thread start, never per block), SASL
//! EXTERNAL, `Hello`, one method call, its reply matched by serial; every read is capped, and the whole grant (both
//! priorities included) ends within `GRANT_BUDGET`. A lower priority is asked for only when rtkit answered and
//! refused, never after a failed connection or a timeout.
//!
//! SAFETY contract of this module: the libc calls take plain values and live out-parameters; the socket is owned
//! through `UnixStream`.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

/// Normal (non-realtime) scheduler policy constant (`SCHED_NORMAL` on Android Bionic, `SCHED_OTHER` on Linux).
#[cfg(target_os = "android")]
pub(crate) const SCHED_NORMAL_POLICY: libc::c_int = libc::SCHED_NORMAL;
/// Normal (non-realtime) scheduler policy constant (`SCHED_OTHER` on Linux, `SCHED_NORMAL` on Android Bionic).
#[cfg(not(target_os = "android"))]
pub(crate) const SCHED_NORMAL_POLICY: libc::c_int = libc::SCHED_OTHER;

/// The SCHED_FIFO priority asked for: mid-range, at or under rtkit's usual maximum (20).
pub(crate) const PRIORITY: i32 = 20;
/// A second, lower priority to ask rtkit for, should it cap lower.
pub(crate) const PRIORITY_LOW: i32 = 10;
/// `RLIMIT_RTTIME` set before asking rtkit: the soft limit (`SIGXCPU`) and the hard one (`SIGKILL`), in microseconds
/// of CPU without blocking. Within rtkit's usual cap (`RTTimeUSecMax`, 200 ms).
pub(crate) const RTTIME_SOFT_US: u64 = 180_000;
/// The hard limit.
pub(crate) const RTTIME_HARD_US: u64 = 200_000;
/// The whole rtkit exchange's budget: the connection, the authentication and every call, both priorities included.
pub(crate) const GRANT_BUDGET: Duration = Duration::from_secs(2);

/// How the grant went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Got {
    /// SCHED_FIFO set directly.
    Fifo,
    /// SCHED_RR (reset on fork) through rtkit.
    Rtkit,
    /// Both refused.
    Denied,
}

/// How one rtkit request went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rtkit {
    /// Granted.
    Granted,
    /// rtkit (or the bus) answered and refused: a lower priority may still be granted.
    Refused,
    /// No answer: the bus could not be reached or authenticated, or the budget ran out. Not retried.
    Unreachable,
}

/// The OS operations a grant takes, as a seam: the real ones below, a scripted one in the tests.
pub(crate) trait RtOps {
    /// SCHED_FIFO (reset on fork) at `prio` on the calling thread, directly.
    fn set_fifo(&mut self, prio: i32) -> bool;
    /// Whether the system bus accepts a connection (within the grant's budget): checked before the process-wide limit
    /// is lowered.
    fn bus_reachable(&mut self) -> bool;
    /// Set the process's `RLIMIT_RTTIME` (soft, hard), never raising a lower one already set.
    fn set_rttime(&mut self, soft_us: u64, hard_us: u64) -> bool;
    /// Ask rtkit for realtime (it grants SCHED_RR) at `prio` for the calling thread.
    fn rtkit(&mut self, prio: i32) -> Rtkit;
}

/// The grant, over `ops`.
pub(crate) fn grant(ops: &mut impl RtOps) -> Got {
    if !cfg!(mutant_rt_fifo_skipped) && ops.set_fifo(PRIORITY) {
        return Got::Fifo;
    }
    if cfg!(mutant_rt_no_rtkit_fallback) {
        return Got::Denied;
    }
    // The process-wide limit is lowered only once the bus answers (`--cfg mutant_rttime_before_bus_check` lowers it
    // first: the unreachable-bus case fails).
    if !cfg!(mutant_rttime_before_bus_check) && !ops.bus_reachable() {
        return Got::Denied;
    }
    if !cfg!(mutant_rtkit_rttime_unset) && !ops.set_rttime(RTTIME_SOFT_US, RTTIME_HARD_US) {
        return Got::Denied;
    }
    match ops.rtkit(PRIORITY) {
        Rtkit::Granted => Got::Rtkit,
        // `--cfg mutant_rtkit_retry_after_failure` retries the lower priority after no answer too.
        Rtkit::Unreachable if !cfg!(mutant_rtkit_retry_after_failure) => Got::Denied,
        _ if ops.rtkit(PRIORITY_LOW) == Rtkit::Granted => Got::Rtkit,
        _ => Got::Denied,
    }
}

/// The real operations, with the grant's deadline.
pub(crate) struct Os {
    deadline: std::time::Instant,
}

impl Os {
    /// The real operations, the budget starting now.
    pub(crate) fn new() -> Os {
        Os {
            deadline: std::time::Instant::now() + GRANT_BUDGET,
        }
    }
}

impl RtOps for Os {
    fn set_fifo(&mut self, prio: i32) -> bool {
        let p = libc::sched_param {
            sched_priority: prio,
        };
        // SAFETY: pid 0 is the calling thread (Linux applies the policy per thread); a live sched_param, only read.
        unsafe {
            libc::sched_setscheduler(0, libc::SCHED_FIFO | libc::SCHED_RESET_ON_FORK, &p) == 0
        }
    }

    fn bus_reachable(&mut self) -> bool {
        connect_bus(self.deadline).is_ok()
    }

    fn set_rttime(&mut self, soft_us: u64, hard_us: u64) -> bool {
        #[cfg(target_os = "android")]
        {
            // Android Bionic does not expose RLIMIT_RTTIME or desktop RealtimeKit over D-Bus.
            let _ = (soft_us, hard_us);
            false
        }
        #[cfg(not(target_os = "android"))]
        {
            let mut cur = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: a live out-parameter.
            if unsafe { libc::getrlimit(libc::RLIMIT_RTTIME, &mut cur) } != 0 {
                return false;
            }
            #[allow(clippy::unnecessary_cast)]
            let rlim_max = libc::rlim_t::MAX as u64;
            let soft = (soft_us.min(rlim_max) as libc::rlim_t).min(cur.rlim_cur);
            let hard = (hard_us.min(rlim_max) as libc::rlim_t).min(cur.rlim_max);
            let new = libc::rlimit {
                rlim_cur: soft.min(hard),
                rlim_max: hard,
            };
            // SAFETY: a live rlimit; lowering a limit needs no privilege.
            unsafe { libc::setrlimit(libc::RLIMIT_RTTIME, &new) == 0 }
        }
    }

    fn rtkit(&mut self, prio: i32) -> Rtkit {
        // The raw system call (glibc's gettid wrapper is only from 2.30). SAFETY: no arguments, no preconditions.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u64;
        match make_thread_realtime(tid, prio as u32, self.deadline) {
            Ok(()) => Rtkit::Granted,
            Err(Failure::Refused(_)) => Rtkit::Refused,
            Err(Failure::Unreachable(_)) => Rtkit::Unreachable,
        }
    }
}

/// [`grant`] over the real operations.
pub(crate) fn promote_realtime() -> bool {
    grant(&mut Os::new()) != Got::Denied
}

/// The calling thread back to SCHED_OTHER. Lowering a thread's own policy needs no privilege, the RealtimeKit grant
/// included; the reset-on-fork flag both grants set stays set (an unprivileged thread may not clear it, so asking to
/// would be refused). One system call: no allocation, no lock. `--cfg mutant_demote_noop` (never in a normal build)
/// returns without the call: os.rs's demotion test fails where the thread was granted.
pub(crate) fn demote() -> bool {
    if cfg!(mutant_demote_noop) {
        return true;
    }
    let p = libc::sched_param { sched_priority: 0 };
    // SAFETY: pid 0 is the calling thread; a live sched_param, only read.
    unsafe { libc::sched_setscheduler(0, SCHED_NORMAL_POLICY | libc::SCHED_RESET_ON_FORK, &p) == 0 }
}

/// Whether a time constraint is one the other systems accept: a non-zero period and computation, the computation
/// within the constraint. Linux has no deadline policy to apply them to, but refuses the same requests up front.
pub(crate) fn timing_valid(period: Duration, computation: Duration, constraint: Duration) -> bool {
    !period.is_zero() && !computation.is_zero() && computation <= constraint
}

// ---- the minimal D-Bus client --------------------------------------------------------------------------------------

/// The most bytes a reply may take before the client gives up (rtkit's replies are a few hundred).
const READ_MAX: usize = 64 * 1024;
/// The socket's read and write timeout.
const IO_TIMEOUT: Duration = Duration::from_secs(2);

fn system_bus_path() -> String {
    // Only a `unix:path=` address is followed; anything else is the well-known socket.
    std::env::var("DBUS_SYSTEM_BUS_ADDRESS")
        .ok()
        .and_then(|a| {
            a.strip_prefix("unix:path=")
                .map(|p| p.split(',').next().unwrap_or(p).to_string())
        })
        .unwrap_or_else(|| "/var/run/dbus/system_bus_socket".into())
}

/// Connect to the system bus before `deadline`: a non-blocking connect, waited on with `poll` (a connection still in
/// progress) or retried every 10 ms (a full listen backlog, `EAGAIN`), so a wedged bus can never hold the thread past
/// the grant's budget. The returned stream is blocking again.
fn connect_bus(deadline: std::time::Instant) -> std::io::Result<UnixStream> {
    connect_bus_at(&system_bus_path(), deadline)
}

/// [`connect_bus`] to the socket at `path`.
fn connect_bus_at(path: &str, deadline: std::time::Instant) -> std::io::Result<UnixStream> {
    use std::io::{Error, ErrorKind};
    use std::os::fd::{FromRawFd, OwnedFd};
    // SAFETY: a zeroed sockaddr_un is a valid value (family 0, an empty path), filled in below.
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() >= addr.sun_path.len() || bytes.contains(&0) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "an unusable bus socket path",
        ));
    }
    for (d, s) in addr.sun_path.iter_mut().zip(bytes) {
        *d = *s as libc::c_char;
    }
    // SAFETY: plain values; the result is a new descriptor or -1.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(Error::last_os_error());
    }
    // SAFETY: `fd` is a new descriptor this function alone owns.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let raw = std::os::fd::AsRawFd::as_raw_fd(&fd);
    let len = std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t;
    let timed_out = || {
        Error::new(
            ErrorKind::TimedOut,
            "the system bus did not accept within the budget",
        )
    };
    loop {
        // SAFETY: a live socket and a live, fully initialised sockaddr_un of `len` bytes.
        let rc = unsafe { libc::connect(raw, (&addr as *const libc::sockaddr_un).cast(), len) };
        if rc == 0 {
            break;
        }
        let e = Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::EAGAIN) => {
                if std::time::Instant::now() >= deadline {
                    return Err(timed_out());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Some(libc::EINPROGRESS) => {
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                let ms = left.as_millis().min(i32::MAX as u128) as i32;
                let mut p = libc::pollfd {
                    fd: raw,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: one live pollfd.
                if unsafe { libc::poll(&mut p, 1, ms) } <= 0 {
                    return Err(timed_out());
                }
                let mut err: libc::c_int = 0;
                let mut n = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                // SAFETY: a live socket and live out-parameters of the sizes passed.
                let rc = unsafe {
                    libc::getsockopt(
                        raw,
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        (&mut err as *mut libc::c_int).cast(),
                        &mut n,
                    )
                };
                if rc != 0 {
                    return Err(Error::last_os_error());
                }
                if err != 0 {
                    return Err(Error::from_raw_os_error(err));
                }
                break;
            }
            Some(libc::EINTR) => {}
            _ => return Err(e),
        }
    }
    let s = UnixStream::from(fd);
    s.set_nonblocking(false)?;
    Ok(s)
}

/// Why an rtkit request failed.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// rtkit (or the bus) answered with an error.
    Refused(String),
    /// No answer: the connection, the authentication, a malformed reply or the deadline.
    Unreachable(String),
}

/// Both of the socket's timeouts set to what is left before `deadline`; `Err` once it has passed.
fn arm(s: &UnixStream, deadline: std::time::Instant) -> Result<(), Failure> {
    let left = deadline.saturating_duration_since(std::time::Instant::now());
    if left.is_zero() {
        return Err(Failure::Unreachable("the grant's budget ran out".into()));
    }
    let left = left.min(IO_TIMEOUT);
    s.set_read_timeout(Some(left))
        .and_then(|()| s.set_write_timeout(Some(left)))
        .map_err(|e| Failure::Unreachable(e.to_string()))
}

/// `MakeThreadRealtime(tid, prio)` on rtkit, all of it before `deadline`.
pub(crate) fn make_thread_realtime(
    tid: u64,
    prio: u32,
    deadline: std::time::Instant,
) -> Result<(), Failure> {
    let un = Failure::Unreachable;
    let mut s = connect_bus(deadline).map_err(|e| un(format!("the system bus: {e}")))?;
    arm(&s, deadline)?;
    // SAFETY: getuid has no preconditions.
    let uid = unsafe { libc::getuid() };
    let hex: String = uid
        .to_string()
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    s.write_all(format!("\0AUTH EXTERNAL {hex}\r\n").as_bytes())
        .map_err(|e| un(e.to_string()))?;
    let line = read_line(&mut s).map_err(un)?;
    if !line.starts_with("OK ") {
        return Err(un(format!("the bus refused the authentication: {line}")));
    }
    s.write_all(b"BEGIN\r\n").map_err(|e| un(e.to_string()))?;
    arm(&s, deadline)?;
    let hello = method_call(
        1,
        "org.freedesktop.DBus",
        "/org/freedesktop/DBus",
        "org.freedesktop.DBus",
        "Hello",
        "",
        &[],
    );
    s.write_all(&hello).map_err(|e| un(e.to_string()))?;
    await_reply(&mut s, 1).map_err(hello_failure)?;
    arm(&s, deadline)?;
    let mut body = Vec::new();
    body.extend_from_slice(&tid.to_le_bytes());
    body.extend_from_slice(&prio.to_le_bytes());
    let call = method_call(
        2,
        "org.freedesktop.RealtimeKit1",
        "/org/freedesktop/RealtimeKit1",
        "org.freedesktop.RealtimeKit1",
        "MakeThreadRealtime",
        "tu",
        &body,
    );
    s.write_all(&call).map_err(|e| un(e.to_string()))?;
    await_reply(&mut s, 2)
}

fn read_line(s: &mut UnixStream) -> Result<String, String> {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    while out.len() < 1024 {
        s.read_exact(&mut b).map_err(|e| format!("the bus: {e}"))?;
        if b[0] == b'\n' {
            return Ok(String::from_utf8_lossy(&out).trim_end().to_string());
        }
        out.push(b[0]);
    }
    Err("the bus sent an over-long auth line".into())
}

fn pad(v: &mut Vec<u8>, align: usize) {
    while !v.len().is_multiple_of(align) {
        v.push(0);
    }
}

fn header_field_str(v: &mut Vec<u8>, code: u8, sig: u8, value: &str) {
    pad(v, 8);
    v.extend_from_slice(&[code, 1, sig, 0]);
    if sig == b'g' {
        v.push(value.len() as u8);
        v.extend_from_slice(value.as_bytes());
        v.push(0);
    } else {
        v.extend_from_slice(&(value.len() as u32).to_le_bytes());
        v.extend_from_slice(value.as_bytes());
        v.push(0);
    }
}

/// A little-endian METHOD_CALL message (D-Bus specification, "Message Format").
pub(crate) fn method_call(
    serial: u32,
    dest: &str,
    path: &str,
    iface: &str,
    member: &str,
    sig: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut fields = Vec::new();
    // Fields are laid out from offset 16 of the message, so their 8-byte alignment is relative to the message start.
    let mut tmp = vec![0u8; 16];
    header_field_str(&mut tmp, 1, b'o', path);
    header_field_str(&mut tmp, 2, b's', iface);
    header_field_str(&mut tmp, 3, b's', member);
    header_field_str(&mut tmp, 6, b's', dest);
    if !sig.is_empty() {
        header_field_str(&mut tmp, 8, b'g', sig);
    }
    fields.extend_from_slice(&tmp[16..]);
    let mut m = Vec::new();
    m.extend_from_slice(&[b'l', 1, 0, 1]);
    m.extend_from_slice(&(body.len() as u32).to_le_bytes());
    m.extend_from_slice(&serial.to_le_bytes());
    m.extend_from_slice(&(fields.len() as u32).to_le_bytes());
    m.extend_from_slice(&fields);
    pad(&mut m, 8);
    m.extend_from_slice(body);
    m
}

/// The parts of a message header the client reads.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub kind: u8,
    pub reply_serial: Option<u32>,
    pub total_len: usize,
}

/// Parse a message header from its first bytes: `None` until enough has arrived; `Err` for one that isn't
/// little-endian D-Bus or exceeds the cap.
pub(crate) fn parse_header(b: &[u8]) -> Result<Option<Header>, String> {
    if b.len() < 16 {
        return Ok(None);
    }
    if b[0] != b'l' || b[3] != 1 {
        return Err("not a little-endian D-Bus 1 message".into());
    }
    let body_len = u32::from_le_bytes([b[4], b[5], b[6], b[7]]) as usize;
    let fields_len = u32::from_le_bytes([b[12], b[13], b[14], b[15]]) as usize;
    // Both lengths are bounded before any arithmetic on them, so nothing below can wrap, a 32-bit `usize` included.
    if body_len > READ_MAX || fields_len > READ_MAX {
        return Err(format!(
            "a header declaring {body_len} + {fields_len} bytes is over the cap"
        ));
    }
    let fields_end = 16usize
        .checked_add(fields_len)
        .ok_or("an over-long header")?;
    let body_start = fields_end.div_ceil(8) * 8;
    let total_len = body_start
        .checked_add(body_len)
        .ok_or("an over-long message")?;
    if total_len > READ_MAX {
        return Err(format!("a {total_len}-byte message is over the cap"));
    }
    if b.len() < fields_end {
        return Ok(None);
    }
    let mut reply_serial = None;
    let mut i = 16;
    while i + 4 <= fields_end {
        i = i.div_ceil(8) * 8;
        if i + 4 > fields_end {
            break;
        }
        let (code, sig_len) = (b[i], b[i + 1] as usize);
        let sig = b.get(i + 2).copied().unwrap_or(0);
        // A known field must carry its specified type (D-Bus specification, "Header Fields"); a mismatch is hostile.
        let want = match code {
            1 => Some(b'o'),
            2..=4 | 6 | 7 => Some(b's'),
            5 | 9 => Some(b'u'),
            8 => Some(b'g'),
            _ => None,
        };
        if want.is_some_and(|w| w != sig) || sig_len != 1 {
            return Err(format!("header field {code} has the wrong type {sig}"));
        }
        // The variant's signature and its NUL; every step checked, as on a 32-bit target `usize` is 32 bits.
        let over = || String::from("a header field past the header's end");
        let mut j = i.checked_add(2 + sig_len + 1).ok_or_else(over)?;
        match sig {
            b'u' => {
                j = j.div_ceil(4) * 4;
                let end = j.checked_add(4).ok_or_else(over)?;
                let v =
                    u32::from_le_bytes(b.get(j..end).ok_or("a short field")?.try_into().unwrap());
                if code == 5 {
                    reply_serial = Some(v);
                }
                j = end;
            }
            b's' | b'o' => {
                j = j.div_ceil(4) * 4;
                let len_end = j.checked_add(4).ok_or_else(over)?;
                let n = u32::from_le_bytes(
                    b.get(j..len_end)
                        .ok_or("a short field")?
                        .try_into()
                        .unwrap(),
                ) as usize;
                j = len_end
                    .checked_add(n)
                    .and_then(|x| x.checked_add(1))
                    .ok_or_else(over)?;
            }
            b'g' => {
                let n = *b.get(j).ok_or("a short field")? as usize;
                j = j.checked_add(1 + n + 1).ok_or_else(over)?;
            }
            _ => return Err(format!("an unexpected header field type {sig}")),
        }
        // A string or signature longer than the header fields that hold it (`--cfg mutant_dbus_field_unbounded`
        // drops the check: the over-long case is then read past, not refused).
        if j > fields_end && !cfg!(mutant_dbus_field_unbounded) {
            return Err(over());
        }
        i = j;
    }
    Ok(Some(Header {
        kind: b[1],
        reply_serial,
        total_len,
    }))
}

/// An error answer to `Hello` is the bus refusing us, not rtkit refusing a priority: no answer, never retried.
fn hello_failure(e: Failure) -> Failure {
    match e {
        Failure::Refused(why) if !cfg!(mutant_hello_error_retried) => Failure::Unreachable(why),
        other => other,
    }
}

/// Read messages until the reply to `serial`: `Ok` for a METHOD_RETURN, `Err` for an ERROR. Signals and other
/// messages (the bus's NameAcquired) are skipped. Bounded by the cap and the socket's timeout.
fn await_reply(s: &mut impl Read, serial: u32) -> Result<(), Failure> {
    let un = Failure::Unreachable;
    let read = |s: &mut dyn Read, buf: &mut [u8]| {
        s.read_exact(buf)
            .map_err(|e| Failure::Unreachable(format!("the bus: {e}")))
    };
    for _ in 0..16 {
        let mut buf = vec![0u8; 16];
        read(s, &mut buf)?;
        // The fixed part first: the endianness and every length are checked before any length is trusted.
        parse_header(&buf).map_err(un)?;
        let fields_len = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]) as usize;
        let mut more = vec![0u8; fields_len];
        read(s, &mut more)?;
        buf.extend_from_slice(&more);
        let h = parse_header(&buf)
            .map_err(un)?
            .ok_or_else(|| un("a short header".into()))?;
        let rest = h
            .total_len
            .checked_sub(buf.len())
            .ok_or_else(|| un("a message shorter than its header".into()))?;
        let mut tail = vec![0u8; rest];
        read(s, &mut tail)?;
        if h.reply_serial == Some(serial) {
            return match h.kind {
                2 => Ok(()),
                3 => Err(Failure::Refused(
                    "rtkit (or the bus) answered with an error".into(),
                )),
                k => Err(un(format!("an unexpected reply type {k}"))),
            };
        }
    }
    Err(un("no reply within 16 messages".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A scripted grant: which steps succeed, and the order the calls came in.
    struct Script {
        fifo_ok: bool,
        bus_ok: bool,
        rtkit: Rtkit,
        calls: Vec<&'static str>,
    }
    impl Default for Script {
        fn default() -> Script {
            Script {
                fifo_ok: false,
                bus_ok: true,
                rtkit: Rtkit::Refused,
                calls: Vec::new(),
            }
        }
    }
    impl RtOps for Script {
        fn set_fifo(&mut self, _p: i32) -> bool {
            self.calls.push("fifo");
            self.fifo_ok
        }
        fn bus_reachable(&mut self) -> bool {
            self.calls.push("bus");
            self.bus_ok
        }
        fn set_rttime(&mut self, s: u64, h: u64) -> bool {
            assert!(s <= h && h <= RTTIME_HARD_US);
            self.calls.push("rttime");
            true
        }
        fn rtkit(&mut self, _p: i32) -> Rtkit {
            self.calls.push("rtkit");
            self.rtkit
        }
    }

    /// The order: FIFO first (`--cfg mutant_rt_fifo_skipped` fails the first case); then rtkit, after RLIMIT_RTTIME
    /// (`mutant_rtkit_rttime_unset` fails the order, `mutant_rt_no_rtkit_fallback` the second case); else denied.
    #[test]
    fn the_grant_tries_fifo_then_rtkit_after_rttime_then_is_denied() {
        let mut s = Script {
            fifo_ok: true,
            ..Script::default()
        };
        assert_eq!(grant(&mut s), Got::Fifo);
        assert_eq!(s.calls, vec!["fifo"]);
        let mut s = Script {
            rtkit: Rtkit::Granted,
            ..Script::default()
        };
        assert_eq!(grant(&mut s), Got::Rtkit);
        assert_eq!(
            s.calls,
            vec!["fifo", "bus", "rttime", "rtkit"],
            "RLIMIT_RTTIME is set before rtkit is asked, once the bus answers"
        );
        let mut s = Script::default();
        assert_eq!(grant(&mut s), Got::Denied);
        assert_eq!(
            s.calls,
            vec!["fifo", "bus", "rttime", "rtkit", "rtkit"],
            "a refusal tries the lower priority"
        );
    }

    /// The process-wide limit is never lowered when the bus does not answer (`--cfg mutant_rttime_before_bus_check`
    /// fails), and no answer from rtkit is not retried at the lower priority
    /// (`--cfg mutant_rtkit_retry_after_failure` fails).
    #[test]
    fn an_unreachable_bus_lowers_nothing_and_no_answer_is_not_retried() {
        let mut s = Script {
            bus_ok: false,
            ..Script::default()
        };
        assert_eq!(grant(&mut s), Got::Denied);
        assert_eq!(s.calls, vec!["fifo", "bus"], "RLIMIT_RTTIME untouched");
        let mut s = Script {
            rtkit: Rtkit::Unreachable,
            ..Script::default()
        };
        assert_eq!(grant(&mut s), Got::Denied);
        assert_eq!(
            s.calls,
            vec!["fifo", "bus", "rttime", "rtkit"],
            "no second attempt"
        );
    }

    /// A bus that never accepts (its listen backlog full) cannot hold the grant past its deadline; a refused `Hello`
    /// is no answer (`--cfg mutant_hello_error_retried` fails); a fields length over the cap is refused before any
    /// arithmetic on it.
    #[test]
    fn a_wedged_bus_times_out_and_a_refused_hello_is_no_answer() {
        let dir = std::env::temp_dir().join(format!("rt-bus-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("bus");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let p = path.to_str().unwrap();
        // Fill the backlog: every connection is queued, none accepted, until the bus answers EAGAIN.
        let mut held = Vec::new();
        while let Ok(c) = connect_bus_at(p, std::time::Instant::now()) {
            held.push(c);
            assert!(held.len() < 10_000, "the backlog never filled");
        }
        let start = std::time::Instant::now();
        let r = connect_bus_at(p, start + Duration::from_millis(150));
        let took = start.elapsed();
        assert_eq!(
            r.map(|_| ()).unwrap_err().kind(),
            std::io::ErrorKind::TimedOut
        );
        assert!(
            took >= Duration::from_millis(140) && took < Duration::from_secs(1),
            "{took:?}"
        );
        drop(held);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(matches!(
            hello_failure(Failure::Refused("x".into())),
            Failure::Unreachable(_)
        ));
        assert!(matches!(
            hello_failure(Failure::Unreachable("y".into())),
            Failure::Unreachable(_)
        ));

        let mut huge = vec![b'l', 2, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0];
        huge.extend_from_slice(&(READ_MAX as u32 + 1).to_le_bytes());
        assert!(parse_header(&huge).is_err(), "a fields length over the cap");
    }

    /// Linux refuses the timing the other systems refuse, before any scheduler call.
    #[test]
    fn invalid_timing_is_refused() {
        let ms = Duration::from_millis;
        assert!(timing_valid(ms(10), ms(5), ms(10)));
        assert!(
            !timing_valid(ms(10), ms(20), ms(5)),
            "computation over the constraint"
        );
        assert!(
            !timing_valid(Duration::ZERO, ms(5), ms(10)),
            "a zero period"
        );
        assert!(
            !timing_valid(ms(10), Duration::ZERO, ms(10)),
            "a zero computation"
        );
    }

    /// The message builder and the header parser agree, and the parser refuses what it must.
    #[test]
    fn a_method_call_round_trips_through_the_header_parser() {
        let m = method_call(
            7,
            "org.example",
            "/org/example",
            "org.example.I",
            "M",
            "tu",
            &[1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0],
        );
        let h = parse_header(&m).unwrap().unwrap();
        assert_eq!((h.kind, h.total_len), (1, m.len()));
        assert_eq!(h.reply_serial, None);
        assert_eq!(parse_header(&m[..10]), Ok(None), "not enough yet");
        let mut bad = m.clone();
        bad[0] = b'B';
        assert!(parse_header(&bad).is_err(), "big-endian is not read");
        let mut huge = m.clone();
        huge[4..8].copy_from_slice(&(1u32 << 30).to_le_bytes());
        assert!(parse_header(&huge).is_err(), "over the cap");
    }

    /// A reply message from the bus: `kind` 2 (METHOD_RETURN) or 3 (ERROR), answering `serial`, with `body`.
    fn reply(kind: u8, serial: u32, body: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 16];
        f.extend_from_slice(&[5, 1, b'u', 0]);
        f.extend_from_slice(&serial.to_le_bytes());
        if kind == 3 {
            header_field_str(&mut f, 4, b's', "org.freedesktop.DBus.Error.AccessDenied");
        }
        let fields = f[16..].to_vec();
        let mut m = vec![b'l', kind, 0, 1];
        m.extend_from_slice(&(body.len() as u32).to_le_bytes());
        m.extend_from_slice(&99u32.to_le_bytes());
        m.extend_from_slice(&(fields.len() as u32).to_le_bytes());
        m.extend_from_slice(&fields);
        pad(&mut m, 8);
        m.extend_from_slice(body);
        m
    }

    fn wait_for(bytes: Vec<u8>, serial: u32) -> Result<(), Failure> {
        await_reply(&mut std::io::Cursor::new(bytes), serial)
    }

    /// Hostile and malformed replies: each is an `Err` (never a panic, never a read past the bytes given), and only a
    /// METHOD_RETURN to our serial is success.
    #[test]
    fn malformed_and_hostile_replies_are_refused() {
        assert_eq!(
            wait_for(reply(2, 2, &[]), 2),
            Ok(()),
            "the reply to our serial"
        );
        assert!(
            matches!(wait_for(reply(3, 2, &[]), 2), Err(Failure::Refused(_))),
            "an error reply to our serial is a refusal (a lower priority may be asked)"
        );
        assert!(
            matches!(
                wait_for(reply(2, 2, &[])[..10].to_vec(), 2),
                Err(Failure::Unreachable(_))
            ),
            "a cut reply is no answer (never retried)"
        );
        assert!(
            wait_for(reply(2, 7, &[]), 2).is_err(),
            "the wrong serial, then nothing"
        );
        let mut two = reply(2, 7, &[]);
        two.extend_from_slice(&reply(2, 2, &[]));
        assert_eq!(wait_for(two, 2), Ok(()), "another reply first is skipped");
        assert!(
            wait_for(reply(2, 2, &[])[..10].to_vec(), 2).is_err(),
            "a truncated fixed header"
        );
        assert!(
            wait_for(reply(2, 2, &[])[..20].to_vec(), 2).is_err(),
            "cut inside the fields"
        );
        let mut short = reply(2, 2, &[0; 8]);
        short.truncate(short.len() - 4);
        assert!(wait_for(short, 2).is_err(), "a body shorter than declared");
        let mut big_body = reply(2, 2, &[]);
        big_body[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(wait_for(big_body, 2).is_err(), "an oversized body length");
        let mut big_fields = reply(2, 2, &[]);
        big_fields[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(
            wait_for(big_fields, 2).is_err(),
            "an oversized fields length"
        );
        let mut be = reply(2, 2, &[]);
        be[0] = b'B';
        assert!(wait_for(be, 2).is_err(), "big-endian");
        let mut odd = reply(2, 2, &[]);
        odd[18] = b'x';
        assert!(wait_for(odd, 2).is_err(), "an unknown header field type");
        let mut lie = vec![0u8; 16];
        lie.extend_from_slice(&[4, 1, b's', 0]);
        lie.extend_from_slice(&1_000u32.to_le_bytes());
        let fields = lie[16..].to_vec();
        let mut m = vec![b'l', 2, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0];
        m.extend_from_slice(&(fields.len() as u32).to_le_bytes());
        m.extend_from_slice(&fields);
        assert!(
            wait_for(m, 2).is_err(),
            "a string field whose length points past the header"
        );
        // The string's bytes are present (they run into the body), but past the header fields that declare it: only the
        // bound refuses it (`--cfg mutant_dbus_field_unbounded` reads past and accepts).
        let mut past = vec![b'l', 2, 0, 1];
        past.extend_from_slice(&16u32.to_le_bytes()); // the body
        past.extend_from_slice(&99u32.to_le_bytes());
        past.extend_from_slice(&8u32.to_le_bytes()); // the fields: one field's code and length only
        past.extend_from_slice(&[4, 1, b's', 0]);
        past.extend_from_slice(&12u32.to_le_bytes());
        past.extend_from_slice(&[b'x'; 16]);
        assert!(
            parse_header(&past).is_err(),
            "a string longer than the header fields"
        );
        let mut wrong_sig = reply(2, 2, &[]);
        wrong_sig[18] = b's'; // REPLY_SERIAL (5) declared as a string
        assert!(
            wait_for(wrong_sig, 2).is_err(),
            "a known field with the wrong type"
        );
        let mut flood = Vec::new();
        for _ in 0..20 {
            flood.extend_from_slice(&reply(2, 9, &[]));
        }
        assert!(
            wait_for(flood, 2).is_err(),
            "endless unrelated messages are bounded"
        );
    }

    /// On this machine: a thread asks for the grant and its policy is then realtime (SCHED_FIFO directly, SCHED_RR
    /// from rtkit), or the grant says denied.
    /// Whichever way it goes, the report matches the kernel's view of the thread.
    #[test]
    fn the_grant_matches_the_threads_real_policy() {
        let (got, policy) = std::thread::spawn(|| {
            let got = grant(&mut Os::new());
            // SAFETY: the calling thread's handle and live out-parameters.
            let mut pol = 0;
            let mut sp = libc::sched_param { sched_priority: 0 };
            unsafe { libc::pthread_getschedparam(libc::pthread_self(), &mut pol, &mut sp) };
            (got, pol)
        })
        .join()
        .unwrap();
        eprintln!("the Linux realtime grant here: {got:?}");
        // rtkit grants SCHED_RR with SCHED_RESET_ON_FORK (measured here: 0x40000002); the direct path, SCHED_FIFO.
        let realtime = matches!(
            policy & !libc::SCHED_RESET_ON_FORK,
            libc::SCHED_FIFO | libc::SCHED_RR
        );
        assert_eq!(
            got != Got::Denied,
            realtime,
            "{got:?} vs policy {policy:#x}"
        );
    }
}
