//! The Windows bodies of [`super`] (the control channel) and its Windows extension.
//!
//! - **The pair** is a one-instance named pipe (`FILE_FLAG_FIRST_PIPE_INSTANCE`, `PIPE_REJECT_REMOTE_CLIENTS`, byte
//!   mode, overlapped) whose DACL grants only this user (and, for a sandboxed child, its AppContainer SID); its name is
//!   a prefix plus the 128-bit random instance, and the [`ChildEnd`] is that name, passed as the child's first
//!   argument (the child inherits no handle).
//! - **The bind checks the peer before the child gets a byte:** the client pid is the child's, the child is in its
//!   own job (and in the lab job when one is registered), and the token read from the child's own handle is this
//!   user's, or the sandbox's AppContainer. Any failure terminates the child's job and is refused with
//!   [`CHANNEL_PEER_REFUSED`] and the reason (fail closed).
//! - **Records:** `u32 payload_len`, `u16 objects` (the count), `u16 0`, then `objects` × (`u64 handle value`, `u8
//!   access`, 7 zero bytes), then the payload; at most [`MAX_OBJECTS`] objects and [`MAX_RECORD`] payload bytes. A
//!   record can span reads: a partial one is kept in the half, never dropped. A refused record closes the
//!   half (fail closed).
//! - **Transferables** are pushed into the child by `DuplicateHandle` with the object's own rights, never
//!   `DUPLICATE_SAME_ACCESS`. The child sends no objects: a child's record with objects is refused.
//! - **Every cancel names its OVERLAPPED** (measured: a NULL cancel also aborts I/O on the twin handle).
//!
//! # SAFETY contract of this module
//! Each half owns its OVERLAPPED in a heap allocation shared (`Arc`) with the other half, so its address is stable
//! and alive while either half can name it; an I/O is started only on the owning half's thread (`&mut self`) and is
//! always waited for to its end (completed, or cancelled then waited with `GetOverlappedResult(TRUE)`) before its
//! buffer or OVERLAPPED is touched again. The other half only passes that OVERLAPPED's address to `CancelIoEx`.
//! Handle values received in a record are this process's (the parent duplicated them in) and are owned at once.

use std::cell::UnsafeCell;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, OwnedHandle};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_BROKEN_PIPE,
    ERROR_IO_PENDING, ERROR_OPERATION_ABORTED, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE,
    HANDLE, LocalFree, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    EqualSid, GetLengthSid, GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
    TOKEN_APPCONTAINER_INFORMATION, TOKEN_QUERY, TOKEN_USER, TokenAppContainerSid, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::JobObjects::IsProcessInJob;
use windows_sys::Win32::System::Memory::{FILE_MAP_READ, FILE_MAP_WRITE};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, EVENT_MODIFY_STATE, GetCurrentProcess, OpenProcessToken, ResetEvent,
    SEMAPHORE_MODIFY_STATE, WaitForMultipleObjects, WaitForSingleObject,
};

use super::{Access, RecvStatus};
use crate::win::{last_error, ms_until, own, raw, wide};

/// The most objects one record carries, on every OS (the unix `SCM_RIGHTS` bound).
pub const MAX_OBJECTS: usize = 4;

/// The largest payload one record carries: the protocol's largest frame (a 64 MiB blob, a 64 KiB meta and the
/// header), rounded up. A larger send is refused before anything is written; a larger received record closes the
/// half.
pub const MAX_RECORD: u32 = 64 * 1024 * 1024 + 1024 * 1024;

/// The prefix of a pipe name when the caller gives none ([`channel_pair`]); a lab gives its own
/// ([`channel_pair_with`]: an endpoint policy's prefix).
pub const DEFAULT_PREFIX: &str = "runecraft";

/// How long [`ParentEnd::bind`] waits for the child to connect (the registration window); [`ParentEnd::bind_by`]
/// takes a deadline of its own.
pub const REGISTRATION: Duration = Duration::from_secs(10);

/// The named error a refused peer is reported with; the reason follows it.
pub const CHANNEL_PEER_REFUSED: &str = "CHANNEL_PEER_REFUSED";

const HEADER: usize = 8;
const OBJECT: usize = 16;

// ---------------------------------------------------------------------------------------------------------------------
// Transferables
// ---------------------------------------------------------------------------------------------------------------------

/// What kind of object a [`Transferable`] is (it decides the rights it is pushed with).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A section (a region, a page, a fan-out mask).
    Section,
    /// An event (a doorbell, a fan-out waiter's).
    Event,
    /// A semaphore.
    #[allow(dead_code)] // in the record format and its tests; no doorbell makes one any more
    Semaphore,
}

/// An owned OS object given to the peer with a frame (a region, a page, a doorbell's event), with its access.
#[derive(Debug)]
pub struct Transferable {
    object: OwnedHandle,
    kind: Kind,
    access: Access,
}

impl Transferable {
    /// Its access.
    pub fn access(&self) -> Access {
        self.access
    }

    pub(crate) fn from_os(object: OwnedHandle, kind: Kind, access: Access) -> Transferable {
        Transferable {
            object,
            kind,
            access,
        }
    }

    #[cfg_attr(loom, allow(dead_code))] // the bridge's (not built under loom)
    pub(crate) fn kind(&self) -> Kind {
        self.kind
    }

    #[cfg_attr(loom, allow(dead_code))] // the bridge's (not built under loom)
    pub(crate) fn os(&self) -> &OwnedHandle {
        &self.object
    }

    #[cfg_attr(loom, allow(dead_code))] // the bridge's (not built under loom)
    pub(crate) fn into_os(self) -> OwnedHandle {
        self.object
    }

    /// The record's access byte.
    fn code(&self) -> u8 {
        match (self.kind, self.access) {
            (Kind::Section, Access::ReadWrite) => 1,
            (Kind::Section, Access::ReadOnly) => 2,
            (Kind::Event, _) => 3,
            (Kind::Semaphore, _) => 4,
        }
    }

    /// The exact rights the object is pushed with.
    fn rights(&self) -> u32 {
        match (self.kind, self.access) {
            (Kind::Section, Access::ReadWrite) => FILE_MAP_READ | FILE_MAP_WRITE,
            (Kind::Section, Access::ReadOnly) => FILE_MAP_READ,
            (Kind::Event, _) => SYNCHRONIZE | EVENT_MODIFY_STATE,
            (Kind::Semaphore, _) => SYNCHRONIZE | SEMAPHORE_MODIFY_STATE,
        }
    }
}

/// The kind and access of a record's access byte, or `None` for an unknown one.
fn of_code(code: u8) -> Option<(Kind, Access)> {
    Some(match code {
        1 => (Kind::Section, Access::ReadWrite),
        2 => (Kind::Section, Access::ReadOnly),
        3 => (Kind::Event, Access::ReadWrite),
        4 => (Kind::Semaphore, Access::ReadWrite),
        _ => return None,
    })
}

/// A duplicate of our own handle in our own process, with the same access (a second owner of the object).
pub(crate) fn duplicate_here(h: &OwnedHandle) -> io::Result<OwnedHandle> {
    let mut d: HANDLE = std::ptr::null_mut();
    // SAFETY: our own live handle into our own process; `d` is a live out-parameter, owned at once.
    if unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            raw(h),
            GetCurrentProcess(),
            &mut d,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    own(d)
}

/// Push `t` into `child` with the object's own rights: its value in the child's table.
fn push(child: BorrowedHandle<'_>, t: &Transferable) -> io::Result<u64> {
    let mut v: HANDLE = std::ptr::null_mut();
    // SAFETY: our handle, into the child (whose handle has PROCESS_DUP_HANDLE: we spawned it), with reduced rights;
    // the value lives in the child's table, never in ours.
    if unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            raw(&t.object),
            child.as_raw_handle() as HANDLE,
            &mut v,
            t.rights(),
            0,
            0,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(v as usize as u64)
}

/// Close values pushed into the child (a send that failed after the push).
fn close_in_child(child: BorrowedHandle<'_>, values: &[u64]) {
    for &v in values {
        // SAFETY: a value we pushed into the child; DUPLICATE_CLOSE_SOURCE closes it there and makes nothing here.
        unsafe {
            DuplicateHandle(
                child.as_raw_handle() as HANDLE,
                v as usize as HANDLE,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
                0,
                DUPLICATE_CLOSE_SOURCE,
            )
        };
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------------------------------------------------

/// Why a received record is refused (each an `InvalidData`; the half then closes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecordError {
    TooManyObjects(u16),
    NonZeroReserved,
    NonZeroPadding,
    PayloadTooLarge(u32),
    ObjectsFromChild,
    UnknownAccess(u8),
}

impl RecordError {
    fn io(self) -> io::Error {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("a refused record: {self:?}"),
        )
    }
}

/// One record's bytes: the header, the objects' values and access bytes, the payload.
fn encode(payload: &[u8], objs: &[(u64, u8)]) -> Vec<u8> {
    let mut v = Vec::with_capacity(HEADER + objs.len() * OBJECT + payload.len());
    v.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    v.extend_from_slice(&(objs.len() as u16).to_le_bytes());
    v.extend_from_slice(&0u16.to_le_bytes());
    for &(value, access) in objs {
        v.extend_from_slice(&value.to_le_bytes());
        v.push(access);
        v.extend_from_slice(&[0u8; 7]);
    }
    v.extend_from_slice(payload);
    v
}

/// A decoded record: its objects (value, access byte) and its payload.
type Record = (Vec<(u64, u8)>, Vec<u8>);

/// The receive side's decoder: bytes from any number of reads in, whole validated records out.
#[derive(Debug, Default)]
struct Decoder {
    buf: Vec<u8>,
    /// A parent's decoder of its child's records: objects are refused.
    from_child: bool,
}

impl Decoder {
    /// The next whole record; `Ok(None)` while one is still partial (its bytes stay buffered).
    fn next_record(&mut self) -> Result<Option<Record>, RecordError> {
        if self.buf.len() < HEADER {
            return Ok(None);
        }
        let len = u32::from_le_bytes(self.buf[0..4].try_into().expect("4 bytes"));
        let n = u16::from_le_bytes(self.buf[4..6].try_into().expect("2 bytes"));
        let reserved = u16::from_le_bytes(self.buf[6..8].try_into().expect("2 bytes"));
        // The mutation checks (never in a normal build): each validation skipped; the record test that sends that
        // malformed record (`each_malformed_record_is_refused_and_closes_the_half`) must fail.
        if usize::from(n) > MAX_OBJECTS && !cfg!(mutant_record_count_unchecked) {
            return Err(RecordError::TooManyObjects(n));
        }
        if reserved != 0 && !cfg!(mutant_record_padding_unchecked) {
            return Err(RecordError::NonZeroReserved);
        }
        if len > MAX_RECORD && !cfg!(mutant_record_bound_unchecked) {
            return Err(RecordError::PayloadTooLarge(len));
        }
        if self.from_child && n > 0 && !cfg!(mutant_child_objects_accepted) {
            return Err(RecordError::ObjectsFromChild);
        }
        let objs_end = HEADER + usize::from(n) * OBJECT;
        let total = objs_end.saturating_add(len as usize);
        if self.buf.len() < total {
            return Ok(None);
        }
        let mut objs = Vec::with_capacity(usize::from(n));
        for i in 0..usize::from(n) {
            let o = &self.buf[HEADER + i * OBJECT..HEADER + (i + 1) * OBJECT];
            if o[9..16].iter().any(|&b| b != 0) && !cfg!(mutant_record_padding_unchecked) {
                return Err(RecordError::NonZeroPadding);
            }
            if of_code(o[8]).is_none() {
                return Err(RecordError::UnknownAccess(o[8]));
            }
            objs.push((
                u64::from_le_bytes(o[0..8].try_into().expect("8 bytes")),
                o[8],
            ));
        }
        let payload = self.buf[objs_end..total].to_vec();
        self.buf.drain(..total);
        Ok(Some((objs, payload)))
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The pipe
// ---------------------------------------------------------------------------------------------------------------------

/// One direction's I/O state: an event and the OVERLAPPED, at a stable address shared by both halves.
struct Io {
    ev: OwnedHandle,
    ov: UnsafeCell<OVERLAPPED>,
}

// SAFETY: the OVERLAPPED is written only by the half that owns the direction (one thread at a time, `&mut self`);
// the other half only passes its address to `CancelIoEx` (the module contract).
unsafe impl Send for Io {}
// SAFETY: as above.
unsafe impl Sync for Io {}

impl Io {
    fn new() -> io::Result<Io> {
        // SAFETY: an anonymous manual-reset event, unsignalled, owned at once.
        let ev = own(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) })?;
        Ok(Io {
            ev,
            // SAFETY: an all-zero OVERLAPPED is valid; its event is set at each start.
            ov: UnsafeCell::new(unsafe { std::mem::zeroed() }),
        })
    }

    fn ov(&self) -> *mut OVERLAPPED {
        self.ov.get()
    }

    /// Ready the OVERLAPPED for a new I/O (none is pending: every I/O is waited to its end).
    fn reset(&self) {
        // SAFETY: no I/O is pending on this OVERLAPPED (the contract), so it may be rewritten; the event is ours.
        unsafe {
            *self.ov() = std::mem::zeroed();
            (*self.ov()).hEvent = raw(&self.ev);
            ResetEvent(raw(&self.ev));
        }
    }
}

/// The pipe's shared state: the two handles (the pipe and its duplicate, one per half) and each direction's I/O.
struct Pipe {
    tx: OwnedHandle,
    rx: OwnedHandle,
    tx_io: Io,
    rx_io: Io,
    /// The server end (the parent's): `DisconnectNamedPipe` is its shutdown.
    server: bool,
    shut: AtomicBool,
}

impl std::fmt::Debug for Pipe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Pipe(server {})", self.server)
    }
}

impl Pipe {
    fn new(h: OwnedHandle, server: bool) -> io::Result<Pipe> {
        let rx = duplicate_here(&h)?;
        Ok(Pipe {
            tx: h,
            rx,
            tx_io: Io::new()?,
            rx_io: Io::new()?,
            server,
            shut: AtomicBool::new(false),
        })
    }

    /// Cancel one direction's pending I/O (`rx`: the receive side), naming its own OVERLAPPED, and wait for it to end.
    /// Returns the bytes it moved before the cancel took effect.
    fn cancel(&self, rx: bool) -> u32 {
        let (h, io) = if rx {
            (&self.rx, &self.rx_io)
        } else {
            (&self.tx, &self.tx_io)
        };
        // The mutation check (never in a normal build): the cancel passes NULL (every I/O on the handle and, as
        // measured, on its twin). `a_shutdown_spares_a_send_in_flight` must fail.
        let ovp: *const OVERLAPPED = if cfg!(mutant_null_cancel) {
            std::ptr::null()
        } else {
            io.ov()
        };
        let mut n = 0u32;
        // SAFETY: our handle and its own OVERLAPPED (or NULL, the mutant); the wait ends the I/O before its buffer
        // or OVERLAPPED is touched again (the contract).
        unsafe {
            CancelIoEx(raw(h), ovp);
            GetOverlappedResult(raw(h), io.ov(), &mut n, 1);
        }
        n
    }

    /// Wait for one direction's pending I/O (`rx`: the receive side) until `deadline` (`None`: to its end); past
    /// it, cancel and wait.
    fn finish(&self, rx: bool, deadline: Option<Instant>) -> io::Result<u32> {
        let (h, io) = if rx {
            (&self.rx, &self.rx_io)
        } else {
            (&self.tx, &self.tx_io)
        };
        let ms = deadline.map_or(windows_sys::Win32::System::Threading::INFINITE, ms_until);
        // SAFETY: our event.
        let w = unsafe { WaitForSingleObject(raw(&io.ev), ms) };
        let mut n = 0u32;
        if w == WAIT_OBJECT_0 {
            // SAFETY: the I/O signalled its event; our handle and OVERLAPPED; no wait.
            if unsafe { GetOverlappedResult(raw(h), io.ov(), &mut n, 0) } != 0 {
                return Ok(n);
            }
            return Err(io::Error::last_os_error());
        }
        let moved = self.cancel(rx);
        if moved > 0 {
            return Ok(moved);
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the deadline passed",
        ))
    }

    /// Write all of `bytes` by `deadline`: one overlapped write, waited to its end.
    fn write_all(&self, bytes: &[u8], deadline: Instant) -> io::Result<()> {
        self.tx_io.reset();
        // SAFETY: `bytes` and the OVERLAPPED outlive the I/O: `finish` waits for its end on every path.
        let ok = unsafe {
            WriteFile(
                raw(&self.tx),
                bytes.as_ptr(),
                bytes.len() as u32,
                std::ptr::null_mut(),
                self.tx_io.ov(),
            )
        };
        if ok == 0 && last_error() != ERROR_IO_PENDING {
            return Err(io::Error::last_os_error());
        }
        let n = self.finish(false, Some(deadline))?;
        if n as usize != bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                format!("a partial write: {n} of {} bytes", bytes.len()),
            ));
        }
        Ok(())
    }

    /// One overlapped read into `buf` by `deadline`: `Ok(0)` at the end of the stream (or after a shutdown),
    /// `TimedOut` past the deadline.
    fn read(&self, buf: &mut [u8], deadline: Option<Instant>) -> io::Result<usize> {
        if self.shut.load(Ordering::Acquire) {
            return Ok(0);
        }
        self.rx_io.reset();
        // SAFETY: as `write_all`.
        let ok = unsafe {
            ReadFile(
                raw(&self.rx),
                buf.as_mut_ptr(),
                buf.len() as u32,
                std::ptr::null_mut(),
                self.rx_io.ov(),
            )
        };
        if ok == 0 {
            match last_error() {
                ERROR_IO_PENDING => {}
                ERROR_BROKEN_PIPE => return Ok(0),
                _ => return Err(io::Error::last_os_error()),
            }
        }
        // A shutdown that came between the check above and the read's start cancelled nothing of this read: look
        // again now that it is pending, and cancel it ourselves (its own OVERLAPPED), waited to its end.
        if self.shut.load(Ordering::Acquire) {
            self.cancel(true);
            return Ok(0);
        }
        match self.finish(true, deadline) {
            Ok(n) => Ok(n as usize),
            Err(e)
                if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32)
                    || (e.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32)
                        && self.shut.load(Ordering::Acquire)) =>
            {
                Ok(0)
            }
            Err(e) => Err(e),
        }
    }

    /// The first step of a shutdown: mark the pipe shut and cancel the reader's I/O with the read's own OVERLAPPED
    ///, so a write pending on the other half's handle is untouched.
    fn cancel_reader(&self) {
        self.shut.store(true, Ordering::Release);
        let ovp: *const OVERLAPPED = if cfg!(mutant_null_cancel) {
            std::ptr::null()
        } else {
            self.rx_io.ov()
        };
        // SAFETY: our handle and the read's own OVERLAPPED (or NULL, the mutant): only the address is passed; the
        // reader's own wait ends its I/O (the contract).
        unsafe { CancelIoEx(raw(&self.rx), ovp) };
    }

    /// Unblock the reader and end the channel: the read's own cancel (a send in flight completes), then, on the
    /// server end, `DisconnectNamedPipe` (the peer reads the end of stream).
    fn shutdown(&self) -> io::Result<()> {
        self.cancel_reader();
        if self.server {
            // SAFETY: our server handle.
            if unsafe { DisconnectNamedPipe(raw(&self.tx)) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

/// The SDDL of a pipe's DACL: protected, full access for this user (and `sid`, a sandboxed child's AppContainer, read
/// and write), nothing for anyone else, and a low mandatory label when a sandbox is named (so its low-box token may
/// open it).
fn pipe_sddl(user: &[u8], sid: Option<&[u8]>) -> io::Result<Vec<u16>> {
    let mut s = format!("D:P(A;;GA;;;{})", sid_string(user)?);
    if let Some(c) = sid {
        s.push_str(&format!("(A;;GRGW;;;{})S:(ML;;NW;;;LW)", sid_string(c)?));
    }
    Ok(wide(OsStr::new(&s)))
}

/// A SID's text form, as `ConvertSidToStringSidW` writes it.
fn sid_string(sid: &[u8]) -> io::Result<String> {
    let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: a valid SID in `sid` (from the token); the string is LocalFree'd below.
    if unsafe { ConvertSidToStringSidW(sid.as_ptr() as _, &mut p) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a NUL-terminated wide string the call allocated.
    let s = unsafe {
        let n = (0..).take_while(|&i| *p.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    };
    // SAFETY: the call's LocalAlloc'd string, freed once.
    unsafe { LocalFree(p as _) };
    Ok(s)
}

/// The server end of a one-instance pipe named `name`, with `sddl`'s DACL.
fn create_pipe(name: &OsStr, sddl: &[u16]) -> io::Result<OwnedHandle> {
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: a NUL-terminated SDDL string; the descriptor is LocalFree'd below.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let w = wide(name);
    // SAFETY: a NUL-terminated name and a live SECURITY_ATTRIBUTES; owned at once.
    let h = own(unsafe {
        CreateNamedPipeW(
            w.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            64 * 1024,
            64 * 1024,
            0,
            &sa,
        )
    });
    // SAFETY: the descriptor the conversion allocated, freed once (the pipe holds its own copy).
    unsafe { LocalFree(sd as _) };
    h
}

/// The user SID of a process's token (from the process handle given, never reopened by pid); `None` when any read
/// fails.
fn token_sid(process: HANDLE, class: i32) -> Option<Vec<u8>> {
    let mut tok: HANDLE = std::ptr::null_mut();
    // SAFETY: a live process handle and a live out-parameter; the token is owned at once.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut tok) } == 0 {
        return None;
    }
    let tok = own(tok).ok()?;
    // u64 words: the TOKEN_* structures it holds are pointer-aligned.
    let mut words = vec![0u64; 64];
    let buf: &mut [u8] = {
        let n = words.len() * 8;
        // SAFETY: the words' own bytes, borrowed for this function only.
        unsafe { std::slice::from_raw_parts_mut(words.as_mut_ptr().cast::<u8>(), n) }
    };
    let mut len = 0u32;
    // SAFETY: a live token and a buffer of its real length; any failure refuses (fails closed).
    if unsafe {
        GetTokenInformation(
            raw(&tok),
            class,
            buf.as_mut_ptr() as _,
            buf.len() as u32,
            &mut len,
        )
    } == 0
    {
        return None;
    }
    // SAFETY: TOKEN_USER and TOKEN_APPCONTAINER_INFORMATION both start with the SID pointer, into `buf`.
    let sid = unsafe {
        if class == TokenUser {
            (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid
        } else {
            (*(buf.as_ptr() as *const TOKEN_APPCONTAINER_INFORMATION)).TokenAppContainer
        }
    };
    if sid.is_null() {
        return None;
    }
    // SAFETY: a valid SID inside `buf`.
    let n = unsafe { GetLengthSid(sid) } as usize;
    // SAFETY: n bytes of the SID, inside `buf`.
    Some(unsafe { std::slice::from_raw_parts(sid as *const u8, n) }.to_vec())
}

/// This process's user SID.
fn my_sid() -> io::Result<Vec<u8>> {
    // SAFETY: the pseudo-handle of this process.
    token_sid(unsafe { GetCurrentProcess() }, TokenUser)
        .ok_or_else(|| io::Error::other("this process's token is unreadable"))
}

/// What the Windows peer check knows of a child: its pid, its process handle, its job, and its AppContainer SID when
/// it was spawned sandboxed. `None` from [`crate::process::ChildIdentity`] for a made-up peer, which therefore
/// always fails the check.
#[derive(Clone, Copy, Debug)]
pub struct PeerIdentity<'a> {
    /// The child's pid.
    pub pid: u32,
    /// The child's process handle (the duplicate-handle and query rights: we spawned it).
    pub process: BorrowedHandle<'a>,
    /// The child's own job.
    pub job: BorrowedHandle<'a>,
    /// The sandbox's AppContainer SID, for a sandboxed child.
    pub appcontainer: Option<&'a [u8]>,
    /// The child's kill flag: a refused peer's job is terminated as our kill (its exit then reads `Killed`).
    pub killed: &'a AtomicBool,
}

/// Why the peer check refused the client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    NoIdentity,
    NotTheChild { client: u32, child: u32 },
    NotInItsJob,
    NotInTheLabJob,
    TokenUnreadable,
    WrongUser,
    NotTheSandbox,
}

/// The peer check, before the child gets a byte.
pub(crate) fn peer_check(
    server: &OwnedHandle,
    who: Option<PeerIdentity<'_>>,
) -> Result<(), Refused> {
    let who = who.ok_or(Refused::NoIdentity)?;
    let mut client = 0u32;
    // SAFETY: our server handle and a live out-parameter.
    unsafe { GetNamedPipeClientProcessId(raw(server), &mut client) };
    // The mutation check (never in a normal build): the pid check skipped. `a_squatter_is_refused` must fail.
    if client != who.pid && !cfg!(mutant_peer_pid_unchecked) {
        return Err(Refused::NotTheChild {
            client,
            child: who.pid,
        });
    }
    let in_job = |job: HANDLE| {
        let mut r = 0;
        // SAFETY: the child's process handle and a live job handle; a live out-parameter.
        unsafe { IsProcessInJob(who.process.as_raw_handle() as HANDLE, job, &mut r) != 0 && r != 0 }
    };
    if !in_job(who.job.as_raw_handle() as HANDLE) {
        return Err(Refused::NotInItsJob);
    }
    if let Some(lab) = crate::process::windows::lab_job()
        && !in_job(raw(&lab))
    {
        return Err(Refused::NotInTheLabJob);
    }
    let process = who.process.as_raw_handle() as HANDLE;
    match who.appcontainer {
        Some(want) => match token_sid(process, TokenAppContainerSid) {
            // SAFETY: two valid SIDs (the token's, the sandbox's).
            Some(got) if unsafe { EqualSid(got.as_ptr() as _, want.as_ptr() as _) } != 0 => Ok(()),
            Some(_) => Err(Refused::NotTheSandbox),
            None => Err(Refused::TokenUnreadable),
        },
        None => match (my_sid().ok(), token_sid(process, TokenUser)) {
            (Some(a), Some(b)) if a == b => Ok(()),
            (Some(_), Some(_)) => Err(Refused::WrongUser),
            _ => Err(Refused::TokenUnreadable),
        },
    }
}

/// Wait for the client to connect to `server`, until `deadline` (`ConnectNamedPipe`, overlapped, its own cancel) or
/// until `child` ends: a process that is gone never connects, so its end is told at once (`BrokenPipe`), not at the
/// deadline. A child that connected and then ended is a connect.
pub(crate) fn connect(
    server: &OwnedHandle,
    child: Option<BorrowedHandle<'_>>,
    deadline: Instant,
) -> io::Result<()> {
    let io = Io::new()?;
    io.reset();
    // SAFETY: our server handle and a live OVERLAPPED that outlives the connect (waited, or cancelled and waited).
    if unsafe { ConnectNamedPipe(raw(server), io.ov()) } != 0 {
        return Ok(());
    }
    match last_error() {
        ERROR_PIPE_CONNECTED => return Ok(()),
        ERROR_IO_PENDING => {}
        _ => return Err(io::Error::last_os_error()),
    }
    // The mutation check (never in a normal build): the child's end is not watched.
    // `a_child_that_ends_before_it_connects_is_told_at_once` must fail.
    let child = child.filter(|_| !cfg!(mutant_connect_child_unwatched));
    let waited = [
        raw(&io.ev),
        child.map_or(std::ptr::null_mut(), |c| c.as_raw_handle() as HANDLE),
    ];
    // SAFETY: our event, and the child's live process handle when there is one (`count` leaves the null out); then our
    // handle and the connect's own OVERLAPPED, waited to its end.
    let ended = unsafe {
        let count = 1 + u32::from(child.is_some());
        let woke = WaitForMultipleObjects(count, waited.as_ptr(), 0, ms_until(deadline));
        let mut n = 0u32;
        if woke == WAIT_OBJECT_0 {
            if GetOverlappedResult(raw(server), io.ov(), &mut n, 0) != 0 {
                return Ok(());
            }
            return Err(io::Error::last_os_error());
        }
        CancelIoEx(raw(server), io.ov());
        // A connect that finished before the cancel stands.
        if GetOverlappedResult(raw(server), io.ov(), &mut n, 1) != 0 {
            return Ok(());
        }
        woke == WAIT_OBJECT_0 + 1
    };
    if ended {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "the child ended before it connected",
        ));
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "the child did not connect",
    ))
}

// ---------------------------------------------------------------------------------------------------------------------
// The child's stderr: a second one-instance pipe, checked like the channel
// ---------------------------------------------------------------------------------------------------------------------

/// The server end of a child's stderr pipe and its name (the child's second argument): a one-instance pipe with the
/// channel's DACL. The parent's pump connects it, runs the same peer check, and reads it (`process::windows`).
pub(crate) fn stderr_pipe(
    prefix: &str,
    appcontainer: Option<&[u8]>,
) -> io::Result<(OwnedHandle, OsString)> {
    let r = |_| io::Error::other("the random source failed");
    let id = (
        crate::win::random_u64().map_err(r)?,
        crate::win::random_u64().map_err(r)?,
    );
    let name = OsString::from(format!(
        r"\\.\pipe\{prefix}-{}-{:016x}{:016x}-err",
        std::process::id(),
        id.0,
        id.1
    ));
    let server = create_pipe(&name, &pipe_sddl(&my_sid()?, appcontainer)?)?;
    Ok((server, name))
}

/// The stderr pump's reading end: the connected, checked server end of a child's stderr pipe.
pub(crate) struct PumpPipe(Pipe);

/// The stderr pump's pipe, after its connect and peer check.
pub(crate) fn pump_pipe(server: OwnedHandle) -> io::Result<PumpPipe> {
    Ok(PumpPipe(Pipe::new(server, true)?))
}

impl PumpPipe {
    /// One blocking read: 0 at the end of the stream.
    pub(crate) fn read_chunk(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf, None)
    }
}

/// The stderr pipe's name a supervised child was given: its second argument, when it names a pipe.
pub fn take_child_stderr() -> Option<OsString> {
    let a = std::env::args_os().nth(2)?;
    let is_pipe = a.to_string_lossy().starts_with(r"\\.\pipe\");
    is_pipe.then_some(a)
}

/// The child's side of its stderr pipe: open it (synchronous writes) and make it this process's stderr, both the
/// Win32 standard handle and the C runtime's descriptor 2, so `eprintln!`, the C runtime and a plugin's `stderr` all
/// reach the parent's pump. Call it first, before anything writes to stderr. The handle lives as long as the process.
pub fn redirect_stderr(name: &OsStr) -> io::Result<()> {
    use std::os::windows::io::IntoRawHandle;
    use windows_sys::Win32::System::Console::{STD_ERROR_HANDLE, SetStdHandle};
    let w = wide(name);
    // SAFETY: a NUL-terminated name; owned at once.
    let h = own(unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_WRITE,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    })?;
    let raw_h = h.into_raw_handle();
    // SAFETY: a live handle this process owns, given to the standard-handle table for the process's life.
    if unsafe { SetStdHandle(STD_ERROR_HANDLE, raw_h as HANDLE) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the same live handle, wrapped once by the C runtime as a write-only binary descriptor, then made
    // descriptor 2; the runtime then owns that duplicate.
    unsafe {
        let fd = libc::open_osfhandle(raw_h as libc::intptr_t, libc::O_WRONLY | libc::O_BINARY);
        if fd < 0 || libc::dup2(fd, 2) != 0 {
            return Err(io::Error::other("the C runtime refused the stderr pipe"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------------------------------
// The portable surface's Windows types
// ---------------------------------------------------------------------------------------------------------------------

/// A channel pair: the parent's end and the end the spawn hands the child (the pipe's name). The name is
/// [`DEFAULT_PREFIX`] plus the 128-bit random instance; the DACL grants only this user.
pub fn channel_pair() -> io::Result<(ParentEnd, ChildEnd)> {
    channel_pair_with(DEFAULT_PREFIX, None)
}

/// [`channel_pair`] with a caller's prefix (a lab's endpoint-policy prefix) and, for a sandboxed child, its
/// AppContainer SID, granted read and write beside this user.
pub fn channel_pair_with(
    prefix: &str,
    appcontainer: Option<&[u8]>,
) -> io::Result<(ParentEnd, ChildEnd)> {
    if prefix.is_empty() || prefix.contains(['\\', '/']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a pipe prefix is one name component",
        ));
    }
    let r = |_| io::Error::other("the random source failed");
    let id = (
        crate::win::random_u64().map_err(r)?,
        crate::win::random_u64().map_err(r)?,
    );
    let name = OsString::from(format!(
        r"\\.\pipe\{prefix}-{}-{:016x}{:016x}",
        std::process::id(),
        id.0,
        id.1
    ));
    let server = create_pipe(&name, &pipe_sddl(&my_sid()?, appcontainer)?)?;
    Ok((ParentEnd { server }, ChildEnd { name }))
}

/// The child's end, before the spawn: the pipe's name, passed as the child's first argument (it inherits no handle).
#[derive(Debug)]
pub struct ChildEnd {
    name: OsString,
}

/// The parent's end, before it is bound to a child: the pipe's server end, not yet connected.
#[derive(Debug)]
pub struct ParentEnd {
    server: OwnedHandle,
}

impl ParentEnd {
    /// A send before the bind: refused (the pipe has no peer until the bind's connect and check). Objects are
    /// refused (`InvalidInput`) as on unix, bytes `NotConnected`.
    pub fn send(&mut self, bytes: &[u8], objs: &[&Transferable]) -> io::Result<()> {
        let _ = bytes;
        if !objs.is_empty() && !cfg!(mutant_channel_unbound_objects) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a channel carries objects only once it is bound to its child",
            ));
        }
        Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "on Windows a channel sends only once bound (the peer check comes first)",
        ))
    }

    /// Bind to the spawned `child`: wait for it to connect until [`REGISTRATION`], check the peer before it gets a
    /// byte, and split into the send and the receive half. A child that ends before it connects fails the bind at once
    /// (`BrokenPipe`; its exit is the caller's to read). A refused peer has its job terminated and the bind fails
    /// `PermissionDenied` with [`CHANNEL_PEER_REFUSED`] and the reason.
    pub fn bind(self, child: &impl crate::process::ChildIdentity) -> io::Result<(ChanTx, ChanRx)> {
        self.bind_by(child, Instant::now() + REGISTRATION)
    }

    /// [`ParentEnd::bind`] with the registration window's deadline given.
    pub fn bind_by(
        self,
        child: &impl crate::process::ChildIdentity,
        deadline: Instant,
    ) -> io::Result<(ChanTx, ChanRx)> {
        let who = child.peer_identity();
        connect(&self.server, who.map(|w| w.process), deadline)?;
        if let Err(why) = peer_check(&self.server, who) {
            if let Some(w) = who {
                crate::process::windows::terminate_job(w.job, w.killed);
            }
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{CHANNEL_PEER_REFUSED}: {why:?}"),
            ));
        }
        let w = who.expect("checked");
        let process = w.process.try_clone_to_owned()?;
        let pipe = Arc::new(Pipe::new(self.server, true)?);
        Ok((
            ChanTx {
                pipe: pipe.clone(),
                poisoned: false,
                peer: w.pid,
                child: Some(process),
            },
            ChanRx {
                pipe,
                dec: Decoder {
                    buf: Vec::new(),
                    from_child: true,
                },
                ready: Vec::new(),
                at: 0,
                failed: false,
            },
        ))
    }
}

/// The send half of a bound channel.
#[derive(Debug)]
pub struct ChanTx {
    pipe: Arc<Pipe>,
    poisoned: bool,
    peer: u32,
    /// The child's process handle (the parent's half pushes objects into it); `None` in the child's own half.
    child: Option<OwnedHandle>,
}

impl ChanTx {
    /// Send `bytes` (whole frames) as one record with `objs` pushed into the child, by `deadline`; the whole send is
    /// bounded (an overlapped write, cancelled past the deadline and waited to its end). More than [`MAX_OBJECTS`]
    /// objects, or more than [`MAX_RECORD`] bytes, is `InvalidInput`; objects from the child's half are
    /// `Unsupported` (the child sends no objects); a deadline already past is `TimedOut`; all before anything is written. A failure
    /// poisons the half, and the objects already pushed are closed in the child.
    pub fn send(
        &mut self,
        bytes: &[u8],
        objs: &[&Transferable],
        deadline: Instant,
    ) -> io::Result<()> {
        if self.poisoned && !cfg!(mutant_channel_unpoisoned) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "the channel is poisoned by an earlier failed send",
            ));
        }
        if objs.len() > MAX_OBJECTS && !cfg!(mutant_channel_objects_unbounded) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "more objects than a record carries",
            ));
        }
        if bytes.len() > MAX_RECORD as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a record larger than the channel's bound",
            ));
        }
        let child = match (&self.child, objs.is_empty()) {
            (_, true) => None,
            (Some(c), false) => Some(c.as_handle()),
            (None, false) => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "the child sends no objects",
                ));
            }
        };
        if !cfg!(mutant_send_deadline_ignored) && Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the send's deadline had passed before it began",
            ));
        }
        let deadline = if cfg!(mutant_send_deadline_ignored) {
            Instant::now() + Duration::from_secs(3600)
        } else {
            deadline
        };
        let mut pushed = Vec::with_capacity(objs.len());
        let mut r = Ok(());
        if let Some(c) = child {
            for o in objs {
                match push(c, o) {
                    Ok(v) => pushed.push((v, o.code())),
                    Err(e) => {
                        r = Err(e);
                        break;
                    }
                }
            }
        }
        if r.is_ok() {
            r = self.pipe.write_all(&encode(bytes, &pushed), deadline);
        }
        if r.is_err() {
            self.poisoned = true;
            if let Some(c) = child {
                close_in_child(c, &pushed.iter().map(|p| p.0).collect::<Vec<_>>());
            }
        }
        r
    }

    /// Whether a send failed (every later send fails at once).
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// The child this half is bound to (the child's own half: its parent's pid, 0 when unknown).
    pub fn peer(&self) -> u32 {
        self.peer
    }

    /// End the channel: the reader's own cancel (a send in flight completes), then on the parent's end
    /// `DisconnectNamedPipe` (the peer reads the end of stream).
    pub fn shutdown(&self) -> io::Result<()> {
        self.pipe.shutdown()
    }
}

use std::os::windows::io::AsHandle;

/// The receive half of a bound channel.
#[derive(Debug)]
pub struct ChanRx {
    pipe: Arc<Pipe>,
    dec: Decoder,
    /// The payload of the current record not yet returned, from `at`.
    ready: Vec<u8>,
    at: usize,
    /// A refused record closed the half.
    failed: bool,
}

impl ChanRx {
    /// Receive into `buf` until `deadline` (`None`: block), collecting the objects that arrive into `objs` (with the
    /// first bytes of their record). A record's payload larger than `buf` is returned over several calls. Partial
    /// records stay buffered across reads and deadlines; a deadline that passes before a whole record
    /// arrives is [`RecvStatus::TimedOut`]. A refused record is `InvalidData` and closes the half.
    pub fn recv(
        &mut self,
        buf: &mut [u8],
        objs: &mut Vec<Transferable>,
        deadline: Option<Instant>,
    ) -> io::Result<RecvStatus> {
        if self.failed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the half closed on a refused record",
            ));
        }
        let deadline = if cfg!(mutant_recv_deadline_ignored) {
            None
        } else {
            deadline
        };
        loop {
            if self.at < self.ready.len() {
                let n = buf.len().min(self.ready.len() - self.at);
                buf[..n].copy_from_slice(&self.ready[self.at..self.at + n]);
                self.at += n;
                return Ok(RecvStatus::Data(n));
            }
            match self.dec.next_record() {
                Ok(Some((vals, payload))) => {
                    // Every value is owned (so closed on any failure), and only a whole record's objects are given.
                    let owned: Vec<io::Result<OwnedHandle>> = vals
                        .iter()
                        .map(|&(v, _)| own(v as usize as HANDLE))
                        .collect();
                    if let Some(i) = owned.iter().position(Result::is_err) {
                        drop(owned); // the others close here
                        self.failed = true;
                        let _ = self.pipe.shutdown();
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("a refused record: object {i} is not a handle"),
                        ));
                    }
                    for (h, &(_, code)) in owned.into_iter().zip(&vals) {
                        let (kind, access) = of_code(code).expect("validated");
                        objs.push(Transferable::from_os(h.expect("checked"), kind, access));
                    }
                    self.ready = payload;
                    self.at = 0;
                    continue;
                }
                Ok(None) => {}
                Err(e) => {
                    self.failed = true;
                    let _ = self.pipe.shutdown();
                    return Err(e.io());
                }
            }
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return Ok(RecvStatus::TimedOut);
            }
            let mut chunk = vec![0u8; 64 * 1024];
            match self.pipe.read(&mut chunk, deadline) {
                Ok(0) => return Ok(RecvStatus::Eof),
                Ok(n) => self.dec.buf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::TimedOut => return Ok(RecvStatus::TimedOut),
                Err(e) => return Err(e),
            }
        }
    }

    /// End the channel ([`ChanTx::shutdown`]).
    pub fn shutdown(&self) -> io::Result<()> {
        self.pipe.shutdown()
    }

    /// The bytes of partial records kept (a test's view of the kept partial records).
    #[cfg(all(test, not(loom)))]
    fn kept(&self) -> usize {
        self.dec.buf.len()
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The Windows extension (the twin of `channel::unix`)
// ---------------------------------------------------------------------------------------------------------------------

/// The Windows half of a [`ChildEnd`]: the pipe's name (what the spawn passes as the child's first argument), and
/// the child's connect.
pub trait ChildEndExt: Sized {
    /// The pipe's name.
    fn pipe_name(&self) -> &OsStr;
    /// The child's end from its name (the first argument a supervised child was given).
    fn from_pipe_name(name: OsString) -> Self;
    /// The child's side: open the pipe by name (overlapped) and split it into the send half (which sends no
    /// objects) and the receive half (which takes the parent's objects). `parent` is the parent's pid, for
    /// [`ChanTx::peer`] (0 when unknown).
    fn connect(self, parent: u32) -> io::Result<(ChanTx, ChanRx)>;
}

impl ChildEndExt for ChildEnd {
    fn pipe_name(&self) -> &OsStr {
        &self.name
    }

    fn from_pipe_name(name: OsString) -> ChildEnd {
        ChildEnd { name }
    }

    fn connect(self, parent: u32) -> io::Result<(ChanTx, ChanRx)> {
        let w = wide(&self.name);
        // SAFETY: a NUL-terminated name; owned at once.
        let h = own(unsafe {
            CreateFileW(
                w.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        })?;
        let pipe = Arc::new(Pipe::new(h, false)?);
        Ok((
            ChanTx {
                pipe: pipe.clone(),
                poisoned: false,
                peer: parent,
                child: None,
            },
            ChanRx {
                pipe,
                dec: Decoder::default(),
                ready: Vec::new(),
                at: 0,
                failed: false,
            },
        ))
    }
}

/// The child's end a supervised child was given: its first argument, when it names a pipe (`\\.\pipe\…`).
pub fn take_child_end() -> Option<ChildEnd> {
    let a = std::env::args_os().nth(1)?;
    let is_pipe = a.to_string_lossy().starts_with(r"\\.\pipe\");
    is_pipe.then_some(ChildEnd { name: a })
}

// The tests use the bridge (not built under loom).
#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    /// A pipe name someone created first (a squatter) refuses our create: never a second instance of it. (Both the
    /// first-instance flag and the one-instance limit refuse it, so neither alone has a mutant that behaviour can
    /// tell apart.)
    #[test]
    fn a_squatted_pipe_name_refuses_our_create() {
        let name = OsString::from(format!(r"\\.\pipe\squat-test-{}", std::process::id()));
        let sddl = pipe_sddl(&my_sid().unwrap(), None).unwrap();
        let first = create_pipe(&name, &sddl).expect("the squatter's instance");
        let ours = create_pipe(&name, &sddl);
        assert!(
            ours.is_err(),
            "a second instance of a squatted name was created"
        );
        drop(first);
        assert!(
            create_pipe(&name, &sddl).is_ok(),
            "the name is free again once the squatter is gone"
        );
    }

    fn rec(header: [u8; 8], objs: &[[u8; 16]], payload: &[u8]) -> Vec<u8> {
        let mut v = header.to_vec();
        for o in objs {
            v.extend_from_slice(o);
        }
        v.extend_from_slice(payload);
        v
    }

    fn header(len: u32, n: u16, reserved: u16) -> [u8; 8] {
        let mut h = [0u8; 8];
        h[0..4].copy_from_slice(&len.to_le_bytes());
        h[4..6].copy_from_slice(&n.to_le_bytes());
        h[6..8].copy_from_slice(&reserved.to_le_bytes());
        h
    }

    /// A record across any number of reads: nothing until it is whole, then it, and the next one's start kept.
    #[test]
    fn a_record_spans_reads_and_a_partial_one_is_kept() {
        let mut bytes = encode(b"hello", &[(0x1234, 3)]);
        bytes.extend(encode(b"world", &[]));
        let first = HEADER + OBJECT + 5;
        let mut d = Decoder::default();
        let mut got = Vec::new();
        for (i, b) in bytes.iter().enumerate() {
            d.buf.push(*b);
            match d.next_record().unwrap() {
                Some(r) => got.push((i + 1, r)),
                None => assert!(
                    i + 1 != first && i + 1 != bytes.len(),
                    "a whole record not returned at {i}"
                ),
            }
        }
        assert_eq!(
            got,
            vec![
                (first, (vec![(0x1234, 3)], b"hello".to_vec())),
                (bytes.len(), (vec![], b"world".to_vec())),
            ],
            "each record exactly when its last byte arrives"
        );
        assert!(d.buf.is_empty());
    }

    /// Each validation, against the malformed record it exists for. The mutants `mutant_record_count_unchecked`,
    /// `mutant_record_padding_unchecked`, `mutant_record_bound_unchecked` and `mutant_child_objects_accepted` must
    /// each fail this.
    #[test]
    fn each_malformed_record_is_refused_and_closes_the_half() {
        let obj = |access: u8, pad: u8| {
            let mut o = [0u8; 16];
            o[0] = 7;
            o[8] = access;
            o[15] = pad;
            o
        };
        let cases: Vec<(Vec<u8>, bool, RecordError)> = vec![
            (
                rec(header(0, 5, 0), &[obj(3, 0); 5], b""),
                false,
                RecordError::TooManyObjects(5),
            ),
            (
                rec(header(0, 0, 1), &[], b""),
                false,
                RecordError::NonZeroReserved,
            ),
            (
                rec(header(0, 1, 0), &[obj(3, 1)], b""),
                false,
                RecordError::NonZeroPadding,
            ),
            (
                rec(header(MAX_RECORD + 1, 0, 0), &[], b""),
                false,
                RecordError::PayloadTooLarge(MAX_RECORD + 1),
            ),
            (
                rec(header(0, 1, 0), &[obj(3, 0)], b""),
                true,
                RecordError::ObjectsFromChild,
            ),
            (
                rec(header(0, 1, 0), &[obj(9, 0)], b""),
                false,
                RecordError::UnknownAccess(9),
            ),
        ];
        for (bytes, from_child, want) in cases {
            let mut d = Decoder {
                buf: bytes,
                from_child,
            };
            assert_eq!(d.next_record(), Err(want));
        }
    }

    /// A real handle to this process (the pseudo-handle duplicated), for a test half that pushes into itself.
    fn this_process() -> OwnedHandle {
        let mut h: HANDLE = std::ptr::null_mut();
        // SAFETY: the pseudo-handle of this process duplicated into this process; owned at once.
        unsafe {
            DuplicateHandle(
                GetCurrentProcess(),
                GetCurrentProcess(),
                GetCurrentProcess(),
                &mut h,
                0,
                0,
                DUPLICATE_SAME_ACCESS,
            )
        };
        own(h).unwrap()
    }

    fn pair_in_process() -> (ChanTx, ChanRx, ChanTx, ChanRx) {
        let (p, c) = channel_pair().unwrap();
        let name = c.pipe_name().to_owned();
        let t = std::thread::spawn(move || ChildEnd::from_pipe_name(name).connect(0).unwrap());
        connect(&p.server, None, Instant::now() + Duration::from_secs(5)).unwrap();
        let (ctx, crx) = t.join().unwrap();
        // The test's own pair: the peer check is the bind's (the two-process tests); here the halves directly.
        let pipe = Arc::new(Pipe::new(p.server, true).unwrap());
        let ptx = ChanTx {
            pipe: pipe.clone(),
            poisoned: false,
            peer: std::process::id(),
            child: Some(this_process()),
        };
        let prx = ChanRx {
            pipe,
            dec: Decoder {
                buf: Vec::new(),
                from_child: true,
            },
            ready: Vec::new(),
            at: 0,
            failed: false,
        };
        (ptx, prx, ctx, crx)
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    /// `f` on a thread of its own; a panic (not a hang) when it is still running after `limit`. Under a deadline
    /// mutant the call blocks, and the test must turn red rather than hang the run.
    fn bounded<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(limit)
            .expect("the call ignored its deadline (still blocked)")
    }

    #[test]
    fn a_bound_pair_carries_records_both_ways_and_objects_one_way() {
        let (mut ptx, mut prx, mut ctx, mut crx) = pair_in_process();
        let (m, t) = crate::bridge::Mapping::create(crate::bridge::PAGE).unwrap();
        ptx.send(b"frame-1", &[&t], soon()).unwrap();
        let mut buf = [0u8; 4];
        let mut objs = Vec::new();
        assert_eq!(
            crx.recv(&mut buf, &mut objs, Some(soon())).unwrap(),
            RecvStatus::Data(4)
        );
        assert_eq!(&buf, b"fram");
        assert_eq!(
            objs.len(),
            1,
            "the object comes with the record's first bytes"
        );
        assert_eq!(
            crx.recv(&mut buf, &mut objs, Some(soon())).unwrap(),
            RecvStatus::Data(3)
        );
        assert_eq!(&buf[..3], b"e-1");
        let peer =
            crate::bridge::Mapping::from_transferable(objs.remove(0), crate::bridge::PAGE).unwrap();
        m.u64(8).store(42, Ordering::Release);
        assert_eq!(peer.u64(8).load(Ordering::Acquire), 42);
        assert_eq!(
            ctx.send(b"x", &[&t], soon()).unwrap_err().kind(),
            io::ErrorKind::Unsupported,
            "the child sends no objects"
        );
        ctx.send(b"reply", &[], soon()).unwrap();
        let mut b = [0u8; 16];
        assert_eq!(
            prx.recv(&mut b, &mut objs, Some(soon())).unwrap(),
            RecvStatus::Data(5)
        );
        assert_eq!(&b[..5], b"reply");
        let five = [&t, &t, &t, &t, &t];
        assert_eq!(
            ptx.send(b"", &five, soon()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert!(!ptx.is_poisoned(), "refused before anything was written");
    }

    /// A receive past its deadline is `TimedOut`, and the bytes of a partial record that arrived are kept for the
    /// next receive. `--cfg mutant_recv_deadline_ignored` must fail this.
    #[test]
    fn a_recv_deadline_keeps_a_partial_record() {
        let (ptx, _prx, _ctx, mut crx) = pair_in_process();
        let whole = encode(b"abcdef", &[]);
        ptx.pipe.write_all(&whole[..10], soon()).unwrap();
        let (r, mut crx) = bounded(Duration::from_secs(5), move || {
            let mut buf = [0u8; 16];
            let mut objs = Vec::new();
            let r = crx.recv(
                &mut buf,
                &mut objs,
                Some(Instant::now() + Duration::from_millis(100)),
            );
            (r.unwrap(), crx)
        });
        assert_eq!(r, RecvStatus::TimedOut);
        assert_eq!(crx.kept(), 10);
        let mut buf = [0u8; 16];
        let mut objs = Vec::new();
        ptx.pipe.write_all(&whole[10..], soon()).unwrap();
        assert_eq!(
            crx.recv(&mut buf, &mut objs, Some(soon())).unwrap(),
            RecvStatus::Data(6)
        );
        assert_eq!(&buf[..6], b"abcdef");
    }

    /// A send that cannot finish by its deadline (nobody reads a full pipe) is cancelled, waited to its end, and
    /// poisons the half; a later send fails at once. `--cfg mutant_channel_unpoisoned` must fail this.
    #[test]
    fn a_timed_out_send_poisons_the_half() {
        let (mut ptx, _prx, _ctx, _crx) = pair_in_process();
        let big = vec![7u8; 4 * 1024 * 1024];
        let (r, mut ptx) = bounded(Duration::from_secs(5), move || {
            let r = ptx.send(&big, &[], Instant::now() + Duration::from_millis(100));
            (r, ptx)
        });
        let e = r.unwrap_err();
        assert!(
            matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WriteZero),
            "{e}"
        );
        assert!(ptx.is_poisoned());
        assert_eq!(
            ptx.send(b"x", &[], soon()).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    /// A send past its deadline writes nothing. `--cfg mutant_send_deadline_ignored` must fail this.
    #[test]
    fn a_send_past_its_deadline_writes_nothing() {
        let (mut ptx, _prx, _ctx, crx) = pair_in_process();
        assert_eq!(
            ptx.send(b"late", &[], Instant::now()).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        let mut crx = crx;
        let r = bounded(Duration::from_secs(5), move || {
            let mut buf = [0u8; 8];
            let mut objs = Vec::new();
            crx.recv(
                &mut buf,
                &mut objs,
                Some(Instant::now() + Duration::from_millis(50)),
            )
            .unwrap()
        });
        assert_eq!(r, RecvStatus::TimedOut, "nothing was written");
    }

    /// The shutdown's cancel names the read's own OVERLAPPED: the blocked reader returns the end of stream, and a
    /// send in flight on the other half (larger than the pipe's buffer, so pending until the peer drains it) still
    /// completes whole. `--cfg mutant_null_cancel` must fail this (a NULL cancel also aborts the send: measured).
    #[test]
    fn a_shutdown_spares_a_send_in_flight() {
        let (mut ptx, mut prx, _ctx, mut crx) = pair_in_process();
        let pipe = ptx.pipe.clone();
        let reader = std::thread::spawn(move || {
            let mut b = [0u8; 8];
            let mut o = Vec::new();
            prx.recv(&mut b, &mut o, None)
        });
        std::thread::sleep(Duration::from_millis(50));
        let big = vec![1u8; 512 * 1024];
        let sender = std::thread::spawn(move || ptx.send(&big, &[], soon()));
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            !sender.is_finished(),
            "the send is in flight (nobody drains the pipe yet)"
        );
        pipe.cancel_reader();
        assert_eq!(
            reader.join().unwrap().unwrap(),
            RecvStatus::Eof,
            "the reader is unblocked"
        );
        let mut got = 0;
        let mut b = vec![0u8; 64 * 1024];
        let mut o = Vec::new();
        while got < 512 * 1024 {
            match crx.recv(&mut b, &mut o, Some(soon())).unwrap() {
                RecvStatus::Data(n) => got += n,
                s => panic!("{s:?} after {got} bytes"),
            }
        }
        sender
            .join()
            .unwrap()
            .expect("the send in flight completed");
        pipe.shutdown().unwrap();
    }

    /// Before the bind, objects are refused (`InvalidInput`) and bytes are not yet carried (`NotConnected`).
    /// `--cfg mutant_channel_unbound_objects` must fail this.
    #[test]
    fn an_unbound_end_refuses_objects() {
        let (mut p, _c) = channel_pair().unwrap();
        let (_m, t) = crate::bridge::Mapping::create(crate::bridge::PAGE).unwrap();
        assert_eq!(
            p.send(b"x", &[&t]).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            p.send(b"x", &[]).unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
    }
}
