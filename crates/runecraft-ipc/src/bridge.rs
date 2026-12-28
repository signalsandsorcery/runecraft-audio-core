//! The plugin-host child bridge's FFI surface: the unlinked shm regions and the child page, the
//! doorbell (`os_sync_wake_by_address_all`), the supervisor's and the child's waits, the time-constraint policy of a
//! chain thread, and the mach channel (route B's registered port, route A's bootstrap name, port messages).
//! The spawn itself, with its registration window, is `process::spawn_stdio_only`.
//!
//! # SAFETY contract of this module
//!
//! **Mappings** ([`Mapping`]).
//! - [`Mapping::create`] does `shm_open(O_CREAT | O_EXCL | O_RDWR, 0600)` on a fresh name, `shm_unlink` at once (no
//!   name outlives the call), one `ftruncate`, and one `mmap(MAP_SHARED, PROT_READ | PROT_WRITE)` of the whole
//!   length. [`unix::MappingExt::from_fd`] maps a received descriptor (the child side) after `fstat` proves the object is at
//!   least the length the caller's own geometry says. Either mapping is page aligned, never resized, and unmapped only
//!   in `Drop`; every reference handed out borrows the `Mapping`, so none outlives it.
//! - Access is **only** through `AtomicU32` / `AtomicU64` at 4- / 8-aligned offsets that the accessors bounds-check
//!   against the length (a violation panics: it is a bug of the caller's geometry, never of the peer). There is no
//!   `&[u8]`, no `&mut` and no plain load or store into the mapping. `AtomicU32` / `AtomicU64` have the in-memory
//!   representation of `u32` / `u64`, every bit pattern is valid, and the peer process accesses the same words with
//!   atomics or plain stores of the same width, so a peer that breaks the protocol races on atomics (defined), never
//!   on non-atomic memory. **Every value read is untrusted**: the accessors return raw integers that the caller
//!   clamps (summoner-rt's region views do).
//!
//! **Doorbell and waits.** `ring` is the callback's only syscall (N1): `os_sync_wake_by_address_all(addr, 8,
//! SHARED)` on a borrowed `&AtomicU64` (8-aligned by type, live for the call by the borrow). It allocates nothing in
//! user space and never panics; `ENOENT` (no waiter) is success. The waits and the single wake ([`sync`]) block or
//! wake a peer and are for the supervisor, the render worker and the child; the realtime code may not name them (the
//! graph crate's clippy list bans them).
//!
//! **Mach ports** ([`MachReceive`], [`MachSend`]). Each value owns exactly one user reference of one right in this
//! task and releases it in `Drop` (`mach_port_mod_refs(RECEIVE, -1)` / `mach_port_deallocate`). Messages are built
//! in local `#[repr(C, packed(4))]` structs whose layout is the kernel's (`mach_msg_header_t`, one
//! `mach_msg_port_descriptor_t`, a `u64` token; the audit trailer on receive), sized with `size_of`, and every right a
//! received message carries is wrapped at once (or destroyed with `mach_msg_destroy` when the message is not ours).
//! `mach_ports_register` is called only by `os::spawn_stdio_only`, which unregisters on every return path.
//!
//! On Linux the doorbell and its waits are a shared futex on the low 32 bits of each 64-bit word (`bridge/linux.rs`);
//! the mach channel reports `Unsupported` off macOS.

use std::io;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, AtomicU64};

/// The unix bodies that macOS and Linux share.
#[cfg(unix)]
mod posix;
#[cfg(unix)]
use posix as os_bell;
/// What each of the two does its own way: the doorbell's wakes and waits, `shm_open`.
#[cfg_attr(target_os = "macos", path = "bridge/darwin.rs")]
#[cfg_attr(target_os = "linux", path = "bridge/linux.rs")]
#[cfg(unix)]
mod sys;
/// The Windows bodies.
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as os_bell;
/// The doorbell waits that failed in this process and the last OS error (Windows: a failed wait reads as a timeout).
#[cfg(windows)]
pub use windows::wait_failures;
/// The mach channel: macOS's, and `Unsupported` where there is none.
#[cfg_attr(target_os = "macos", path = "bridge/mach.rs")]
#[cfg_attr(any(target_os = "linux", windows), path = "bridge/no_mach.rs")]
mod mach_channel;
#[allow(unused_imports)] // the unix spawn's
pub(crate) use mach_channel::register_ports;
/// The unix extension of [`Mapping`]: the child side by descriptor.
#[cfg(unix)]
pub mod unix;

// ---------------------------------------------------------------------------------------------------------------------
// Mappings
// ---------------------------------------------------------------------------------------------------------------------

/// The minimum page granule the bridge rounds regions to (16 KiB, the arm64 page). On kernels with a larger VM page
/// (e.g. 64 KiB page arm64 Linux), [`Mapping::create`] rounds up to `runecraft_rt::os::page_size().max(PAGE)`.
pub const PAGE: usize = 16 * 1024;

/// Round `len` up to at least [`PAGE`] and a whole number of `os_page`-sized VM pages, so [`Mapping::wire`] never
/// `mlock`s past the VMA on 64 KiB page kernels.
#[inline]
pub(crate) fn mapping_len_for_page(len: usize, os_page: usize) -> usize {
    let page = os_page.max(1);
    let gran = PAGE.max(page).div_ceil(page) * page;
    len.max(1).div_ceil(gran) * gran
}

/// [`mapping_len_for_page`] for this system's VM page size.
#[inline]
pub(crate) fn mapping_len(len: usize) -> usize {
    mapping_len_for_page(len, runecraft_rt::os::page_size())
}

/// A shared mapping of an unlinked shm object (a chain region or the child page).
pub struct Mapping {
    ptr: NonNull<u8>,
    len: usize,
    /// The mapping wired in place ([`Mapping::wire`]); dropped (`munlock`) before the `munmap`.
    wired: std::sync::Mutex<Option<runecraft_rt::os::WiredRange>>,
}

// SAFETY: the mapping is shared memory accessed only through atomics; the pointer and length never change after
// creation, and Drop runs once.
unsafe impl Send for Mapping {}
// SAFETY: as above: `&Mapping` hands out only `&AtomicU32` / `&AtomicU64`, which are Sync.
unsafe impl Sync for Mapping {}

impl std::fmt::Debug for Mapping {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Mapping({} bytes)", self.len)
    }
}

impl Mapping {
    /// The mapping's length in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Wire this process's view of the mapping in
    /// place (`mlock`), counted in `os::wired_range_bytes`. Idempotent: the bytes wired (page-rounded). A refusal
    /// leaves it unwired and usable, as `LockedRegion`'s. Control / message thread only (a syscall).
    pub fn wire(&self) -> Result<usize, runecraft_rt::os::LockError> {
        let mut g = self
            .wired
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(w) = g.as_ref() {
            return Ok(w.len());
        }
        // SAFETY: this mapping's own range, mapped until `Drop`, which drops the guard before its `munmap` (the
        // section contract of `os::wire_range`).
        let w = unsafe { runecraft_rt::os::wire_range(self.ptr.as_ptr(), self.len) }?;
        let n = w.len();
        *g = Some(w);
        Ok(n)
    }

    /// The bytes [`Mapping::wire`] wired (0: not wired).
    pub fn wired_bytes(&self) -> usize {
        self.wired
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map_or(0, |w| w.len())
    }

    /// Whether the mapping is 0 bytes long (never true of a mapping this module made).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The `u32` word at `off` (4-aligned, inside the mapping; panics otherwise: a geometry bug).
    #[inline]
    pub fn u32(&self, off: usize) -> &AtomicU32 {
        assert!(off.is_multiple_of(4) && off + 4 <= self.len, "u32 at {off}");
        // SAFETY: the module contract: inside a live mapping, 4-aligned (the base is page aligned), any bit pattern
        // valid, accessed only atomically; the reference borrows self.
        unsafe { &*self.ptr.as_ptr().add(off).cast::<AtomicU32>() }
    }

    /// The `u64` word at `off` (8-aligned, inside the mapping).
    #[inline]
    pub fn u64(&self, off: usize) -> &AtomicU64 {
        assert!(off.is_multiple_of(8) && off + 8 <= self.len, "u64 at {off}");
        // SAFETY: as `u32`, 8-aligned.
        unsafe { &*self.ptr.as_ptr().add(off).cast::<AtomicU64>() }
    }

    /// `n` consecutive `u32` words from `off` (a plane, f32 samples as bits).
    #[inline]
    pub fn u32s(&self, off: usize, n: usize) -> &[AtomicU32] {
        assert!(
            off.is_multiple_of(4) && n.checked_mul(4).is_some_and(|b| off + b <= self.len),
            "u32 x {n} at {off}"
        );
        // SAFETY: as `u32`: n words inside the mapping, each a valid AtomicU32.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr().add(off).cast::<AtomicU32>(), n) }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Doorbell and waits
// ---------------------------------------------------------------------------------------------------------------------

/// How the waits end. Who may wait: the supervisor, the render worker and the child, never the callback.
pub mod sync {
    /// How a wait ended.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum Waited {
        /// Woken, or the word no longer held `expected` when the kernel compared it (the lost-wakeup guard). An
        /// interrupted wait (`EINTR`) is one too: a spurious return, which the caller re-checks.
        Woken,
        /// The timeout passed with no wake.
        TimedOut,
        /// The OS wait itself failed (an errno the wait call does not document as a wake or a timeout; on Windows a
        /// `WAIT_FAILED`). The word may or may not have moved: the caller re-checks it, and must not wait again at
        /// once in a loop (it would spin).
        Failed(WaitError),
    }

    /// A wait that failed at the OS level: the errno of the wait call. `Copy` and allocation-free, as
    /// [`WakeError`](super::WakeError).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct WaitError(pub(crate) i32);

    impl WaitError {
        /// The errno (on Windows, `GetLastError`'s code).
        pub fn errno(self) -> i32 {
            self.0
        }
    }

    impl std::fmt::Display for WaitError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "the doorbell's wait failed (errno {})", self.0)
        }
    }

    impl std::error::Error for WaitError {}
}

/// Which wake a [`Doorbell`] makes: every waiter (a ring group's hub, which one thread per chain waits on) or one
/// waiter (a region's `seq` and `ack` words).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DoorbellKind {
    /// `os_sync_wake_by_address_all`.
    FanOut,
    /// `os_sync_wake_by_address_any`.
    One,
}

/// The owned doorbell of one shared word: its kind and its OS half. Not `Copy`, not
/// `Clone`: whoever owns the word's mapping ([`Mapping`], through a region or the child page) owns its doorbell, and
/// the realtime code holds only the borrowed [`Waker`]. On unix the OS half is empty, so a doorbell is its kind alone.
///
/// ```compile_fail
/// fn copy<T: Copy>() {}
/// copy::<runecraft_ipc::bridge::Doorbell>();
/// ```
/// ```compile_fail
/// fn clone<T: Clone>() {}
/// clone::<runecraft_ipc::bridge::Doorbell>();
/// ```
#[derive(Debug)]
pub struct Doorbell {
    kind: DoorbellKind,
    os: os_bell::Bell,
}

/// A FanOut ring group holds at most this many registered waiters (one per chain: a u64 mask on Windows).
pub const FAN_SLOTS: u8 = 64;

/// A 65th waiter of one ring group: refused, and nothing registered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TooManyWaiters {
    /// The slot asked for.
    pub slot: u8,
}

impl TooManyWaiters {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(slot: u8) -> TooManyWaiters {
        TooManyWaiters { slot }
    }
}

impl std::fmt::Display for TooManyWaiters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "fan-out slot {} is past the {FAN_SLOTS} waiters a ring group holds",
            self.slot
        )
    }
}

impl std::error::Error for TooManyWaiters {}

impl Doorbell {
    /// Its kind.
    #[inline]
    pub fn kind(&self) -> DoorbellKind {
        self.kind
    }

    /// The borrowed handle of this doorbell on `word` (the word its owner maps): what the callback rings.
    #[inline]
    pub fn waker<'a>(&'a self, word: &'a AtomicU64) -> Waker<'a> {
        Waker {
            word,
            kind: self.kind,
            os: self.os.borrow(),
        }
    }
}

/// The most ring groups a [`HubSet`] holds (its Windows section carries one u64 FanOut mask per group).
const HUB_SET_MAX_GROUPS: u8 = 64;

/// The FanOut doorbells of a child page's ring groups, as one set: the host application's side creates it, the child
/// opens it from the objects that travel with its page.
///
/// - **unix:** no object. [`HubSet::create`] returns none, so the page's frame carries exactly what it carried before;
///   [`HubSet::doorbell`] is a plain [`DoorbellKind::FanOut`] doorbell, the kernel comparing each group's hub word
///   itself.
/// - **Windows** (the Windows port's body): one section, `[u32 magic "RHUB", u16 version 1, u16 groups]` then one
///   u64 registration mask per group (8 + 8 x groups bytes, page-rounded), which each group's doorbell and its
///   endpoints share.
#[derive(Debug)]
#[non_exhaustive]
pub struct HubSet {
    groups: u8,
    #[allow(dead_code)] // the Windows body's
    os: os_bell::HubSetOs,
}

fn hub_set_groups(groups: u8) -> io::Result<()> {
    if groups == 0 || groups > HUB_SET_MAX_GROUPS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("a hub set holds 1..={HUB_SET_MAX_GROUPS} ring groups, not {groups}"),
        ));
    }
    Ok(())
}

impl HubSet {
    /// Its ring groups.
    #[inline]
    pub fn groups(&self) -> u8 {
        self.groups
    }
}

/// The borrowed handle of a [`Doorbell`] on its word: `Copy`, what the callback and the wakers hold.
/// On unix it is the word and the kind, the 16 bytes today's handle had. [`Waker::ring`] is the one store and the one
/// wake the callback makes (no allocation, no lock, one syscall); [`Waker::wait`] is for the supervisor, the render
/// worker and the child only (the realtime modules' clippy lists ban it).
#[derive(Clone, Copy, Debug)]
pub struct Waker<'a> {
    word: &'a AtomicU64,
    kind: DoorbellKind,
    #[allow(dead_code)] // read by the Windows body; nothing on unix
    os: os_bell::BellRef<'a>,
}

impl<'a> Waker<'a> {
    /// Its kind.
    #[inline]
    pub fn kind(&self) -> DoorbellKind {
        self.kind
    }

    /// Its word.
    #[inline]
    pub fn word(&self) -> &'a AtomicU64 {
        self.word
    }
}

/// A wake that failed: the errno of the OS wake call. `Copy` and allocation-free, as the audio callback rings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WakeError(i32);

impl WakeError {
    /// The errno.
    pub fn errno(self) -> i32 {
        self.0
    }
}

impl std::fmt::Display for WakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the doorbell's wake failed (errno {})", self.0)
    }
}

impl std::error::Error for WakeError {}

/// One FanOut waiter's own endpoint: on Windows a slot and an event; on unix the slot is kept for the
/// record and the wait is on the shared word.
#[derive(Debug)]
pub struct FanOutEndpoint {
    slot: u8,
    #[allow(dead_code)] // the Windows body's
    os: os_bell::WaiterBell,
}

impl FanOutEndpoint {
    /// Its slot.
    pub fn slot(&self) -> u8 {
        self.slot
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Clock and thread policy
// ---------------------------------------------------------------------------------------------------------------------

/// The clock lives in [`runecraft_rt::clock`] (ungated, so its readers build under `--cfg loom`); these names stay
/// here for the bridge's callers.
pub use runecraft_rt::clock::{host_ticks, ns_to_ticks, ticks_to_ns};

/// The time-constraint policy lives with the other thread calls in the realtime floor; the name stays here.
pub use runecraft_rt::os::set_time_constraint;

// ---------------------------------------------------------------------------------------------------------------------
// The mach channel
// ---------------------------------------------------------------------------------------------------------------------

#[cfg_attr(windows, allow(dead_code))] // Mach is `Unsupported` on Windows (as on Linux)
/// A receive right this task owns (the supervisor's channel port, the child's own port).
#[derive(Debug)]
pub struct MachReceive {
    #[cfg(target_os = "macos")]
    name: u32,
}

#[cfg_attr(windows, allow(dead_code))] // Mach is `Unsupported` on Windows (as on Linux)
/// One user reference of a send right.
#[derive(Debug)]
pub struct MachSend {
    #[cfg(target_os = "macos")]
    name: u32,
}

/// A received channel message: the token, the port it carried (if any), and the sender's pid from the audit trailer.
#[derive(Debug)]
#[non_exhaustive]
pub struct MachMessage {
    /// The message's token (the sender's word identifying it).
    pub token: u64,
    /// The send right the message carried, now owned by the receiver.
    pub port: Option<MachSend>,
    /// The sender's pid, from the kernel's audit trailer (not the sender's claim).
    pub sender_pid: i32,
}

impl MachMessage {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(token: u64, port: Option<MachSend>, sender_pid: i32) -> MachMessage {
        MachMessage {
            token,
            port,
            sender_pid,
        }
    }
}

/// Route B, the child: take the send right the supervisor registered around the spawn (slot 0), then clear this
/// task's registered ports so nothing the child spawns inherits it. `None` when slot 0 is empty, and
/// always on Linux and Windows (no port is ever registered there).
pub fn take_registered_port() -> Option<MachSend> {
    mach_channel::take_registered_port()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[should_panic]
    fn an_offset_outside_the_geometry_panics() {
        let (m, _fd) = Mapping::create(PAGE).unwrap();
        let _ = m.u64(PAGE - 4);
    }

    #[test]
    fn mapping_length_honours_64_kib_os_pages_and_wires_cleanly() {
        // 4 KiB and 16 KiB OS pages keep the 16 KiB bridge granule.
        assert_eq!(mapping_len_for_page(1, 4096), PAGE);
        assert_eq!(mapping_len_for_page(67_456, 4096), 80 * 1024);
        assert_eq!(mapping_len_for_page(1, 16 * 1024), PAGE);
        assert_eq!(mapping_len_for_page(67_456, 16 * 1024), 80 * 1024);
        // 64 KiB OS pages (ARM64 64K Linux kernels) round up to 64 KiB multiples so `wire()` never mlocks past the VMA.
        assert_eq!(mapping_len_for_page(0, 64 * 1024), 64 * 1024);
        assert_eq!(mapping_len_for_page(1, 64 * 1024), 64 * 1024);
        assert_eq!(mapping_len_for_page(PAGE, 64 * 1024), 64 * 1024);
        assert_eq!(mapping_len_for_page(67_456, 64 * 1024), 128 * 1024);

        let page = runecraft_rt::os::page_size();
        let (m, _fd) = Mapping::create(1).unwrap();
        assert!(m.len() >= page.max(PAGE));
        assert_eq!(m.len() % page, 0);
        if let Ok(wired) = m.wire() {
            assert_eq!(wired, m.len());
        }
    }
}
