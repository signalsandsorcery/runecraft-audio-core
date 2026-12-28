//! The Windows bodies of [`super`] (the shared region and the doorbell), behind the portable surface.
//!
//! # SAFETY contract of this module
//!
//! **Mappings.** [`Mapping::create`] makes an unnamed, page-file-backed section (`CreateFileMappingW` with no name)
//! and maps one read-write view of the whole length; [`Mapping::from_transferable`] maps a received section whole and
//! proves with `VirtualQuery` that the view is at least the caller's length before any word is handed out (the
//! `fstat` proof's counterpart). A view is page aligned, never resized, and unmapped only in `Drop`; the accessors
//! of `super` are shared, so the unix contract (atomics only, bounds-checked, every value untrusted) holds unchanged.
//!
//! **Doorbells.** Every event handle is owned (an `OwnedHandle`) by the doorbell or by its [`Hub`] for as long as any
//! [`super::Waker`] or [`super::FanOutEndpoint`] can name it: a waker borrows its doorbell, and an endpoint holds an
//! `Arc` of its hub. The ring reads raw handle values from atomics that are written (Release) before the slot's
//! `owned` bit is published (Release) and read after it (Acquire), so a ring only ever signals a live event. The
//! ring allocates nothing and makes one `SetEvent` per registered waiter (the accepted cost); a `One` ring makes one.
//!
//! **The FanOut pair (every access an AcqRel RMW).**
//!
//! | side | |
//! |---|---|
//! | ringer | `word.swap(v)`; `m = mask.fetch_or(0) & owned`; `SetEvent(event[slot])` for each bit of `m` |
//! | waiter (slot k) | `mask.fetch_or(1 << k)`; while `word.fetch_add(0) == seen` and before the deadline, wait on its own event for the time left; then `mask.fetch_and(!(1 << k))` |
//!
//! The mask lives in a one-page section of its own (a Windows-only, additive region: the unix layouts
//! are untouched), which travels beside the hub's page. It is written by the child, so it is untrusted: a bit
//! outside `owned` (the slots this process holds an event for) is ignored, and no count is ever derived from it.

use std::io;
use std::os::windows::io::{AsRawHandle, OwnedHandle};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicPtr, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

use windows_sys::Win32::Foundation::{
    CompareObjectHandles, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_READ, FILE_MAP_WRITE, MEMORY_BASIC_INFORMATION,
    MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile, PAGE_READWRITE, UnmapViewOfFile, VirtualQuery,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForSingleObject,
};

#[cfg(test)]
use super::PAGE;
use super::{
    DoorbellKind, FAN_SLOTS, FanOutEndpoint, Mapping, TooManyWaiters, WakeError, Waker, sync,
};
use crate::channel::windows::Kind;
use crate::channel::{Access, Transferable};
use crate::win::{last_error, ms_until, own, raw};

// ---------------------------------------------------------------------------------------------------------------------
// Mappings
// ---------------------------------------------------------------------------------------------------------------------

fn map_view(section: &OwnedHandle, len: usize, access: Access) -> io::Result<NonNull<u8>> {
    let rights = match access {
        Access::ReadWrite => FILE_MAP_READ | FILE_MAP_WRITE,
        Access::ReadOnly => FILE_MAP_READ,
    };
    // SAFETY: our section handle; `len` 0 maps the whole section. The view is ours until `Drop` unmaps it.
    let v = unsafe { MapViewOfFile(raw(section), rights, 0, 0, len) };
    NonNull::new(v.Value.cast::<u8>()).ok_or_else(io::Error::last_os_error)
}

impl Mapping {
    /// Creation on Windows: an unnamed, page-file-backed section of `len` bytes (rounded up to [`PAGE`]) and one
    /// read-write view of it, zero-filled and prefaulted on this thread. Returns the mapping and the object that
    /// travels to the child: the section, given read-write (the channel duplicates it into the child with exactly
    /// `FILE_MAP_READ | FILE_MAP_WRITE`).
    pub fn create(len: usize) -> io::Result<(Mapping, Transferable)> {
        let len = super::mapping_len(len);
        // SAFETY: a page-file-backed section of `len` bytes with no name (nothing outside this process can open it)
        // and the default security; owned at once.
        let section = own(unsafe {
            CreateFileMappingW(
                INVALID_HANDLE_VALUE,
                std::ptr::null(),
                PAGE_READWRITE,
                (len as u64 >> 32) as u32,
                len as u32,
                std::ptr::null(),
            )
        })?;
        let ptr = map_view(&section, len, Access::ReadWrite)?;
        // Prefaulted: the callback writes these pages; touch each one here, on the creating thread.
        // SAFETY: a fresh, zero-filled RW view of `len` bytes that only this call can reach yet (the section has not
        // left it), so a zero byte stored anywhere in it changes nothing.
        unsafe { runecraft_rt::os::prefault_raw(ptr.as_ptr(), len) };
        Ok((
            Mapping {
                ptr,
                len,
                wired: std::sync::Mutex::new(None),
            },
            Transferable::from_os(section, Kind::Section, Access::ReadWrite),
        ))
    }

    /// The peer side: map a received section whole, then prove with `VirtualQuery` that the view is at least `len`
    /// bytes (the caller's geometry); a smaller section, a zero length or an object that is not a section is
    /// `InvalidData`. The section handle closes once mapped (the view keeps the section alive).
    pub fn from_transferable(t: Transferable, len: usize) -> io::Result<Mapping> {
        if t.kind() != Kind::Section {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the object is not a section",
            ));
        }
        let access = t.access();
        let section = t.into_os();
        // A read-only section maps read-only: a store through its words faults (the peer was given no write).
        let ptr = map_view(&section, 0, access)?;
        // SAFETY: an all-zero MEMORY_BASIC_INFORMATION is a valid out-parameter.
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: the view's own base address and a live out-parameter of its size.
        let n = unsafe {
            VirtualQuery(
                ptr.as_ptr().cast(),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        let m = Mapping {
            ptr,
            len,
            wired: std::sync::Mutex::new(None),
        };
        // The mutation check (never in a normal build): the length proof skipped.
        // `a_short_section_is_refused` must fail.
        if (n == 0 || mbi.RegionSize < len || len == 0) && !cfg!(mutant_mapping_len_unchecked) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "the section's view is {} bytes, the geometry needs {len}",
                    mbi.RegionSize
                ),
            ));
        }
        Ok(m)
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // unwire first, while the range is still this mapping's.
        drop(
            self.wired
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take(),
        );
        // SAFETY: Drop runs once; every reference into the view borrowed self, so none is alive.
        unsafe {
            UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS {
                Value: self.ptr.as_ptr().cast(),
            })
        };
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Doorbells
// ---------------------------------------------------------------------------------------------------------------------

/// An anonymous auto-reset event, unsignalled, owned at once.
fn auto_reset_event() -> io::Result<OwnedHandle> {
    #[cfg(test)]
    if tests::FAIL_NEXT_EVENT.with(|f| f.replace(false)) {
        return Err(io::Error::other("a test's injected event failure"));
    }
    // SAFETY: default security, auto-reset (bManualReset 0), unsignalled, no name.
    own(unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) })
}

/// `SetEvent`, as the doorbell's wake result.
#[inline]
fn set(ev: HANDLE) -> Result<(), WakeError> {
    // SAFETY: a live event handle (the module contract).
    if unsafe { SetEvent(ev) } != 0 {
        Ok(())
    } else {
        Err(WakeError(last_error() as i32))
    }
}

/// Whether two handles name the same kernel object.
fn same_object(a: &OwnedHandle, b: &OwnedHandle) -> bool {
    // SAFETY: two live handles of this process.
    unsafe { CompareObjectHandles(raw(a), raw(b)) != 0 }
}

/// A FanOut ring group's OS half, shared by its doorbell and every endpoint of it in this process: the mask's
/// section and view, and one event per slot this process holds.
pub(super) struct Hub {
    /// The mask's section: its identity (two hubs are one when their sections are one object) and what travels.
    section: OwnedHandle,
    /// The view holding the mask (a hub's own page, or a hub set's section shared by its groups).
    view: Arc<Mapping>,
    /// The mask's offset in the view (0 for a hub's own page; `8 + 8 x group` in a hub set).
    mask_off: usize,
    /// A member of a hub set: its section travels once with the set, so an endpoint carries only its event.
    in_set: bool,
    /// The waiters' events. A hub of its own has its own; the groups of a hub set share one table, so a waiter's
    /// slot and event are the same in every group (a waiter that moves to another group waits there with them).
    slots: Arc<Slots>,
}

/// The per-slot events of a hub, or of every group of a hub set.
pub(super) struct Slots {
    /// Each slot's event, as a raw value (null: none yet); written before the slot's `owned` bit.
    events: [AtomicPtr<core::ffi::c_void>; FAN_SLOTS as usize],
    /// The slots this process holds an event for: the ring signals only these (and, in a group, only those the
    /// group's own mask registers).
    owned: AtomicU64,
    /// The events, owned (an event is never closed while a hub sharing them lives: a waker or an endpoint may name
    /// it).
    keep: Mutex<Vec<OwnedHandle>>,
}

impl Slots {
    fn new() -> Arc<Slots> {
        Arc::new(Slots {
            events: std::array::from_fn(|_| AtomicPtr::new(std::ptr::null_mut())),
            owned: AtomicU64::new(0),
            keep: Mutex::new(Vec::new()),
        })
    }
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Hub(owned {:#x})",
            self.slots.owned.load(Ordering::Relaxed)
        )
    }
}

/// The words of a hub's page the peer must hold: the registration mask (offset 0).
const HUB_BYTES: usize = 8;

/// The hubs this process has opened from a received mask section (the child's hub doorbells and endpoints): one
/// [`Hub`] per section object, so the child's own ring reaches the events of its own waiters.
static OPENED: Mutex<Vec<Weak<Hub>>> = Mutex::new(Vec::new());

impl Hub {
    fn new(section: OwnedHandle, view: Mapping) -> Hub {
        Hub::shared(section, Arc::new(view), 0, false, Slots::new())
    }

    fn shared(
        section: OwnedHandle,
        view: Arc<Mapping>,
        mask_off: usize,
        in_set: bool,
        slots: Arc<Slots>,
    ) -> Hub {
        Hub {
            section,
            view,
            mask_off,
            in_set,
            slots,
        }
    }

    /// A ring group this process creates (the host's hub): a fresh zeroed mask page.
    fn create() -> io::Result<Arc<Hub>> {
        let (view, t) = Mapping::create(HUB_BYTES)?;
        Ok(Arc::new(Hub::new(t.into_os(), view)))
    }

    /// The hub of a received mask section: the one already open for the same section object, or a new one,
    /// remembered for the next endpoint or doorbell of the same group.
    fn open(t: Transferable) -> io::Result<Arc<Hub>> {
        if t.kind() != Kind::Section {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a fan-out hub's object is not a section",
            ));
        }
        let mut opened = OPENED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        opened.retain(|w| w.strong_count() > 0);
        if let Some(h) = opened
            .iter()
            .filter_map(Weak::upgrade)
            .find(|h| same_object(&h.section, t.os()))
        {
            return Ok(h);
        }
        let section = t.into_os();
        let dup = crate::channel::windows::duplicate_here(&section)?;
        let view = Mapping::from_transferable(
            Transferable::from_os(dup, Kind::Section, Access::ReadWrite),
            HUB_BYTES,
        )?;
        let h = Arc::new(Hub::new(section, view));
        opened.push(Arc::downgrade(&h));
        Ok(h)
    }

    #[inline]
    fn mask(&self) -> &AtomicU64 {
        self.view.u64(self.mask_off)
    }

    /// Hold `ev` as `slot`'s event (replacing a different one; the old one stays owned until the hub drops, so a
    /// waiter still blocked on it is never left on a closed handle). Returns the value the slot now signals.
    fn hold(&self, slot: u8, ev: OwnedHandle) -> HANDLE {
        let mut keep = self
            .slots
            .keep
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cur = self.slots.events[slot as usize].load(Ordering::Acquire);
        if !cur.is_null()
            && let Some(old) = keep.iter().find(|k| k.as_raw_handle() == cur)
            && same_object(old, &ev)
        {
            return cur; // the same event again (a re-sent endpoint): the new handle closes
        }
        let v = raw(&ev);
        keep.push(ev);
        self.slots.events[slot as usize].store(v, Ordering::Release);
        self.slots.owned.fetch_or(1u64 << slot, Ordering::Release);
        v
    }

    /// `slot`'s event, created on first use (the host side's endpoint).
    fn event_for(&self, slot: u8) -> io::Result<HANDLE> {
        let cur = self.slots.events[slot as usize].load(Ordering::Acquire);
        if !cur.is_null() {
            return Ok(cur);
        }
        Ok(self.hold(slot, auto_reset_event()?))
    }

    /// The fan-out: `SetEvent` for each registered slot this process holds an event for (bits outside `owned` are
    /// ignored: the mask is the child's). No allocation; one `SetEvent` per registered waiter, none when nobody
    /// waits. The first failure is returned after every other slot was still signalled.
    #[inline]
    fn fan(&self) -> Result<(), WakeError> {
        let mut bits =
            self.mask().fetch_or(0, Ordering::AcqRel) & self.slots.owned.load(Ordering::Acquire);
        let mut r = Ok(());
        while bits != 0 {
            let slot = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let ev = self.slots.events[slot].load(Ordering::Acquire);
            if let Err(e) = set(ev) {
                r = r.and(Err(e));
            }
            // The mutation check (never in a normal build): a FanOut ring wakes one waiter.
            // `a_fan_out_ring_wakes_every_waiter` must fail.
            if cfg!(mutant_waker_wakes_one) {
                break;
            }
        }
        r
    }

    /// One call of slot `slot`'s wait on `word`, its own event `ev`: drain a stale signal, register the slot's bit,
    /// check the word (an RMW), then wait once for the time left (see [`wait_once`]); unregister.
    fn wait(
        &self,
        slot: u8,
        ev: HANDLE,
        word: &AtomicU64,
        seen: u64,
        deadline: Option<Instant>,
    ) -> sync::Waited {
        let bit = 1u64 << slot;
        drain(ev);
        self.mask().fetch_or(bit, Ordering::AcqRel);
        let r = wait_once(ev, deadline, || word.fetch_add(0, Ordering::AcqRel) != seen);
        self.mask().fetch_and(!bit, Ordering::AcqRel);
        r
    }
}

/// Consume a stale signal of `ev` (a ring whose value the waiter had already seen), without blocking.
#[inline]
fn drain(ev: HANDLE) {
    // The mutation check (never in a normal build): no drain, so a stale signal returns a waiter early.
    // `a_one_doorbell_stores_then_wakes_its_peer` must fail.
    if cfg!(mutant_no_drain) {
        return;
    }
    // SAFETY: a live event handle (the module contract); a zero timeout never blocks.
    unsafe { WaitForSingleObject(ev, 0) };
}

/// How one `WaitForSingleObject` ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signal {
    Set,
    Timeout,
}

/// One `WaitForSingleObject(ev, ms)`: `WAIT_FAILED` (or anything else) is the error.
fn wait_signal(ev: HANDLE, ms: u32) -> io::Result<Signal> {
    // SAFETY: a live event handle (the module contract), or a caller's invalid one, which the call refuses.
    match unsafe { WaitForSingleObject(ev, ms) } {
        WAIT_OBJECT_0 => Ok(Signal::Set),
        WAIT_TIMEOUT => Ok(Signal::Timeout),
        _ => Err(io::Error::last_os_error()),
    }
}

/// The doorbell waits that failed (`WAIT_FAILED`: a broken handle) in this process, and the last one's OS error.
static WAIT_FAILURES: AtomicU64 = AtomicU64::new(0);
static LAST_WAIT_ERROR: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

/// How many doorbell waits failed in this process (each read as a timeout), and the last one's OS error (0: none).
/// The supervisor and the child read and log it off the realtime path; a failure never panics and never spins (the
/// failed wait sleeps 1 ms before it returns, so a caller with no deadline polls at most at 1 kHz).
pub fn wait_failures() -> (u64, i32) {
    (
        WAIT_FAILURES.load(Ordering::Acquire),
        LAST_WAIT_ERROR.load(Ordering::Acquire),
    )
}

/// Count a failed wait (the mutation check, never in a normal build, counts nothing:
/// `a_failed_wait_is_counted_and_read_as_a_timeout` must fail).
fn count_wait_failure(e: &io::Error) {
    if cfg!(mutant_wait_failed_ignored) {
        return;
    }
    LAST_WAIT_ERROR.store(e.raw_os_error().unwrap_or(-1), Ordering::Release);
    WAIT_FAILURES.fetch_add(1, Ordering::AcqRel);
}

/// The waiter's half after its registration: `changed` (an RMW read of the word) is a return; else **one** wait for
/// the time left. A signal is `Woken` (a ring, or a store-less wake: as on unix, spurious returns are the caller's to
/// re-check); a timeout re-checks the word, then is `TimedOut`. A failed wait (a broken handle) is counted
/// ([`wait_failures`]), sleeps 1 ms (never a spin), and reads as `TimedOut` after the re-check.
fn wait_once(ev: HANDLE, deadline: Option<Instant>, changed: impl Fn() -> bool) -> sync::Waited {
    if changed() {
        return sync::Waited::Woken;
    }
    loop {
        let ms = match deadline {
            None => INFINITE,
            Some(d) if Instant::now() >= d => {
                return if changed() {
                    sync::Waited::Woken
                } else {
                    sync::Waited::TimedOut
                };
            }
            Some(d) => ms_until(d),
        };
        match wait_signal(ev, ms) {
            // The mutation check (never in a normal build): a signal with the word unchanged waits again (the old
            // loop), so a store-less wake leaves the waiter waiting. `a_store_less_wake_returns_its_waiters` must fail.
            Ok(Signal::Set) if cfg!(mutant_ping_waits) && !changed() => continue,
            Ok(Signal::Set) => return sync::Waited::Woken,
            Ok(Signal::Timeout) => {
                return if changed() {
                    sync::Waited::Woken
                } else {
                    sync::Waited::TimedOut
                };
            }
            Err(e) => {
                count_wait_failure(&e);
                std::thread::sleep(std::time::Duration::from_millis(1));
                return if changed() {
                    sync::Waited::Woken
                } else {
                    sync::Waited::TimedOut
                };
            }
        }
    }
}

/// The owned OS half of one doorbell on Windows.
#[derive(Debug)]
pub(super) enum Bell {
    /// A region's `seq` or `ack`: one auto-reset event.
    One(OwnedHandle),
    /// A ring group's hub: the shared [`Hub`].
    FanOut(Arc<Hub>),
}

/// The borrowed half a [`Waker`] carries: the doorbell's OS half.
#[derive(Clone, Copy, Debug)]
pub(super) struct BellRef<'a>(&'a Bell);

impl Bell {
    #[inline]
    pub(super) fn borrow(&self) -> BellRef<'_> {
        BellRef(self)
    }
}

/// One FanOut waiter's own half: its hub and its event (owned by the hub). `None` for an endpoint of a `One`
/// doorbell, which has no per-waiter event: its wait is a deadline-bounded poll of the word.
#[derive(Debug)]
pub(super) struct WaiterBell(Option<(Arc<Hub>, usize)>);

/// The next object of `objs` (taken from the front: a frame's objects arrive in the order they were given).
fn take(objs: &mut Vec<Transferable>, what: &str) -> io::Result<Transferable> {
    if objs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("the frame carries no object for {what}"),
        ));
    }
    Ok(objs.remove(0))
}

impl super::Doorbell {
    /// The doorbell of a word this process creates (the host application's region or page): `One` an auto-reset event;
    /// `FanOut` a new ring group (its mask page and, per endpoint, an event).
    pub fn create(kind: DoorbellKind) -> io::Result<super::Doorbell> {
        let os = match kind {
            DoorbellKind::One => Bell::One(auto_reset_event()?),
            DoorbellKind::FanOut => Bell::FanOut(Hub::create()?),
        };
        Ok(super::Doorbell { kind, os })
    }

    /// The peer's doorbell of a received word, taking its OS objects from the front of `objs`: `One` its event,
    /// `FanOut` the ring group's mask section (one hub per section object in this process, shared with the
    /// endpoints of the same group). A missing or mistyped object is `InvalidData`.
    pub fn from_transferables(
        kind: DoorbellKind,
        objs: &mut Vec<Transferable>,
    ) -> io::Result<super::Doorbell> {
        let os = match kind {
            DoorbellKind::One => {
                let t = take(objs, "a doorbell's event")?;
                if t.kind() != Kind::Event {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "a doorbell's object is not an event",
                    ));
                }
                Bell::One(t.into_os())
            }
            DoorbellKind::FanOut => Bell::FanOut(Hub::open(take(objs, "a fan-out hub")?)?),
        };
        Ok(super::Doorbell { kind, os })
    }

    /// The OS objects the peer's [`super::Doorbell::from_transferables`] needs, to send beside the mapping: `One` its
    /// event, `FanOut` the ring group's mask section (each endpoint's event travels with the endpoint). A hub set's
    /// doorbell gives the set's section, which [`super::HubSet::from_transferables`] takes: any one member's opens
    /// the whole set.
    pub fn transferables(&self) -> io::Result<Vec<Transferable>> {
        let dup = match &self.os {
            Bell::One(ev) => Transferable::from_os(
                crate::channel::windows::duplicate_here(ev)?,
                Kind::Event,
                Access::ReadWrite,
            ),
            Bell::FanOut(h) => Transferable::from_os(
                crate::channel::windows::duplicate_here(&h.section)?,
                Kind::Section,
                Access::ReadWrite,
            ),
        };
        Ok(vec![dup])
    }

    /// FanOut only: waiter `slot`'s own endpoint and the objects its process needs (the ring group's mask section,
    /// then the slot's event, created on first use and kept for the group's life). A slot past [`FAN_SLOTS`] is
    /// [`TooManyWaiters`], with nothing registered. A `One` doorbell has no per-waiter event: its endpoint carries
    /// nothing and waits by a bounded poll.
    pub fn endpoint(
        &self,
        slot: u8,
    ) -> Result<(FanOutEndpoint, Vec<Transferable>), TooManyWaiters> {
        // The mutation check (never in a normal build): every slot is accepted (then the shift overflows: the
        // test sees a panic or a wrong slot). `a_65th_waiter_is_too_many_and_nothing_is_registered` must fail.
        if slot >= FAN_SLOTS && !cfg!(mutant_endpoint_unbounded) {
            return Err(TooManyWaiters { slot });
        }
        let Bell::FanOut(h) = &self.os else {
            return Ok((
                FanOutEndpoint {
                    slot,
                    os: WaiterBell(None),
                },
                Vec::new(),
            ));
        };
        let objs = (|| -> io::Result<Vec<Transferable>> {
            let ev = h.event_for(slot)?;
            let ev = {
                let keep = h
                    .slots
                    .keep
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let owned = keep
                    .iter()
                    .find(|k| k.as_raw_handle() == ev)
                    .expect("a held event is kept");
                crate::channel::windows::duplicate_here(owned)?
            };
            let ev = Transferable::from_os(ev, Kind::Event, Access::ReadWrite);
            if h.in_set {
                return Ok(vec![ev]); // the set's section went once, with the page
            }
            Ok(vec![
                Transferable::from_os(
                    crate::channel::windows::duplicate_here(&h.section)?,
                    Kind::Section,
                    Access::ReadWrite,
                ),
                ev,
            ])
        })();
        // An OS failure here (out of handles) hands out no event: the endpoint carries no objects (the peer's
        // `from_transferables` refuses the frame, so the load fails as any OS refusal of a load does) and this
        // process's half waits by the bounded poll. The signature's only error is the slot bound. The mutation check
        // (never in a normal build): the endpoint keeps the hub with no event; `an_endpoint_without_an_event_is_not_handed_out`
        // must fail.
        let os = match &objs {
            Ok(_) => WaiterBell(Some((h.clone(), slot as usize))),
            Err(_) if cfg!(mutant_endpoint_null_event) => {
                WaiterBell(Some((h.clone(), slot as usize)))
            }
            Err(_) => WaiterBell(None),
        };
        Ok((FanOutEndpoint { slot, os }, objs.unwrap_or_default()))
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The hub set: one section of every ring group's mask
// ---------------------------------------------------------------------------------------------------------------------

/// The hub set's magic, the bytes `RHUB` as a little-endian u32.
const HUB_SET_MAGIC: u32 = 0x4255_4852;
/// The hub set's layout version.
const HUB_SET_VERSION: u16 = 1;

/// The bytes a hub set of `groups` needs: the header, then one u64 mask per group.
fn hub_set_bytes(groups: u8) -> usize {
    8 + 8 * usize::from(groups)
}

/// A hub set's OS half on Windows: its section (what travels) and one hub per group, all sharing one view.
#[derive(Debug)]
pub(super) struct HubSetOs {
    section: OwnedHandle,
    hubs: Vec<Arc<Hub>>,
}

/// One hub per group over the set's view, the group's mask at `8 + 8 x group`, every group sharing one slot table.
fn set_hubs(section: &OwnedHandle, view: Arc<Mapping>, groups: u8) -> io::Result<Vec<Arc<Hub>>> {
    let slots = Slots::new();
    (0..usize::from(groups))
        .map(|g| {
            let dup = crate::channel::windows::duplicate_here(section)?;
            Ok(Arc::new(Hub::shared(
                dup,
                view.clone(),
                8 + 8 * g,
                true,
                slots.clone(),
            )))
        })
        .collect()
}

impl super::HubSet {
    /// The host application's side: a hub set of `groups` ring groups (1..=64) and the one object the child needs to
    /// open it, its section (the header written, every mask zero). `InvalidInput` for 0 or more than 64 groups; an OS
    /// failure is its error.
    pub fn create(groups: u8) -> io::Result<(super::HubSet, Vec<Transferable>)> {
        super::hub_set_groups(groups)?;
        let (view, t) = Mapping::create(hub_set_bytes(groups))?;
        view.u32(0).store(HUB_SET_MAGIC, Ordering::Release);
        view.u32(4).store(
            u32::from(HUB_SET_VERSION) | (u32::from(groups) << 16),
            Ordering::Release,
        );
        let section = t.into_os();
        let send = crate::channel::windows::duplicate_here(&section)?;
        let hubs = set_hubs(&section, Arc::new(view), groups)?;
        Ok((
            super::HubSet {
                groups,
                os: HubSetOs { section, hubs },
            },
            vec![Transferable::from_os(
                send,
                Kind::Section,
                Access::ReadWrite,
            )],
        ))
    }

    /// The child's side: the hub set of `groups` ring groups, taking its section from the front of `objs`. The
    /// section is mapped with the size proof (at least `8 + 8 x groups` bytes) and its header checked against
    /// `groups`: a missing object, a short section, or a different magic, version or group count is `InvalidData`,
    /// naming which. `InvalidInput` for 0 or more than 64 groups.
    pub fn from_transferables(
        groups: u8,
        objs: &mut Vec<Transferable>,
    ) -> io::Result<super::HubSet> {
        super::hub_set_groups(groups)?;
        let t = take(objs, "a hub set")?;
        if t.kind() != Kind::Section {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a hub set's object is not a section",
            ));
        }
        let section = t.into_os();
        let dup = crate::channel::windows::duplicate_here(&section)?;
        let view = Mapping::from_transferable(
            Transferable::from_os(dup, Kind::Section, Access::ReadWrite),
            hub_set_bytes(groups),
        )?;
        let bad = |what: String| {
            io::Error::new(io::ErrorKind::InvalidData, format!("a hub set's {what}"))
        };
        let magic = view.u32(0).load(Ordering::Acquire);
        let vg = view.u32(4).load(Ordering::Acquire);
        // The mutation check (never in a normal build): the header is not checked.
        // `a_hub_set_travels_as_one_section_and_its_header_is_checked` must fail.
        if !cfg!(mutant_hub_set_header_unchecked) {
            if magic != HUB_SET_MAGIC {
                return Err(bad(format!(
                    "magic is {magic:#010x}, not {HUB_SET_MAGIC:#010x}"
                )));
            }
            if (vg & 0xffff) as u16 != HUB_SET_VERSION {
                return Err(bad(format!(
                    "version is {}, not {HUB_SET_VERSION}",
                    vg & 0xffff
                )));
            }
            if (vg >> 16) as u8 != groups || vg >> 24 != 0 {
                return Err(bad(format!("group count is {}, not {groups}", vg >> 16)));
            }
        }
        let hubs = set_hubs(&section, Arc::new(view), groups)?;
        Ok(super::HubSet {
            groups,
            os: HubSetOs { section, hubs },
        })
    }

    /// Group `group`'s FanOut doorbell, bound to its mask in the set (every doorbell of a group shares the group's
    /// hub: the endpoints it hands out and the child's own ring meet there). A group outside the set is
    /// `InvalidInput`.
    pub fn doorbell(&self, group: u8) -> io::Result<super::Doorbell> {
        // The mutation check (never in a normal build): every group is accepted (then the index panics).
        if group >= self.groups && !cfg!(mutant_hub_set_group_unbounded) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a group outside the hub set ({group}; it holds {})",
                    self.groups
                ),
            ));
        }
        let _ = &self.os.section;
        Ok(super::Doorbell {
            kind: DoorbellKind::FanOut,
            os: Bell::FanOut(self.os.hubs[usize::from(group)].clone()),
        })
    }
}

impl super::Doorbell {
    /// The child's side of [`super::Doorbell::endpoint`] on a hub set's doorbell: waiter `slot`'s endpoint, taking its
    /// event from the front of `objs` and joining it to this doorbell's group (its hub). Not a FanOut doorbell:
    /// `InvalidInput`; a slot past [`FAN_SLOTS`]: `InvalidData` ([`TooManyWaiters`]); a missing or mistyped event:
    /// `InvalidData`.
    pub fn receive_endpoint(
        &self,
        slot: u8,
        objs: &mut Vec<Transferable>,
    ) -> io::Result<FanOutEndpoint> {
        let Bell::FanOut(h) = &self.os else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a waiter endpoint needs a FanOut doorbell",
            ));
        };
        if slot >= FAN_SLOTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                TooManyWaiters { slot },
            ));
        }
        let ev = take(objs, "a fan-out endpoint's event")?;
        if ev.kind() != Kind::Event {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a fan-out endpoint's object is not an event",
            ));
        }
        h.hold(slot, ev.into_os());
        Ok(FanOutEndpoint {
            slot,
            os: WaiterBell(Some((h.clone(), slot as usize))),
        })
    }
}

impl<'a> Waker<'a> {
    /// `One`: `word.store(value, Release)`, then `SetEvent`. `FanOut`: `word.swap(value, AcqRel)`, then the fan-out
    /// (one `SetEvent` per registered waiter). `Ok` when every wake succeeded or there was no waiter.
    #[inline]
    pub fn ring(&self, value: u64) -> Result<(), WakeError> {
        match self.os.0 {
            Bell::One(ev) => {
                self.word.store(value, Ordering::Release);
                set(raw(ev))
            }
            Bell::FanOut(h) => {
                self.word.swap(value, Ordering::AcqRel);
                h.fan()
            }
        }
    }

    /// The wake of its kind without a store (a wedge ping, a hub switch): it returns the current waiters at once,
    /// as on unix (a waiter returns on its signal, whatever the word). `FanOut` the fan-out; `One` sets its event.
    #[inline]
    pub fn wake(&self) -> Result<(), WakeError> {
        match self.os.0 {
            Bell::One(ev) => set(raw(ev)),
            Bell::FanOut(h) => h.fan(),
        }
    }

    /// Wake every waiter of the word: `FanOut` the fan-out; `One` its event (a `One` word has one waiter).
    #[inline]
    pub fn wake_all(&self) -> Result<(), WakeError> {
        self.wake()
    }

    /// Block while the word holds `seen`, or until `deadline` (`None` waits for a wake). `One`: drain a stale
    /// signal, check the word, then wait once for the time left: a signal returns `Woken` (a ring, or a store-less
    /// wake, as on unix; a spurious return is the caller's to re-check, to its same deadline). `FanOut` has no wait
    /// without an endpoint: a bounded poll of the word (1 ms steps). Never on the callback.
    pub fn wait(&self, seen: u64, deadline: Option<Instant>) -> sync::Waited {
        match self.os.0 {
            Bell::One(ev) => {
                let ev = raw(ev);
                drain(ev);
                wait_once(ev, deadline, || self.word.load(Ordering::Acquire) != seen)
            }
            Bell::FanOut(_) => poll_word(self.word, seen, deadline),
        }
    }
}

/// The bounded poll of a word with no event to wait on.
fn poll_word(word: &AtomicU64, seen: u64, deadline: Option<Instant>) -> sync::Waited {
    while word.load(Ordering::Acquire) == seen {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            return sync::Waited::TimedOut;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    sync::Waited::Woken
}

impl FanOutEndpoint {
    /// The waiter's endpoint in the process that received it: its slot (the one the chain load names) and, from the
    /// front of `objs`, the ring group's mask section and the slot's event. A slot past [`FAN_SLOTS`], or a missing
    /// or mistyped object, is `InvalidData`. The event joins the group's hub in this process, so the process's own
    /// ring of the group (a hub switch) wakes it too.
    pub fn from_transferables(
        slot: u8,
        objs: &mut Vec<Transferable>,
    ) -> io::Result<FanOutEndpoint> {
        if slot >= FAN_SLOTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                TooManyWaiters { slot },
            ));
        }
        let hub = Hub::open(take(objs, "a fan-out endpoint's hub")?)?;
        let ev = take(objs, "a fan-out endpoint's event")?;
        if ev.kind() != Kind::Event {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a fan-out endpoint's object is not an event",
            ));
        }
        hub.hold(slot, ev.into_os());
        Ok(FanOutEndpoint {
            slot,
            os: WaiterBell(Some((hub, slot as usize))),
        })
    }

    /// Block while the ring group's hub `word` holds `seen`, or until `deadline`: the per-waiter wait (drain a
    /// stale signal, register the slot's bit, check the word with an RMW, wait once on the slot's own event for the
    /// time left, unregister). A ring or a store-less wake returns it; spurious returns are possible (the caller
    /// re-checks).
    pub fn wait(&self, word: &AtomicU64, seen: u64, deadline: Option<Instant>) -> sync::Waited {
        match &self.os.0 {
            Some((hub, slot)) => {
                let ev = hub.slots.events[*slot].load(Ordering::Acquire);
                hub.wait(self.slot, ev, word, seen, deadline)
            }
            None => poll_word(word, seen, deadline),
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::super::Doorbell;
    use super::*;
    use std::time::Duration;

    thread_local! {
        /// The next `auto_reset_event` on this thread fails (a test's injected OS failure).
        pub(in super::super) static FAIL_NEXT_EVENT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    use super::super::HubSet;

    /// A hub set travels as **one** section with its header (`RHUB`, version 1, the group count), mapped by the child
    /// with the size proof and the header checked: a short section, another group count or a corrupt magic is
    /// `InvalidData`; a group outside the set is `InvalidInput`; a set member's doorbell sends nothing of its own.
    /// `--cfg mutant_hub_set_header_unchecked` must fail this.
    #[test]
    fn a_hub_set_travels_as_one_section_and_its_header_is_checked() {
        let (set, mut objs) = HubSet::create(4).unwrap();
        assert_eq!(objs.len(), 1, "one section for every group");
        // any member's objects are the set's section: they open the whole set
        let again = set.doorbell(3).unwrap().transferables().unwrap();
        assert_eq!(again.len(), 1);
        assert_eq!(
            HubSet::from_transferables(4, &mut { again })
                .unwrap()
                .groups(),
            4
        );
        assert_eq!(
            set.doorbell(4).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let t = objs.remove(0);
        // another group count: its header says 4
        assert_eq!(
            HubSet::from_transferables(3, &mut vec![dup(&t)])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        // a section shorter than 64 groups need (8 + 8 x 64 = 520 bytes fit in its page: the header refuses)
        let e = HubSet::from_transferables(64, &mut vec![dup(&t)]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        // a corrupt magic
        let Bell::FanOut(h) = &set.doorbell(0).unwrap().os else {
            unreachable!()
        };
        h.view.u32(0).store(0xdead_beef, Ordering::Release);
        let e = HubSet::from_transferables(4, &mut vec![dup(&t)]).unwrap_err();
        assert!(e.to_string().contains("magic"), "{e}");
        h.view.u32(0).store(HUB_SET_MAGIC, Ordering::Release);
        let child = HubSet::from_transferables(4, &mut vec![t]).unwrap();
        assert_eq!(child.groups(), 4);
        assert!(
            HubSet::from_transferables(4, &mut Vec::new()).is_err(),
            "no object"
        );
    }

    /// A hub set's endpoints carry only their event; the child joins each to its group, and a ring of one group wakes
    /// that group's waiter, never another group's (each group's mask is its own word in the one section).
    #[test]
    fn a_hub_set_rings_each_group_alone() {
        let (set, mut objs) = HubSet::create(4).unwrap();
        let child = HubSet::from_transferables(4, &mut objs).unwrap();
        let word = Arc::new(AtomicU64::new(0));
        let mut eps = Vec::new();
        // A waiter's slot is the page's, not the group's: two waiters, two slots.
        for (g, slot) in [(1u8, 0u8), (2, 1)] {
            let (_e, mut o) = set.doorbell(g).unwrap().endpoint(slot).unwrap();
            assert_eq!(
                o.len(),
                1,
                "only the slot's event: the section went with the page"
            );
            eps.push(
                child
                    .doorbell(g)
                    .unwrap()
                    .receive_endpoint(slot, &mut o)
                    .unwrap(),
            );
        }
        let ep2 = eps.pop().unwrap();
        let ep1 = eps.pop().unwrap();
        let (w1, w2) = (word.clone(), word.clone());
        let t1 = std::thread::spawn(move || {
            let t0 = Instant::now();
            (
                ep1.wait(&w1, 0, Some(t0 + Duration::from_millis(400))),
                t0.elapsed(),
            )
        });
        let t2 = std::thread::spawn(move || {
            let t0 = Instant::now();
            (
                ep2.wait(&w2, 0, Some(t0 + Duration::from_secs(5))),
                t0.elapsed(),
            )
        });
        std::thread::sleep(Duration::from_millis(50));
        // group 2's store-less wake: its waiter returns; group 1's does not (it times out at its deadline)
        set.doorbell(2).unwrap().waker(&word).wake().unwrap();
        let (r2, took2) = t2.join().unwrap();
        assert_eq!(r2, sync::Waited::Woken);
        assert!(took2 < Duration::from_secs(2), "{took2:?}");
        let (r1, took1) = t1.join().unwrap();
        assert_eq!(
            r1,
            sync::Waited::TimedOut,
            "another group's ring is not this group's"
        );
        assert!(took1 >= Duration::from_millis(390), "{took1:?}");
        // the endpoint refusals
        let one = Doorbell::create(DoorbellKind::One).unwrap();
        assert_eq!(
            one.receive_endpoint(0, &mut Vec::new()).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(
            child
                .doorbell(0)
                .unwrap()
                .receive_endpoint(FAN_SLOTS, &mut Vec::new())
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    /// The groups of a hub set share one slot table: a waiter whose event came with one group's endpoint waits in
    /// another group with the same slot and event (a chain moved to another ring group needs no new object), and
    /// then only the new group's ring wakes it.
    #[test]
    fn a_waiter_moves_to_another_group_with_its_slot_and_event() {
        let (set, mut objs) = HubSet::create(4).unwrap();
        let child = HubSet::from_transferables(4, &mut objs).unwrap();
        let (_e, mut o) = set.doorbell(1).unwrap().endpoint(5).unwrap();
        let first = child
            .doorbell(1)
            .unwrap()
            .receive_endpoint(5, &mut o)
            .unwrap();
        // the move: group 2's endpoint for the same slot, on both sides, with no object received
        let (moved, extra) = child.doorbell(2).unwrap().endpoint(5).unwrap();
        let (_h, host_extra) = set.doorbell(2).unwrap().endpoint(5).unwrap();
        let ev = |e: &FanOutEndpoint| {
            e.os.0
                .as_ref()
                .map(|(h, s)| h.slots.events[*s].load(Ordering::Acquire))
        };
        assert_eq!(ev(&moved), ev(&first), "the child's slot keeps its event");
        drop((extra, host_extra, first));
        let word = Arc::new(AtomicU64::new(0));
        let w = word.clone();
        let t = std::thread::spawn(move || {
            let t0 = Instant::now();
            let r1 = moved.wait(&w, 0, Some(t0 + Duration::from_millis(300)));
            let r2 = moved.wait(&w, 0, Some(Instant::now() + Duration::from_secs(5)));
            (r1, r2)
        });
        std::thread::sleep(Duration::from_millis(50));
        set.doorbell(1).unwrap().waker(&word).wake().unwrap(); // the old group: not heard
        std::thread::sleep(Duration::from_millis(400));
        set.doorbell(2).unwrap().waker(&word).wake().unwrap(); // the new group: heard
        let (r1, r2) = t.join().unwrap();
        assert_eq!(
            r1,
            sync::Waited::TimedOut,
            "the old group's ring is not the new group's"
        );
        assert_eq!(r2, sync::Waited::Woken);
    }

    /// A failed wait (a broken handle) is counted with its OS error and read as a timeout, after a 1 ms sleep (never a
    /// spin), even with no deadline. `--cfg mutant_wait_failed_ignored` must fail this.
    #[test]
    fn a_failed_wait_is_counted_and_read_as_a_timeout() {
        assert!(wait_signal(std::ptr::null_mut(), 0).is_err());
        let (n0, _) = wait_failures();
        let t0 = Instant::now();
        assert_eq!(
            wait_once(std::ptr::null_mut(), None, || false),
            sync::Waited::TimedOut
        );
        assert!(t0.elapsed() >= Duration::from_millis(1), "no spin");
        let (n1, err) = wait_failures();
        assert_eq!(n1, n0 + 1, "counted");
        assert_ne!(err, 0, "the OS error is kept");
        let ev = auto_reset_event().unwrap();
        assert_eq!(wait_signal(raw(&ev), 0).unwrap(), Signal::Timeout);
        // SAFETY: our own event.
        unsafe { SetEvent(raw(&ev)) };
        assert_eq!(wait_signal(raw(&ev), 0).unwrap(), Signal::Set);
    }

    /// An endpoint whose event the OS could not make is handed out without one: no objects (the peer refuses the
    /// frame), no owned bit, and this process's half waits by the bounded poll, never on a null handle.
    /// `--cfg mutant_endpoint_null_event` must fail this.
    #[test]
    fn an_endpoint_without_an_event_is_not_handed_out() {
        let d = Doorbell::create(DoorbellKind::FanOut).unwrap();
        FAIL_NEXT_EVENT.with(|f| f.set(true));
        let (e, objs) = d.endpoint(4).unwrap();
        assert!(objs.is_empty(), "no event, no objects");
        let Bell::FanOut(h) = &d.os else {
            unreachable!()
        };
        assert_eq!(
            h.slots.owned.load(Ordering::Acquire),
            0,
            "nothing registered"
        );
        let w = AtomicU64::new(1);
        assert_eq!(
            e.wait(&w, 1, Some(Instant::now() + Duration::from_millis(30))),
            sync::Waited::TimedOut
        );
    }

    fn dup(t: &Transferable) -> Transferable {
        Transferable::from_os(
            crate::channel::windows::duplicate_here(t.os()).unwrap(),
            t.kind(),
            t.access(),
        )
    }

    #[test]
    fn a_region_is_page_rounded_and_shared_through_its_section() {
        let (m, t) = Mapping::create(67_456).unwrap();
        assert_eq!(m.len(), 80 * 1024);
        assert_eq!(t.access(), Access::ReadWrite);
        let peer = Mapping::from_transferable(dup(&t), m.len()).unwrap();
        m.u64(128).store(7, Ordering::Release);
        assert_eq!(peer.u64(128).load(Ordering::Acquire), 7);
        peer.u32s(256, 4)[3].store(0x3f80_0000, Ordering::Relaxed);
        assert_eq!(m.u32(268).load(Ordering::Relaxed), 0x3f80_0000);
    }

    /// The `VirtualQuery` proof: a section shorter than the geometry is `InvalidData`, and so is a zero length.
    /// `--cfg mutant_mapping_len_unchecked` must fail this.
    #[test]
    fn a_short_section_is_refused() {
        let (_m, t) = Mapping::create(PAGE).unwrap();
        let e = Mapping::from_transferable(dup(&t), 2 * PAGE).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        let e = Mapping::from_transferable(dup(&t), 0).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        assert!(Mapping::from_transferable(t, PAGE).is_ok());
    }

    #[test]
    fn an_event_is_not_a_section() {
        let d = Doorbell::create(DoorbellKind::One).unwrap();
        let ev = d.transferables().unwrap().remove(0);
        assert_eq!(
            Mapping::from_transferable(ev, PAGE).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    #[should_panic]
    fn an_offset_outside_the_geometry_panics_here_too() {
        let (m, _t) = Mapping::create(PAGE).unwrap();
        let _ = m.u64(PAGE - 4);
    }

    /// `One`: the ring stores then sets the event; the peer's doorbell (from the transferred event) wakes on it; a
    /// wait with no ring times out at its deadline, a deadline already past at once, and a stale signal (a ring
    /// whose value the waiter had already seen) re-waits for the time left only.
    #[test]
    fn a_one_doorbell_stores_then_wakes_its_peer() {
        let ours = Doorbell::create(DoorbellKind::One).unwrap();
        let mut objs = ours.transferables().unwrap();
        assert_eq!(objs.len(), 1);
        let peer = Arc::new(Doorbell::from_transferables(DoorbellKind::One, &mut objs).unwrap());
        assert!(objs.is_empty());
        let word = Arc::new(AtomicU64::new(0));
        assert_eq!(
            peer.waker(&word)
                .wait(0, Some(Instant::now() + Duration::from_millis(20))),
            sync::Waited::TimedOut
        );
        assert_eq!(
            peer.waker(&word).wait(0, Some(Instant::now())),
            sync::Waited::TimedOut
        );
        // A stale signal (rung with the value already held, before the wait): the wait drains it, so a wait for a
        // change times out at its deadline, not before and not a full timeout later.
        ours.waker(&word).ring(0).unwrap();
        let t0 = Instant::now();
        assert_eq!(
            peer.waker(&word)
                .wait(0, Some(t0 + Duration::from_millis(60))),
            sync::Waited::TimedOut
        );
        let took = t0.elapsed();
        assert!(
            took >= Duration::from_millis(59) && took < Duration::from_millis(400),
            "{took:?}"
        );
        let (w, p) = (word.clone(), peer.clone());
        let t = std::thread::spawn(move || {
            p.waker(&w)
                .wait(0, Some(Instant::now() + Duration::from_secs(5)))
        });
        std::thread::sleep(Duration::from_millis(20));
        let t0 = Instant::now();
        ours.waker(&word).ring(5).unwrap();
        assert_eq!(t.join().unwrap(), sync::Waited::Woken);
        assert!(t0.elapsed() < Duration::from_secs(2));
        assert_eq!(word.load(Ordering::Acquire), 5);
    }

    /// FanOut: two waiters (each its own endpoint, opened as the child opens them, from the transferred mask section
    /// and event) both wake on one ring. `--cfg mutant_waker_wakes_one` must fail this.
    #[test]
    fn a_fan_out_ring_wakes_every_waiter() {
        let hub = Doorbell::create(DoorbellKind::FanOut).unwrap();
        let word = Arc::new(AtomicU64::new(0));
        let ts: Vec<_> = (0..2u8)
            .map(|slot| {
                let (_ours, mut objs) = hub.endpoint(slot).unwrap();
                assert_eq!(objs.len(), 2, "the mask section and the slot's event");
                let ep = FanOutEndpoint::from_transferables(slot, &mut objs).unwrap();
                assert!(objs.is_empty());
                let w = word.clone();
                std::thread::spawn(move || {
                    let until = Instant::now() + Duration::from_secs(5);
                    let t0 = Instant::now();
                    while w.load(Ordering::Acquire) == 0 && Instant::now() < until {
                        ep.wait(&w, 0, Some(until));
                    }
                    t0.elapsed()
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(30));
        hub.waker(&word).ring(1).unwrap();
        for t in ts {
            let took = t.join().unwrap();
            assert!(
                took < Duration::from_secs(4),
                "a waiter slept to its deadline: {took:?}"
            );
        }
    }

    /// A store-less wake (a wedge ping, a hub switch) returns the current waiters at once, as on unix: two FanOut
    /// waiters and a `One` waiter, each waiting for a change of a word that never changes. `--cfg
    /// mutant_ping_waits` must fail this.
    #[test]
    fn a_store_less_wake_returns_its_waiters() {
        let hub = Doorbell::create(DoorbellKind::FanOut).unwrap();
        let word = Arc::new(AtomicU64::new(7));
        let fans: Vec<_> = (0..2u8)
            .map(|slot| {
                let (_e, mut objs) = hub.endpoint(slot).unwrap();
                let ep = FanOutEndpoint::from_transferables(slot, &mut objs).unwrap();
                let w = word.clone();
                std::thread::spawn(move || {
                    let t0 = Instant::now();
                    let r = ep.wait(&w, 7, Some(t0 + Duration::from_secs(5)));
                    (r, t0.elapsed())
                })
            })
            .collect();
        let one = Doorbell::create(DoorbellKind::One).unwrap();
        let mut objs = one.transferables().unwrap();
        let peer = Arc::new(Doorbell::from_transferables(DoorbellKind::One, &mut objs).unwrap());
        let (w, p) = (word.clone(), peer.clone());
        let single = std::thread::spawn(move || {
            let t0 = Instant::now();
            let r = p.waker(&w).wait(7, Some(t0 + Duration::from_secs(5)));
            (r, t0.elapsed())
        });
        std::thread::sleep(Duration::from_millis(50));
        hub.waker(&word).wake().unwrap();
        one.waker(&word).wake().unwrap();
        for t in fans.into_iter().chain(std::iter::once(single)) {
            let (r, took) = t.join().unwrap();
            assert_eq!(r, sync::Waited::Woken);
            assert!(
                took < Duration::from_secs(2),
                "the wake left a waiter waiting: {took:?}"
            );
        }
        assert_eq!(word.load(Ordering::Acquire), 7, "no store");
    }

    /// The child's own ring of a group (a hub switch) reaches its own waiters: the doorbell and the endpoint opened
    /// from the same mask section share one hub in the process.
    #[test]
    fn the_peers_own_ring_reaches_its_own_waiters() {
        let hub = Doorbell::create(DoorbellKind::FanOut).unwrap();
        let (_e, mut objs) = hub.endpoint(5).unwrap();
        let ep = FanOutEndpoint::from_transferables(5, &mut objs).unwrap();
        let mut page_objs = hub.transferables().unwrap();
        let peer_hub = Doorbell::from_transferables(DoorbellKind::FanOut, &mut page_objs).unwrap();
        let word = Arc::new(AtomicU64::new(0));
        let w = word.clone();
        let t = std::thread::spawn(move || {
            ep.wait(&w, 0, Some(Instant::now() + Duration::from_secs(5)))
        });
        std::thread::sleep(Duration::from_millis(30));
        let t0 = Instant::now();
        peer_hub.waker(&word).ring(2).unwrap();
        assert_eq!(t.join().unwrap(), sync::Waited::Woken);
        assert!(t0.elapsed() < Duration::from_secs(2));
    }

    /// The mask is the child's, so untrusted: bits for slots this process holds no event for are ignored (no
    /// `SetEvent` on a null handle, no error), and a ring with nobody registered makes no call at all.
    #[test]
    fn a_hostile_mask_is_ignored_outside_the_owned_slots() {
        let hub = Doorbell::create(DoorbellKind::FanOut).unwrap();
        let word = AtomicU64::new(0);
        let Bell::FanOut(h) = &hub.os else {
            unreachable!()
        };
        h.mask().store(u64::MAX, Ordering::Release);
        assert_eq!(
            hub.waker(&word).ring(1),
            Ok(()),
            "no owned slot: nothing signalled"
        );
        let _ = hub.endpoint(3).unwrap();
        assert_eq!(hub.waker(&word).ring(2), Ok(()), "only slot 3 is signalled");
        assert_eq!(h.slots.owned.load(Ordering::Acquire), 1 << 3);
    }

    /// Slot 63 is the last; a 65th waiter (slot 64) is `TooManyWaiters` and nothing is registered; a received slot
    /// past the bound is `InvalidData`. `--cfg mutant_endpoint_unbounded` must fail this.
    #[test]
    fn a_65th_waiter_is_too_many_and_nothing_is_registered() {
        let d = Doorbell::create(DoorbellKind::FanOut).unwrap();
        let (e, objs) = d.endpoint(FAN_SLOTS - 1).unwrap();
        assert_eq!(e.slot(), 63);
        assert_eq!(objs.len(), 2);
        let Bell::FanOut(h) = &d.os else {
            unreachable!()
        };
        let before = h.slots.owned.load(Ordering::Acquire);
        assert_eq!(
            d.endpoint(FAN_SLOTS).unwrap_err(),
            TooManyWaiters { slot: 64 }
        );
        assert_eq!(
            h.slots.owned.load(Ordering::Acquire),
            before,
            "nothing registered"
        );
        let mut objs = objs;
        assert_eq!(
            FanOutEndpoint::from_transferables(64, &mut objs)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let mut none = Vec::new();
        assert_eq!(
            FanOutEndpoint::from_transferables(0, &mut none)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData,
            "an endpoint with no objects"
        );
    }

    /// A re-sent endpoint for a slot already held (the same event again) does not grow the hub; a wait with a
    /// deadline already past is a timeout with no wait.
    #[test]
    fn a_re_sent_endpoint_reuses_its_slot() {
        let d = Doorbell::create(DoorbellKind::FanOut).unwrap();
        let (_a, mut o1) = d.endpoint(2).unwrap();
        let (_b, mut o2) = d.endpoint(2).unwrap();
        let e1 = FanOutEndpoint::from_transferables(2, &mut o1).unwrap();
        let _e2 = FanOutEndpoint::from_transferables(2, &mut o2).unwrap();
        let WaiterBell(Some((hub, _))) = &e1.os else {
            unreachable!()
        };
        assert_eq!(
            hub.slots.keep.lock().unwrap().len(),
            1,
            "the same event, held once"
        );
        let w = AtomicU64::new(4);
        assert_eq!(e1.wait(&w, 4, Some(Instant::now())), sync::Waited::TimedOut);
        assert_eq!(
            e1.wait(&w, 3, None),
            sync::Waited::Woken,
            "the word already differs"
        );
    }
}
