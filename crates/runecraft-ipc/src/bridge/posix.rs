//! The bodies of [`super`] that macOS and Linux share: a mapping's creation and its receipt by descriptor, the doorbell
//! (the kernel compares the shared word itself, so its OS half is nothing) and the deadline of a wait.
//!
//! SAFETY contract: the parent module's.

#[cfg(test)]
use super::PAGE;
use super::{
    Doorbell, DoorbellKind, FAN_SLOTS, FanOutEndpoint, HubSet, Mapping, TooManyWaiters, WakeError,
    Waker, hub_set_groups, sync, sys,
};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

static NEXT_NAME: AtomicU32 = AtomicU32::new(0);

fn set_cloexec(fd: BorrowedFd<'_>) {
    // SAFETY: fd is open for the call; F_SETFD takes an int flag.
    unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
}

fn map_fd(fd: BorrowedFd<'_>, len: usize) -> io::Result<NonNull<u8>> {
    // SAFETY: a fresh shared RW mapping of `len` bytes of an open descriptor at offset 0; the kernel picks the address,
    // so nothing existing is replaced.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd.as_raw_fd(),
            0,
        )
    };
    if p == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    NonNull::new(p.cast::<u8>()).ok_or_else(|| io::Error::other("mmap returned null"))
}

impl Mapping {
    /// Creation: `shm_open("/rc-cb-<pid>-<n>", O_CREAT | O_EXCL | O_RDWR, 0600)`, `shm_unlink` at once, one
    /// `ftruncate` to `len` (rounded up to [`PAGE`]), `mmap`. Returns the mapping (zero-filled) and the object that
    /// travels to the child: on unix the close-on-exec descriptor, given read-write, that rides
    /// `SCM_RIGHTS` exactly as before.
    pub fn create(len: usize) -> io::Result<(Mapping, crate::channel::Transferable)> {
        let (m, fd) = Mapping::create_fd(len)?;
        Ok((
            m,
            crate::channel::unix::TransferableExt::from_fd(fd, crate::channel::Access::ReadWrite),
        ))
    }

    /// The peer side: map a received object of at least `len` bytes (the length the caller's geometry
    /// gives), which this consumes. On unix: [`unix::MappingExt::from_fd`](super::unix::MappingExt::from_fd)'s `fstat` length check and `mmap`; the descriptor
    /// closes once mapped (a shared mapping outlives it).
    pub fn from_transferable(t: crate::channel::Transferable, len: usize) -> io::Result<Mapping> {
        let fd = crate::channel::unix::TransferableExt::into_fd(t);
        Mapping::from_fd_unix(fd.as_fd(), len)
    }

    /// [`Mapping::create`]'s unix body: the mapping and its raw descriptor.
    fn create_fd(len: usize) -> io::Result<(Mapping, OwnedFd)> {
        let len = super::mapping_len(len);
        let pid = std::process::id();
        let (fd, sealed_memfd) = Self::create_backing_fd(pid)?;
        set_cloexec(fd.as_fd());
        // SAFETY: fd is the open object just created; the size is positive.
        if unsafe { libc::ftruncate(fd.as_raw_fd(), len as libc::off_t) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAS-058: on Linux memfd, seal size and seals before handing the fd to any child process so a buggy or
        // malicious child cannot call ftruncate(fd, 0) and kill the host's RT audio thread with SIGBUS.
        #[cfg(target_os = "linux")]
        if sealed_memfd {
            let seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
            // SAFETY: fd is a freshly created memfd opened with MFD_ALLOW_SEALING.
            if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let _ = sealed_memfd;
        let ptr = map_fd(fd.as_fd(), len)?;
        // No page faults on the realtime path: the callback writes these pages; touch each one here, on the creating thread, so its
        // first store does not fault on the audio thread.
        // SAFETY: a fresh, zero-filled RW mapping of `len` bytes that only this call can reach yet (the descriptor has
        // not left it), so a zero byte stored anywhere in it changes nothing.
        unsafe { runecraft_rt::os::prefault_raw(ptr.as_ptr(), len) };
        Ok((
            Mapping {
                ptr,
                len,
                wired: std::sync::Mutex::new(None),
            },
            fd,
        ))
    }

    fn create_backing_fd(pid: u32) -> io::Result<(OwnedFd, bool)> {
        #[cfg(target_os = "linux")]
        {
            let n = NEXT_NAME.fetch_add(1, Ordering::Relaxed);
            let name = std::ffi::CString::new(format!("rc-cb-{pid}-{n}")).expect("no NUL");
            // SAFETY: name is NUL-terminated and live; flags are standard memfd_create flags.
            let raw = unsafe {
                libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING)
            };
            if raw >= 0 {
                // SAFETY: memfd_create returned a fresh descriptor nothing else owns.
                return Ok((unsafe { OwnedFd::from_raw_fd(raw) }, true));
            }
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::ENOSYS) {
                return Err(e);
            }
        }
        let mut tries = 0;
        let fd = loop {
            let n = NEXT_NAME.fetch_add(1, Ordering::Relaxed);
            let name = std::ffi::CString::new(format!("/rc-cb-{pid}-{n}")).expect("no NUL");
            debug_assert!(name.as_bytes().len() <= 24, "PSHMNAMLEN headroom");
            let raw = sys::shm_create(&name);
            if raw < 0 {
                let e = io::Error::last_os_error();
                tries += 1;
                if e.raw_os_error() == Some(libc::EEXIST) && tries < 16 {
                    continue;
                }
                return Err(e);
            }
            // SAFETY: shm_open returned a fresh descriptor nothing else owns; the name is unlinked at once, so a crash
            // on either side leaves nothing behind.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            // SAFETY: name is NUL-terminated and live.
            unsafe { libc::shm_unlink(name.as_ptr()) };
            break fd;
        };
        Ok((fd, false))
    }

    /// The child side by descriptor (the unix body of [`Mapping::from_transferable`], public as
    /// [`unix::MappingExt::from_fd`]): map a received descriptor of at least `len` bytes.
    pub(super) fn from_fd_unix(fd: BorrowedFd<'_>, len: usize) -> io::Result<Mapping> {
        // SAFETY: an all-zero stat is a valid out-parameter.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fd is open for the call; st is a live out-parameter.
        if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // The mutation check (never in a normal build): the length check skipped.
        // `a_mapping_travels_as_a_transferable_and_its_length_is_checked` must fail.
        if ((st.st_size as u64) < len as u64 || len == 0) && !cfg!(mutant_mapping_len_unchecked) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "shm object is {} bytes, the geometry needs {len}",
                    st.st_size
                ),
            ));
        }
        let ptr = map_fd(fd, len)?;
        Ok(Mapping {
            ptr,
            len,
            wired: std::sync::Mutex::new(None),
        })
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
        // SAFETY: Drop runs once; every reference into the mapping borrowed self, so none is alive.
        unsafe { libc::munmap(self.ptr.as_ptr().cast(), self.len) };
    }
}

/// The owned half: nothing on unix.
#[derive(Debug, Default)]
pub(super) struct Bell;

/// The borrowed half a [`Waker`] carries: nothing on unix (no byte added to the callback's handle).
#[derive(Clone, Copy, Debug)]
pub(super) struct BellRef<'a>(std::marker::PhantomData<&'a Bell>);

impl Bell {
    #[inline]
    pub(super) fn borrow(&self) -> BellRef<'_> {
        BellRef(std::marker::PhantomData)
    }
}

/// One FanOut waiter's own half: nothing on unix (every waiter waits on the shared word).
#[derive(Debug, Default)]
pub(super) struct WaiterBell;

/// A [`HubSet`]'s OS half: nothing on unix (each group's hub is its shared word); on Windows
/// (`bridge/windows.rs`, the Windows port's) the section holding the groups' FanOut registration masks.
#[derive(Debug, Default)]
pub(super) struct HubSetOs;

impl Doorbell {
    /// The doorbell of a word this process creates (the host application's region or page).
    pub fn create(kind: DoorbellKind) -> io::Result<Doorbell> {
        Ok(Doorbell { kind, os: Bell })
    }

    /// The peer's doorbell of a received word, taking its OS objects from `objs` (on unix it takes none).
    pub fn from_transferables(
        kind: DoorbellKind,
        objs: &mut Vec<crate::channel::Transferable>,
    ) -> io::Result<Doorbell> {
        let _ = objs;
        Ok(Doorbell { kind, os: Bell })
    }

    /// The OS objects the peer's [`Doorbell::from_transferables`] needs, to send beside the mapping: none on unix, so
    /// a frame carries exactly its mapping (`region + doorbell.transferables()`).
    pub fn transferables(&self) -> io::Result<Vec<crate::channel::Transferable>> {
        Ok(Vec::new())
    }

    /// FanOut only: waiter `slot`'s own endpoint and the objects its process needs (none on unix, where every waiter
    /// waits on the shared word). A slot past [`FAN_SLOTS`] is [`TooManyWaiters`], with nothing registered.
    pub fn endpoint(
        &self,
        slot: u8,
    ) -> Result<(FanOutEndpoint, Vec<crate::channel::Transferable>), TooManyWaiters> {
        // The mutation check (never in a normal build): every slot is accepted.
        // `a_65th_waiter_is_too_many_and_nothing_is_registered` must fail.
        if slot >= FAN_SLOTS && !cfg!(mutant_endpoint_unbounded) {
            return Err(TooManyWaiters { slot });
        }
        Ok((
            FanOutEndpoint {
                slot,
                os: WaiterBell,
            },
            Vec::new(),
        ))
    }
}

impl HubSet {
    /// The host application's side: a hub set of `groups` ring groups (1..=64) and the objects the child needs to open
    /// it (none on unix). `InvalidInput` for 0 or more than 64 groups; an OS failure is its error.
    pub fn create(groups: u8) -> io::Result<(HubSet, Vec<crate::channel::Transferable>)> {
        hub_set_groups(groups)?;
        Ok((
            HubSet {
                groups,
                os: HubSetOs,
            },
            Vec::new(),
        ))
    }

    /// The child's side: the hub set of `groups` ring groups, taking its objects from the front of `objs` (none on
    /// unix). `InvalidInput` for 0 or more than 64 groups; on Windows a missing, short or mismatched section is
    /// `InvalidData`, naming what differs.
    pub fn from_transferables(
        groups: u8,
        objs: &mut Vec<crate::channel::Transferable>,
    ) -> io::Result<HubSet> {
        let _ = objs;
        hub_set_groups(groups)?;
        Ok(HubSet {
            groups,
            os: HubSetOs,
        })
    }

    /// Group `group`'s FanOut doorbell (bound to its mask on Windows). A group outside the set is `InvalidInput`.
    pub fn doorbell(&self, group: u8) -> io::Result<Doorbell> {
        // The mutation check (never in a normal build): every group is accepted.
        // `a_hub_set_is_no_object_on_unix_and_bounds_its_groups` must fail.
        if group >= self.groups && !cfg!(mutant_hub_set_group_unbounded) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a group outside the hub set ({group}; it holds {})",
                    self.groups
                ),
            ));
        }
        Doorbell::create(DoorbellKind::FanOut)
    }
}

impl Doorbell {
    /// The child's side of [`Doorbell::endpoint`]: waiter `slot`'s endpoint on this FanOut doorbell, taking its event
    /// from the front of `objs` on Windows (none on unix, where it is [`FanOutEndpoint::from_transferables`]). Not a
    /// FanOut doorbell: `InvalidInput`; a slot past [`FAN_SLOTS`]: `InvalidData` ([`TooManyWaiters`]).
    pub fn receive_endpoint(
        &self,
        slot: u8,
        objs: &mut Vec<crate::channel::Transferable>,
    ) -> io::Result<FanOutEndpoint> {
        if self.kind != DoorbellKind::FanOut {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a waiter endpoint needs a FanOut doorbell",
            ));
        }
        FanOutEndpoint::from_transferables(slot, objs)
    }
}

impl<'a> Waker<'a> {
    /// `word.store(value, Release)`, then the wake of its kind. `Ok` when it woke someone or there was no waiter;
    /// [`WakeError`] otherwise (the caller counts it).
    ///
    /// **A new value must differ from the old one in its low 32 bits** (a doorbell word is a counter stepping by small
    /// amounts): the Linux futex compares only the low half, so a change confined to the high half would not end a
    /// waiter's sleep. Checked in debug builds.
    #[inline]
    pub fn ring(&self, value: u64) -> Result<(), WakeError> {
        // The mutation check (never in a normal build): the low-half check skipped.
        debug_assert!(
            cfg!(mutant_ring_low_half_unchecked) || {
                let old = self.word.load(Ordering::Relaxed);
                old == value || old as u32 != value as u32
            },
            "a doorbell word changed only in its high 32 bits"
        );
        self.word.store(value, Ordering::Release);
        self.wake()
    }

    /// The wake of its kind without a store (a wedge ping, a hub switch: the word was written before).
    #[inline]
    pub fn wake(&self) -> Result<(), WakeError> {
        let r = match self.kind {
            // The mutation check (never in a normal build): a FanOut ring wakes one waiter. The fan-out waiters test
            // must fail.
            DoorbellKind::FanOut if cfg!(mutant_waker_wakes_one) => sys::wake_one(self.word),
            DoorbellKind::FanOut => sys::wake_all(self.word),
            DoorbellKind::One => sys::wake_one(self.word),
        };
        r.map_err(WakeError)
    }

    /// Wake every waiter of the word, whatever its kind (a chain's stop, a hub switch's wake of a parked `seq`).
    #[inline]
    pub fn wake_all(&self) -> Result<(), WakeError> {
        sys::wake_all(self.word).map_err(WakeError)
    }

    /// Block while the word holds `seen`, or until `deadline` (an `Instant`; `None` waits for a wake).
    /// Spurious returns are possible; the caller re-checks. Never on the callback.
    pub fn wait(&self, seen: u64, deadline: Option<std::time::Instant>) -> sync::Waited {
        wait_word(self.word, seen, deadline)
    }
}

impl FanOutEndpoint {
    /// The waiter's endpoint in the process that received it: its slot (the one the chain load names on Windows; unix
    /// sends none and passes 0) and its objects (none on unix).
    pub fn from_transferables(
        slot: u8,
        objs: &mut Vec<crate::channel::Transferable>,
    ) -> io::Result<FanOutEndpoint> {
        let _ = objs;
        if slot >= FAN_SLOTS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                TooManyWaiters { slot },
            ));
        }
        Ok(FanOutEndpoint {
            slot,
            os: WaiterBell,
        })
    }

    /// Block while the ring group's hub `word` holds `seen`, or until `deadline`. Spurious returns are possible.
    pub fn wait(
        &self,
        word: &AtomicU64,
        seen: u64,
        deadline: Option<std::time::Instant>,
    ) -> sync::Waited {
        wait_word(word, seen, deadline)
    }
}

/// The unix wait of a waker or an endpoint: the deadline becomes the remaining time of today's timed wait (the same
/// syscall); a deadline already past is a timeout with no syscall.
fn wait_word(word: &AtomicU64, seen: u64, deadline: Option<std::time::Instant>) -> sync::Waited {
    match deadline {
        None => sys::wait(word, seen),
        Some(d) => {
            let left = d.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return sync::Waited::TimedOut;
            }
            sys::wait_timeout(word, seen, left)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_memfd_is_sealed_against_ftruncate_sigbus() {
        let (mapping, fd) = Mapping::create_fd(4096).expect("create sealed memfd mapping");
        assert!(mapping.len >= 4096);
        let rc = unsafe { libc::ftruncate(fd.as_raw_fd(), 0) };
        assert_eq!(rc, -1, "sealed memfd must reject ftruncate");
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
    }

    #[test]
    fn a_region_is_unlinked_page_rounded_and_shared_through_its_descriptor() {
        let (m, fd) = Mapping::create(67_456).unwrap();
        let gran = runecraft_rt::os::page_size().max(PAGE);
        assert_eq!(m.len(), 67_456usize.div_ceil(gran) * gran);
        let peer = Mapping::from_fd_unix(fd.as_fd(), m.len()).unwrap();
        m.u64(128).store(7, Ordering::Release);
        assert_eq!(peer.u64(128).load(Ordering::Acquire), 7);
        peer.u32s(256, 4)[3].store(0x3f80_0000, Ordering::Relaxed);
        assert_eq!(m.u32(268).load(Ordering::Relaxed), 0x3f80_0000);
        assert!(Mapping::from_fd_unix(fd.as_fd(), m.len() + PAGE).is_err());
    }

    /// The mapping travels as a `Transferable` (read-write) and the peer maps it from one, with
    /// the same length check: a short object is `InvalidData`. `--cfg mutant_mapping_len_unchecked` must fail this.
    #[test]
    fn a_mapping_travels_as_a_transferable_and_its_length_is_checked() {
        let (m, t) = Mapping::create(PAGE).unwrap();
        assert_eq!(t.access(), crate::channel::Access::ReadWrite);
        let dup = crate::channel::unix::TransferableExt::from_fd(
            t.as_fd().try_clone_to_owned().unwrap(),
            crate::channel::Access::ReadWrite,
        );
        let e = Mapping::from_transferable(dup, m.len() + PAGE).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        let peer = Mapping::from_transferable(t, PAGE).unwrap();
        m.u64(64).store(9, Ordering::Release);
        assert_eq!(peer.u64(64).load(Ordering::Acquire), 9);
    }

    #[test]
    fn ring_without_a_waiter_is_success_and_a_wait_returns_on_a_changed_word() {
        let w = AtomicU64::new(1);
        assert_eq!(sys::wake_all(&w), Ok(()));
        assert_eq!(sys::wait(&w, 0), sync::Waited::Woken);
        assert_eq!(
            sys::wait_timeout(&w, 1, Duration::from_millis(5)),
            sync::Waited::TimedOut
        );
    }

    /// A hub set on unix: no object to send or take, a FanOut doorbell per group inside it, `InvalidInput` for a group
    /// outside it and for 0 or more than 64 groups; its doorbells' endpoints are today's. `--cfg
    /// mutant_hub_set_group_unbounded` (every group accepted) must fail this.
    #[test]
    fn a_hub_set_is_no_object_on_unix_and_bounds_its_groups() {
        let (set, objs) = HubSet::create(4).unwrap();
        assert!(
            objs.is_empty(),
            "no object on unix: the page's frame is unchanged"
        );
        assert_eq!(set.groups(), 4);
        for g in 0..4 {
            assert_eq!(set.doorbell(g).unwrap().kind(), DoorbellKind::FanOut);
        }
        let e = set.doorbell(4).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
        assert!(e.to_string().contains("a group outside the hub set"), "{e}");
        for bad in [0u8, 65, 255] {
            let e = HubSet::create(bad).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{bad}: {e}");
            let e = HubSet::from_transferables(bad, &mut Vec::new()).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{bad}: {e}");
        }
        assert_eq!(HubSet::create(64).unwrap().0.groups(), 64);
        let child = HubSet::from_transferables(4, &mut Vec::new()).unwrap();
        assert_eq!(child.groups(), 4);
        // The child's endpoint is today's FanOutEndpoint: the same slot, the same refusals, the same wait.
        let bell = child.doorbell(2).unwrap();
        let ep = bell.receive_endpoint(3, &mut Vec::new()).unwrap();
        let today = FanOutEndpoint::from_transferables(3, &mut Vec::new()).unwrap();
        assert_eq!(ep.slot(), today.slot());
        let e = bell
            .receive_endpoint(FAN_SLOTS, &mut Vec::new())
            .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
        assert_eq!(
            e.kind(),
            FanOutEndpoint::from_transferables(FAN_SLOTS, &mut Vec::new())
                .unwrap_err()
                .kind()
        );
        let one = Doorbell::create(DoorbellKind::One).unwrap();
        let e = one.receive_endpoint(0, &mut Vec::new()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput, "{e}");
        // A ring of the group's doorbell reaches its endpoint (the word moved: the wait returns at once).
        let hub = AtomicU64::new(0);
        set.doorbell(2).unwrap().waker(&hub).ring(1).unwrap();
        assert_eq!(
            ep.wait(
                &hub,
                0,
                Some(std::time::Instant::now() + Duration::from_millis(50))
            ),
            sync::Waited::Woken
        );
    }

    /// A doorbell's ring is the store (Release) then the wake of its kind; with no waiter it is Ok and the word holds
    /// the value. A fan-out ring wakes both waiters of a word; a single one wakes a waiter; a wait with a timeout and
    /// no ring times out.
    #[test]
    fn a_doorbell_stores_then_wakes_its_kind() {
        use std::sync::Arc;
        use std::time::Instant;
        let w = AtomicU64::new(0);
        let fan = Doorbell::create(DoorbellKind::FanOut).unwrap();
        let one = Doorbell::create(DoorbellKind::One).unwrap();
        let b = fan.waker(&w);
        assert_eq!(b.kind(), DoorbellKind::FanOut);
        assert_eq!(b.ring(7), Ok(()));
        assert_eq!(w.load(Ordering::Acquire), 7);
        assert_eq!(one.waker(&w).ring(8), Ok(()));
        assert_eq!(w.load(Ordering::Acquire), 8);
        assert_eq!(
            one.waker(&w)
                .wait(8, Some(Instant::now() + Duration::from_millis(5))),
            sync::Waited::TimedOut
        );
        assert_eq!(
            one.waker(&w).wait(8, Some(Instant::now())),
            sync::Waited::TimedOut,
            "a deadline already past is a timeout"
        );
        // `--cfg mutant_waker_wakes_one` (a FanOut ring wakes one waiter) fails the FanOut row: the second waiter
        // sleeps to its 5 s deadline.
        for (kind, waiters) in [(DoorbellKind::FanOut, 2), (DoorbellKind::One, 1)] {
            let word = Arc::new(AtomicU64::new(0));
            let bell = Arc::new(Doorbell::create(kind).unwrap());
            let ts: Vec<_> = (0..waiters)
                .map(|_| {
                    let (w, bell) = (word.clone(), bell.clone());
                    std::thread::spawn(move || {
                        let until = Instant::now() + Duration::from_secs(5);
                        while w.load(Ordering::Acquire) == 0 && Instant::now() < until {
                            bell.waker(&w).wait(0, Some(until));
                        }
                    })
                })
                .collect();
            std::thread::sleep(Duration::from_millis(20));
            let t0 = std::time::Instant::now();
            bell.waker(&word).ring(1).unwrap();
            for t in ts {
                t.join().unwrap();
            }
            assert!(
                t0.elapsed() < Duration::from_secs(4),
                "{kind:?}: the ring woke the waiters"
            );
        }
    }

    /// The realtime handle adds no byte on unix (the word and the kind, as before), and the
    /// owned doorbell is its kind alone; it travels with no object, so a frame carries exactly its mapping.
    #[test]
    fn a_waker_is_the_word_and_the_kind_and_a_doorbell_sends_nothing() {
        assert_eq!(std::mem::size_of::<Waker<'static>>(), 16);
        assert_eq!(
            std::mem::size_of::<Doorbell>(),
            std::mem::size_of::<DoorbellKind>()
        );
        let d = Doorbell::create(DoorbellKind::One).unwrap();
        assert!(d.transferables().unwrap().is_empty());
        let mut none = Vec::new();
        let peer = Doorbell::from_transferables(DoorbellKind::One, &mut none).unwrap();
        assert_eq!(peer.kind(), DoorbellKind::One);
    }

    /// A ring changes its word's low 32 bits (the Linux futex compares only them): a step of one and a repeat of the
    /// same value ring; a change only in the high half is caught in debug builds (`--cfg
    /// mutant_ring_low_half_unchecked` fails this).
    #[test]
    fn a_ring_must_change_the_low_half_of_its_word() {
        let d = Doorbell::create(DoorbellKind::One).unwrap();
        let w = AtomicU64::new(u64::from(u32::MAX));
        assert_eq!(d.waker(&w).ring(1 << 32), Ok(()));
        assert_eq!(d.waker(&w).ring(1 << 32), Ok(()));
        if cfg!(debug_assertions) {
            // No crash log: a unit test catching the debug_assert panic it provokes (no production site).
            let high_only = std::panic::catch_unwind(|| d.waker(&w).ring(2 << 32));
            assert!(high_only.is_err(), "a high-half-only change was not caught");
        }
    }

    /// A FanOut waiter's endpoint is per slot; slot 63 is the last, a 65th waiter (slot 64) is
    /// `TooManyWaiters` and nothing is registered; on unix an endpoint carries no object. `--cfg
    /// mutant_endpoint_unbounded` must fail this.
    #[test]
    fn a_65th_waiter_is_too_many_and_nothing_is_registered() {
        let d = Doorbell::create(DoorbellKind::FanOut).unwrap();
        let (e, objs) = d.endpoint(FAN_SLOTS - 1).unwrap();
        assert_eq!(e.slot(), 63);
        assert!(objs.is_empty());
        assert_eq!(
            d.endpoint(FAN_SLOTS).unwrap_err(),
            TooManyWaiters { slot: 64 }
        );
        let mut none = Vec::new();
        assert!(FanOutEndpoint::from_transferables(64, &mut none).is_err());
        let ep = FanOutEndpoint::from_transferables(0, &mut none).unwrap();
        let w = AtomicU64::new(3);
        assert_eq!(
            ep.wait(&w, 3, Some(std::time::Instant::now())),
            sync::Waited::TimedOut
        );
    }
}
