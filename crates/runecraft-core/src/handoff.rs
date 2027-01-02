//! The handovers between a control thread and the audio callback: a mailbox with an epoch, single-producer
//! single-consumer rings, and the owner word of a value both sides use. Nothing here locks, waits or calls the
//! operating system, and the callback's side never allocates or frees.
//!
//! - [`mailbox`]: the newest published value wins. The callback peeks at its header, takes it or leaves it, and ends its
//!   cycle; control frees only what an epoch proves unread.
//! - [`ring`]: a bounded ring. A batch pushed with [`Producer::push_all`] is seen whole or not at all.
//! - [`Exclusive`]: a value the callback uses during a cycle and control may claim between cycles. A late callback
//!   finds it claimed and touches nothing.
//!
//! The atomics and cells come from `loom` under `cfg(loom)`, so runecraft-rt's loom models check this code, not a copy.
//!
//! SAFETY contract of this module: a parcel is owned by whoever won its compare-exchange; a ring slot is written only
//! between `tail` and `head + capacity` by the one producer, and read only between `head` and `tail` by the one
//! consumer; an [`Exclusive`] value is touched only by the side its owner word names.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::panic::UnwindSafe;
use core::ptr::{self, NonNull};

#[cfg(loom)]
use loom::cell::UnsafeCell;
#[cfg(loom)]
use loom::sync::Arc;
#[cfg(loom)]
use loom::sync::atomic::{AtomicPtr, AtomicU8, AtomicU64 as CounterU64, AtomicUsize, Ordering};

#[cfg(all(not(loom), not(target_has_atomic = "64")))]
use crate::atomic64::AtomicU64Fallback as CounterU64;
#[cfg(not(loom))]
use alloc::sync::Arc;
#[cfg(all(not(loom), target_has_atomic = "64"))]
use core::sync::atomic::AtomicU64 as CounterU64;
#[cfg(not(loom))]
use core::sync::atomic::{AtomicPtr, AtomicU8, AtomicUsize, Ordering};

/// `core::cell::UnsafeCell` with loom's closure API, so one body serves both builds.
#[cfg(not(loom))]
#[derive(Debug)]
struct UnsafeCell<T>(core::cell::UnsafeCell<T>);

#[cfg(not(loom))]
impl<T> UnsafeCell<T> {
    fn new(v: T) -> Self {
        UnsafeCell(core::cell::UnsafeCell::new(v))
    }
    fn with<R>(&self, f: impl FnOnce(*const T) -> R) -> R {
        f(self.0.get())
    }
    fn with_mut<R>(&self, f: impl FnOnce(*mut T) -> R) -> R {
        f(self.0.get())
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Mailbox
// ---------------------------------------------------------------------------------------------------------------------

/// One published box: a header the callback may read before owning it, and a payload only its owner touches.
pub struct Parcel<H, P> {
    header: H,
    payload: UnsafeCell<Option<P>>,
    /// Intrusive link used only by control when deferring frees to `MailboxShared::drop` (if `Publisher` drops while
    /// `Taker` is still alive).
    orphan_next: AtomicPtr<Parcel<H, P>>,
}

// As without the link, which alone would take this away: only control follows it, and nobody who holds a parcel can see it.
impl<H: UnwindSafe, P: UnwindSafe> UnwindSafe for Parcel<H, P> {}

const _: () = {
    const fn is_unwind_safe<T: UnwindSafe>() {}
    is_unwind_safe::<Parcel<u8, u8>>();
    is_unwind_safe::<Taken<u8, u8>>();
};

struct MailboxShared<H, P> {
    slot: AtomicPtr<Parcel<H, P>>,
    epoch: CounterU64,
    /// Parcels whose deallocation is deferred until both `Publisher` and `Taker` have been dropped.
    /// Touched only by `Publisher::drop` (push) and `MailboxShared::drop` (drain); `Taker` never accesses it.
    orphan_head: AtomicPtr<Parcel<H, P>>,
}

impl<H, P> Drop for MailboxShared<H, P> {
    fn drop(&mut self) {
        // Both Publisher and Taker are gone: exclusive access is guaranteed.
        let p = self.slot.swap(ptr::null_mut(), Ordering::Relaxed);
        if !p.is_null() {
            // SAFETY: p came from Box::into_raw in publish and was never taken.
            drop(unsafe { Box::from_raw(p) });
        }
        let mut node = self.orphan_head.swap(ptr::null_mut(), Ordering::Relaxed);
        while !node.is_null() {
            // SAFETY: every node in orphan_head came from Box::into_raw in publish, is owned exclusively here,
            // and is freed exactly once.
            let next = unsafe { (*node).orphan_next.load(Ordering::Relaxed) };
            drop(unsafe { Box::from_raw(node) });
            node = next;
        }
    }
}

/// Creates a mailbox whose drop list holds at most `drop_list_cap` retracted headers.
pub fn mailbox<H: Send + Sync, P: Send>(drop_list_cap: usize) -> (Publisher<H, P>, Taker<H, P>) {
    let shared = Arc::new(MailboxShared {
        slot: AtomicPtr::new(ptr::null_mut()),
        epoch: CounterU64::new(0),
        orphan_head: AtomicPtr::new(ptr::null_mut()),
    });
    let publisher = Publisher {
        shared: shared.clone(),
        outstanding: false,
        drop_list: Vec::with_capacity(drop_list_cap),
        cap: drop_list_cap,
    };
    (publisher, Taker { shared })
}

/// What [`Publisher::settle`] found.
pub enum Settled<H, P> {
    /// Nothing was outstanding, or the callback took the last published parcel (it is current).
    Adopted,
    /// The last published parcel was never taken: its header (cloned) and its payload, moved out to control.
    Retracted(H, P),
}

/// [`Publisher::settle`] refused: the drop list is at its bound.
#[derive(Debug, PartialEq, Eq)]
pub struct DropListFull;

/// Control's end of the mailbox.
pub struct Publisher<H, P> {
    shared: Arc<MailboxShared<H, P>>,
    /// A parcel was stored and not yet settled.
    outstanding: bool,
    /// Retracted parcels (payload already moved out) and the epoch read just after their retraction.
    drop_list: Vec<(u64, NonNull<Parcel<H, P>>)>,
    cap: usize,
}

// SAFETY: the drop list holds headers that only control frees (after the epoch rule); H: Send + Sync, P: Send.
unsafe impl<H: Send + Sync, P: Send> Send for Publisher<H, P> {}

impl<H: Send + Sync + Clone, P: Send> Publisher<H, P> {
    /// Whether a published parcel has not been settled yet (it is in the mailbox or was taken).
    pub fn outstanding(&self) -> bool {
        self.outstanding
    }

    /// Retracted headers waiting for the epoch.
    pub fn drop_list_len(&self) -> usize {
        self.drop_list.len()
    }

    /// The drop list is at its bound: [`settle`](Self::settle) would refuse.
    pub fn drop_list_full(&self) -> bool {
        self.outstanding && self.drop_list.len() >= self.cap
    }

    /// The callback's epoch (blocks completed since creation).
    pub fn epoch(&self) -> u64 {
        self.shared.epoch.load(Ordering::Acquire)
    }

    /// Whether the callback has taken the outstanding parcel, without retracting it (a load: only control stores a
    /// non-null pointer, so null means taken). On true the parcel is settled as adopted.
    pub fn poll_adopted(&mut self) -> bool {
        if self.outstanding && self.shared.slot.load(Ordering::Acquire).is_null() {
            self.outstanding = false;
            return true;
        }
        false
    }

    /// `swap(null)`. Tells exactly whether the last published parcel was adopted.
    pub fn settle(&mut self) -> Result<Settled<H, P>, DropListFull> {
        if !self.outstanding {
            return Ok(Settled::Adopted);
        }
        if self.drop_list.len() >= self.cap {
            return Err(DropListFull);
        }
        let p = self.shared.slot.swap(ptr::null_mut(), Ordering::AcqRel);
        self.outstanding = false;
        let Some(p) = NonNull::new(p) else {
            return Ok(Settled::Adopted);
        };
        let e0 = self.shared.epoch.load(Ordering::Acquire);
        // SAFETY: the swap returned p, so the callback can never win it and never touches its payload (contract);
        // control is the only one reading it now. The header is read shared (the callback may read it too).
        let (header, payload) = unsafe {
            let parcel = p.as_ref();
            let payload = parcel.payload.with_mut(|cell| (*cell).take());
            (parcel.header.clone(), payload)
        };
        self.drop_list.push((e0, p));
        // The payload is Some: only this function empties one, and only once (the parcel then leaves the slot).
        let payload = payload.expect("a published parcel carries its payload");
        Ok(Settled::Retracted(header, payload))
    }

    /// Stores a new parcel. Panics if the previous one was not settled (a control-side bug: the diff of
    /// step 3 needs to know which generation is current).
    pub fn publish(&mut self, header: H, payload: P) {
        assert!(
            !self.outstanding,
            "handoff: publish without settling the previous parcel"
        );
        let parcel = Box::new(Parcel {
            header,
            payload: UnsafeCell::new(Some(payload)),
            orphan_next: AtomicPtr::new(ptr::null_mut()),
        });
        let p = Box::into_raw(parcel);
        self.shared.slot.store(p, Ordering::Release);
        self.outstanding = true;
    }

    /// Frees the retracted headers whose epoch has passed. Returns how many remain.
    pub fn reclaim(&mut self) -> usize {
        if self.drop_list.is_empty() {
            return 0;
        }
        let now = self.shared.epoch.load(Ordering::Acquire);
        self.drop_list.retain(|&(e0, p)| {
            if now > e0 {
                // SAFETY: p came from Box::into_raw in publish; the epoch rule (contract) proves no cycle that pinned
                // it is still running; it is removed from the list here, so it is freed exactly once.
                drop(unsafe { Box::from_raw(p.as_ptr()) });
                false
            } else {
                true
            }
        });
        self.drop_list.len()
    }

    /// Frees retracted headers proven unreachable.
    ///
    /// **Soundness (SAS-057):** an arbitrary `ControlGuard<T>` cannot prove that *this* mailbox's `Taker` has no
    /// active `Peek` reference, because `T` is unconstrained. So when `Taker` may still be alive, this delegates to
    /// [`reclaim`](Self::reclaim) and only frees headers whose epoch has passed. When `Taker` has already been
    /// dropped, every retracted header is freed immediately.
    pub fn clear_drop_list<T>(&mut self, _proof: &ControlGuard<T>) {
        if taker_is_gone(&mut self.shared) {
            for (_, p) in self.drop_list.drain(..) {
                // SAFETY: p came from Box::into_raw in publish, and Taker is gone with its last read behind us.
                drop(unsafe { Box::from_raw(p.as_ptr()) });
            }
        } else {
            let _ = self.reclaim();
        }
    }
}

/// Whether the [`Taker`] has been dropped, and if so, everything it ever read of a header happens before this returns.
///
/// `Arc::strong_count` would give the same answer but reads the count `Relaxed`: a header freed on its word races the
/// taker's last read of it. `Arc::get_mut` acquires what the taker's drop released. loom reads `strong_count` with more
/// order than std does, so no model can show the difference.
fn taker_is_gone<H, P>(shared: &mut Arc<MailboxShared<H, P>>) -> bool {
    Arc::get_mut(shared).is_some()
}

impl<H, P> Drop for Publisher<H, P> {
    fn drop(&mut self) {
        // Soundness (SAS-057): if Taker is still alive, we MUST NOT free `slot` or un-reclaimed `drop_list` entries
        // here, because Taker may hold a live `Peek` reference to them. Defer those frees to `MailboxShared::drop`,
        // which runs only after both Publisher and Taker are gone.
        let p = self.shared.slot.swap(ptr::null_mut(), Ordering::AcqRel);
        if taker_is_gone(&mut self.shared) {
            if !p.is_null() {
                // SAFETY: Taker is gone and the swap returned p uniquely.
                drop(unsafe { Box::from_raw(p) });
            }
            for (_, p) in self.drop_list.drain(..) {
                // SAFETY: Taker is gone; every pointer in drop_list came from Box::into_raw in publish.
                drop(unsafe { Box::from_raw(p.as_ptr()) });
            }
            return;
        }
        // Taker is still alive: free only entries proven expired by the epoch, and push the rest onto orphan_head.
        if !self.drop_list.is_empty() {
            let now = self.shared.epoch.load(Ordering::Acquire);
            self.drop_list.retain(|&(e0, dp)| {
                if now > e0 {
                    // SAFETY: dp came from Box::into_raw in publish; epoch rule proves no active Peek can read it.
                    drop(unsafe { Box::from_raw(dp.as_ptr()) });
                    false
                } else {
                    true
                }
            });
        }
        let push_orphan = |ptr: *mut Parcel<H, P>| {
            let mut head = self.shared.orphan_head.load(Ordering::Relaxed);
            loop {
                // SAFETY: ptr is uniquely owned by Publisher (not reachable for free elsewhere) until stored.
                unsafe { (*ptr).orphan_next.store(head, Ordering::Relaxed) };
                match self.shared.orphan_head.compare_exchange_weak(
                    head,
                    ptr,
                    Ordering::Release,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => head = actual,
                }
            }
        };
        if !p.is_null() {
            push_orphan(p);
        }
        for (_, dp) in self.drop_list.drain(..) {
            push_orphan(dp.as_ptr());
        }
    }
}

/// The callback's end of the mailbox.
pub struct Taker<H, P> {
    shared: Arc<MailboxShared<H, P>>,
}

impl<H: Send + Sync, P: Send> Taker<H, P> {
    /// Callback step 1: the parcel in the mailbox, pinned for this cycle, or None (empty, or control just replaced
    /// it: try again next block).
    #[inline]
    pub fn peek(&mut self) -> Option<Peek<'_, H, P>> {
        let p = self.shared.slot.load(Ordering::Relaxed);
        if p.is_null() {
            return None;
        }
        // The pin (contract, "the epoch rule"): an RMW, so the epoch argument holds under Acquire/Release.
        self.shared
            .slot
            .compare_exchange(p, p, Ordering::AcqRel, Ordering::Relaxed)
            .ok()?;
        // SAFETY: p is non-null and pinned: control frees it only after this cycle's end_cycle, which the borrow of
        // self by the Peek orders after every use of the reference.
        let parcel = unsafe { &*p };
        Some(Peek {
            shared: &self.shared,
            parcel,
            ptr: p,
        })
    }

    /// **A mutant, for the loom model only**: [`peek`](Self::peek)
    /// with the pin replaced by a plain `load(Acquire)`, the store-buffering shape the module contract rules out.
    /// `loom_handoff.rs` keeps it as a `should_panic` model: loom must find the use-after-free of a retracted header.
    /// Compiled only under `cfg(loom)`, so no shipped build contains it.
    #[cfg(loom)]
    #[doc(hidden)]
    pub fn peek_plain_load_mutant(&mut self) -> Option<Peek<'_, H, P>> {
        let p = self.shared.slot.load(Ordering::Acquire);
        if p.is_null() {
            return None;
        }
        // SAFETY: none: this is the broken variant the loom model must catch (compiled only under cfg(loom)).
        let parcel = unsafe { &*p };
        Some(Peek {
            shared: &self.shared,
            parcel,
            ptr: p,
        })
    }

    /// Callback step 4: `epoch += 1` (Release), at the end of every cycle.
    #[inline]
    pub fn end_cycle(&mut self) {
        #[cfg(any(loom, target_has_atomic = "64"))]
        self.shared.epoch.fetch_add(1, Ordering::Release);
        #[cfg(all(not(loom), not(target_has_atomic = "64")))]
        self.shared.epoch.inc_single_writer(Ordering::Release);
    }
}

/// A pinned view of the parcel in the mailbox, valid until the end of the cycle (it borrows the [`Taker`]).
pub struct Peek<'a, H, P> {
    shared: &'a MailboxShared<H, P>,
    parcel: &'a Parcel<H, P>,
    ptr: *mut Parcel<H, P>,
}

impl<H, P> Peek<'_, H, P> {
    /// The header (`due`): the only part the callback reads before it owns the parcel.
    #[inline]
    pub fn header(&self) -> &H {
        &self.parcel.header
    }

    /// Callback step 2: `compare_exchange(p, null)`. Some means the callback owns the parcel; None means control
    /// replaced it (try again next block).
    #[inline]
    pub fn take(self) -> Option<Taken<H, P>> {
        match self.shared.slot.compare_exchange(
            self.ptr,
            ptr::null_mut(),
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            // SAFETY: the CAS moved ownership of the parcel (allocated by Box::into_raw in publish) to us.
            Ok(p) => Some(Taken {
                parcel: unsafe { Box::from_raw(p) },
            }),
            Err(_) => None,
        }
    }
}

/// A parcel the callback won. It travels back to control through the return ring and is dropped there.
pub struct Taken<H, P> {
    parcel: Box<Parcel<H, P>>,
}

impl<H, P> Taken<H, P> {
    /// The parcel's header.
    #[inline]
    pub fn header(&self) -> &H {
        &self.parcel.header
    }

    /// The parcel's payload.
    #[inline]
    pub fn payload(&self) -> &P {
        // SAFETY: Taken owns the parcel uniquely; a won parcel's payload is Some (only a retract empties one).
        unsafe {
            self.parcel
                .payload
                .with(|p| (*p).as_ref().unwrap_unchecked())
        }
    }

    /// The parcel's payload, mutably (the taker owns it alone).
    #[inline]
    pub fn payload_mut(&mut self) -> &mut P {
        // SAFETY: as in payload, and &mut self is unique.
        unsafe {
            self.parcel
                .payload
                .with_mut(|p| (*p).as_mut().unwrap_unchecked())
        }
    }

    /// Splits the parcel (control side: this frees the allocation).
    pub fn into_parts(self) -> (H, P) {
        let Parcel {
            header, payload, ..
        } = *self.parcel;
        // SAFETY: we own the cell; a won parcel's payload is Some.
        let payload = unsafe { payload.with_mut(|p| (*p).take().unwrap_unchecked()) };
        (header, payload)
    }

    /// Wraps a parcel control builds and adopts itself while it owns the callback context (an ASAP swap while
    /// stopped), so the context's "current" is always a `Taken`.
    pub fn adopt_directly(header: H, payload: P) -> Taken<H, P> {
        Taken {
            parcel: Box::new(Parcel {
                header,
                payload: UnsafeCell::new(Some(payload)),
                orphan_next: AtomicPtr::new(ptr::null_mut()),
            }),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// SPSC ring
// ---------------------------------------------------------------------------------------------------------------------

/// Cache-line padding to keep producer-written `tail` and consumer-written `head` off the same line.
#[repr(align(64))]
struct CachePadded<T>(T);

impl<T> core::ops::Deref for CachePadded<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        &self.0
    }
}

struct RingShared<T> {
    buf: Box<[UnsafeCell<MaybeUninit<T>>]>,
    mask: usize,
    head: CachePadded<AtomicUsize>,
    tail: CachePadded<AtomicUsize>,
}

// SAFETY: the slots are handed over by the head/tail protocol of the contract; T: Send.
unsafe impl<T: Send> Sync for RingShared<T> {}
// SAFETY: as above.
unsafe impl<T: Send> Send for RingShared<T> {}

impl<T> Drop for RingShared<T> {
    fn drop(&mut self) {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        let mut i = head;
        while i != tail {
            // SAFETY: slots in [head, tail) hold initialised values that were never read out.
            self.buf[i & self.mask].with_mut(|p| unsafe { (*p).assume_init_drop() });
            i = i.wrapping_add(1);
        }
    }
}

/// Prefaulted: the slots of a fresh ring are uninitialised heap that nothing has touched,
/// so the callback's first push or pop in each page would fault on the audio thread. Every page is touched here, by
/// the thread that creates the ring (control, never the callback): a volatile zero byte once a stride of slots, and
/// the whole last slot.
#[cfg(not(loom))]
fn prefault_slots<T>(buf: &[UnsafeCell<MaybeUninit<T>>]) {
    let size = core::mem::size_of::<T>();
    if size == 0 {
        return;
    }
    for i in crate::prefault::prefault_points(buf.len(), size) {
        // SAFETY: the ring is not shared yet (no handle exists), so this is the only access; a slot is MaybeUninit<T>
        // storage of `size` bytes, in which zero bytes are valid.
        buf[i].with_mut(|p| unsafe { crate::prefault::prefault_raw(p.cast::<u8>(), size) });
    }
}

/// A single-producer single-consumer ring of `capacity` entries (rounded up to a power of two). Its slots are
/// prefaulted on the creating thread.
pub fn ring<T: Send>(capacity: usize) -> (Producer<T>, Consumer<T>) {
    let cap = capacity.max(1).next_power_of_two();
    let buf: Box<[UnsafeCell<MaybeUninit<T>>]> = (0..cap)
        .map(|_| UnsafeCell::new(MaybeUninit::uninit()))
        .collect();
    #[cfg(not(loom))]
    prefault_slots(&buf);
    let shared = Arc::new(RingShared {
        buf,
        mask: cap - 1,
        head: CachePadded(AtomicUsize::new(0)),
        tail: CachePadded(AtomicUsize::new(0)),
    });
    (
        Producer {
            shared: shared.clone(),
            tail: 0,
            head_cache: 0,
            _one_end: PhantomData,
        },
        Consumer {
            shared,
            head: 0,
            tail_cache: 0,
            _one_end: PhantomData,
        },
    )
}

/// Makes a ring end `Send` but not `Sync` (`Cell<()>` is `Send + !Sync`, zero-sized): a shared reference to an end
/// can never cross a thread, so its one owner uses it through `&mut` (the *Rings* contract above).
type OneEnd = PhantomData<core::cell::Cell<()>>;

/// The producing end of a [`ring`]: exactly one per ring, `Send` but neither `Clone` nor `Sync`.
///
/// ```
/// fn send<T: Send>() {}
/// send::<runecraft_core::handoff::Producer<u64>>();
/// send::<runecraft_core::handoff::Consumer<u64>>();
/// ```
/// Not `Sync`:
/// ```compile_fail,E0277
/// fn sync<T: Sync>() {}
/// sync::<runecraft_core::handoff::Producer<u64>>();
/// ```
/// Not `Clone`:
/// ```compile_fail,E0277
/// fn clone<T: Clone>() {}
/// clone::<runecraft_core::handoff::Producer<u64>>();
/// ```
/// The consumer is neither:
/// ```compile_fail,E0277
/// fn sync<T: Sync>() {}
/// sync::<runecraft_core::handoff::Consumer<u64>>();
/// ```
/// ```compile_fail,E0277
/// fn clone<T: Clone>() {}
/// clone::<runecraft_core::handoff::Consumer<u64>>();
/// ```
pub struct Producer<T> {
    shared: Arc<RingShared<T>>,
    tail: usize,
    head_cache: usize,
    _one_end: OneEnd,
}

impl<T: Send> Producer<T> {
    /// The ring's slot count (a power of two).
    pub fn capacity(&self) -> usize {
        self.shared.mask + 1
    }

    /// Whether a push would succeed now.
    #[inline]
    pub fn has_room(&mut self) -> bool {
        if self.tail.wrapping_sub(self.head_cache) <= self.shared.mask {
            return true;
        }
        self.head_cache = self.shared.head.load(Ordering::Acquire);
        self.tail.wrapping_sub(self.head_cache) <= self.shared.mask
    }

    /// Pushes, or gives the value back when the ring is full (never blocks, never allocates).
    #[inline]
    pub fn push(&mut self, v: T) -> Result<(), T> {
        if !self.has_room() {
            return Err(v);
        }
        let slot = &self.shared.buf[self.tail & self.shared.mask];
        // SAFETY: the slot is outside [head, tail): the consumer released it (Acquire on head above), and only this
        // unique producer writes it.
        slot.with_mut(|p| unsafe { (*p).write(v) });
        self.tail = self.tail.wrapping_add(1);
        self.shared.tail.store(self.tail, Ordering::Release);
        Ok(())
    }

    /// Whether `n` entries fit now (the consumer's head re-read only when the cached one is not enough).
    #[inline]
    fn has_room_for(&mut self, n: usize) -> bool {
        let cap = self.shared.mask + 1;
        if n > cap {
            return false;
        }
        if self.tail.wrapping_sub(self.head_cache) <= cap - n {
            return true;
        }
        self.head_cache = self.shared.head.load(Ordering::Acquire);
        self.tail.wrapping_sub(self.head_cache) <= cap - n
    }

    /// Pushes every value of `vs` in **one publication**, or none (a flush is one ring entry as the
    /// consumer sees it). With room for all of them, each is written to its slot and then `tail` is stored **once**
    /// (Release), so the consumer's Acquire load of `tail` sees none of them or all of them: a consumer that drains
    /// ([`Consumer::drain`]) takes the whole batch in one drain. False, with nothing written, when the ring has no room
    /// for all of `vs`. Never blocks, never allocates.
    ///
    /// **The caller bounds the batch by the ring** (`vs.len() <= capacity`, a `debug_assert`): a larger batch could
    /// never be one publication, so a caller that retried it would wait for room that never comes. It is still
    /// refused (false, nothing written) in a release build. The graph crate's control sends a batch over the ring
    /// straight to its full-ring path, and bounds its own handoff batches far lower.
    #[inline]
    pub fn push_all(&mut self, vs: &[T]) -> bool
    where
        T: Copy,
    {
        debug_assert!(
            vs.len() <= self.capacity(),
            "a batch of {} over the ring's {}: it can never be one publication",
            vs.len(),
            self.capacity()
        );
        if !self.has_room_for(vs.len()) {
            return false;
        }
        for (i, &v) in vs.iter().enumerate() {
            let slot = &self.shared.buf[self.tail.wrapping_add(i) & self.shared.mask];
            // SAFETY: the slots tail .. tail + len are outside [head, tail): the consumer released them (Acquire on
            // head in `has_room_for`), and only this unique producer writes them. The consumer reads none of them
            // before the one tail store below (Release), which publishes them together.
            slot.with_mut(|p| unsafe { (*p).write(v) });
        }
        self.tail = self.tail.wrapping_add(vs.len());
        self.shared.tail.store(self.tail, Ordering::Release);
        true
    }

    /// **A mutant, for the loom model only**: [`push_all`](Self::push_all) as one publication per
    /// entry (a [`push`](Self::push) each: the flush before the batch). `loom_handoff.rs` keeps it as a
    /// `should_panic` model: loom must find the drain that sees part of the batch. Compiled only under `cfg(loom)`.
    #[cfg(loom)]
    #[doc(hidden)]
    pub fn push_all_per_entry_mutant(&mut self, vs: &[T]) -> bool
    where
        T: Copy,
    {
        if !self.has_room_for(vs.len()) {
            return false;
        }
        for &v in vs {
            assert!(self.push(v).is_ok(), "the room was checked");
        }
        true
    }
}

/// The consuming end of a [`ring`]: exactly one per ring, `Send` but neither `Clone` nor `Sync` (doc-tests on
/// [`Producer`]).
pub struct Consumer<T> {
    shared: Arc<RingShared<T>>,
    head: usize,
    tail_cache: usize,
    _one_end: OneEnd,
}

impl<T: Send> Consumer<T> {
    /// Pops the oldest entry (never blocks, never allocates). A loop of pops reloads `tail` whenever it catches up, so
    /// it can chase a producer that keeps publishing: the callback drains with [`drain`](Self::drain).
    #[inline]
    pub fn pop(&mut self) -> Option<T> {
        if self.head == self.tail_cache {
            self.tail_cache = self.shared.tail.load(Ordering::Acquire);
            if self.head == self.tail_cache {
                return None;
            }
        }
        let v = self.read_head();
        self.release();
        Some(v)
    }

    /// The entries published when the drain begins, oldest first, as an iterator: **one** Acquire load of `tail`, then
    /// `[head, tail)` as it was then, so at most [`capacity`](Producer::capacity) entries however fast the producer
    /// keeps publishing (the *Rings* contract: a bounded drain). Each batch of [`Producer::push_all`] is in it whole or
    /// not at all. Each entry is moved out of its slot by [`Drain::next`]; **`head` is stored once**, when the iterator
    /// is dropped (the end of the caller's `for` loop), so no slot goes back to the producer until every entry the
    /// drain took is out of the ring. Entries the iterator is dropped before reaching stay in the ring. Never blocks,
    /// never allocates.
    #[inline]
    pub fn drain(&mut self) -> Drain<'_, T> {
        self.tail_cache = self.shared.tail.load(Ordering::Acquire);
        Drain {
            end: self.tail_cache,
            start: self.head,
            ring: self,
        }
    }

    /// **A mutant, for the loom model only** (A (i)): [`drain`](Self::drain) with the
    /// `head` store moved before the reads (it hands `[head, tail)` back at once, then reads it). `loom_handoff.rs` keeps
    /// it as a `should_panic` model: loom must find the producer's write into a slot the drain has not read yet.
    /// Compiled only under `cfg(loom)`.
    #[cfg(loom)]
    #[doc(hidden)]
    pub fn drain_head_first_mutant(&mut self) -> Drain<'_, T> {
        self.tail_cache = self.shared.tail.load(Ordering::Acquire);
        self.shared.head.store(self.tail_cache, Ordering::Release);
        Drain {
            end: self.tail_cache,
            start: self.head,
            ring: self,
        }
    }

    /// Moves the entry at `head` out of its slot and advances the local `head`. The slot is **not** handed back:
    /// [`release`](Self::release) does that. The caller has seen `head != tail` on a `tail` it loaded.
    #[inline]
    fn read_head(&mut self) -> T {
        let slot = &self.shared.buf[self.head & self.shared.mask];
        // SAFETY: the slot is inside [head, tail): the producer published it (Acquire on tail, by the caller), and only
        // this unique consumer reads it. The producer cannot reuse it before a later `release` stores a head past it
        // (Release), which happens after this read: the read is a move out, so nothing refers to the slot after it.
        let v = slot.with(|p| unsafe { (*p).assume_init_read() });
        self.head = self.head.wrapping_add(1);
        v
    }

    /// Hands every slot read so far back to the producer: one Release store of the local `head`, which the producer
    /// reads (Acquire) before it writes any of them again.
    #[inline]
    fn release(&mut self) {
        self.shared.head.store(self.head, Ordering::Release);
    }
}

impl<T> Drop for Consumer<T> {
    /// A [`Drain`] that was leaked (`mem::forget`, safe Rust) never stored its `head`: the entries it moved out would
    /// still look published to `RingShared`'s drop, which would drop them a second time. The consumer's own drop
    /// stores the local `head` first, so the ring's drop sees exactly the entries never read.
    fn drop(&mut self) {
        self.shared.head.store(self.head, Ordering::Release);
    }
}

/// [`Consumer::drain`]: the entries up to the `tail` loaded when it began. Its drop stores `head` once (Release) for
/// every entry it took.
pub struct Drain<'a, T: Send> {
    ring: &'a mut Consumer<T>,
    end: usize,
    /// `head` when the drain began: the drop stores only if the drain took something.
    start: usize,
}

impl<T: Send> Iterator for Drain<'_, T> {
    type Item = T;

    #[inline]
    fn next(&mut self) -> Option<T> {
        if self.ring.head == self.end {
            return None;
        }
        Some(self.ring.read_head())
    }
}

impl<T: Send> Drop for Drain<'_, T> {
    /// The drain's one `head` store (Release), after every entry it took was moved out (*Rings* contract).
    #[inline]
    fn drop(&mut self) {
        if self.ring.head != self.start {
            self.ring.release();
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The owner word
// ---------------------------------------------------------------------------------------------------------------------

const IDLE: u8 = 0;
const IN_CYCLE: u8 = 1;
const CONTROL: u8 = 2;

/// Who owns the callback context: `Idle`, `InCycle` (the callback) or `Control`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// Nobody holds it.
    Idle,
    /// The callback holds it for one cycle.
    InCycle,
    /// Control holds it (the device is stopped).
    Control,
}

/// The callback context behind the owner word.
pub struct Exclusive<T> {
    owner: AtomicU8,
    late: CounterU64,
    value: UnsafeCell<T>,
}

// SAFETY: T is reached only through a guard, and the owner word admits one guard at a time (contract).
unsafe impl<T: Send> Sync for Exclusive<T> {}
// SAFETY: as above.
unsafe impl<T: Send> Send for Exclusive<T> {}

/// A callback cycle found the word at `Control`: it must zero its output and return (the call was counted).
#[derive(Debug, PartialEq, Eq)]
pub struct Late;

impl<T: Send> Exclusive<T> {
    /// A new context, starting `Idle`.
    pub fn new(value: T) -> Exclusive<T> {
        Exclusive {
            owner: AtomicU8::new(IDLE),
            late: CounterU64::new(0),
            value: UnsafeCell::new(value),
        }
    }

    /// A new shared context (the `Arc` of this module's facade: `std`, or `loom` under `cfg(loom)`).
    pub fn new_shared(value: T) -> Arc<Exclusive<T>> {
        Arc::new(Exclusive::new(value))
    }

    /// The callback's entry: `compare_exchange(Idle, InCycle, Acquire)`. `Err(Late)` (counted) when control owns it.
    #[inline]
    pub fn enter(&self) -> Result<CycleGuard<'_, T>, Late> {
        match self
            .owner
            .compare_exchange(IDLE, IN_CYCLE, Ordering::Acquire, Ordering::Relaxed)
        {
            Ok(_) => Ok(CycleGuard {
                ex: self,
                _not_send: PhantomData,
            }),
            Err(_) => {
                #[cfg(any(loom, target_has_atomic = "64"))]
                self.late.fetch_add(1, Ordering::Relaxed);
                #[cfg(all(not(loom), not(target_has_atomic = "64")))]
                self.late.fetch_add_one(Ordering::Relaxed);
                Err(Late)
            }
        }
    }

    /// Control's claim on its tick: `compare_exchange(Idle, Control, Acquire)`. None while a cycle runs (try the next
    /// tick; control never waits) or when control already holds it.
    pub fn claim(this: &Arc<Self>) -> Option<ControlGuard<T>> {
        this.owner
            .compare_exchange(IDLE, CONTROL, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| ControlGuard { ex: this.clone() })
    }

    /// Late IOProc calls seen so far (a device-thread counter).
    pub fn late_calls(&self) -> u64 {
        self.late.load(Ordering::Relaxed)
    }

    /// A snapshot of the owner word (diagnostics and tests only; it can change right after).
    pub fn owner(&self) -> Owner {
        match self.owner.load(Ordering::Relaxed) {
            IDLE => Owner::Idle,
            IN_CYCLE => Owner::InCycle,
            _ => Owner::Control,
        }
    }

    /// The value, for the last owner of the `Arc` (teardown after AudioDeviceDestroyIOProcID).
    pub fn into_inner(self) -> T {
        self.value.with_mut(|p| {
            // SAFETY: by value: no guard can exist (they borrow self or hold an Arc to it).
            unsafe { ptr::read(p) }
        })
    }
}

/// The callback's ownership of the context for one cycle; drop stores `Idle` (Release).
pub struct CycleGuard<'a, T> {
    ex: &'a Exclusive<T>,
    _not_send: PhantomData<*const ()>,
}

impl<T> CycleGuard<'_, T> {
    /// Runs `f` on the context, which this guard holds alone.
    #[inline]
    pub fn with<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: the owner word is InCycle and this is its only guard; &mut self makes the borrow unique.
        self.ex.value.with_mut(|p| f(unsafe { &mut *p }))
    }
}

impl<T> Drop for CycleGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        // Mutation (`mutant_handover_relaxed`): the hand-off publishes Relaxed, so the next
        // owner may not see this cycle's writes (a plan-addressed ring's consumer seek); `loom_stream_ring.rs`'s
        // one-writer model must find the race.
        let order = if cfg!(mutant_handover_relaxed) {
            Ordering::Relaxed
        } else {
            Ordering::Release
        };
        self.ex.owner.store(IDLE, order);
    }
}

/// Control's ownership of the context while the device is stopped; drop stores `Idle` (Release), which control does
/// just before `AudioDeviceStart`.
pub struct ControlGuard<T> {
    ex: Arc<Exclusive<T>>,
}

impl<T> ControlGuard<T> {
    /// Runs `f` on the context, which this guard holds alone.
    pub fn with<R>(&mut self, f: impl FnOnce(&mut T) -> R) -> R {
        // SAFETY: the owner word is Control and this is its only guard; &mut self makes the borrow unique.
        self.ex.value.with_mut(|p| f(unsafe { &mut *p }))
    }
}

impl<T> Drop for ControlGuard<T> {
    fn drop(&mut self) {
        let order = if cfg!(mutant_handover_relaxed) {
            Ordering::Relaxed
        } else {
            Ordering::Release
        };
        self.ex.owner.store(IDLE, order);
    }
}

#[cfg(test)]
mod sas057_tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;

    #[test]
    fn dropping_publisher_while_taker_holds_peek_is_sound_and_frees_on_taker_drop() {
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        #[derive(Clone)]
        struct Counted(u64);
        impl Drop for Counted {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::Relaxed);
            }
        }
        DROPS.store(0, Ordering::Relaxed);

        let (mut publ, mut taker) = mailbox::<Counted, u64>(4);
        publ.publish(Counted(42), 99);
        let peek = taker.peek().expect("parcel present");
        // Drop Publisher while Taker still holds an active Peek reference.
        drop(publ);
        assert_eq!(peek.header().0, 42);
        assert_eq!(DROPS.load(Ordering::Relaxed), 0);
        let _ = peek;
        taker.end_cycle();
        drop(taker);
        assert_eq!(DROPS.load(Ordering::Relaxed), 1);
    }

    /// For Miri (`cargo +nightly miri test -p runecraft-core last_read`): it reports the free as a data race when the
    /// publisher learns only through a `Relaxed` read that the taker is gone. Nothing else here orders the two threads.
    #[test]
    #[cfg(feature = "std")]
    fn the_takers_last_read_is_over_before_its_header_is_freed() {
        let (mut publ, mut taker) = mailbox::<u64, u64>(4);
        publ.publish(7, 1);
        let reader = std::thread::spawn(move || {
            assert_eq!(taker.peek().map(|peek| *peek.header()), Some(7));
        });
        while Arc::strong_count(&publ.shared) != 1 {
            std::thread::yield_now();
        }
        drop(publ);
        reader.join().unwrap();
    }

    #[test]
    fn clear_drop_list_with_unrelated_guard_keeps_pinned_peek_alive() {
        static DROPS: AtomicUsize = AtomicUsize::new(0);
        #[derive(Clone)]
        struct Counted(u64);
        impl Drop for Counted {
            fn drop(&mut self) {
                DROPS.fetch_add(1, Ordering::Relaxed);
            }
        }
        DROPS.store(0, Ordering::Relaxed);

        let (mut publ, mut taker) = mailbox::<Counted, u64>(4);
        let dummy = Exclusive::new_shared(());
        let unrelated_guard = Exclusive::claim(&dummy).expect("dummy guard");

        publ.publish(Counted(77), 123);
        let peek = taker.peek().expect("parcel present");
        let settled = publ.settle().expect("settle fits");
        assert!(matches!(settled, Settled::Retracted(Counted(77), 123)));
        // Calling clear_drop_list with an unrelated ControlGuard must NOT free the pinned header.
        publ.clear_drop_list(&unrelated_guard);
        assert_eq!(peek.header().0, 77);
        // After the cycle ends, reclaim/clear_drop_list frees it cleanly.
        let _ = peek;
        taker.end_cycle();
        assert_eq!(publ.reclaim(), 0);
        drop(settled);
        drop(taker);
        drop(publ);
        assert_eq!(DROPS.load(Ordering::Relaxed), 2);
    }
}
