//! The capture handoff between the input IOProc (producer) and the capture thread (the
//! consumer), and the take-epoch req/ack word pair between control and the input IOProc.
//!
//! # SAFETY contract of this section (in addition to the module's)
//!
//! **The frame ring** ([`CaptureShared`]). `cap` interleaved f32 samples (`frames × channels`) in one wired anonymous
//! mapping (the stream ring's storage: [`crate::os::LockedRegion`]; plain loom cells under `cfg(loom)`), addressed by
//! a monotonic **sample counter**: sample `s` lives in slot `s % cap`. Two words, both `AtomicU64`:
//! - `tail` (the producer, Release): samples published. The producer writes slots only for samples
//!   `tail <= s < head + cap` (head loaded with Acquire), and stores `tail` after them.
//! - `head` (the consumer, Release): samples consumed. The consumer reads slots only for samples `head <= s < tail`
//!   (tail loaded with Acquire), and stores `head` after its last read of them.
//!
//! So a slot is written only after the consumer released it and read only after the producer published it: the
//! Lamport SPSC argument of the module's *Rings*, with a bulk copy per side. Each end is a unique handle
//! ([`CaptureProducer`], [`CaptureConsumer`]; `Send`, neither `Sync` nor `Clone`), so there is one producer and one
//! consumer. Control holds the shared `Arc<CaptureShared>` for the epoch words and the gauges, which touch no slot.
//!
//! **The stamp ring** is the module's [`ring`] of [`BlockStamp`]s (4,096 entries).
//!
//! **One block, both rings or neither.** [`CaptureProducer::begin`] checks the stamp ring's room **and** the frame
//! ring's room before it hands out a [`BlockWriter`]; nothing is published until [`BlockWriter::commit`], which
//! stores the frame `tail` first (Release) and then pushes the stamp (its own Release `tail`). A writer dropped without
//! a commit publishes nothing. So a consumer that pops a stamp (Acquire) sees every one of its frames: the frame
//! `tail` store is sequenced before the stamp's publication, and the consumer's Acquire of the stamp ring's `tail`
//! synchronises with it, so its later Acquire load of the frame `tail` returns at least the value stored with the
//! block (coherence). The stamp's frames are then exactly the next `stamp.frames × channels` samples at `head`.
//!
//! **The take epoch** (a request word and an ack word). `req` is control's (Release). Each IOProc block is one
//! [`BlockCycle`] ([`CaptureProducer::cycle`]): it loads `req` **once** (Acquire), the block's stamp is tagged with it,
//! the block's reservation and commit borrow the cycle, and the cycle's drop stores `ack = req` (Release). So the order
//! "epoch once, pushes, ack" is structural in the shipped code, and the loom model drives the same `cycle`. Control's Acquire load of `ack` ([`CaptureShared::acked`])
//! that returns the stop's epoch **or any later one** ([`CaptureShared::acked_at_least`], a wrapping distance:
//! a stop followed by a start before the next block is acknowledged only as the start) therefore happens after
//! every push of every block that loaded an earlier epoch (one IO thread, program order, then the Release/Acquire
//! pair), and no later block can load an earlier epoch (coherence of `req`). So a stop that has seen its ack has every
//! block of the take published, and no block of it can follow.
//!
//! **The take's bounds**. The cycle records, Relaxed, before its ack, the `mSampleTime` of the take's
//! first block and the end (`mSampleTime + frames`) of its latest block, captured or dropped, each packed with the low
//! 16 bits of the epoch in one `AtomicU64` (no torn pair), in one of two slots by take parity. Control reads them after
//! the stop's ack.
//! The loom model (`tests/loom_capture.rs`) checks the shipped code and fails two mutants: a `Relaxed` ack, and a
//! commit that publishes the stamp before the frames.
//!
//! N1: the producer's calls are loads, stores, and a bounded copy into wired memory: no allocation, lock or syscall.
//! The rings are allocated and freed by control, never by the IOProc (freed only after
//! `AudioDeviceDestroyIOProcID` has returned).

use super::{Consumer, Producer, StreamStorage, ring};
use std::marker::PhantomData;

#[cfg(loom)]
use loom::sync::Arc;
#[cfg(loom)]
use loom::sync::atomic::{AtomicU32, AtomicU64, Ordering};
#[cfg(not(loom))]
use std::sync::Arc;
#[cfg(not(loom))]
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// The stamp ring's entries (4,096, about 5.5 s of 64-frame blocks).
pub const STAMP_RING_ENTRIES: usize = 4096;

/// `BlockStamp::flags` bit 0: the IOProc saw a forward `mSampleTime` jump before this block (an input xrun; the
/// placement rule fills it from `sample_time`, never from this bit).
pub const STAMP_FORWARD_JUMP: u32 = 1 << 0;

/// One captured block's stamp: which take, where on the HAL's input timeline, and how many frames follow it
/// in the frame ring. 32 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockStamp {
    /// The take epoch the IOProc loaded for this block (odd = capturing).
    pub take_epoch: u32,
    /// `STAMP_*` bits.
    pub flags: u32,
    /// `inInputTime.mSampleTime` of the block's first frame, as an integer.
    pub sample_time: u64,
    /// `inInputTime.mHostTime` of the block's first frame (mach ticks, raw: no latency term).
    pub host_time: u64,
    /// Frames of this block in the frame ring (exactly these follow the stamp).
    pub frames: u32,
    /// **Diagnostic only:** frames not captured since the previous stamp that fitted (dropped blocks, skipped
    /// calls). Never used to place frames: placement reads `sample_time` alone.
    pub gap_frames: u32,
}

/// `BlockStamp::flags` bit 1: `mSampleTime` went backwards before this block (a device restart): the take ends with
/// `interrupted: "clockReset"` on the disk side.
pub const STAMP_CLOCK_RESET: u32 = 1 << 1;

const _: () = assert!(std::mem::size_of::<BlockStamp>() == 32);

/// What control, the producer and the consumer share. Only the two handles touch samples.
pub struct CaptureShared {
    storage: StreamStorage,
    /// Samples the ring holds (`frames × channels`).
    cap: u64,
    channels: usize,
    head: AtomicU64,
    tail: AtomicU64,
    /// The take epoch's request and ack words, in their own small allocation (a stop lane holds only this, never
    /// the ring's storage).
    ctl: Arc<TakeControl>,
    /// `frame << 16 | epoch & 0xffff` of the take's first block and of its latest block's end, in two slots by
    /// take parity (`(epoch >> 1) & 1`), so a take started at once after a stop never overwrites the stopped take's.
    take_head: [AtomicU64; 2],
    take_end: [AtomicU64; 2],
}

/// A superseded request word (its rings were replaced or closed) carries this bit, set
/// once by [`TakeControl::supersede`] with every exchange on the word failing from then on, so a stop through a stale
/// stopper is told [`StopAnswer::Stale`]. Epochs therefore stay below 2^31 (they rise by two a take).
pub const SUPERSEDED: u32 = 1 << 31;

/// Rings generations, process-wide, one per [`capture_rings`] call.
static GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// The take epoch's words, shared by the rings, the producer,
/// the consumer and any number of stop lanes ([`TakeControl`] handles). Every writer of `req` after the rings are
/// handed out uses a compare-and-swap (or the one `fetch_or` of [`supersede`](Self::supersede)), so the word is
/// linearizable: a take goes even exactly once, whoever ends it.
pub struct TakeControl {
    req: AtomicU32,
    ack: AtomicU32,
    generation: u64,
}

/// What a stop on the stop lane did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopAnswer {
    /// The exchange happened: the take ended now; its stop report will follow.
    Stopped,
    /// The take had already ended: its stop report is sent or will be sent.
    AlreadyEnded,
    /// The take's start is still queued: the start is cancelled (the word skips the epoch, `take − 1 → take + 1`), so
    /// the device thread answers its start as cancelled, starts nothing and sends no stop report.
    NotStarted,
    /// This lane's rings were replaced or closed (use the stopper of the latest rings), or `take`
    /// is not a take this word can know (even, or more than one start ahead).
    Stale,
}

impl TakeControl {
    /// The rings generation this word belongs to.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The requested epoch (the superseded bit masked off).
    pub fn requested(&self) -> u32 {
        self.req.load(Ordering::Relaxed) & !SUPERSEDED
    }

    /// Whether the rings were replaced or closed.
    pub fn superseded(&self) -> bool {
        self.req.load(Ordering::Acquire) & SUPERSEDED != 0
    }

    /// Marks the word superseded (once; every exchange fails from then on) and returns the last epoch, a skip
    /// included, for the successor rings to continue from.
    pub fn supersede(&self) -> u32 {
        self.req.fetch_or(SUPERSEDED, Ordering::AcqRel) & !SUPERSEDED
    }

    /// The stop lane: end take `take`, or cancel its pending start, never waiting (see [`StopAnswer`]). Release on a
    /// successful exchange, so the IOProc's Acquire load of the epoch sees it.
    pub fn stop(&self, take: u32) -> StopAnswer {
        if take & 1 == 0 || take & SUPERSEDED != 0 {
            return StopAnswer::Stale;
        }
        loop {
            let w = self.req.load(Ordering::Acquire);
            if w & SUPERSEDED != 0 {
                return StopAnswer::Stale;
            }
            let d = w.wrapping_sub(take) as i32;
            let (to, answer) = match d {
                0 => (take.wrapping_add(1), StopAnswer::Stopped),
                -1 => (take.wrapping_add(1), StopAnswer::NotStarted),
                d if d >= 1 => return StopAnswer::AlreadyEnded,
                _ => return StopAnswer::Stale,
            };
            if self
                .req
                .compare_exchange(w, to, Ordering::Release, Ordering::Relaxed)
                .is_ok()
            {
                return answer;
            }
            // The word moved (the device thread started or ended the take): decide again.
        }
    }
}

const BOUND_EPOCH_MASK: u64 = 0xffff;
/// The largest frame a take bound can carry (48 bits: 185 years at 48 kHz).
pub const BOUND_FRAME_MAX: u64 = (1 << 48) - 1;

#[inline]
fn pack_bound(epoch: u32, frame: u64) -> u64 {
    (frame.min(BOUND_FRAME_MAX) << 16) | (u64::from(epoch) & BOUND_EPOCH_MASK)
}

#[inline]
fn slot(epoch: u32) -> usize {
    ((epoch >> 1) & 1) as usize
}

#[inline]
fn unpack_bound(w: u64, epoch: u32) -> Option<u64> {
    (w != 0 && w & BOUND_EPOCH_MASK == u64::from(epoch) & BOUND_EPOCH_MASK).then_some(w >> 16)
}

// SAFETY: the slots are reached only through the unique producer and consumer handles, under the head/tail protocol of
// the section's contract; every word is an atomic.
unsafe impl Send for CaptureShared {}
// SAFETY: as above: `&CaptureShared` alone (control's handle) touches only atomics.
unsafe impl Sync for CaptureShared {}

#[cfg(target_pointer_width = "64")]
const MAX_CAPTURE_FRAMES: usize = 1usize << 40;
#[cfg(not(target_pointer_width = "64"))]
const MAX_CAPTURE_FRAMES: usize = usize::MAX / 8;

/// Maximum interleaved channel count supported by [`capture_rings`] (MADI / Dante / RAVENNA interfaces).
pub const MAX_CAPTURE_CHANNELS: usize = 256;

/// A capture ring of `frames` frames × `channels` interleaved channels (both at least 1), zero-filled and wired if
/// `mlock` allows (else usable unwired: [`CaptureShared::is_wired`]), and a stamp ring of `stamps` entries (rounded up
/// to a power of two). Control calls it when the input device opens, before `AudioDeviceStart`, never the IOProc.
pub fn capture_rings(
    frames: usize,
    channels: usize,
    stamps: usize,
) -> Result<(CaptureProducer, CaptureConsumer, Arc<CaptureShared>), crate::os::MapError> {
    let frames = frames.clamp(1, MAX_CAPTURE_FRAMES);
    let channels = channels.clamp(1, MAX_CAPTURE_CHANNELS);
    let slots = frames.checked_mul(channels).ok_or(crate::os::MapError {
        bytes: usize::MAX,
        errno: libc::ENOMEM,
    })?;
    let shared = Arc::new(CaptureShared {
        storage: StreamStorage::new(slots)?,
        cap: slots as u64,
        channels,
        head: AtomicU64::new(0),
        tail: AtomicU64::new(0),
        ctl: Arc::new(TakeControl {
            req: AtomicU32::new(0),
            ack: AtomicU32::new(0),
            generation: GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        }),
        take_head: [AtomicU64::new(0), AtomicU64::new(0)],
        take_end: [AtomicU64::new(0), AtomicU64::new(0)],
    });
    let (stamp_tx, stamp_rx) = ring::<BlockStamp>(stamps);
    Ok((
        CaptureProducer {
            shared: shared.clone(),
            stamps: stamp_tx,
            tail: 0,
            head_cache: 0,
            _one_end: PhantomData,
        },
        CaptureConsumer {
            shared: shared.clone(),
            stamps: stamp_rx,
            head: 0,
            _one_end: PhantomData,
        },
        shared,
    ))
}

impl CaptureShared {
    /// Frames the frame ring holds.
    pub fn capacity_frames(&self) -> u64 {
        self.cap / self.channels as u64
    }

    /// The interleaved channels per frame.
    pub fn channels(&self) -> usize {
        self.channels
    }

    /// The bytes of frame memory (what a memory budget counts).
    pub fn bytes(&self) -> u64 {
        self.cap * 4
    }

    /// Whether `mlock` wired the frame ring (false under loom).
    pub fn is_wired(&self) -> bool {
        #[cfg(not(loom))]
        {
            self.storage.wire.is_ok() && self.storage.region.is_locked()
        }
        #[cfg(loom)]
        {
            false
        }
    }

    /// Why `mlock` refused, if it did.
    #[cfg(not(loom))]
    pub fn lock_error(&self) -> Option<crate::os::LockError> {
        self.storage.wire.err()
    }

    /// *(Test seam)* The minor faults taken by reading one byte every 4 KiB of the frame ring: 0 once
    /// it is wired, or (unwired) once `StreamStorage::new` has prefaulted it.
    #[cfg(not(loom))]
    #[doc(hidden)]
    pub fn faults_reading_pages(&self) -> u64 {
        // SAFETY: the ring's slots are `cap` initialised f32s from `base` (the region lives as long as self); a byte
        // read races no store (no producer exists while a test calls this before any cycle).
        unsafe {
            crate::os::faults_reading_raw(
                self.storage.base.cast::<u8>().cast_const(),
                self.cap as usize * 4,
            )
        }
    }

    /// Frames published and not yet consumed (a gauge).
    pub fn fill_frames(&self) -> u64 {
        let t = self.tail.load(Ordering::Acquire);
        let h = self.head.load(Ordering::Acquire);
        t.saturating_sub(h) / self.channels as u64
    }

    /// Control: start or stop a take by storing a new epoch (odd = capturing, even = not). Release.
    pub fn request_epoch(&self, epoch: u32) {
        self.ctl.req.store(epoch, Ordering::Release);
    }

    /// The take epoch's words alone (a stop lane holds this, never the ring).
    pub fn control(&self) -> Arc<TakeControl> {
        self.ctl.clone()
    }

    /// The stop lane. Stops take `take` (odd) with
    /// `compare_exchange(take, take + 1)` (Release on success, so the IOProc's Acquire load of the epoch sees it), from
    /// control directly, so a stop never queues behind the device thread's commands or HAL reads. The device thread's
    /// own ends of a take ([`request_end`](Self::request_end)) use the same exchange: whoever wins, the epoch goes even
    /// exactly once. False when `take` is even or is no longer the requested epoch (the take already ended).
    pub fn request_stop(&self, take: u32) -> bool {
        take & 1 == 1
            && self
                .ctl
                .req
                .compare_exchange(
                    take,
                    take.wrapping_add(1),
                    Ordering::Release,
                    Ordering::Relaxed,
                )
                .is_ok()
    }

    /// The device thread's end of the open take, if one is open: the same exchange as
    /// [`request_stop`](Self::request_stop). Returns the even epoch on success.
    pub fn request_end(&self) -> Option<u32> {
        let e = self.ctl.req.load(Ordering::Relaxed);
        self.request_stop(e).then(|| e.wrapping_add(1))
    }

    /// The device thread's start of a take: `compare_exchange(even, even + 1)`. False when a take is open.
    pub fn request_start(&self, from: u32) -> bool {
        from & 1 == 0
            && self
                .ctl
                .req
                .compare_exchange(
                    from,
                    from.wrapping_add(1),
                    Ordering::Release,
                    Ordering::Relaxed,
                )
                .is_ok()
    }

    /// The epoch control last requested.
    pub fn requested(&self) -> u32 {
        self.ctl.requested()
    }

    /// The epoch the IOProc last acknowledged (Acquire: every push of every block before the ack is visible).
    pub fn acked(&self) -> u32 {
        self.ctl.ack.load(Ordering::Acquire)
    }

    /// Whether the IOProc has acknowledged `epoch` **or a later one** (wrapping distance, so a stop followed at once
    /// by a start, acknowledged only as the start, still completes).
    pub fn acked_at_least(&self, epoch: u32) -> bool {
        (self.acked().wrapping_sub(epoch) as i32) >= 0
    }

    /// `mSampleTime` of take `epoch`'s first block (captured or dropped), while its slot still holds that take
    /// (the next take of the same parity, two takes later, reuses it). Read it once the take's stop was acknowledged.
    pub fn take_head(&self, epoch: u32) -> Option<u64> {
        unpack_bound(self.take_head[slot(epoch)].load(Ordering::Relaxed), epoch)
    }

    /// The end (`mSampleTime + frames`) of take `epoch`'s latest block (captured or dropped), as [`take_head`].
    ///
    /// [`take_head`]: Self::take_head
    pub fn take_end(&self, epoch: u32) -> Option<u64> {
        unpack_bound(self.take_end[slot(epoch)].load(Ordering::Relaxed), epoch)
    }
}

/// Makes an end `Send` but not `Sync` (as the module's rings).
type OneEnd = PhantomData<std::cell::Cell<()>>;

/// The producing end: the input IOProc's. Unique; `Send`, neither `Sync` nor `Clone`.
///
/// ```compile_fail,E0277
/// fn sync<T: Sync>() {}
/// sync::<runecraft_rt::handoff::CaptureProducer>();
/// ```
/// ```compile_fail,E0277
/// fn clone<T: Clone>() {}
/// clone::<runecraft_rt::handoff::CaptureProducer>();
/// ```
pub struct CaptureProducer {
    shared: Arc<CaptureShared>,
    stamps: Producer<BlockStamp>,
    tail: u64,
    head_cache: u64,
    _one_end: OneEnd,
}

impl CaptureProducer {
    /// The state shared with the consumer.
    pub fn shared(&self) -> &CaptureShared {
        &self.shared
    }

    /// One IOProc block: loads the take epoch **once** (Acquire); the block's reservation and commit
    /// borrow the cycle; its drop acknowledges the epoch (Release), after every push of the block.
    #[inline]
    pub fn cycle(&mut self) -> BlockCycle<'_> {
        let epoch = self.shared.ctl.req.load(Ordering::Acquire);
        BlockCycle {
            p: self,
            epoch,
            ack: true,
        }
    }

    /// Frames the frame ring has room for now.
    #[inline]
    pub fn room_frames(&mut self) -> u64 {
        self.head_cache = self.shared.head.load(Ordering::Acquire);
        (self.shared.cap - (self.tail - self.head_cache)) / self.shared.channels as u64
    }

    /// Whether the stamp ring has room for one stamp now.
    #[inline]
    pub fn stamp_room(&mut self) -> bool {
        self.stamps.has_room()
    }

    /// Reserve one block of `frames` frames, **only if both rings have room**; `None` otherwise, with nothing
    /// written (the caller drops the block whole and counts it). Never blocks, never allocates.
    #[inline]
    pub fn begin(&mut self, frames: u32) -> Option<BlockWriter<'_>> {
        let n = u64::from(frames) * self.shared.channels as u64;
        if n > self.shared.cap {
            return None;
        }
        if !self.stamps.has_room() {
            return None;
        }
        let cap = self.shared.cap;
        if cap - (self.tail - self.head_cache) < n {
            self.head_cache = self.shared.head.load(Ordering::Acquire);
            if cap - (self.tail - self.head_cache) < n {
                return None;
            }
        }
        let at = self.tail;
        Some(BlockWriter {
            p: self,
            at,
            end: at + n,
        })
    }

    /// **A mutant** (`--cfg mutant_capture_frames_without_stamp`): the block's frames are published
    /// when the frame ring has room even though the stamp ring has none, so frames arrive with no stamp. Never in a
    /// normal build.
    #[cfg(mutant_capture_frames_without_stamp)]
    #[doc(hidden)]
    pub fn begin_frames_first_mutant(&mut self, frames: u32) -> Option<BlockWriter<'_>> {
        let n = u64::from(frames) * self.shared.channels as u64;
        let cap = self.shared.cap;
        self.head_cache = self.shared.head.load(Ordering::Acquire);
        if n > cap || cap - (self.tail - self.head_cache) < n {
            return None;
        }
        let at = self.tail;
        Some(BlockWriter {
            p: self,
            at,
            end: at + n,
        })
    }
}

/// One IOProc block's handoff (see [`CaptureProducer::cycle`]). Dropping it is the block's ack.
pub struct BlockCycle<'a> {
    p: &'a mut CaptureProducer,
    epoch: u32,
    ack: bool,
}

impl BlockCycle<'_> {
    /// The epoch loaded for this block (odd = a take is open).
    #[inline]
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Whether a take is open in this block (the epoch is odd).
    #[inline]
    pub fn capturing(&self) -> bool {
        self.epoch & 1 == 1
    }

    /// [`CaptureProducer::begin`] within this block (both rings or neither).
    #[inline]
    pub fn begin(&mut self, frames: u32) -> Option<BlockWriter<'_>> {
        self.p.begin(frames)
    }

    /// The mutant's reservation (see [`CaptureProducer::begin_frames_first_mutant`]).
    #[cfg(mutant_capture_frames_without_stamp)]
    #[doc(hidden)]
    pub fn begin_frames_first_mutant(&mut self, frames: u32) -> Option<BlockWriter<'_>> {
        self.p.begin_frames_first_mutant(frames)
    }

    /// Record the take's bounds for this block (call only while capturing): `head` on the take's first block,
    /// `end` = this block's `mSampleTime + frames`. Relaxed: the cycle's ack publishes them.
    #[inline]
    pub fn note_bounds(&self, head: Option<u64>, end: u64) {
        let sh = &self.p.shared;
        let i = slot(self.epoch);
        if let Some(h) = head {
            sh.take_head[i].store(pack_bound(self.epoch, h), Ordering::Relaxed);
        }
        sh.take_end[i].store(pack_bound(self.epoch, end), Ordering::Relaxed);
    }

    /// **A mutant, for the loom model only**: the block's ack stored `Relaxed`, so its pushes are not ordered before
    /// it. `loom_capture.rs` must find the stop that misses the take's tail.
    #[cfg(loom)]
    #[doc(hidden)]
    pub fn ack_relaxed_mutant(mut self) {
        self.ack = false;
        self.p.shared.ctl.ack.store(self.epoch, Ordering::Relaxed);
    }
}

impl Drop for BlockCycle<'_> {
    /// The block's ack (Release), after every push the block made (they borrowed the cycle).
    #[inline]
    fn drop(&mut self) {
        if self.ack {
            self.p.shared.ctl.ack.store(self.epoch, Ordering::Release);
        }
    }
}

/// One reserved block: write its samples (interleaved) in order, then [`commit`](Self::commit) it with its stamp.
/// Dropped without a commit, it publishes nothing.
pub struct BlockWriter<'a> {
    p: &'a mut CaptureProducer,
    at: u64,
    end: u64,
}

impl BlockWriter<'_> {
    /// Samples still to write.
    #[inline]
    pub fn remaining(&self) -> usize {
        (self.end - self.at) as usize
    }

    /// Append interleaved samples (clamped to [`remaining`](Self::remaining)); returns how many were written.
    #[inline]
    pub fn write(&mut self, src: &[f32]) -> usize {
        let n = src.len().min(self.remaining());
        if n == 0 {
            return 0;
        }
        let cap = self.p.shared.cap;
        let slot = (self.at % cap) as usize;
        let head = n.min(cap as usize - slot);
        // SAFETY: samples [at, at + n) are inside [tail, tail + reserved), which `begin` found below head + cap
        // (Acquire on head), so the consumer released their slots; nothing publishes them before `commit`; this writer
        // borrows the unique producer. Both runs are inside the slots.
        unsafe {
            self.p.shared.storage.write_run(slot, &src[..head]);
            self.p.shared.storage.write_run(0, &src[head..n]);
        }
        self.at += n as u64;
        n
    }

    /// Publish the block: the samples not written are zeros, then the frame `tail` (Release), then the stamp (its own
    /// Release). The stamp's `frames` is set from the reservation.
    #[inline]
    pub fn commit(mut self, mut stamp: BlockStamp) {
        const Z: [f32; 64] = [0.0; 64];
        while self.remaining() > 0 {
            let k = self.remaining().min(Z.len());
            self.write(&Z[..k]);
        }
        let ch = self.p.shared.channels as u64;
        stamp.frames = ((self.end - self.p.tail) / ch) as u32;
        self.p.tail = self.end;
        self.p.shared.tail.store(self.end, Ordering::Release);
        let pushed = self.p.stamps.push(stamp).is_ok();
        debug_assert!(
            pushed || cfg!(mutant_capture_frames_without_stamp),
            "begin checked the stamp ring's room"
        );
    }

    /// **A mutant, for the loom model only**: [`commit`](Self::commit) that pushes the stamp **before** it publishes
    /// the frames. `loom_capture.rs` must find the consumer that pops the stamp and finds its frames missing.
    #[cfg(loom)]
    #[doc(hidden)]
    pub fn commit_stamp_first_mutant(self, mut stamp: BlockStamp) {
        let ch = self.p.shared.channels as u64;
        stamp.frames = ((self.end - self.p.tail) / ch) as u32;
        self.p.tail = self.end;
        assert!(self.p.stamps.push(stamp).is_ok());
        self.p.shared.tail.store(self.end, Ordering::Release);
    }
}

/// The consuming end: the capture thread's. Unique; `Send`, neither `Sync` nor `Clone`.
///
/// ```compile_fail,E0277
/// fn sync<T: Sync>() {}
/// sync::<runecraft_rt::handoff::CaptureConsumer>();
/// ```
pub struct CaptureConsumer {
    shared: Arc<CaptureShared>,
    stamps: Consumer<BlockStamp>,
    head: u64,
    _one_end: OneEnd,
}

impl CaptureConsumer {
    /// The state shared with the producer.
    pub fn shared(&self) -> &CaptureShared {
        &self.shared
    }

    /// The oldest stamp, if any. Its `frames × channels` samples are then readable with [`read`](Self::read)
    /// (contract: published before the stamp).
    #[inline]
    pub fn pop_stamp(&mut self) -> Option<BlockStamp> {
        self.stamps.pop()
    }

    /// Samples published and not yet read.
    #[inline]
    pub fn available(&self) -> u64 {
        self.shared.tail.load(Ordering::Acquire) - self.head
    }

    /// Copy the next samples into `dst` (at most what is published), hand their slots back (Release), and return how
    /// many were copied.
    #[inline]
    pub fn read(&mut self, dst: &mut [f32]) -> usize {
        let tail = self.shared.tail.load(Ordering::Acquire);
        let n = (dst.len() as u64).min(tail - self.head) as usize;
        if n == 0 {
            return 0;
        }
        let cap = self.shared.cap;
        let slot = (self.head % cap) as usize;
        let head = n.min(cap as usize - slot);
        // SAFETY: samples [head, head + n) are inside [head, tail): the producer published them (Acquire on tail) and
        // cannot write their slots before the Release store of `head` below, which follows the reads. This consumer is
        // unique. Both runs are inside the slots.
        unsafe {
            self.shared.storage.read_run(slot, &mut dst[..head]);
            self.shared.storage.read_run(0, &mut dst[head..n]);
        }
        self.head += n as u64;
        self.shared.head.store(self.head, Ordering::Release);
        n
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn stamp(epoch: u32, at: u64) -> BlockStamp {
        BlockStamp {
            take_epoch: epoch,
            sample_time: at,
            host_time: at * 10,
            ..BlockStamp::default()
        }
    }

    #[test]
    fn a_block_is_its_stamp_and_exactly_its_frames_across_the_wrap() {
        let (mut p, mut c, sh) = capture_rings(5, 2, 4).unwrap();
        assert_eq!(
            (sh.capacity_frames(), sh.channels(), sh.bytes()),
            (5, 2, 40)
        );
        assert!(sh.is_wired() || sh.lock_error().is_some());
        let mut w = p.begin(3).unwrap();
        assert_eq!(w.write(&[1.0, -1.0, 2.0, -2.0]), 4);
        assert_eq!(w.write(&[3.0, -3.0, 9.0]), 2, "clamped to the reservation");
        w.commit(stamp(1, 0));
        assert_eq!(sh.fill_frames(), 3);
        assert_eq!(p.room_frames(), 2);
        assert!(p.begin(3).is_none(), "no frame room: nothing reserved");
        let s = c.pop_stamp().unwrap();
        assert_eq!((s.take_epoch, s.frames, s.sample_time), (1, 3, 0));
        let mut out = [0f32; 6];
        assert_eq!(c.read(&mut out), 6);
        assert_eq!(out, [1.0, -1.0, 2.0, -2.0, 3.0, -3.0]);
        // Wraps around the end of the slots; a short write is completed with zeros.
        let mut w = p.begin(4).unwrap();
        w.write(&[5.0, 6.0, 7.0]);
        w.commit(stamp(1, 3));
        let s = c.pop_stamp().unwrap();
        assert_eq!(s.frames, 4);
        let mut out = [9f32; 8];
        assert_eq!(c.read(&mut out), 8);
        assert_eq!(out, [5.0, 6.0, 7.0, 0.0, 0.0, 0.0, 0.0, 0.0]);
        assert_eq!(c.read(&mut out), 0);
        assert!(c.pop_stamp().is_none());
    }

    #[test]
    fn capture_rings_supports_up_to_256_channels() {
        let (mut p, mut c, sh) = capture_rings(8, MAX_CAPTURE_CHANNELS, 4).unwrap();
        assert_eq!(sh.channels(), 256);
        assert_eq!(sh.capacity_frames(), 8);
        let src: Vec<f32> = (0..512).map(|i| i as f32).collect();
        let mut w = p.begin(2).unwrap();
        assert_eq!(w.write(&src), 512);
        w.commit(stamp(1, 0));
        let s = c.pop_stamp().unwrap();
        assert_eq!(s.frames, 2);
        let mut dst = vec![0.0f32; 512];
        assert_eq!(c.read(&mut dst), 512);
        assert_eq!(dst, src);

        let (_, _, clamped) = capture_rings(4, 300, 4).unwrap();
        assert_eq!(clamped.channels(), MAX_CAPTURE_CHANNELS);
    }

    #[test]
    fn a_full_stamp_ring_refuses_the_block_and_publishes_no_frame() {
        let (mut p, mut c, sh) = capture_rings(64, 1, 2).unwrap();
        for i in 0..2 {
            p.begin(1).unwrap().commit(stamp(1, i));
        }
        assert!(!p.stamp_room());
        assert!(p.begin(1).is_none(), "both rings or neither");
        assert_eq!(sh.fill_frames(), 2, "the refused block published nothing");
        assert_eq!(c.available(), 2);
        c.pop_stamp().unwrap();
        assert!(p.begin(1).is_some());
    }

    #[test]
    fn a_writer_dropped_without_a_commit_publishes_nothing() {
        let (mut p, mut c, _) = capture_rings(8, 1, 4).unwrap();
        {
            let mut w = p.begin(4).unwrap();
            w.write(&[1.0; 4]);
        }
        assert_eq!(c.available(), 0);
        assert!(c.pop_stamp().is_none());
        p.begin(2).unwrap().commit(stamp(3, 0));
        let mut out = [7f32; 2];
        assert_eq!(c.pop_stamp().unwrap().frames, 2);
        assert_eq!(c.read(&mut out), 2);
        assert_eq!(
            out, [0.0; 2],
            "the uncommitted samples were overwritten, never published"
        );
    }

    #[test]
    fn the_epoch_pair_is_req_then_ack() {
        let (mut p, _c, sh) = capture_rings(8, 1, 4).unwrap();
        assert_eq!((sh.requested(), sh.acked()), (0, 0));
        sh.request_epoch(1);
        {
            let mut cyc = p.cycle();
            assert_eq!(cyc.epoch(), 1);
            assert!(cyc.capturing());
            sh.request_epoch(2); // a store after the load does not change this block's epoch
            assert_eq!(cyc.epoch(), 1);
            cyc.begin(1).unwrap().commit(stamp(1, 0));
            cyc.note_bounds(Some(0), 1);
            assert_eq!(sh.acked(), 0, "no ack before the block's end");
        }
        assert_eq!(sh.acked(), 1);
        assert_eq!(
            (sh.take_head(1), sh.take_end(1), sh.take_end(3)),
            (Some(0), Some(1), None)
        );
        assert!(!sh.acked_at_least(2));
    }

    /// A stop followed by a start before the next block is acknowledged only as the start; the stop completes.
    #[test]
    fn a_stop_then_a_start_before_the_next_block_still_completes_the_stop() {
        let (mut p, _c, sh) = capture_rings(8, 1, 4).unwrap();
        sh.request_epoch(1);
        drop(p.cycle());
        sh.request_epoch(2);
        sh.request_epoch(3);
        drop(p.cycle());
        assert_eq!(sh.acked(), 3);
        assert!(sh.acked_at_least(2) && sh.acked_at_least(3) && !sh.acked_at_least(4));
        // Across the u32 wrap.
        sh.request_epoch(u32::MAX);
        drop(p.cycle());
        sh.request_epoch(1);
        drop(p.cycle());
        assert!(sh.acked_at_least(u32::MAX) && sh.acked_at_least(0));
    }

    #[test]
    fn a_block_larger_than_the_ring_is_never_reserved() {
        let (mut p, _c, _) = capture_rings(4, 2, 4).unwrap();
        assert!(p.begin(5).is_none());
        assert!(p.begin(4).is_some());
    }
}
