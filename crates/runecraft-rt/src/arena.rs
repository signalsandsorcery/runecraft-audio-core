//! `RtArena`: one process-wide allocator
//! of wired (`mlock`ed) memory for everything the realtime path reads or writes, and the [`RtMem`] marker that makes
//! "every field the callback reaches lives in it" a compile-time property.
//!
//! **The handles.** Every block is owned by exactly one handle:
//! - [`ArenaBox<T>`]: one `T`;
//! - [`ArenaSlice<T>`]: a fixed-length `[T]` (no push, no growth: its length is set when it is made);
//! - [`ArenaArc<[T]>`]: a shared, immutable `[T]` with an atomic count (the schedule's `Arc<[NoteEvent]>`-style tables
//!   shared across generations). It is the slice form, not `ArenaArc<T>`, because every shared table the realtime
//!   path holds is a slice and a slice header beside the data is one block and one pointer chase; a shared single value is
//!   `ArenaArc<[T]>` of length 1.
//!
//! There is no raw-pointer API: a block's memory is reached only through `Deref` / `DerefMut` of its live handle, so
//! no address outlives its owner, and the existing retirement paths (the return ring, the graveyard, the spare
//! pools) carry a block's lifetime as they carry a `Box`'s. The one exception, test-only (debug builds),
//! is [`RtArena::contains`], which takes an address and reports whether it lies in a wired chunk; it never yields one.
//!
//! **Threads.** Allocation is serialized by one `std::sync::Mutex` and callable from any non-realtime thread (control,
//! the log drainer's install, the bridge supervisor, the input and capture threads, a driver's setup); it is never
//! callable on a realtime thread (a debug assertion on [`alloc_guard::in_realtime`]). A handle's `Drop` reads
//! [`alloc_guard::on_realtime_thread`] (inside a realtime scope, or unwinding out of one after the crash log's hook
//! cleared the scope flag): there it never touches the free list or the mutex. It pushes the block onto the orphan
//! ring (wired, preallocated, lock-free, multi-producer), which [`RtArena::drain_orphans`] (control's tick) frees; when
//! the ring is full the block is leaked and counted ([`ArenaStats::orphaned`]).
//!
//! **The shape.**
//! - Size classes, powers of two from 16 B to 64 KiB. Each chunk ([`CHUNK_BYTES`], one [`LockedRegion`]) serves one
//!   class at a time; each class has a list of its partial chunks (wired ones first, so allocation prefers wired
//!   memory) and each chunk a stack of its free blocks: an allocation is the head chunk's pop, a free its chunk's push,
//!   both O(1), with the chunk's links updated in O(1) when it fills, un-fills or empties. A block is aligned to its
//!   class (to the page above it), which honours `align_of::<T>()` up to a page; [`Place::line_aligned`] raises the
//!   class to at least [`CACHE_LINE`] (128 B), so the block owns whole cache lines (no false sharing with a
//!   neighbour).
//! - A block of [`LARGE_BYTES`] (64 KiB) or more is its own [`LockedRegion`].
//! - A chunk that empties becomes the reserve if there is none (one empty chunk kept, hysteresis: a track added and
//!   removed at a chunk boundary does not churn `mmap` / `mlock` / `munmap`), else it is returned to the OS.
//!   [`RtArena::grow_ahead`] (control's idle tick) maps a reserve ahead of need, so a structural publish does not pay
//!   `mmap + mlock`.
//! - Chunks are wired at creation. A refused `mlock` leaves the chunk usable, prefaulted and counted
//!   ([`ArenaStats::lock_refused`], [`ArenaStats::unwired_bytes`]); [`RtArena::retry_unwired`] retries it. Past the
//!   soft cap `min(128 MiB, RAM / 64)` a chunk is left unwired and counted ([`ArenaStats::over_cap`]), never refused.
//!
//! **Owners and the unwired mode.** Every block carries an [`Owner`] tag (accounting per owner). [`Owner::Render`] is
//! the offline renders' unwired mode (the wiring rule does not bind a render): its blocks come from the system heap behind the same
//! handle types and never wire; they too go to the orphan ring when dropped on a realtime thread.
//!
//! **Exceptions the contract names.** The two `MAP_SHARED` regions (the telemetry object, the bridge region) cannot
//! come from an anonymous arena: they are wired in place by their creators (step 5), not here.
//!
//! SAFETY contract of this module:
//! - A chunk is a [`LockedRegion`] owned by the arena's table from its mapping until it is returned to the OS, which
//!   happens only when it holds no live block (its live count is 0) and only on a non-realtime thread. A large block's
//!   region is owned by the table until its one handle frees it.
//! - Block `i` of a chunk of class size `s` is bytes `[i * s, (i + 1) * s)` of the chunk; blocks never overlap. The
//!   allocator hands out a block only when its bit in the chunk's live bitmap is clear, sets it, and clears it on free
//!   (both debug-asserted), so no two live handles share a byte.
//! - A handle is the only owner of its block: it writes its value(s) into the block before it exists, gives out only
//!   `&` / `&mut` borrowed from itself (`&` only for [`ArenaArc`], whose data is immutable after construction), drops
//!   the value(s) in place once, and then returns the block exactly once (to the free list, or to the orphan ring
//!   whose drain returns it once). A leaked block (the ring full) is never reused.
//! - Alignment: chunks are page-aligned and a block's offset is a multiple of its class size, so a block is aligned to
//!   `min(class, page)`; the class is at least `align_of`, and an alignment above a page is refused (a panic, before
//!   any allocation). Heap (render) blocks use `std::alloc` with the value's own layout.
//! - The orphan ring's slots hold plain words (atomics) in a [`Wired`] table: a push is a bounded CAS loop with no
//!   allocation, lock or syscall (Vyukov's bounded queue); the drain runs under the arena's mutex.
//! - `ArenaArc`'s count follows `std::sync::Arc`'s orderings (`Relaxed` increment, `Release` decrement, `Acquire`
//!   fence before the last owner drops the data).

use crate::alloc_guard;
use crate::os::{self, LockedRegion, Wired};
use std::alloc::Layout;
use std::marker::PhantomData;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering, fence};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

/// A chunk's bytes: 16 pages of 16 KiB (Apple silicon), 64 of 4 KiB elsewhere.
pub const CHUNK_BYTES: usize = 256 * 1024;
/// At or above this size a block is its own [`LockedRegion`] (the large-object path).
pub const LARGE_BYTES: usize = 64 * 1024;
/// The cache line of Apple silicon (128 B): [`Place::line_aligned`] blocks start on one and own whole lines.
pub const CACHE_LINE: usize = 128;
/// The orphan ring's slots.
pub const ORPHAN_SLOTS: usize = 1024;
/// The soft cap's ceiling: `min(SOFT_CAP_CEILING, RAM / 64)`.
pub const SOFT_CAP_CEILING: u64 = 128 << 20;

const MIN_SHIFT: u32 = 4; // 16 B
const MAX_SHIFT: u32 = 16; // 64 KiB: serves 32 KiB + 1 .. 64 KiB - 1 (64 KiB itself is large)
const CLASSES: usize = (MAX_SHIFT - MIN_SHIFT + 1) as usize;
const NONE: u32 = u32::MAX;

/// Who a block belongs to (the accounting's tag). [`Owner::Render`] is the unwired mode of offline renders.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Owner {
    /// The live `Control`'s graph (cells, schedule, payload, tables).
    Control = 0,
    /// The log's rings (made at the drainer's install).
    Log = 1,
    /// The child bridge's buffers (the supervisor's).
    Bridge = 2,
    /// An offline render: the unwired mode (system heap behind the same handles; never wired, never capped).
    Render = 3,
    /// The plugin-host child's chain memory (its scratch, the chain thread's atomics, its
    /// formats' Rust halves): wired and counted as the others; the child is its own process with its own arena.
    Host = 4,
}

/// The number of [`Owner`]s ([`ArenaStats::live_by_owner`]'s length).
pub const OWNERS: usize = 5;

impl Owner {
    fn from_bits(b: u64) -> Owner {
        match b & 7 {
            0 => Owner::Control,
            1 => Owner::Log,
            2 => Owner::Bridge,
            4 => Owner::Host,
            _ => Owner::Render,
        }
    }
}

/// Where a new block goes: its arena, its owner, and whether it must own whole cache lines.
#[derive(Clone, Copy, Debug)]
pub struct Place {
    arena: &'static RtArena,
    owner: Owner,
    line: bool,
}

impl Place {
    /// The process's arena, for `owner`.
    pub fn new(owner: Owner) -> Place {
        Place {
            arena: RtArena::global(),
            owner,
            line: false,
        }
    }

    /// The same place in another arena (tests make their own, so their accounting is exact).
    pub fn in_arena(self, arena: &'static RtArena) -> Place {
        Place { arena, ..self }
    }

    /// The block starts on a [`CACHE_LINE`] and owns whole lines: ring indices and producer / consumer atomics.
    pub fn line_aligned(self) -> Place {
        Place { line: true, ..self }
    }
}

impl From<Owner> for Place {
    fn from(owner: Owner) -> Place {
        Place::new(owner)
    }
}

/// The arena's counters, a plain value (it names nothing above this crate).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ArenaStats {
    /// Bytes of chunks and large regions that are wired (`mlock`ed) now.
    pub wired_bytes: u64,
    /// Bytes of chunks and large regions mapped now (wired or not).
    pub mapped_bytes: u64,
    /// Bytes of live blocks in chunks and large regions (class sizes; a large block's whole pages).
    pub live_bytes: u64,
    /// A gauge: the live bytes that sit on unwired chunks or regions now (they can fault under pressure).
    pub unwired_bytes: u64,
    /// Blocks leaked because a realtime drop found the orphan ring full (or absent): never reused, never freed.
    pub orphaned: u64,
    /// Blocks in the orphan ring now, waiting for [`RtArena::drain_orphans`].
    pub orphans_pending: u64,
    /// Blocks [`RtArena::drain_orphans`] has freed so far.
    pub orphans_reclaimed: u64,
    /// `mlock` refusals of a chunk or a large region (events; the gauge is `unwired_bytes`).
    pub lock_refused: u64,
    /// Chunks or large regions left unwired because the soft cap was reached (events).
    pub over_cap: u64,
    /// Live blocks (all modes).
    pub live_blocks: u64,
    /// Chunks mapped now (the reserve included).
    pub chunks: u32,
    /// Empty chunks kept in reserve now (0 or 1).
    pub reserve_chunks: u32,
    /// Large blocks live now.
    pub large_blocks: u32,
    /// Chunks returned to the OS so far.
    pub chunks_released: u64,
    /// Live bytes of the unwired (render) mode, on the system heap.
    pub offline_bytes: u64,
    /// Live bytes per [`Owner`], in its discriminant's order (the render mode's included).
    pub live_by_owner: [u64; OWNERS],
    /// The soft cap in force (0 before the first allocation).
    pub soft_cap: u64,
    /// Chunks and large regions mapped now that are not wired (refused, or past the cap): what `retry_unwired` retries.
    pub unwired_regions: u32,
    /// Whether the orphan ring is wired (false before it exists, or when its `mlock` was refused).
    pub orphan_ring_wired: bool,
}

// ---------- blocks ----------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Loc {
    Small { chunk: u32, shift: u8 },
    Large { slot: u32 },
    Heap { size: usize, align: usize },
}

/// One allocated block: its address, where it came from, its owner. Plain data; the handle owns it.
#[derive(Clone, Copy, Debug)]
struct Block {
    ptr: NonNull<u8>,
    loc: Loc,
    owner: Owner,
}

/// A block and its arena: what a handle needs to give the block back.
#[derive(Clone, Copy, Debug)]
struct BlockRef {
    arena: &'static RtArena,
    block: Block,
}

impl BlockRef {
    /// Give the block back: on a realtime thread to the orphan ring, else to the free list (module contract).
    fn release(self) {
        if !cfg!(mutant_arena_free_inline) && alloc_guard::on_realtime_thread() {
            self.arena.orphan(self.block);
        } else {
            self.arena.free(self.block);
        }
    }
}

// ---------- the orphan ring ----------

#[repr(align(128))]
struct Line(AtomicUsize);

struct Slot {
    seq: AtomicUsize,
    ptr: AtomicPtr<u8>,
    /// kind (2 bits) | owner (3) << 2 | shift (8) << 8 | index (32) << 32
    meta: AtomicU64,
    /// a heap block's size
    size: AtomicU64,
}

struct OrphanRing {
    head: Line,
    tail: Line,
    slots: [Slot; ORPHAN_SLOTS],
}

const KIND_SMALL: u64 = 0;
const KIND_LARGE: u64 = 1;
const KIND_HEAP: u64 = 2;

impl OrphanRing {
    fn new() -> OrphanRing {
        OrphanRing {
            head: Line(AtomicUsize::new(0)),
            tail: Line(AtomicUsize::new(0)),
            slots: std::array::from_fn(|i| Slot {
                seq: AtomicUsize::new(i),
                ptr: AtomicPtr::new(std::ptr::null_mut()),
                meta: AtomicU64::new(0),
                size: AtomicU64::new(0),
            }),
        }
    }

    /// Multi-producer push (realtime-safe: atomics only, no allocation, lock or syscall). False when full.
    fn push(&self, b: Block) -> bool {
        let mask = ORPHAN_SLOTS - 1;
        let mut pos = self.tail.0.load(Ordering::Relaxed);
        let slot = loop {
            let slot = &self.slots[pos & mask];
            let seq = slot.seq.load(Ordering::Acquire);
            let dif = seq.wrapping_sub(pos) as isize;
            if dif == 0 {
                match self.tail.0.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break slot,
                    Err(p) => pos = p,
                }
            } else if dif < 0 {
                return false;
            } else {
                pos = self.tail.0.load(Ordering::Relaxed);
            }
        };
        let owner = b.owner as u64;
        let (kind, shift, index, size) = match b.loc {
            Loc::Small { chunk, shift } => (KIND_SMALL, shift as u64, chunk as u64, 0),
            Loc::Large { slot } => (KIND_LARGE, 0, slot as u64, 0),
            Loc::Heap { size, align } => (KIND_HEAP, align.trailing_zeros() as u64, 0, size as u64),
        };
        slot.ptr.store(b.ptr.as_ptr(), Ordering::Relaxed);
        slot.meta.store(
            kind | owner << 2 | shift << 8 | index << 32,
            Ordering::Relaxed,
        );
        slot.size.store(size, Ordering::Relaxed);
        slot.seq.store(pos.wrapping_add(1), Ordering::Release);
        true
    }

    /// Pop (the drain, serialized by the arena's mutex).
    fn pop(&self) -> Option<Block> {
        let mask = ORPHAN_SLOTS - 1;
        let mut pos = self.head.0.load(Ordering::Relaxed);
        let slot = loop {
            let slot = &self.slots[pos & mask];
            let seq = slot.seq.load(Ordering::Acquire);
            let next = pos.wrapping_add(1);
            let dif = seq.wrapping_sub(next) as isize;
            if dif == 0 {
                match self.head.0.compare_exchange_weak(
                    pos,
                    next,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break slot,
                    Err(p) => pos = p,
                }
            } else if dif < 0 {
                return None;
            } else {
                pos = self.head.0.load(Ordering::Relaxed);
            }
        };
        let ptr = slot.ptr.load(Ordering::Relaxed);
        let meta = slot.meta.load(Ordering::Relaxed);
        let size = slot.size.load(Ordering::Relaxed) as usize;
        slot.seq
            .store(pos.wrapping_add(ORPHAN_SLOTS), Ordering::Release);
        let owner = Owner::from_bits(meta >> 2);
        let shift = ((meta >> 8) & 0xff) as u8;
        let index = (meta >> 32) as u32;
        let loc = match meta & 3 {
            KIND_SMALL => Loc::Small {
                chunk: index,
                shift,
            },
            KIND_LARGE => Loc::Large { slot: index },
            _ => Loc::Heap {
                size,
                align: 1usize << shift,
            },
        };
        // A pushed block's pointer is never null (it came from a live handle).
        let ptr = NonNull::new(ptr)?;
        Some(Block { ptr, loc, owner })
    }

    fn pending(&self) -> u64 {
        let t = self.tail.0.load(Ordering::Acquire);
        let h = self.head.0.load(Ordering::Acquire);
        (t.wrapping_sub(h) as isize).max(0) as u64
    }
}

// ---------- chunks and the table ----------

struct Chunk {
    region: LockedRegion,
    wired: bool,
    /// The class's shift, or `u8::MAX` while the chunk is the reserve.
    shift: u8,
    cap: u32,
    /// Blocks never handed out start here (lazy formatting: no per-block work when a chunk is (re)assigned).
    fresh: u32,
    /// Free blocks below `fresh` (capacity `cap`, reserved when the chunk is assigned: a push never reallocates).
    free: Vec<u32>,
    live: u32,
    live_bits: Vec<u64>,
    prev: u32,
    next: u32,
    listed: bool,
}

impl Chunk {
    fn block_size(&self) -> usize {
        1usize << self.shift
    }
    fn full(&self) -> bool {
        self.free.is_empty() && self.fresh == self.cap
    }
}

struct Large {
    region: LockedRegion,
    wired: bool,
}

#[derive(Clone, Copy)]
struct List {
    head: u32,
    tail: u32,
}

struct Inner {
    chunks: Vec<Option<Chunk>>,
    free_chunk_ids: Vec<u32>,
    partial: [List; CLASSES],
    reserve: u32,
    large: Vec<Option<Large>>,
    free_large_ids: Vec<u32>,
    soft_cap: u64,
    s: ArenaStats,
}

impl Inner {
    const fn new(soft_cap: u64) -> Inner {
        Inner {
            chunks: Vec::new(),
            free_chunk_ids: Vec::new(),
            partial: [List {
                head: NONE,
                tail: NONE,
            }; CLASSES],
            reserve: NONE,
            large: Vec::new(),
            free_large_ids: Vec::new(),
            soft_cap,
            s: ArenaStats {
                wired_bytes: 0,
                mapped_bytes: 0,
                live_bytes: 0,
                unwired_bytes: 0,
                orphaned: 0,
                orphans_pending: 0,
                orphans_reclaimed: 0,
                lock_refused: 0,
                over_cap: 0,
                live_blocks: 0,
                chunks: 0,
                reserve_chunks: 0,
                large_blocks: 0,
                chunks_released: 0,
                offline_bytes: 0,
                live_by_owner: [0; OWNERS],
                soft_cap: 0,
                unwired_regions: 0,
                orphan_ring_wired: false,
            },
        }
    }

    fn cap(&mut self) -> u64 {
        if self.soft_cap == 0 {
            let ram = os::physical_memory().unwrap_or(u64::MAX);
            self.soft_cap = SOFT_CAP_CEILING.min(ram / 64).max(CHUNK_BYTES as u64);
        }
        self.soft_cap
    }

    /// Wire a fresh region if the cap allows; else (or refused) prefault it and count it. Returns whether wired.
    fn wire_fresh(&mut self, region: &mut LockedRegion) -> bool {
        let bytes = region.mapped_len() as u64;
        let cap = self.cap();
        let wired = if self.s.wired_bytes + bytes > cap {
            self.s.over_cap += 1;
            false
        } else if region.lock().is_ok() {
            true
        } else {
            self.s.lock_refused += 1;
            false
        };
        if wired {
            self.s.wired_bytes += bytes;
        } else {
            self.s.unwired_regions += 1;
            // Resident anyway: touch every page now (control's cost), so only reclaim can fault it later.
            os::prefault_in_place(region.as_bytes_mut());
        }
        self.s.mapped_bytes += bytes;
        wired
    }

    fn map_region(bytes: usize) -> LockedRegion {
        LockedRegion::map(bytes).unwrap_or_else(|_| {
            // Out of address space: a `Box`'s answer.
            std::alloc::handle_alloc_error(
                Layout::from_size_align(bytes, 1).unwrap_or(Layout::new::<u8>()),
            )
        })
    }

    fn new_chunk(&mut self) -> u32 {
        let mut region = Self::map_region(CHUNK_BYTES);
        let wired = self.wire_fresh(&mut region);
        let c = Chunk {
            region,
            wired,
            shift: u8::MAX,
            cap: 0,
            fresh: 0,
            free: Vec::new(),
            live: 0,
            live_bits: Vec::new(),
            prev: NONE,
            next: NONE,
            listed: false,
        };
        self.s.chunks += 1;
        match self.free_chunk_ids.pop() {
            Some(id) => {
                self.chunks[id as usize] = Some(c);
                id
            }
            None => {
                self.chunks.push(Some(c));
                (self.chunks.len() - 1) as u32
            }
        }
    }

    fn chunk(&mut self, id: u32) -> &mut Chunk {
        self.chunks[id as usize]
            .as_mut()
            .expect("a live chunk id names a mapped chunk")
    }

    fn link(&mut self, class: usize, id: u32) {
        let wired = self.chunk(id).wired;
        let l = self.partial[class];
        if wired || l.head == NONE {
            // Front: allocation prefers wired chunks.
            let c = self.chunk(id);
            c.prev = NONE;
            c.next = l.head;
            c.listed = true;
            if l.head != NONE {
                self.chunk(l.head).prev = id;
            } else {
                self.partial[class].tail = id;
            }
            self.partial[class].head = id;
        } else {
            let c = self.chunk(id);
            c.next = NONE;
            c.prev = l.tail;
            c.listed = true;
            self.chunk(l.tail).next = id;
            self.partial[class].tail = id;
        }
    }

    fn unlink(&mut self, class: usize, id: u32) {
        let (prev, next) = {
            let c = self.chunk(id);
            debug_assert!(c.listed);
            c.listed = false;
            let pn = (c.prev, c.next);
            c.prev = NONE;
            c.next = NONE;
            pn
        };
        if prev != NONE {
            self.chunk(prev).next = next;
        } else {
            self.partial[class].head = next;
        }
        if next != NONE {
            self.chunk(next).prev = prev;
        } else {
            self.partial[class].tail = prev;
        }
    }

    fn take_chunk_for(&mut self, shift: u32) -> u32 {
        let id = if self.reserve != NONE {
            let id = self.reserve;
            self.reserve = NONE;
            self.s.reserve_chunks = 0;
            id
        } else {
            self.new_chunk()
        };
        let c = self.chunk(id);
        c.shift = shift as u8;
        c.cap = (CHUNK_BYTES >> shift) as u32;
        c.fresh = 0;
        c.free.clear();
        c.free.reserve_exact(c.cap as usize);
        c.live = 0;
        c.live_bits.clear();
        c.live_bits.resize((c.cap as usize).div_ceil(64), 0);
        self.link(shift_class(shift), id);
        id
    }

    fn alloc_small(&mut self, shift: u32, owner: Owner) -> Block {
        let class = shift_class(shift);
        let id = match self.partial[class].head {
            NONE => self.take_chunk_for(shift),
            id => id,
        };
        let (ptr, size, wired, full) = {
            let c = self.chunk(id);
            let idx = match c.free.pop() {
                Some(i) => i,
                None => {
                    let i = c.fresh;
                    c.fresh += 1;
                    i
                }
            };
            let (w, bit) = (idx as usize / 64, 1u64 << (idx % 64));
            debug_assert!(
                c.live_bits[w] & bit == 0,
                "arena: a live block handed out twice"
            );
            c.live_bits[w] |= bit;
            c.live += 1;
            let size = c.block_size();
            // SAFETY: idx < cap, so [idx * size, (idx + 1) * size) lies inside the chunk's mapping (module contract).
            let p = unsafe { c.region.base_ptr().add(idx as usize * size) };
            (p, size, c.wired, c.full())
        };
        if full {
            self.unlink(class, id);
        }
        self.account_alloc(owner, size as u64, wired);
        Block {
            ptr: NonNull::new(ptr).expect("a chunk's block is not null"),
            loc: Loc::Small {
                chunk: id,
                shift: shift as u8,
            },
            owner,
        }
    }

    fn alloc_large(&mut self, size: usize, owner: Owner) -> Block {
        let mut region = Self::map_region(size);
        let wired = self.wire_fresh(&mut region);
        let bytes = region.mapped_len() as u64;
        let ptr = NonNull::new(region.base_ptr()).expect("a mapping is not null");
        let l = Large { region, wired };
        let slot = match self.free_large_ids.pop() {
            Some(id) => {
                self.large[id as usize] = Some(l);
                id
            }
            None => {
                self.large.push(Some(l));
                (self.large.len() - 1) as u32
            }
        };
        self.s.large_blocks += 1;
        self.account_alloc(owner, bytes, wired);
        Block {
            ptr,
            loc: Loc::Large { slot },
            owner,
        }
    }

    fn account_alloc(&mut self, owner: Owner, bytes: u64, wired: bool) {
        self.s.live_bytes += bytes;
        if !wired {
            self.s.unwired_bytes += bytes;
        }
        self.s.live_blocks += 1;
        self.s.live_by_owner[owner as usize] += bytes;
    }

    fn account_free(&mut self, owner: Owner, bytes: u64, wired: bool) {
        self.s.live_bytes -= bytes;
        if !wired {
            self.s.unwired_bytes -= bytes;
        }
        self.s.live_blocks -= 1;
        self.s.live_by_owner[owner as usize] -= bytes;
    }

    /// Free a block; a region to unmap (a large block, a released chunk) is handed back to drop off the lock.
    fn free(&mut self, b: Block) -> Option<LockedRegion> {
        match b.loc {
            Loc::Small { chunk: id, shift } => {
                let class = shift_class(shift as u32);
                let (size, wired, was_full, now_empty) = {
                    let c = self.chunk(id);
                    debug_assert_eq!(c.shift, shift, "arena: a block freed into the wrong class");
                    let size = c.block_size();
                    let off = (b.ptr.as_ptr() as usize).wrapping_sub(c.region.base_ptr() as usize);
                    debug_assert!(
                        off < CHUNK_BYTES && off.is_multiple_of(size),
                        "arena: a block not of this chunk"
                    );
                    let idx = (off / size) as u32;
                    let (w, bit) = (idx as usize / 64, 1u64 << (idx % 64));
                    debug_assert!(c.live_bits[w] & bit != 0, "arena: a block freed twice");
                    let was_full = c.full();
                    c.live_bits[w] &= !bit;
                    c.free.push(idx);
                    c.live -= 1;
                    (size, c.wired, was_full, c.live == 0)
                };
                self.account_free(b.owner, size as u64, wired);
                if was_full && !now_empty {
                    self.link(class, id);
                } else if now_empty {
                    if !was_full {
                        self.unlink(class, id);
                    }
                    return self.retire_empty(id);
                }
                None
            }
            Loc::Large { slot } => {
                let l = self.large[slot as usize]
                    .take()
                    .expect("a live large block names its region");
                self.free_large_ids.push(slot);
                let bytes = l.region.mapped_len() as u64;
                self.account_free(b.owner, bytes, l.wired);
                self.s.large_blocks -= 1;
                self.s.mapped_bytes -= bytes;
                if l.wired {
                    self.s.wired_bytes -= bytes;
                } else {
                    self.s.unwired_regions -= 1;
                }
                Some(l.region)
            }
            Loc::Heap { size, align } => {
                let layout = Layout::from_size_align(size, align).expect("a heap block's layout");
                // SAFETY: the block came from `std::alloc::alloc` with this layout and is freed once (contract).
                unsafe { std::alloc::dealloc(b.ptr.as_ptr(), layout) };
                self.s.offline_bytes -= size as u64;
                self.s.live_blocks -= 1;
                self.s.live_by_owner[b.owner as usize] -= size as u64;
                None
            }
        }
    }

    /// An empty chunk: the reserve if there is none, else returned to the OS.
    fn retire_empty(&mut self, id: u32) -> Option<LockedRegion> {
        let c = self.chunk(id);
        c.shift = u8::MAX;
        c.fresh = 0;
        c.free.clear();
        if self.reserve == NONE {
            self.reserve = id;
            self.s.reserve_chunks = 1;
            return None;
        }
        let c = self.chunks[id as usize].take().expect("a live chunk");
        self.free_chunk_ids.push(id);
        let bytes = c.region.mapped_len() as u64;
        self.s.mapped_bytes -= bytes;
        if c.wired {
            self.s.wired_bytes -= bytes;
        } else {
            self.s.unwired_regions -= 1;
        }
        self.s.chunks -= 1;
        self.s.chunks_released += 1;
        Some(c.region)
    }
}

fn shift_class(shift: u32) -> usize {
    (shift - MIN_SHIFT) as usize
}

/// The class shift for a size and alignment (both at least 1), or None for the large path.
fn class_shift(size: usize, align: usize) -> Option<u32> {
    if size >= LARGE_BYTES {
        return None;
    }
    let need = size.max(align).next_power_of_two();
    Some(need.trailing_zeros().max(MIN_SHIFT))
}

// ---------- the arena ----------

/// The wired arena (module docs). One per process: [`RtArena::global`]. Tests make their own with
/// [`RtArena::with_soft_cap`] and `Box::leak`, so their accounting is exact.
pub struct RtArena {
    inner: Mutex<Inner>,
    ring: OnceLock<Wired<OrphanRing>>,
    orphaned: AtomicU64,
    /// Whether something may be unwired (a region, or the ring): `retry_unwired`'s lock-free fast path. Set under the
    /// lock whenever a region is left unwired; cleared by a retry that leaves nothing unwired.
    maybe_unwired: AtomicBool,
}

static GLOBAL: RtArena = RtArena::new();

impl std::fmt::Debug for RtArena {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RtArena")
    }
}

impl Default for RtArena {
    fn default() -> RtArena {
        RtArena::new()
    }
}

impl RtArena {
    /// An arena with the default soft cap (`min(128 MiB, RAM / 64)`, read at the first allocation).
    pub const fn new() -> RtArena {
        RtArena::with_soft_cap(0)
    }

    /// An arena with an explicit soft cap in bytes (0: the default).
    pub const fn with_soft_cap(bytes: u64) -> RtArena {
        RtArena {
            inner: Mutex::new(Inner::new(bytes)),
            ring: OnceLock::new(),
            orphaned: AtomicU64::new(0),
            maybe_unwired: AtomicBool::new(false),
        }
    }

    /// The process's arena.
    pub fn global() -> &'static RtArena {
        &GLOBAL
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A panic under the lock (only a failed debug assertion) leaves the counts as they were: keep going.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn ring(&self) -> &OrphanRing {
        &self.ring.get_or_init(|| {
            let r = Wired::from_fn(1, true, |_| OrphanRing::new());
            if !r.is_wired() {
                self.maybe_unwired.store(true, Ordering::Release);
            }
            r
        })[0]
    }

    /// After a locked section that may have left a region unwired.
    fn note_unwired(&self, g: &Inner) {
        if g.s.unwired_regions > 0 {
            self.maybe_unwired.store(true, Ordering::Release);
        }
    }

    /// Control at start: the orphan ring, the soft cap and a reserve chunk, so the first allocations and the first
    /// realtime drop find them made. Idempotent. Never on a realtime thread.
    pub fn init(&self) {
        debug_assert!(
            !alloc_guard::in_realtime(),
            "RtArena::init on a realtime thread"
        );
        let _ = self.ring();
        let _ = self.lock().cap();
        self.grow_ahead();
    }

    /// Allocate a block for `layout` (never on a realtime thread). Size 0 is not served (the handles keep zero-sized
    /// values and empty slices out of the arena).
    fn alloc(&'static self, place: Place, layout: Layout) -> BlockRef {
        debug_assert!(
            !alloc_guard::in_realtime(),
            "RtArena: allocation on a realtime thread"
        );
        debug_assert!(layout.size() > 0);
        let align = if place.line {
            layout.align().max(CACHE_LINE)
        } else {
            layout.align()
        };
        assert!(
            align <= os::page_size(),
            "RtArena serves alignments up to a page ({align} asked)"
        );
        let _ = self.ring();
        let block = if place.owner == Owner::Render {
            let size = layout.size().next_multiple_of(align);
            let l = Layout::from_size_align(size, align).expect("a valid layout");
            // SAFETY: l has a non-zero size.
            let p = unsafe { std::alloc::alloc(l) };
            let ptr = NonNull::new(p).unwrap_or_else(|| std::alloc::handle_alloc_error(l));
            let mut g = self.lock();
            g.s.offline_bytes += size as u64;
            g.s.live_blocks += 1;
            g.s.live_by_owner[Owner::Render as usize] += size as u64;
            Block {
                ptr,
                loc: Loc::Heap { size, align },
                owner: Owner::Render,
            }
        } else {
            let mut g = self.lock();
            let b = match class_shift(layout.size(), align) {
                Some(shift) => g.alloc_small(shift, place.owner),
                None => g.alloc_large(layout.size(), place.owner),
            };
            self.note_unwired(&g);
            b
        };
        BlockRef { arena: self, block }
    }

    /// Free a block now (a non-realtime thread). A region to unmap is dropped after the lock is released.
    fn free(&self, b: Block) {
        let region = self.lock().free(b);
        drop(region);
    }

    /// A realtime drop: the orphan ring, or a counted leak. No lock, no allocation, no syscall.
    fn orphan(&self, b: Block) {
        let pushed = match self.ring.get() {
            Some(r) => r[0].push(b),
            None => false,
        };
        if !pushed {
            self.orphaned.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Free every block the realtime threads orphaned (control's tick). Returns how many. Never on a realtime thread.
    pub fn drain_orphans(&self) -> usize {
        debug_assert!(
            !alloc_guard::in_realtime(),
            "RtArena::drain_orphans on a realtime thread"
        );
        let Some(ring) = self.ring.get() else {
            return 0;
        };
        let ring = &ring[0];
        if ring.pending() == 0 {
            return 0;
        }
        let mut n = 0;
        let mut regions = Vec::new();
        {
            let mut g = self.lock();
            while let Some(b) = ring.pop() {
                if let Some(r) = g.free(b) {
                    regions.push(r);
                }
                n += 1;
            }
            g.s.orphans_reclaimed += n as u64;
        }
        drop(regions);
        n
    }

    /// Map a reserve chunk if there is none (control's idle tick), so the next allocation that needs a chunk does not
    /// pay `mmap + mlock`. True when it mapped one.
    pub fn grow_ahead(&self) -> bool {
        debug_assert!(
            !alloc_guard::in_realtime(),
            "RtArena::grow_ahead on a realtime thread"
        );
        let mut g = self.lock();
        if g.reserve != NONE {
            return false;
        }
        let id = g.new_chunk();
        g.reserve = id;
        g.s.reserve_chunks = 1;
        self.note_unwired(&g);
        true
    }

    /// Whether a block lies on a wired chunk or region now (control's counts at open; never on a realtime thread).
    fn block_wired(&self, b: &Block) -> bool {
        let g = self.lock();
        match b.loc {
            Loc::Small { chunk, .. } => g.chunks[chunk as usize].as_ref().is_some_and(|c| c.wired),
            Loc::Large { slot } => g.large[slot as usize].as_ref().is_some_and(|l| l.wired),
            Loc::Heap { .. } => false,
        }
    }

    /// Retry `mlock` on every unwired chunk and large region while the soft cap allows (control's idle tick; after a
    /// raised memlock limit). Returns how many it wired.
    pub fn retry_unwired(&self) -> usize {
        debug_assert!(
            !alloc_guard::in_realtime(),
            "RtArena::retry_unwired on a realtime thread"
        );
        if !self.maybe_unwired.load(Ordering::Acquire) {
            return 0;
        }
        let mut g = self.lock();
        let cap = g.cap();
        let mut n = 0;
        let mut relink = Vec::new();
        for id in 0..g.chunks.len() {
            let wired_bytes = g.s.wired_bytes;
            let Some(c) = g.chunks[id].as_mut() else {
                continue;
            };
            let bytes = c.region.mapped_len() as u64;
            if c.wired || wired_bytes + bytes > cap || c.region.lock().is_err() {
                continue;
            }
            c.wired = true;
            let live = if c.shift == u8::MAX {
                0
            } else {
                c.live as u64 * c.block_size() as u64
            };
            if c.listed {
                relink.push((shift_class(c.shift as u32), id as u32));
            }
            g.s.wired_bytes += bytes;
            g.s.unwired_bytes -= live;
            g.s.unwired_regions -= 1;
            n += 1;
        }
        for id in 0..g.large.len() {
            let wired_bytes = g.s.wired_bytes;
            let Some(l) = g.large[id].as_mut() else {
                continue;
            };
            let bytes = l.region.mapped_len() as u64;
            if l.wired || wired_bytes + bytes > cap || l.region.lock().is_err() {
                continue;
            }
            l.wired = true;
            g.s.wired_bytes += bytes;
            g.s.unwired_bytes -= bytes;
            g.s.unwired_regions -= 1;
            n += 1;
        }
        // A chunk wired now moves to its list's front (allocation prefers wired chunks), under the same lock.
        for (class, id) in relink {
            g.unlink(class, id);
            g.link(class, id);
        }
        let mut ring_unwired = false;
        if let Some(r) = self.ring.get()
            && !r.is_wired()
        {
            if r.rewire() {
                n += 1;
            } else {
                ring_unwired = true;
            }
        }
        if g.s.unwired_regions == 0 && !ring_unwired {
            self.maybe_unwired.store(false, Ordering::Release);
        }
        n
    }

    /// The counters now.
    pub fn stats(&self) -> ArenaStats {
        let mut s = {
            let g = self.lock();
            let mut s = g.s;
            s.soft_cap = g.soft_cap;
            s
        };
        s.orphaned = self.orphaned.load(Ordering::Relaxed);
        if let Some(r) = self.ring.get() {
            s.orphans_pending = r[0].pending();
            s.orphan_ring_wired = r.is_wired();
        }
        s
    }

    /// *(Test-only: debug builds.)* Whether `[addr, addr + len)` lies inside one chunk or large region of this arena:
    /// `Some(true)` wired, `Some(false)` unwired, None outside. It reads addresses only (it never yields one).
    #[cfg(any(test, debug_assertions))]
    pub fn contains(&self, addr: *const u8, len: usize) -> Option<bool> {
        let a = addr as usize;
        let end = a.checked_add(len)?;
        let g = self.lock();
        let inside = |r: &LockedRegion| {
            let b = r.base_ptr() as usize;
            a >= b && end <= b + r.mapped_len()
        };
        for c in g.chunks.iter().flatten() {
            if inside(&c.region) {
                return Some(c.wired);
            }
        }
        for l in g.large.iter().flatten() {
            if inside(&l.region) {
                return Some(l.wired);
            }
        }
        None
    }
}

// ---------- the handles ----------

/// One `T` in the arena (module docs). Zero-sized `T`s take no block.
pub struct ArenaBox<T> {
    ptr: NonNull<T>,
    block: Option<BlockRef>,
    _owns: PhantomData<T>,
}

// SAFETY: an `ArenaBox<T>` owns its `T` exactly as a `Box<T>` does (module contract); the arena is `Sync`.
unsafe impl<T: Send> Send for ArenaBox<T> {}
// SAFETY: as above: `&ArenaBox<T>` yields only `&T`.
unsafe impl<T: Sync> Sync for ArenaBox<T> {}

impl<T> ArenaBox<T> {
    /// `value` in a new block at `place` (an [`Owner`] for the process's arena). Never on a realtime thread.
    pub fn new(place: impl Into<Place>, value: T) -> ArenaBox<T> {
        let place = place.into();
        let layout = Layout::new::<T>();
        if layout.size() == 0 {
            let ptr = NonNull::<T>::dangling();
            // SAFETY: a write of a zero-sized value through an aligned dangling pointer is valid.
            unsafe { ptr.as_ptr().write(value) };
            return ArenaBox {
                ptr,
                block: None,
                _owns: PhantomData,
            };
        }
        let b = place.arena.alloc(place, layout);
        let ptr = b.block.ptr.cast::<T>();
        // SAFETY: a fresh block of at least size_of::<T>() bytes, aligned for T, owned by nothing else (contract).
        unsafe { ptr.as_ptr().write(value) };
        ArenaBox {
            ptr,
            block: Some(b),
            _owns: PhantomData,
        }
    }

    /// The owner tag (None for a zero-sized `T`, which takes no block).
    pub fn owner(&self) -> Option<Owner> {
        self.block.map(|b| b.block.owner)
    }

    /// Whether the block is on wired memory now (a zero-sized `T` has none, so it is). Control side: it takes the
    /// arena's lock.
    pub fn is_wired(&self) -> bool {
        self.block.is_none_or(|b| b.arena.block_wired(&b.block))
    }
}

impl<T> std::ops::Deref for ArenaBox<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &T {
        // SAFETY: the block holds an initialised T for the handle's life (contract); dangling is valid for a ZST.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T> std::ops::DerefMut for ArenaBox<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as above, and `&mut self` is the only reference.
        unsafe { self.ptr.as_mut() }
    }
}

impl<T> Drop for ArenaBox<T> {
    fn drop(&mut self) {
        // SAFETY: the T is initialised and owned here, dropped once (contract).
        unsafe { std::ptr::drop_in_place(self.ptr.as_ptr()) };
        if let Some(b) = self.block.take() {
            b.release();
        }
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for ArenaBox<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ArenaBox").field(&**self).finish()
    }
}

/// A fixed-length `[T]` in the arena (module docs). Empty slices and zero-sized `T`s take no block.
pub struct ArenaSlice<T> {
    ptr: NonNull<T>,
    len: usize,
    block: Option<BlockRef>,
    _owns: PhantomData<T>,
}

// SAFETY: an `ArenaSlice<T>` owns its `T`s exactly as a `Box<[T]>` does (module contract).
unsafe impl<T: Send> Send for ArenaSlice<T> {}
// SAFETY: as above: `&ArenaSlice<T>` yields only `&[T]`.
unsafe impl<T: Sync> Sync for ArenaSlice<T> {}

/// Drops a written prefix and gives the block back if an element's constructor panics.
struct Prefix<T> {
    p: *mut T,
    n: usize,
    block: Option<BlockRef>,
}

impl<T> Drop for Prefix<T> {
    fn drop(&mut self) {
        // SAFETY: the first `n` elements were written and are owned by nothing else.
        unsafe { std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(self.p, self.n)) };
        if let Some(b) = self.block.take() {
            b.release();
        }
    }
}

/// Write `len` elements `f(i)` at `p`, under a guard; returns the block back to the caller on success.
///
/// # Safety
/// `p` is valid for `len` writes of `T`, aligned, and holds no value.
unsafe fn fill<T>(
    p: *mut T,
    len: usize,
    block: Option<BlockRef>,
    mut f: impl FnMut(usize) -> T,
) -> Option<BlockRef> {
    let mut g = Prefix { p, n: 0, block };
    for i in 0..len {
        let v = f(i);
        // SAFETY: i < len (caller's contract); the slot holds no value yet.
        unsafe { p.add(i).write(v) };
        g.n += 1;
    }
    let b = g.block.take();
    std::mem::forget(g);
    b
}

impl<T> ArenaSlice<T> {
    /// `len` elements, element `i` = `f(i)`, at `place`. Never on a realtime thread.
    pub fn from_fn(
        place: impl Into<Place>,
        len: usize,
        f: impl FnMut(usize) -> T,
    ) -> ArenaSlice<T> {
        let place = place.into();
        let layout = Layout::array::<T>(len).expect("ArenaSlice size overflows");
        let (ptr, block) = if layout.size() == 0 {
            (NonNull::<T>::dangling(), None)
        } else {
            let b = place.arena.alloc(place, layout);
            (b.block.ptr.cast::<T>(), Some(b))
        };
        // SAFETY: a fresh block of `len` T-sized, aligned slots (or dangling for a zero-sized layout, where writes of
        // ZSTs are valid), owned by nothing else.
        let block = unsafe { fill(ptr.as_ptr(), len, block, f) };
        ArenaSlice {
            ptr,
            len,
            block,
            _owns: PhantomData,
        }
    }

    /// `len` copies of `value`.
    pub fn filled(place: impl Into<Place>, len: usize, value: T) -> ArenaSlice<T>
    where
        T: Clone,
    {
        ArenaSlice::from_fn(place, len, |_| value.clone())
    }

    /// A copy of `src`.
    pub fn from_slice(place: impl Into<Place>, src: &[T]) -> ArenaSlice<T>
    where
        T: Clone,
    {
        ArenaSlice::from_fn(place, src.len(), |i| src[i].clone())
    }

    /// Whether the block is on wired memory now (an empty slice has none, so it is). Control side: it takes the
    /// arena's lock.
    pub fn is_wired(&self) -> bool {
        self.block.is_none_or(|b| b.arena.block_wired(&b.block))
    }

    /// The owner tag (None for a slice that takes no block).
    pub fn owner(&self) -> Option<Owner> {
        self.block.map(|b| b.block.owner)
    }
}

impl<T> std::ops::Deref for ArenaSlice<T> {
    type Target = [T];
    #[inline]
    fn deref(&self) -> &[T] {
        // SAFETY: `len` initialised, aligned T's (or a dangling aligned pointer for no bytes) for the handle's life.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl<T> std::ops::DerefMut for ArenaSlice<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        // SAFETY: as above, and `&mut self` is the only reference.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl<T> Drop for ArenaSlice<T> {
    fn drop(&mut self) {
        // SAFETY: the `len` elements are initialised and owned here, dropped once.
        unsafe {
            std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(
                self.ptr.as_ptr(),
                self.len,
            ))
        };
        if let Some(b) = self.block.take() {
            b.release();
        }
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for ArenaSlice<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

mod sealed {
    pub trait Sealed {}
    impl<T> Sealed for [T] {}
}

/// What an [`ArenaArc`] can share: `[T]` (module docs: the slice form is the one the schedule's shared tables need).
pub trait ArcTarget: sealed::Sealed {
    #[doc(hidden)]
    type Elem;
}

impl<T> ArcTarget for [T] {
    type Elem = T;
}

/// The header at the front of an [`ArenaArc`]'s block.
struct ArcHeader {
    strong: AtomicUsize,
    block: BlockRef,
}

/// A shared, immutable `[T]` in the arena (module docs). An empty slice takes no block.
pub struct ArenaArc<S: ?Sized + ArcTarget> {
    header: Option<NonNull<ArcHeader>>,
    data: NonNull<S::Elem>,
    len: usize,
    _owns: PhantomData<S>,
}

// SAFETY: shared ownership of immutable `T`s across threads, exactly as `Arc<[T]>` (T: Send + Sync), module contract.
unsafe impl<S: ?Sized + ArcTarget> Send for ArenaArc<S> where S::Elem: Send + Sync {}
// SAFETY: as above.
unsafe impl<S: ?Sized + ArcTarget> Sync for ArenaArc<S> where S::Elem: Send + Sync {}

impl<T> ArenaArc<[T]> {
    /// `len` elements, element `i` = `f(i)`, at `place`, shared from here on. Never on a realtime thread.
    pub fn from_fn(
        place: impl Into<Place>,
        len: usize,
        f: impl FnMut(usize) -> T,
    ) -> ArenaArc<[T]> {
        let place = place.into();
        let elems = Layout::array::<T>(len).expect("ArenaArc size overflows");
        if len == 0 {
            return ArenaArc {
                header: None,
                data: NonNull::dangling(),
                len: 0,
                _owns: PhantomData,
            };
        }
        let (layout, off) = Layout::new::<ArcHeader>()
            .extend(elems)
            .expect("ArenaArc size overflows");
        let b = place.arena.alloc(place, layout);
        let header = b.block.ptr.cast::<ArcHeader>();
        // SAFETY: the block holds `layout` (aligned for the header and, at `off`, for `len` T's); nothing else owns it.
        let data = unsafe { NonNull::new_unchecked(b.block.ptr.as_ptr().add(off).cast::<T>()) };
        // SAFETY: as above; the elements are written under the guard, which gives the block back on a panic.
        let b = unsafe { fill(data.as_ptr(), len, Some(b), f) }.expect("the block survives a fill");
        // SAFETY: the header's slot is aligned, inside the block, and holds no value.
        unsafe {
            header.as_ptr().write(ArcHeader {
                strong: AtomicUsize::new(1),
                block: b,
            })
        };
        ArenaArc {
            header: Some(header),
            data,
            len,
            _owns: PhantomData,
        }
    }

    /// A copy of `src`, shared.
    pub fn from_slice(place: impl Into<Place>, src: &[T]) -> ArenaArc<[T]>
    where
        T: Clone,
    {
        ArenaArc::from_fn(place, src.len(), |i| src[i].clone())
    }

    /// The owners of this slice now (0 for an empty one, which is not counted).
    pub fn strong_count(this: &ArenaArc<[T]>) -> usize {
        // SAFETY: a live handle's header is live (contract).
        this.header
            .map_or(0, |h| unsafe { h.as_ref() }.strong.load(Ordering::Acquire))
    }

    /// Whether two handles share one block.
    pub fn ptr_eq(a: &ArenaArc<[T]>, b: &ArenaArc<[T]>) -> bool {
        a.header == b.header && a.data == b.data && a.len == b.len
    }
}

impl<T> std::ops::Deref for ArenaArc<[T]> {
    type Target = [T];
    #[inline]
    fn deref(&self) -> &[T] {
        // SAFETY: `len` initialised T's, immutable while any handle lives (contract).
        unsafe { std::slice::from_raw_parts(self.data.as_ptr(), self.len) }
    }
}

impl<T> Clone for ArenaArc<[T]> {
    fn clone(&self) -> Self {
        if let Some(h) = self.header {
            // SAFETY: a live handle's header is live.
            let old = unsafe { h.as_ref() }.strong.fetch_add(1, Ordering::Relaxed);
            if old > isize::MAX as usize {
                std::process::abort();
            }
        }
        ArenaArc {
            header: self.header,
            data: self.data,
            len: self.len,
            _owns: PhantomData,
        }
    }
}

impl<S: ?Sized + ArcTarget> Drop for ArenaArc<S> {
    fn drop(&mut self) {
        let Some(h) = self.header else { return };
        // SAFETY: a live handle's header is live.
        if unsafe { h.as_ref() }.strong.fetch_sub(1, Ordering::Release) != 1 {
            return;
        }
        fence(Ordering::Acquire);
        // SAFETY: the last owner: the elements are initialised and dropped once; the header is read before the block
        // is given back, and the block is given back once.
        unsafe {
            std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(
                self.data.as_ptr(),
                self.len,
            ));
            let b = h.as_ref().block;
            b.release();
        }
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for ArenaArc<[T]> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// A value on its own cache line(s): ring indices and producer / consumer atomics (no false sharing).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(align(128))]
pub struct LineAligned<T>(pub T);

// ---------- RtMem ----------

/// Memory the realtime path may hold: an arena handle, a plain `Copy` value, an atomic, or a
/// fixed array, option or tuple of those. Not `Box`, `Vec`, `Arc`, `String`, references or raw pointers: their memory
/// is the system heap's (or anyone's), which the arena cannot wire. Every type the callback reaches asserts it of each
/// field ([`assert_rt_mem`]), so a heap field added to the realtime path is a build error. Implement it for a type
/// only when every field is `RtMem`, and assert each field beside the impl.
///
/// ```compile_fail,E0277
/// const _: () = runecraft_rt::arena::assert_rt_mem::<Vec<f32>>();
/// ```
/// ```compile_fail,E0277
/// const _: () = runecraft_rt::arena::assert_rt_mem::<Box<f32>>();
/// ```
/// ```compile_fail,E0277
/// const _: () = runecraft_rt::arena::assert_rt_mem::<std::sync::Arc<[f32]>>();
/// ```
/// ```compile_fail,E0277
/// const _: () = runecraft_rt::arena::assert_rt_mem::<String>();
/// ```
/// ```compile_fail,E0277
/// const _: () = runecraft_rt::arena::assert_rt_mem::<&'static [f32]>();
/// ```
/// ```
/// use runecraft_rt::arena::{assert_rt_mem, ArenaArc, ArenaBox, ArenaSlice};
/// const _: () = assert_rt_mem::<ArenaSlice<f32>>();
/// const _: () = assert_rt_mem::<ArenaBox<[f64; 4]>>();
/// const _: () = assert_rt_mem::<ArenaArc<[(u32, f32)]>>();
/// const _: () = assert_rt_mem::<Option<std::sync::atomic::AtomicU64>>();
/// ```
pub trait RtMem {}

// The lock is one word beside its value, so it is realtime memory where its value is.
#[cfg(not(loom))]
impl<T: RtMem> RtMem for crate::rt_lock::WiredLock<T> {}

/// A compile-time proof that `T` is [`RtMem`]: `const _: () = assert_rt_mem::<FieldType>();`.
pub const fn assert_rt_mem<T: RtMem + ?Sized>() {}

macro_rules! rt_mem {
    ($($t:ty),* $(,)?) => { $(impl RtMem for $t {})* };
}

rt_mem!(
    u8,
    u16,
    u32,
    u64,
    u128,
    usize,
    i8,
    i16,
    i32,
    i64,
    i128,
    isize,
    f32,
    f64,
    bool,
    char,
    (),
);
rt_mem!(
    std::sync::atomic::AtomicBool,
    std::sync::atomic::AtomicU8,
    std::sync::atomic::AtomicU16,
    std::sync::atomic::AtomicU32,
    std::sync::atomic::AtomicU64,
    std::sync::atomic::AtomicUsize,
    std::sync::atomic::AtomicI8,
    std::sync::atomic::AtomicI16,
    std::sync::atomic::AtomicI32,
    std::sync::atomic::AtomicI64,
    std::sync::atomic::AtomicIsize,
);
rt_mem!(
    std::num::NonZeroU8,
    std::num::NonZeroU16,
    std::num::NonZeroU32,
    std::num::NonZeroU64,
    std::num::NonZeroUsize,
    std::num::NonZeroI32,
    std::num::NonZeroI64,
    std::time::Duration,
);

impl<T: RtMem, const N: usize> RtMem for [T; N] {}
impl<T: RtMem> RtMem for Option<T> {}
impl<T: RtMem + Copy> RtMem for std::cell::Cell<T> {}
impl<T: ?Sized> RtMem for PhantomData<T> {}
impl<A: RtMem, B: RtMem> RtMem for (A, B) {}
impl<A: RtMem, B: RtMem, C: RtMem> RtMem for (A, B, C) {}
impl<A: RtMem, B: RtMem, C: RtMem, D: RtMem> RtMem for (A, B, C, D) {}
impl<T: RtMem> RtMem for LineAligned<T> {}
impl<T: RtMem> RtMem for ArenaBox<T> {}
impl<T: RtMem> RtMem for ArenaSlice<T> {}
impl<T: RtMem> RtMem for ArenaArc<[T]> {}

#[cfg(test)]
mod tests;
