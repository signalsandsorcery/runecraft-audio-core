//! POSIX / Darwin calls of the realtime floor: the memory queries, prefaulting, the wired regions and ranges, the
//! stack wiring and the wire limits, a thread's QoS class and time-constraint policy, the raw stderr write. What each
//! does is said here; how, in one file for each system: `os/macos.rs`, `os/linux.rs`, `os/unix.rs` (what those two
//! share) and `os/win.rs` (its own module doc: the memlock limit's counterpart, MMCSS and the thread priorities);
//! an `errno` field there carries a Win32 error code, which `std::io::Error::from_raw_os_error` reads on Windows.
//!
//! SAFETY contract of this module: every function takes only owned Rust values or borrowed file descriptors that the
//! caller keeps open for the duration of the call; every buffer passed to the C side is a live Rust allocation whose
//! length is passed with it; nothing returned to the caller borrows C memory (strings are copied out before the call's
//! buffer goes away); no function retains a pointer after it returns.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// The bodies that macOS and Linux share.
#[cfg(unix)]
mod unix;

#[cfg_attr(any(target_os = "macos", target_os = "ios"), path = "os/macos.rs")]
#[cfg_attr(any(target_os = "linux", target_os = "android"), path = "os/linux.rs")]
#[cfg_attr(windows, path = "os/win.rs")]
mod platform;

/// The per-OS bodies of the realtime role grant.
mod role;

/// The process-wide error mode (Windows): no system error dialog ever blocks a failed load. Called once at start-up by
/// the host and as a child's first call.
#[cfg(windows)]
pub use platform::set_error_mode;

/// `write(2)` of `bytes` to fd 2, with no allocation and no lock (the panic hook's realtime path). Windows: `WriteFile`
/// to the stderr handle.
pub fn write_stderr_raw(bytes: &[u8]) {
    platform::write_stderr(bytes);
}

/// The process's minor page faults so far (`getrusage(RUSAGE_SELF).ru_minflt`; macOS has no per-thread
/// count). A bench reads it on control before and after a publish (the callback never faults a page in). 0 on error.
/// Windows: `PageFaultCount`, soft and hard faults together.
pub fn minor_faults() -> u64 {
    platform::minor_faults()
}

/// Physical memory in bytes (macOS `hw.memsize`; elsewhere `_SC_PHYS_PAGES` × page size). The audio engine's wired
/// budget is `min(1 GiB, this / 16)`. None when the query fails.
pub fn physical_memory() -> Option<u64> {
    platform::physical_memory()
}

/// The kernel's memory-pressure level: macOS `kern.memorystatus_vm_pressure_level`, read
/// without privileges; 1 normal, 2 warn, 4 critical (the `DISPATCH_MEMORYPRESSURE_*` values; the encoding is
/// xnu's). The value is returned raw: the caller maps it, and treats None or an unknown value as normal, counted.
/// `os_proc_available_memory` is not an option: it is `API_UNAVAILABLE(macos)` in the SDK's `os/proc.h`.
/// On Linux, the pressure-stall information (`/proc/pressure/memory`) in the same encoding: CRITICAL when every
/// non-idle task stalled on memory for 10% of the last 10 s (`full avg10`), WARN when one did (`some avg10`), else
/// normal; None on a kernel without it. Always None on Windows (it offers only a low / high notification, not these
/// levels).
pub fn memory_pressure_level() -> Option<u32> {
    platform::memory_pressure_level()
}

/// This process's memory, in bytes (the resident-size model).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProcessMemory {
    /// The resident set size.
    pub resident: u64,
    /// The memory a leak raises: macOS `phys_footprint` (what Activity Monitor calls Memory); Windows the commit
    /// charge (`PrivateUsage`, which working-set trimming does not move); Linux equal to `resident`.
    pub footprint: u64,
    /// Wired bytes (macOS); 0 where unknown.
    pub wired: u64,
}

impl ProcessMemory {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(resident: u64, footprint: u64, wired: u64) -> ProcessMemory {
        ProcessMemory {
            resident,
            footprint,
            wired,
        }
    }
}

/// The current process's resident size (macOS `proc_pid_rusage(RUSAGE_INFO_V2)`; Linux `/proc/self/statm`; Windows
/// the working set, with the commit charge as `footprint`).
pub fn process_memory() -> Option<ProcessMemory> {
    platform::process_memory()
}

/// The VM page size (16 KiB on Apple silicon; 4 KiB on Windows).
pub fn page_size() -> usize {
    platform::page_size()
}

/// Another process's resident size (for a render set's RAM admission: the live plugin-host child's RSS). macOS
/// `proc_pid_rusage(pid, RUSAGE_INFO_V2)`; None when it fails (no such pid, or one this user may not read). Linux:
/// `/proc/<pid>/statm`'s resident pages (`footprint` equals `resident`, `wired` is 0). Windows: the working set, with
/// the commit charge as `footprint`, through `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)`.
pub fn process_memory_of(pid: u32) -> Option<ProcessMemory> {
    platform::process_memory_of(pid)
}

/// Memory the system can give without paging, in bytes ("freePhysical"):
/// free + speculative + purgeable + every INACTIVE page (file-backed or anonymous), from `host_statistics64
/// (HOST_VM_INFO64)` (within the lower bound of the inactive file-backed pages
/// measured 1.39 GiB on a 16 GiB Mac with 5.5 GiB inactive, refusing every render). Active pages (mapped code,
/// samples in use) are never counted: evicting them means page faults on the audio thread. Inactive pages are the
/// kernel's next to reclaim (file-backed dropped, anonymous compressed) without touching active ones. The speculative
/// queue is separate from the inactive one, so nothing is counted twice. The kernel's memory-pressure level
/// ([`memory_pressure_level`]) is the second gate (the caller's). None when the query fails. Linux: `/proc/meminfo`'s
/// `MemAvailable` (the kernel's estimate of what it can give without swapping: free plus reclaimable). Windows:
/// `GlobalMemoryStatusEx.ullAvailPhys` (the free, zeroed and standby lists).
pub fn available_memory() -> Option<u64> {
    platform::available_memory()
}

// ---------- Prefault ("no page faults on the realtime path") ----------
//
// A fresh allocation (`alloc_zeroed` above all: macOS's calloc of a large block returns zero-fill-on-demand pages) has
// pages nothing has touched; the first store to each takes a page fault on the storing thread. Memory the audio
// callback first touches (scratch buffers, state rings, ring slots, the pool) is therefore touched here, on control,
// before it is published. Volatile stores, because a plain store of zero into `alloc_zeroed` memory is a dead store
// LLVM may delete (it knows calloc memory is zero), and a plain fill can be folded into the calloc itself.
// SAFETY contract of these helpers, in addition to the module's: every pointer written is derived from a live `&mut`
// borrow (or a caller-owned range) and lies inside it; `prefault` stores a value of the element type over a `Copy`
// one (nothing is leaked or dropped); `prefault_in_place` moves an element out and back with a typed read and write
// (unchanged, never duplicated: nothing runs between the two); `prefault_spare` and `prefault_raw` store a zero byte
// into `MaybeUninit` or plain byte storage, where any byte is valid.
// The mutation `--cfg mutant_no_prefault` (never in a normal build) makes every helper a no-op: the window
// tests (this crate's and the host application's prefault tests, and in a release build its unwired-fallback test: the
// fallback's first block) must fail under it. The `faults_*` seams below are the tests' instrument; they are never gated by the mutation.

pub use runecraft_core::prefault::PREFAULT_STRIDE;
use runecraft_core::prefault::prefault_points;

/// Makes every page of `buf` resident and writable on the calling thread: a volatile store of `value` once every
/// [`PREFAULT_STRIDE`] bytes and at the last element. Only for a buffer whose elements all hold `value` already (a
/// fresh `vec![value; n]`): it then changes nothing but the page tables. Control side; never in the callback.
pub fn prefault<T: Copy>(buf: &mut [T], value: T) {
    if cfg!(mutant_no_prefault) || std::mem::size_of::<T>() == 0 {
        return;
    }
    let base = buf.as_mut_ptr();
    for i in prefault_points(buf.len(), std::mem::size_of::<T>()) {
        // SAFETY: i < buf.len(), so base.add(i) is inside the borrow and aligned for T; T is Copy (no drop skipped).
        unsafe { std::ptr::write_volatile(base.add(i), value) };
    }
}

/// A fresh boxed slice of `n` copies of `value`, every page of it resident ([`prefault`]): the one way the callback's
/// first-touched buffers are made (the precondition of `prefault` cannot be broken through it).
#[allow(clippy::disallowed_methods)] // control side: the allocation is the point
pub fn prefaulted<T: Copy>(value: T, n: usize) -> Box<[T]> {
    let mut b = vec![value; n].into_boxed_slice();
    prefault(&mut b, value);
    b
}

/// [`prefault`] for any element type, keeping every value: a volatile read and write-back of one element a stride (two
/// faults a fresh page instead of one, so for one-off structures such as the pool, not the per-publish scratch).
pub fn prefault_in_place<T>(buf: &mut [T]) {
    if cfg!(mutant_no_prefault) || std::mem::size_of::<T>() == 0 {
        return;
    }
    let base = buf.as_mut_ptr();
    for i in prefault_points(buf.len(), std::mem::size_of::<T>()) {
        // SAFETY: i < buf.len() (inside the borrow, aligned); the value read is written straight back to the same
        // place, so it is neither dropped nor duplicated (nothing between the two can observe it or unwind).
        unsafe {
            let p = base.add(i);
            let v = std::ptr::read_volatile(p);
            std::ptr::write_volatile(p, v);
        }
    }
}

/// Makes every page of `v`'s spare capacity (`len..capacity`) resident: a volatile zero byte once a stride. The pushes
/// the callback makes into a reserved `Vec` (the graveyard) then fault nothing.
pub fn prefault_spare<T>(v: &mut Vec<T>) {
    let spare = v.spare_capacity_mut();
    let bytes = std::mem::size_of_val(spare);
    // SAFETY: the spare capacity is `MaybeUninit<T>` storage inside the borrow: any byte value is valid there.
    unsafe { prefault_raw(spare.as_mut_ptr().cast::<u8>(), bytes) };
}

#[doc(hidden)]
pub use runecraft_core::prefault::prefault_raw;

/// *(Test seam)* The minor faults (process-wide, [`minor_faults`]) taken by one volatile store of `value` every
/// 4 KiB of `buf` and at its last element: what the callback's first writes into a fresh buffer would take. Never
/// gated by `mutant_no_prefault` (it is the instrument, not the fix). Not for production paths.
#[doc(hidden)]
pub fn faults_storing<T: Copy>(buf: &mut [T], value: T) -> u64 {
    let size = std::mem::size_of::<T>().max(1);
    let step = (4096 / size).max(1);
    let base = buf.as_mut_ptr();
    let len = buf.len();
    let f0 = minor_faults();
    let mut i = 0;
    while i < len {
        // SAFETY: i < len: inside the borrow, aligned for T; T is Copy.
        unsafe { std::ptr::write_volatile(base.add(i), value) };
        i += step;
    }
    if len > 0 {
        // SAFETY: as above, the last element.
        unsafe { std::ptr::write_volatile(base.add(len - 1), value) };
    }
    minor_faults().saturating_sub(f0)
}

/// *(Test seam)* As [`faults_storing`] for any element type: a volatile read and write-back of one element a
/// stride (no value changes).
#[doc(hidden)]
pub fn faults_in_place<T>(buf: &mut [T]) -> u64 {
    let size = std::mem::size_of::<T>().max(1);
    let step = (4096 / size).max(1);
    let base = buf.as_mut_ptr();
    let len = buf.len();
    let f0 = minor_faults();
    let mut i = 0;
    while i < len {
        // SAFETY: i < len (inside the borrow, aligned); the value is written straight back (not dropped or duplicated).
        unsafe {
            let p = base.add(i);
            std::ptr::write_volatile(p, std::ptr::read_volatile(p));
        }
        i += step;
    }
    minor_faults().saturating_sub(f0)
}

/// *(Test seam)* The minor faults taken by a volatile zero byte every 4 KiB of `v`'s spare capacity: what the
/// callback's pushes into a reserved `Vec` would take.
#[doc(hidden)]
pub fn faults_spare<T>(v: &mut Vec<T>) -> u64 {
    let spare = v.spare_capacity_mut();
    let (p, len) = (
        spare.as_mut_ptr().cast::<u8>(),
        std::mem::size_of_val(spare),
    );
    let f0 = minor_faults();
    let mut i = 0;
    while i < len {
        // SAFETY: inside the spare capacity (MaybeUninit storage): any byte is valid there.
        unsafe { std::ptr::write_volatile(p.add(i), 0u8) };
        i += 4096;
    }
    minor_faults().saturating_sub(f0)
}

/// *(Test seam)* The minor faults taken by one volatile byte read every 4 KiB of `[p, p + len)` and its last
/// byte. A read of an unmapped page faults as a store does; a page prefaulted by a store does not.
///
/// # Safety
/// `[p, p + len)` is readable, initialised memory for the call (a mapping's bytes).
#[doc(hidden)]
pub unsafe fn faults_reading_raw(p: *const u8, len: usize) -> u64 {
    let f0 = minor_faults();
    let mut i = 0;
    while i < len {
        // SAFETY: forwarded: inside the caller's readable range.
        let _ = unsafe { std::ptr::read_volatile(p.add(i)) };
        i += 4096;
    }
    if len > 0 {
        // SAFETY: as above, the last byte.
        let _ = unsafe { std::ptr::read_volatile(p.add(len - 1)) };
    }
    minor_faults().saturating_sub(f0)
}

// ---------- LockedRegion ("Resident buffers") ----------
//
// SAFETY contract of `LockedRegion`, in addition to the module's:
// - A region owns one private anonymous mapping (`mmap(PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON)`) of
//   `mapped` bytes, a whole number of pages, from `map` until `Drop`, and nothing else maps, unmaps or re-protects it:
//   the pointer is never handed out except as slices borrowed from the region, so no slice outlives it.
// - `mmap` returns page-aligned, zero-filled memory, so the region is a valid `[u8]` and `[f32]` (alignment 4, every
//   bit pattern valid, 0 is 0.0) from the first byte; the views cover `len` bytes (`len / 4` floats), within `mapped`.
// - `&self` gives shared read-only slices and `&mut self` the only mutable one, so Rust's aliasing rules hold over the
//   mapping exactly as over a `Box<[u8]>`; that is also why the region is `Send` and `Sync`.
// - `lock` / `unlock` / `Drop` pass the mapping's own address and length to `mlock` / `munlock` / `munmap`.
// - `lock` and `unlock` take `&self`: `mlock` / `munlock` change only whether the
//   pages may be paged out, never their contents or mapping, so concurrent readers of the shared slices are
//   unaffected; the flag is an atomic, set by a compare-exchange after the syscall succeeded (the load thread re-wires
//   shared audio regions; every other region is locked once by its creator; `Drop` holds the only reference). A region unlocked while a reader reads it stays mapped
//   and filled; whether a reader may still read it then is the caller's rule (the store unwires only what no live
//   schedule plays).
// - An empty region (`len` 0) maps nothing and uses an aligned dangling pointer, valid for zero-length slices only.
// Use: the whole file is decoded into the region on the hash thread, then it is wired; the callback only ever reads
// it through `&[f32]` (no fault). `munlock` + `munmap` cost 17.8-28.9 + 10.8-11.9 ms per GiB, so an audio
// region is dropped on the load thread, never on control or the audio thread. Control also maps,
// locks and drops the graph's MiB-sized regions (an engine's schedule scratch, [`Wired`] tables; ~0.1 ms per 4 MiB),
// and the stream rings are wired by their creator: never the audio thread.

static REGION_MAPPED_BYTES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
static REGION_WIRED_BYTES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// An anonymous mapping that can be wired (`mlock`): the memory of a resident audio buffer.
pub struct LockedRegion {
    ptr: std::ptr::NonNull<u8>,
    len: usize,
    mapped: usize,
    locked: std::sync::atomic::AtomicBool,
}

// SAFETY: the region exclusively owns its mapping (contract above); shared access is read-only.
unsafe impl Send for LockedRegion {}
// SAFETY: as above: `&LockedRegion` only yields shared, immutable slices.
unsafe impl Sync for LockedRegion {}

/// `mmap` refused the mapping (no address space, or the size overflowed a page round-up).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct MapError {
    /// The bytes asked for.
    pub bytes: usize,
    /// The OS error.
    pub errno: i32,
}

impl MapError {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(bytes: usize, errno: i32) -> MapError {
        MapError { bytes, errno }
    }
}

impl std::fmt::Display for MapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "mmap of {} B failed: {}",
            self.bytes,
            std::io::Error::from_raw_os_error(self.errno)
        )
    }
}

impl std::error::Error for MapError {}

/// `mlock` refused to wire the region. The region is still mapped, filled and usable, only unwired (its pages can
/// be compressed or swapped, so a read may fault): the caller plays it anyway and counts it (`audioUnwiredBytes`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LockError {
    /// The bytes that could not be wired.
    pub bytes: usize,
    /// The OS error.
    pub errno: i32,
}

impl LockError {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(bytes: usize, errno: i32) -> LockError {
        LockError { bytes, errno }
    }
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "mlock of {} B refused: {}; the region stays usable, unwired (count it in audioUnwiredBytes)",
            self.bytes,
            std::io::Error::from_raw_os_error(self.errno)
        )
    }
}

impl std::error::Error for LockError {}

impl LockedRegion {
    /// Map `bytes` (rounded up to whole pages) of zero-filled anonymous memory, not yet wired.
    pub fn map(bytes: usize) -> Result<LockedRegion, MapError> {
        if bytes == 0 {
            return Ok(LockedRegion {
                ptr: std::ptr::NonNull::<f32>::dangling().cast(),
                len: 0,
                mapped: 0,
                locked: AtomicBool::new(false),
            });
        }
        let page = page_size();
        let mapped = bytes
            .checked_add(page - 1)
            .map(|b| b / page * page)
            .ok_or(MapError {
                bytes,
                errno: platform::ERR_NOMEM,
            })?;
        let ptr = platform::map(mapped).map_err(|errno| MapError { bytes, errno })?;
        REGION_MAPPED_BYTES.fetch_add(mapped, Ordering::Relaxed);
        Ok(LockedRegion {
            ptr,
            len: bytes,
            mapped,
            locked: AtomicBool::new(false),
        })
    }

    /// The bytes asked for.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the region is 0 bytes long.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The bytes mapped (whole pages).
    pub fn mapped_len(&self) -> usize {
        self.mapped
    }

    /// Whether the region is wired now.
    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::SeqCst)
    }

    /// The mapping's base, for `crate::arena` alone, which carves its chunks into blocks: every block it
    /// hands out is owned by exactly one arena handle, so the aliasing rule above holds per block (the arena's SAFETY
    /// contract). Dangling (never dereferenced) for an empty region.
    pub(crate) fn base_ptr(&self) -> *mut u8 {
        self.ptr.as_ptr()
    }

    /// The region's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: contract: ptr is valid for len initialised bytes for the region's life; &self is shared.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    /// The region's bytes, mutably.
    pub fn as_bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: as above, and &mut self is the only reference.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    /// The region as `len / 4` floats.
    pub fn as_f32(&self) -> &[f32] {
        // SAFETY: contract: page- (or f32-dangling-) aligned, len / 4 floats lie within len bytes, any bits are an f32.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr().cast::<f32>(), self.len / 4) }
    }

    /// The region as `len / 4` floats, mutably.
    pub fn as_f32_mut(&mut self) -> &mut [f32] {
        // SAFETY: as above, and &mut self is the only reference.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr().cast::<f32>(), self.len / 4) }
    }

    /// Wire the region (`mlock`), faulting in any page not yet touched. Idempotent. On failure the region is
    /// unchanged and usable unwired.
    pub fn lock(&self) -> Result<(), LockError> {
        if self.is_locked() || self.mapped == 0 {
            return Ok(());
        }
        if let Err(errno) = platform::lock(self.ptr.as_ptr(), self.mapped) {
            return Err(LockError {
                bytes: self.mapped,
                errno,
            });
        }
        if self
            .locked
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            REGION_WIRED_BYTES.fetch_add(self.mapped, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Unwire the region (`munlock`). Idempotent; `Drop` does it too.
    pub fn unlock(&self) {
        if self
            .locked
            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        platform::unlock(self.ptr.as_ptr(), self.mapped);
        REGION_WIRED_BYTES.fetch_sub(self.mapped, Ordering::Relaxed);
    }

    /// The first phase of an unlock that a concurrent re-want may cancel: the
    /// flag goes from locked to unlocked (`SeqCst`, so a reader that then sees it locked had its own mark ordered
    /// before), with no syscall yet. True when this call cleared it. Then either [`LockedRegion::abort_unlock`] (the
    /// pages were never unlocked) or [`LockedRegion::finish_unlock`] (`munlock`).
    pub fn begin_unlock(&self) -> bool {
        self.mapped != 0
            && self
                .locked
                .compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
    }

    /// Cancel [`LockedRegion::begin_unlock`]: the pages are still locked (no `munlock` ran), so the flag is set back.
    pub fn abort_unlock(&self) {
        self.locked.store(true, Ordering::SeqCst);
    }

    /// Complete [`LockedRegion::begin_unlock`]: `munlock`.
    pub fn finish_unlock(&self) {
        // begin_unlock cleared the flag, so this is the one `munlock` of this lock.
        platform::unlock(self.ptr.as_ptr(), self.mapped);
        REGION_WIRED_BYTES.fetch_sub(self.mapped, Ordering::Relaxed);
    }

    /// Pages of the region resident in RAM now (`mincore`; Windows `QueryWorkingSetEx`); for tests and the N11 model.
    pub fn resident_pages(&self) -> usize {
        if self.mapped == 0 {
            return 0;
        }
        let page = page_size();
        platform::resident_pages(self.ptr.as_ptr(), self.mapped, page)
    }

    /// Bytes mapped by every live region of this process (an exact ledger for leak tests).
    pub fn live_mapped_bytes() -> usize {
        REGION_MAPPED_BYTES.load(Ordering::Relaxed)
    }

    /// Bytes wired by every live region of this process, and by every live [`WiredRange`] (memory wired in
    /// place: shm mappings, stacks).
    pub fn live_wired_bytes() -> usize {
        REGION_WIRED_BYTES.load(Ordering::Relaxed) + RANGE_WIRED_BYTES.load(Ordering::Relaxed)
    }
}

impl Drop for LockedRegion {
    fn drop(&mut self) {
        self.unlock();
        if self.mapped != 0 {
            // SAFETY: the region's own mapping, from `platform::map`, released once; no slice borrowed from it can
            // outlive `self` (contract).
            unsafe { platform::unmap(self.ptr.as_ptr(), self.mapped) };
            REGION_MAPPED_BYTES.fetch_sub(self.mapped, Ordering::Relaxed);
        }
    }
}

impl std::fmt::Debug for LockedRegion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockedRegion")
            .field("len", &self.len)
            .field("mapped", &self.mapped)
            .field("locked", &self.is_locked())
            .finish()
    }
}

/// A fixed-size table of `T` the audio callback writes (the state pool, the meter table, the
/// `Deferred` table): its elements live in a [`LockedRegion`] that is wired (`mlock`) after every element is written,
/// so no wait between open and the callback's first store into a slot (hours, for a pool slot no node has used yet) can
/// let the kernel compress or swap a page of it. A refused `mlock` leaves it unwired but resident (every element was
/// written, which touched every page); [`Wired::is_wired`] says which, and the caller counts it.
// SAFETY contract, in addition to `LockedRegion`'s: the region holds exactly `len` initialised `T`s from offset 0
// (written by `from_fn` before the value exists; a panic in `f` drops the ones written and unmaps, nothing leaks into
// a live table); the region is page-aligned and `align_of::<T>()` is at most a page (asserted), so every element is
// aligned; `T` is not zero-sized (asserted); `Drop` drops the `len` elements in place, then the region unmaps.
pub struct Wired<T> {
    region: LockedRegion,
    len: usize,
    _owns: std::marker::PhantomData<T>,
}

// SAFETY: `Wired<T>` owns its `T`s exactly as a `Box<[T]>` does.
unsafe impl<T: Send> Send for Wired<T> {}
// SAFETY: as above: `&Wired<T>` yields only `&[T]`.
unsafe impl<T: Sync> Sync for Wired<T> {}

impl<T> Wired<T> {
    /// `len` elements, element `i` = `f(i)`, then wired when `wire` (else, and when `mlock` refuses, unwired).
    /// Control side (it maps and wires); never in the callback.
    #[allow(clippy::disallowed_methods)] // control side: the abort's line, never in a callback
    pub fn from_fn(len: usize, wire: bool, mut f: impl FnMut(usize) -> T) -> Wired<T> {
        let size = std::mem::size_of::<T>();
        assert!(size > 0, "Wired holds no zero-sized type");
        assert!(
            std::mem::align_of::<T>() <= page_size(),
            "page alignment covers T"
        );
        let bytes = len.checked_mul(size).expect("Wired size overflows");
        let region = LockedRegion::map(bytes).unwrap_or_else(|e| {
            // Out of address space: a `Box`'s abort, with the mapping's size and errno said first.
            crate::safe_eprintln!("runecraft-rt Wired<{}>: {e}", std::any::type_name::<T>());
            std::process::abort()
        });
        // A panic in `f` must drop the elements already written: a guard over the written prefix.
        struct Prefix<T> {
            p: *mut T,
            n: usize,
        }
        impl<T> Drop for Prefix<T> {
            fn drop(&mut self) {
                // SAFETY: the first `n` elements were written and are owned by nothing else.
                unsafe {
                    std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(self.p, self.n))
                };
            }
        }
        let base = if len == 0 {
            std::ptr::NonNull::<T>::dangling().as_ptr()
        } else {
            region.ptr.as_ptr().cast::<T>()
        };
        let mut g = Prefix { p: base, n: 0 };
        for i in 0..len {
            let v = f(i);
            // SAFETY: i < len: inside the mapping, aligned (contract); the slot holds no value yet.
            unsafe { std::ptr::write(base.add(i), v) };
            g.n += 1;
        }
        std::mem::forget(g);
        if wire {
            let _ = region.lock();
        }
        Wired {
            region,
            len,
            _owns: std::marker::PhantomData,
        }
    }

    /// Whether every page is wired. An empty table is (it has none).
    pub fn is_wired(&self) -> bool {
        self.len == 0 || self.region.is_locked()
    }

    /// Retry the `mlock` of a table left unwired (after a raised memlock limit). True when it is wired now.
    pub fn rewire(&self) -> bool {
        self.is_wired() || self.region.lock().is_ok()
    }

    fn base(&self) -> *mut T {
        if self.len == 0 {
            std::ptr::NonNull::<T>::dangling().as_ptr()
        } else {
            self.region.ptr.as_ptr().cast::<T>()
        }
    }
}

impl<T> std::ops::Deref for Wired<T> {
    type Target = [T];
    #[inline]
    fn deref(&self) -> &[T] {
        // SAFETY: contract: `len` initialised, aligned `T`s (or a dangling aligned pointer for 0).
        unsafe { std::slice::from_raw_parts(self.base(), self.len) }
    }
}

impl<T> std::ops::DerefMut for Wired<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        // SAFETY: as above, and `&mut self` is the only reference.
        unsafe { std::slice::from_raw_parts_mut(self.base(), self.len) }
    }
}

impl<T> Drop for Wired<T> {
    fn drop(&mut self) {
        // SAFETY: contract: the `len` elements are initialised and owned here; the region unmaps after this.
        unsafe {
            std::ptr::drop_in_place(std::ptr::slice_from_raw_parts_mut(self.base(), self.len))
        };
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for Wired<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wired")
            .field("len", &self.len)
            .field("wired", &self.is_wired())
            .finish()
    }
}

// ---------- WiredRange: wiring memory in place ----------
//
// SAFETY contract of this section, in addition to the module's:
// - `mlock` / `munlock` change only whether pages may be paged out, never their contents, protection or mapping, so no
//   Rust reference into the range is affected by them.
// - A [`WiredRange`] names a page-rounded range its creator promised stays mapped until the guard drops
//   ([`wire_range`]'s contract). Its `Drop` makes the one `munlock` of its `mlock`. A guard dropped after its range was
//   unmapped would make a `munlock` on whatever is mapped there by then: never a memory-safety fault, but an unwiring
//   of someone else's pages; so the callers keep the order (a mapping drops its guard before it unmaps; a thread drops
//   its stack guard before it ends).
// - The stack calls read the calling thread's own pthread struct (`pthread_self`); [`stack_high_water`] writes only
//   below its own frame, inside the thread's stack, where no live frame exists (see its notes).

static RANGE_WIRED_BYTES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A range of this process's memory wired in place (`mlock`), page-rounded; `munlock` on drop. Counted in
/// [`wired_range_bytes`] and so in [`LockedRegion::live_wired_bytes`] (and the host application's wired-bytes gauge).
#[derive(Debug)]
pub struct WiredRange {
    start: usize,
    len: usize,
}

impl WiredRange {
    /// The wired bytes (whole pages).
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether no byte is wired.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The first wired byte's address (page-aligned; for tests that read the VM map back).
    pub fn start_addr(&self) -> usize {
        self.start
    }
}

impl Drop for WiredRange {
    fn drop(&mut self) {
        if self.len == 0 {
            return;
        }
        if !cfg!(mutant_wired_range_kept) {
            // The range this guard's `mlock` wired (section contract).
            platform::unlock(self.start as *const u8, self.len);
        }
        RANGE_WIRED_BYTES.fetch_sub(self.len, Ordering::Relaxed);
    }
}

/// Bytes wired in place by every live [`WiredRange`] of this process.
pub fn wired_range_bytes() -> usize {
    RANGE_WIRED_BYTES.load(Ordering::Relaxed)
}

/// `mlock` `[addr, addr + len)`, rounded out to whole pages. An empty range wires nothing (no syscall). A
/// refusal (`EAGAIN`, `ENOMEM`, `EPERM`) is an error with the rounded size; nothing is wired then. Never on a realtime
/// thread (a syscall that pages memory in).
///
/// # Safety
/// The rounded range must lie inside mappings of this process that stay mapped until the returned guard drops (the
/// section contract): the guard's `munlock` names these addresses, whatever is mapped there by then.
pub unsafe fn wire_range(addr: *const u8, len: usize) -> Result<WiredRange, LockError> {
    if len == 0 {
        return Ok(WiredRange {
            start: addr as usize,
            len: 0,
        });
    }
    let page = page_size();
    let start = (addr as usize) & !(page - 1);
    let end = (addr as usize)
        .checked_add(len)
        .and_then(|e| e.checked_add(page - 1))
        .map(|e| e & !(page - 1))
        .ok_or(LockError {
            bytes: len,
            errno: platform::ERR_INVAL,
        })?;
    let bytes = end - start;
    // The caller's contract: a live mapping of this process.
    if let Err(errno) = platform::lock(start as *const u8, bytes) {
        return Err(LockError { bytes, errno });
    }
    RANGE_WIRED_BYTES.fetch_add(bytes, Ordering::Relaxed);
    Ok(WiredRange { start, len: bytes })
}

/// The calling thread's stack: its top (the highest address, where it starts) and its size in bytes
/// (`pthread_get_stackaddr_np` / `pthread_get_stacksize_np`; reads of the pthread struct). None when either is 0.
/// Linux: `pthread_getattr_np` + `pthread_attr_getstack` (the guard page not counted), checked: a zero or implausible
/// address or size is None. Windows: `GetCurrentThreadStackLimits`, the size counted down to 64 KiB above the reservation's bottom (its
/// guard page and the stack-overflow guarantee region are never named); a Windows stack is committed lazily, so
/// [`wire_stack_top`] and [`stack_high_water`] commit the pages they name first, from the top down.
pub fn stack_bounds() -> Option<(usize, usize)> {
    platform::stack_bounds()
}

/// On the thread itself, before it enters realtime: wire the top `bytes` of its own
/// stack (rounded to pages, clamped to the stack less one page, so the guard page and the stack's last page are never
/// named). Drop the guard on this thread before it ends. `EINVAL` when the stack's bounds cannot be read.
pub fn wire_stack_top(bytes: usize) -> Result<WiredRange, LockError> {
    let Some((top, size)) = stack_bounds() else {
        return Err(LockError {
            bytes,
            errno: platform::ERR_INVAL,
        });
    };
    let page = page_size();
    let top = top & !(page - 1);
    let want = bytes
        .checked_add(page - 1)
        .map_or(usize::MAX, |b| b & !(page - 1))
        .min(size.saturating_sub(page) & !(page - 1));
    platform::commit_stack_down_to(top - want);
    // SAFETY: [top - want, top) lies inside this thread's own stack (clamped above), mapped for the thread's life; the
    // guard is dropped on this thread before it ends (the function's rule; section contract).
    unsafe { wire_range((top - want) as *const u8, want) }
}

/// What [`stack_high_water`] measured on the calling thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StackWater {
    /// Bytes of stack below the top that the probe (and everything up to it) used: the deepest word changed.
    pub used: usize,
    /// The shallowest depth this measurement can see (the painter's own frame plus its margin): a `used` at this
    /// value means "no deeper than this".
    pub floor: usize,
    /// The stack's size.
    pub size: usize,
}

impl StackWater {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(used: usize, floor: usize, size: usize) -> StackWater {
        StackWater { used, floor, size }
    }
}

const PAINT: u64 = 0x5a5a_c0de_5a5a_c0de;
/// Bytes left unpainted below the painter's frame (red zone, the painter's callees).
const PAINT_MARGIN: usize = 4096;

/// Paint `[lo, below its own frame - PAINT_MARGIN)`; returns the upper end painted.
#[inline(never)]
fn paint_below(lo: usize) -> usize {
    let here = 0u8;
    let sp = std::ptr::addr_of!(here) as usize;
    let hi = sp.saturating_sub(PAINT_MARGIN) & !7;
    let mut p = lo;
    while p + 8 <= hi {
        // SAFETY: inside this thread's stack (lo is above its guard page, hi below this frame); no live frame exists
        // below the stack pointer of a running thread (a signal handler interrupting us pushes its frame and pops it
        // before we resume, so a word it leaves is only a deeper reading); 8-aligned.
        unsafe { std::ptr::write_volatile(p as *mut u64, PAINT) };
        p += 8;
    }
    hi
}

/// The lowest address in `[lo, hi)` whose word is no longer the paint.
#[inline(never)]
fn lowest_dirty(lo: usize, hi: usize) -> usize {
    let mut p = lo;
    while p + 8 <= hi {
        // SAFETY: inside this thread's stack, below every live frame when called (see `paint_below`); a read only.
        if unsafe { std::ptr::read_volatile(p as *const u64) } != PAINT {
            return p;
        }
        p += 8;
    }
    hi
}

/// A paint-and-scan measurement of how deep `probe` takes the calling thread's stack, so a test can choose
/// the K of [`wire_stack_top`] (with a margin). The stack below the call is painted with a pattern, `probe` runs, and
/// the deepest changed word gives `used`. It touches (faults in) the whole stack below the call: a test and
/// measurement tool, never for the realtime path. None where the stack's bounds cannot be read.
pub fn stack_high_water(probe: impl FnOnce()) -> Option<StackWater> {
    let (top, size) = stack_bounds()?;
    let page = page_size();
    // Two pages above the bottom: never the guard page.
    let lo = (top - size + 2 * page + 7) & !7;
    platform::commit_stack_down_to(lo);
    let hi = paint_below(lo);
    probe();
    let dirty = lowest_dirty(lo, hi);
    Some(StackWater {
        used: top - dirty,
        floor: top - hi,
        size,
    })
}

/// Set this process's soft `RLIMIT_MEMLOCK` (bytes; the hard limit is kept). A test seam: lowering it makes `mlock`
/// fail, which is how the unwired fallback is exercised end to end. True on success. Windows: the floor's own
/// soft limit on the bytes it locks (`os/win.rs`; always true).
pub fn set_memlock_soft_limit(bytes: u64) -> bool {
    platform::set_memlock_soft_limit(bytes)
}

/// The kernel's wire limits (macOS): `vm.user_wire_limit` (per process) and
/// `vm.global_user_wire_limit` (all user wiring), in bytes. None for a sysctl that fails, and on other targets.
pub fn user_wire_limits() -> (Option<u64>, Option<u64>) {
    platform::user_wire_limits()
}

// ---------- The main image's segments (step 8's wiring) ----------
//
// SAFETY contract of this section: `_dyld_get_image_header(0)` is the main executable's header, mapped for the
// process's life; `getsegmentdata` returns the slid address and size of a segment of it, so an [`ImageSegment`]
// (private fields, made only here) names a range dyld mapped and never unmaps. `mlock` / `munlock` on such a range
// change only whether its pages may be paged out, never their contents, protection or mapping, so no Rust reference
// into the image (code, statics) is affected. `mach_vm_region` only reads the task's map into a live out-struct of
// the size its flavour's count states.

/// A segment of the main executable, as dyld mapped it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageSegment {
    name: &'static str,
    addr: usize,
    size: usize,
}

impl ImageSegment {
    /// The segment's name (`__TEXT`, `__DATA`, ...).
    pub fn name(&self) -> &'static str {
        self.name
    }
    /// The segment's slid start address.
    pub fn addr(&self) -> usize {
        self.addr
    }
    /// The segment's size in bytes.
    pub fn size(&self) -> usize {
        self.size
    }
}

/// The main executable's `__TEXT`, `__DATA_CONST` and `__DATA` segments (those it has). Empty on other targets (on
/// Windows the PE sections are the counterpart, not read yet).
pub fn image_segments() -> Vec<ImageSegment> {
    platform::image_segments()
}

/// `mlock` a segment of the main image (section contract). [`LockError`] (the segment's bytes, the errno) when refused.
pub fn lock_image_segment(seg: &ImageSegment) -> Result<(), LockError> {
    // A range dyld mapped for the process's life (section contract).
    platform::lock(seg.addr as *const u8, seg.size).map_err(|errno| LockError::new(seg.size, errno))
}

/// The first `bytes` of a segment (clamped to it): a sub-range to probe one page of it.
pub fn image_segment_prefix(seg: &ImageSegment, bytes: usize) -> ImageSegment {
    ImageSegment {
        size: bytes.min(seg.size),
        ..*seg
    }
}

/// `munlock` a segment of the main image.
pub fn unlock_image_segment(seg: &ImageSegment) -> Result<(), LockError> {
    platform::unlock_checked(seg.addr as *const u8, seg.size)
        .map_err(|errno| LockError::new(seg.size, errno))
}

/// *(Test seam)* Maps every page of the main executable's `__TEXT` into the process: a volatile read of one byte
/// every [`PREFAULT_STRIDE`] bytes and of the last byte. Returns the bytes read (0 when the image has no `__TEXT`, or
/// on other targets).
///
/// What it is for: a fault window (`minor_faults` before and after) measures the memory a site made resident, but it
/// also counts the first execution of any code page the window runs for the first time in the process (a residual:
/// file-backed text, never wired). Whether the window's loop code lands on a page something ran before is
/// down to the link layout, so a window could fail on one feature set and pass on another (a prefault-sites test
/// took 1 fault, at the first push, only in a workspace build, where another crate's
/// test feature moved `<u64>::unchecked_add::precondition_check`, run by the `0..n` loop, onto a fresh
/// page). A read of a text page maps it for execution too (the kernel enters the page with the mapping's `r-x`), so a
/// window opened after this call counts only data faults. It never touches data, so it hides no missing prefault
/// (`--cfg mutant_no_prefault` still fails every window test). Never gated by that mutation: it is the
/// instrument. Not for production paths (a production pre-map of the text would be a mitigation of its own, decided separately).
#[doc(hidden)]
pub fn touch_image_text() -> usize {
    let Some(text) = image_segments().into_iter().find(|s| s.name == "__TEXT") else {
        return 0;
    };
    let base = text.addr as *const u8;
    let mut sum = 0u8;
    for i in prefault_points(text.size, 1) {
        // SAFETY: i < text.size, so base + i lies in `__TEXT`, which dyld mapped readable (`r-x`) for the process's
        // life (section contract); a byte read of any address in it is valid and changes nothing.
        sum = sum.wrapping_add(unsafe { std::ptr::read_volatile(base.add(i)) });
    }
    std::hint::black_box(sum);
    text.size
}

/// One VM map entry, as `mach_vm_region` reads it (`VM_REGION_BASIC_INFO_64` and `VM_REGION_EXTENDED_INFO`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct VmRegionInfo {
    /// The entry's start address.
    pub start: u64,
    /// The entry's size in bytes.
    pub size: u64,
    /// Its current `VM_PROT_*` bits.
    pub protection: i32,
    /// `SM_COW` 1, `SM_PRIVATE` 2, `SM_EMPTY` 3, `SM_SHARED` 4, `SM_TRUESHARED` 5, `SM_PRIVATE_ALIASED` 6,
    /// `SM_SHARED_ALIASED` 7, `SM_LARGE_PAGE` 8 (`<mach/vm_region.h>`).
    pub share_mode: u8,
    /// How many times the user wired it (`mlock`).
    pub user_wired_count: u16,
    /// Its resident pages.
    pub pages_resident: u32,
    /// Its shared pages copied into private ones.
    pub pages_shared_now_private: u32,
    /// Its swapped-out pages.
    pub pages_swapped_out: u32,
    /// Its dirtied pages.
    pub pages_dirtied: u32,
    /// The VM object's reference count.
    pub ref_count: u32,
}

/// The VM map entry at or after `addr` in this task (None when the call fails, and on other targets).
pub fn vm_region_info(addr: usize) -> Option<VmRegionInfo> {
    platform::vm_region_info(addr)
}

/// `OPEN_MAX` of `<sys/syslimits.h>`: the highest soft `RLIMIT_NOFILE` macOS's `setrlimit` accepts (more, and
/// `RLIM_INFINITY`, fail with `EINVAL`, whatever the hard limit says).
pub const OPEN_MAX: u64 = 10_240;

/// This process's `RLIMIT_NOFILE` (`RLIM_INFINITY` reads as `u64::MAX`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NofileLimit {
    /// The soft limit (what `open` is held to).
    pub soft: u64,
    /// The hard limit (the most the soft one may be raised to).
    pub hard: u64,
}

impl NofileLimit {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(soft: u64, hard: u64) -> NofileLimit {
        NofileLimit { soft, hard }
    }
}

/// This process's `RLIMIT_NOFILE`; None when `getrlimit` fails, and on Windows (no such limit: a process's handles
/// are bounded only by its memory).
pub fn nofile_limit() -> Option<NofileLimit> {
    platform::nofile_limit()
}

/// This process's `RLIMIT_MEMLOCK` in bytes (the same pair's shape); None when
/// `getrlimit` fails. Windows: the floor's own soft limit on the bytes it locks, and an unlimited hard limit
/// (`os/win.rs`).
pub fn memlock_limit() -> Option<NofileLimit> {
    platform::memlock_limit()
}

/// What [`raise_nofile_soft_limit`] did: the limit before and after (read back), the soft limit it asked for, and the
/// errno when `setrlimit` refused it (so a refused raise is told apart from a hard limit that was already low).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NofileRaise {
    /// The limits before the raise.
    pub before: NofileLimit,
    /// The limits after it.
    pub after: NofileLimit,
    /// `min(hard, ceiling)`.
    pub target: u64,
    /// `setrlimit`'s errno when it failed; None when it succeeded or was not needed.
    pub refused: Option<i32>,
}

impl NofileRaise {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(
        before: NofileLimit,
        after: NofileLimit,
        target: u64,
        refused: Option<i32>,
    ) -> NofileRaise {
        NofileRaise {
            before,
            after,
            target,
            refused,
        }
    }
}

/// Raise this process's soft `RLIMIT_NOFILE` to `min(hard, ceiling)` (the engine passes [`OPEN_MAX`]): never above
/// `ceiling`, so never `RLIM_INFINITY`, and never lower than it is; the hard limit is kept. The engine calls it at
/// start, before any thread is spawned. None when `getrlimit` fails, and on Windows.
pub fn raise_nofile_soft_limit(ceiling: u64) -> Option<NofileRaise> {
    platform::raise_nofile_soft_limit(ceiling)
}

/// Raise this process's soft `RLIMIT_MEMLOCK` to its hard limit (an unprivileged
/// `setrlimit` may), so a launcher that lowered the soft limit cannot make `mlock` refuse the store's buffers and
/// silence instruments. The engine calls it at start, before any thread is spawned, and logs the result once. Never
/// lowers it. None when `getrlimit` fails. Windows: the floor's soft limit goes back to its hard one (unlimited).
pub fn raise_memlock_soft_limit() -> Option<NofileRaise> {
    platform::raise_memlock_soft_limit()
}

/// Put the calling thread in QoS class user-initiated (macOS; for load and hash threads).
/// A scheduling hint, never a realtime class. False when refused, and always on other targets (on Windows a class is
/// a grant that must be reverted: [`promote_current`]).
pub fn set_thread_qos_user_initiated() -> bool {
    platform::set_thread_qos_user_initiated()
}

/// Put the calling thread in QoS class user-interactive (macOS; for a stream thread, which fills the
/// stream rings). A scheduling hint, never a realtime class: a starved stream thread shows as stream underruns, never
/// as an xrun. False when refused, and always on other targets.
pub fn set_thread_qos_user_interactive() -> bool {
    platform::set_thread_qos_user_interactive()
}

/// Put the calling thread in QoS class utility (macOS; the scan child runs at QoS utility, so a probe
/// never competes with the live child or the host application for the CPU). A scheduling hint, never a realtime class. It applies
/// to the calling thread only: another thread, the caller's spawner included, keeps its class. `Err` carries the
/// errno `pthread_set_qos_class_self_np` returned; on other targets it is always `Unsupported`.
pub fn set_thread_qos_utility() -> std::io::Result<()> {
    platform::set_thread_qos_utility()
}

/// A thread's QoS class as `pthread_get_qos_class_np` reports it (`<sys/qos.h>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum QosClass {
    /// `QOS_CLASS_USER_INTERACTIVE`.
    UserInteractive,
    /// `QOS_CLASS_USER_INITIATED`.
    UserInitiated,
    /// `QOS_CLASS_DEFAULT`.
    Default,
    /// `QOS_CLASS_UTILITY`.
    Utility,
    /// `QOS_CLASS_BACKGROUND`.
    Background,
    /// `QOS_CLASS_UNSPECIFIED`.
    Unspecified,
    /// A value `<sys/qos.h>` does not name.
    Other(u32),
}

impl QosClass {
    /// From the raw `qos_class_t` value (`QOS_CLASS_USER_INTERACTIVE` = 0x21, …).
    pub fn from_raw(v: u32) -> QosClass {
        match v {
            0x21 => QosClass::UserInteractive,
            0x19 => QosClass::UserInitiated,
            0x15 => QosClass::Default,
            0x11 => QosClass::Utility,
            0x09 => QosClass::Background,
            0x00 => QosClass::Unspecified,
            x => QosClass::Other(x),
        }
    }
}

/// The calling thread's QoS class, read back (`pthread_get_qos_class_np(pthread_self(), …)`): what
/// [`set_thread_qos_user_interactive`] and [`set_thread_qos_user_initiated`] set. None when the call fails, and always
/// on other targets.
pub fn thread_qos_class() -> Option<QosClass> {
    platform::thread_qos_class()
}

/// Put the calling thread under the Mach time-constraint policy (period = the block, computation ≈ ½ period,
/// constraint = period). False when the kernel refuses it. Linux: the same numbers are checked (a zero period or
/// computation, or a computation over the constraint, is refused up front) but not applied, as Linux has no deadline
/// policy to take them; a valid request gives the calling thread SCHED_FIFO directly where `RLIMIT_RTPRIO` allows it,
/// else SCHED_RR through RealtimeKit, false when both refuse. The RealtimeKit path first lowers the **process-wide**
/// `RLIMIT_RTTIME` (180 ms soft, 200 ms hard, never restored; only once the system bus answers): a realtime thread of
/// the process that then runs that long without blocking gets `SIGXCPU`, which kills the whole process by default.
/// Always false on Windows (its deadline, MMCSS, must be reverted: [`promote_current`]).
pub fn set_time_constraint(period: Duration, computation: Duration, constraint: Duration) -> bool {
    platform::set_time_constraint(period, computation, constraint)
}

/// A thread's scheduling class, named by intent. [`promote_current`] maps it to the OS's mechanism (Windows: a
/// deadline is MMCSS "Pro Audio" at `AVRT_PRIORITY_CRITICAL`; interactive, user-initiated and utility are the thread
/// priorities above normal, normal, and below normal with EcoQoS).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ThreadClass {
    /// A deadline thread (a hosted chain's): the block's period, its computation budget and its constraint (macOS:
    /// the Mach time-constraint policy, [`set_time_constraint`]; Linux: checked the same way, then SCHED_FIFO or
    /// SCHED_RR, as Linux has no deadline policy).
    Realtime {
        /// The block's period.
        period: Duration,
        /// The computation the thread needs per period.
        computation: Duration,
        /// The time within which that computation must end.
        constraint: Duration,
    },
    /// A thread the user waits on (a reader, the server's connection threads): QoS user-interactive.
    Interactive,
    /// Work the user started (a load, a hash, a render set): QoS user-initiated.
    UserInitiated,
    /// Background work (a scan child, a bounce, a cache fill): QoS utility.
    Utility,
}

/// What the OS granted for a [`ThreadClass`], named by kind (the OS mechanism is the body's: on macOS a deadline is
/// the Mach time-constraint policy and a class is a QoS class).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Granted {
    /// A deadline schedule (the block's period, computation and constraint). On Linux, a realtime policy
    /// (SCHED_FIFO, or SCHED_RR through RealtimeKit), not a deadline.
    Deadline,
    /// A scheduling class.
    Class(QosClass),
}

/// The role a thread holds while this lives. On macOS the grant is set and forgotten (dropping it changes nothing);
/// an OS whose role must be reverted (Windows' MMCSS) reverts it on drop, so a caller keeps the grant for the
/// thread's life. Only [`promote_current`] makes one (the field is private: no code can forge a grant). On every OS
/// the grant is neither `Send` nor `Sync` (as [`crate::fpu::FzScope`]): Windows' revert names the thread that took
/// it, so a grant is dropped (or kept, with [`RoleGrant::keep_for_thread`]) on that thread, and code that would move
/// one to another thread fails to build on macOS too, not only on Windows.
///
/// ```compile_fail
/// let _forged = runecraft_rt::os::RoleGrant { got: runecraft_rt::os::Granted::Deadline };
/// ```
///
/// ```compile_fail
/// fn needs_send<T: Send>(_: T) {}
/// let g = runecraft_rt::os::promote_current(runecraft_rt::os::ThreadClass::Utility);
/// needs_send(g); // RoleGrant is !Send
/// ```
///
/// ```compile_fail
/// fn needs_sync<T: Sync>(_: &T) {}
/// let g = runecraft_rt::os::promote_current(runecraft_rt::os::ThreadClass::Utility);
/// needs_sync(&g); // RoleGrant is !Sync
/// ```
#[must_use = "the role lasts while the grant is held"]
#[derive(Debug, PartialEq, Eq)]
pub struct RoleGrant {
    got: Granted,
    /// Undoes the grant on drop (Windows).
    #[cfg(windows)]
    revert: platform::Revert,
    /// Neither `Send` nor `Sync`, on every OS.
    _thread_bound: std::marker::PhantomData<*const ()>,
}

impl RoleGrant {
    /// What the OS granted.
    pub fn got(&self) -> Granted {
        self.got
    }

    /// Keep the role for the rest of the thread's life (it is never reverted): today's set-and-forget, for a thread
    /// that takes its class once at start.
    pub fn keep_for_thread(self) {
        std::mem::forget(self);
    }
}

impl Drop for RoleGrant {
    /// macOS: nothing to revert (today's calls are set-and-forget).
    fn drop(&mut self) {}
}

/// The OS refused a [`ThreadClass`] (`error`: its errno when it gave one).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RoleDenied {
    /// The class refused.
    pub class: ThreadClass,
    /// The OS error, when it gave one.
    pub error: Option<i32>,
}

impl RoleDenied {
    /// A value of these fields. The struct is `#[non_exhaustive]`: a field added later is optional and starts
    /// at its default here.
    #[inline]
    pub fn new(class: ThreadClass, error: Option<i32>) -> RoleDenied {
        RoleDenied { class, error }
    }
}

impl std::fmt::Display for RoleDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.error {
            Some(e) => write!(f, "{:?} refused (errno {e})", self.class),
            None => write!(f, "{:?} refused", self.class),
        }
    }
}

impl std::error::Error for RoleDenied {}

/// Return the calling thread to the normal scheduling class after a realtime grant, for a thread that must stop being
/// realtime while it runs (a realtime thread found never to block, before the OS's realtime CPU limit ends the
/// process). True when the thread is now in the normal class. It may be called from the realtime thread itself on a
/// fault path: one system call, no allocation, no lock. Call it once, not per block.
///
/// Linux: SCHED_OTHER (the reset-on-fork flag stays set). Other systems: false, nothing changed (macOS's deadline
/// threads belong to the HAL; on Windows, dropping the [`RoleGrant`] undoes it).
pub fn demote_current() -> bool {
    platform::demote_current()
}

/// Put the calling thread in `class`. The macOS body is today's call for each class, with its numbers:
/// [`set_time_constraint`], [`set_thread_qos_user_interactive`], [`set_thread_qos_user_initiated`],
/// [`set_thread_qos_utility`]. The Windows body is `os/win.rs`'s (see [`ThreadClass`]); its `error` is a Win32 code. At
/// thread start, never per block.
pub fn promote_current(class: ThreadClass) -> Result<RoleGrant, RoleDenied> {
    platform::promote(class)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// a stride walk stores into every 4 KiB window of a buffer and its last element, whatever the element
    /// size, and nowhere outside it.
    #[test]
    fn prefault_points_cover_every_page_window() {
        for size in [1usize, 2, 4, 8, 24, 4096, 5000] {
            for len in [0usize, 1, 2, 1023, 1024, 1025, 4095, 4096, 4097, 20_000] {
                let pts: Vec<usize> = prefault_points(len, size).collect();
                assert!(pts.iter().all(|&i| i < len), "size {size} len {len}");
                assert!(
                    pts.windows(2).all(|w| w[0] < w[1]),
                    "size {size} len {len}: not increasing"
                );
                if len == 0 {
                    assert!(pts.is_empty());
                    continue;
                }
                assert_eq!(pts[0], 0);
                assert_eq!(
                    *pts.last().unwrap(),
                    len - 1,
                    "size {size} len {len}: last element"
                );
                // Consecutive stores are at most one stride of bytes apart (one element for a larger element).
                let max_gap = (PREFAULT_STRIDE / size).max(1);
                assert!(
                    pts.windows(2).all(|w| w[1] - w[0] <= max_gap),
                    "size {size} len {len}"
                );
            }
        }
    }

    /// against a literal 4,096-byte bound, not the constant itself: every 4 KiB window of the
    /// byte range `[0, len * size)` intersects some stored element's bytes. A stride above 4 KiB (16 KiB, say: right on
    /// arm64 macOS, wrong on any 4 KiB-page target) fails it.
    #[test]
    fn prefault_points_hit_every_literal_4_kib_window() {
        for size in [1usize, 4, 8, 24, 3000, 4096, 5000] {
            for len in [1usize, 2, 1023, 1024, 1025, 4097, 20_000] {
                let bytes = len * size;
                let pts: Vec<usize> = prefault_points(len, size).collect();
                let mut w = 0;
                while w < bytes {
                    let (lo, hi) = (w, (w + 4096).min(bytes));
                    assert!(
                        pts.iter().any(|&i| i * size < hi && (i + 1) * size > lo),
                        "size {size} len {len}: the window at byte {lo} is never stored to"
                    );
                    w += 4096;
                }
            }
        }
    }

    /// the helpers change no value: `prefault` stores the value the buffer holds, `prefault_in_place` writes each
    /// element back, `prefault_spare` leaves the initialised part alone.
    #[test]
    fn prefault_helpers_keep_every_value() {
        let mut a = vec![0.5f32; 10_000];
        prefault(&mut a, 0.5);
        assert!(a.iter().all(|&x| x == 0.5));
        let mut b: Vec<Option<Box<u32>>> = (0..5_000u32)
            .map(|i| (i % 3 == 0).then(|| Box::new(i)))
            .collect();
        prefault_in_place(&mut b);
        assert!(
            b.iter()
                .enumerate()
                .all(|(i, x)| x.as_deref() == (i % 3 == 0).then_some(&(i as u32)))
        );
        let mut v: Vec<u64> = Vec::with_capacity(10_000);
        v.extend(0..100);
        prefault_spare(&mut v);
        assert_eq!(v, (0..100).collect::<Vec<u64>>());
        assert!(v.capacity() >= 10_000);
        prefault::<()>(&mut [(); 8], ());
        prefault_in_place::<()>(&mut [(); 8]);
        prefault_spare(&mut Vec::<u8>::new());
    }

    #[test]
    fn wired_accepts_alignments_up_to_the_system_page_size() {
        #[repr(align(4096))]
        struct Page4k(u64);
        let w4 = Wired::from_fn(2, false, |i| Page4k(i as u64 + 1));
        assert_eq!((w4[0].0, w4[1].0), (1, 2));

        #[repr(align(16384))]
        struct Page16k(u64);
        if page_size() >= 16384 {
            let w16 = Wired::from_fn(2, false, |i| Page16k(i as u64 + 10));
            assert_eq!((w16[0].0, w16[1].0), (10, 11));
        }
    }
}
