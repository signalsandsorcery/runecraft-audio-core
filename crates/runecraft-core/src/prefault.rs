//! Touching memory before the audio callback does, so that its first use there takes no page fault.

/// The stride of the prefault helpers: the smallest page size of the targets (4 KiB; arm64 macOS pages are 16 KiB, so
/// each of those is stored to four times, still one fault).
pub const PREFAULT_STRIDE: usize = 4096;

/// The element indices a stride walk over `len` elements of `size` bytes stores to: one per [`PREFAULT_STRIDE`] bytes,
/// and the last element (so a partial last page is touched too).
pub fn prefault_points(len: usize, size: usize) -> impl Iterator<Item = usize> {
    let step = (PREFAULT_STRIDE / size.max(1)).max(1);
    let last = len.checked_sub(1).filter(|l| l % step != 0);
    (0..len).step_by(step).chain(last)
}

/// A volatile zero byte once a stride and at the last byte of `[p, p + len)`.
///
/// # Safety
/// `[p, p + len)` is writable memory the caller owns for the call, in which a zero byte is valid anywhere (plain
/// bytes, `MaybeUninit` storage, or a fresh zero-filled mapping nobody else reads yet).
#[doc(hidden)]
pub unsafe fn prefault_raw(p: *mut u8, len: usize) {
    if cfg!(mutant_no_prefault) {
        return;
    }
    for i in prefault_points(len, 1) {
        // SAFETY: forwarded: i < len, inside the caller's writable range, and 0 is a valid byte there.
        unsafe { core::ptr::write_volatile(p.add(i), 0u8) };
    }
}
