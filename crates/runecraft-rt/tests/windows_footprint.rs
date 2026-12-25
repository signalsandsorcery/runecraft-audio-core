//! Windows: what the process's memory figures count. Its own test binary with one test, because the figures belong to
//! the whole process: a test beside it that takes or frees memory would move them.
#![cfg(windows)]

use windows_sys::Win32::System::Memory::SetProcessWorkingSetSizeEx;
use windows_sys::Win32::System::Threading::GetCurrentProcess;

/// A held allocation raises `footprint` (the commit charge) by its size, and trimming the working set, which drops
/// `resident`, does not lower it. `--cfg mutant_footprint_is_resident` must fail this.
#[test]
fn a_held_allocation_moves_footprint_and_trimming_does_not() {
    const SIZE: usize = 64 << 20;
    let before = runecraft_rt::os::process_memory().unwrap();
    let mut held = vec![0u8; SIZE];
    for page in held.chunks_mut(4096) {
        page[0] = 1;
    }
    let grown = runecraft_rt::os::process_memory().unwrap();
    assert!(
        grown.footprint >= before.footprint + (SIZE as u64) * 15 / 16,
        "footprint {} -> {} after holding {SIZE} bytes",
        before.footprint,
        grown.footprint
    );
    // SAFETY: the current-process pseudo-handle; (usize::MAX, usize::MAX) asks the system to trim the working set.
    let ok = unsafe { SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0) };
    assert_ne!(ok, 0, "the working set could not be trimmed");
    let trimmed = runecraft_rt::os::process_memory().unwrap();
    assert!(
        trimmed.resident + (SIZE as u64) / 2 < grown.resident,
        "trimming lowers resident: {} -> {}",
        grown.resident,
        trimmed.resident
    );
    assert!(
        trimmed.footprint + (SIZE as u64) / 16 >= grown.footprint,
        "trimming leaves footprint: {} -> {}",
        grown.footprint,
        trimmed.footprint
    );
    std::hint::black_box(&held);
}
