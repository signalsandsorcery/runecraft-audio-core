//! Windows: locking and freeing memory leaves the process's other pages where they are. The call that makes room for a
//! lock can take every unlocked page from the process, and a callback that runs meanwhile gets its code and its data
//! back one page fault at a time. Its own test binary, because the limits belong to the process.
//! `--cfg mutant_ws_max_low` fails it.
#![cfg(windows)]

use runecraft_rt::os::LockedRegion;

#[test]
fn a_lock_and_its_release_take_no_other_page_away() {
    const PLAIN: usize = 64 << 20;
    // Plain memory: written, never locked.
    let mut plain = LockedRegion::map(PLAIN).unwrap();
    plain.as_f32_mut().fill(0.25);
    let there = || plain.resident_pages();
    let all = there();
    assert!(all >= PLAIN / 4096, "{all} pages");
    // Pages the system takes for itself meanwhile (another program needs memory) are few; a trim takes nearly all.
    let kept = |what: &str| {
        let now = there();
        assert!(
            now >= all - all / 100,
            "{what}: {now} of {all} pages are left"
        );
    };
    for mib in [1usize, 4, 40] {
        let region = LockedRegion::map(mib << 20).unwrap();
        region.lock().unwrap();
        kept(&format!("{mib} MiB locked"));
        assert_eq!(region.resident_pages() * 4096, region.mapped_len());
        drop(region);
        kept(&format!("{mib} MiB released"));
    }
}
