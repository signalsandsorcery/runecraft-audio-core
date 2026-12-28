//! Memory wired in place.
//! - `os::wire_range`: page-rounded, counted in `wired_range_bytes` and `LockedRegion::live_wired_bytes`, and read
//!   back wired by the VM map (`user_wired_count`); its guard's `Drop` unwires (`--cfg mutant_wired_range_kept`
//!   skips the `munlock`: this test must fail).
//! - `bridge::Mapping::wire` (behind the region views' wiring): idempotent, counted, unwired
//!   before the unmap.
//! - `os::wire_stack_top` on a thread of its own, clamped to the stack; `os::stack_high_water` sees a probe's depth.
//!
//! One `#[test]`: the counters are process-wide.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use runecraft_rt::os;

#[cfg(not(target_os = "linux"))]
fn wired_count(addr: usize) -> u16 {
    os::vm_region_info(addr)
        .filter(|r| (r.start as usize) <= addr)
        .map_or(0, |r| r.user_wired_count)
}

/// Linux: 1 when the mapping holding `addr` has locked pages (`/proc/self/smaps`' `Locked:`; `mlock` splits the
/// locked range into a mapping of its own), else 0.
#[cfg(target_os = "linux")]
fn wired_count(addr: usize) -> u16 {
    let smaps = std::fs::read_to_string("/proc/self/smaps").expect("smaps");
    let mut inside = false;
    for line in smaps.lines() {
        let head = line.split(' ').next().unwrap_or("");
        if let Some((lo, hi)) = head.split_once('-')
            && let (Ok(lo), Ok(hi)) = (usize::from_str_radix(lo, 16), usize::from_str_radix(hi, 16))
        {
            inside = lo <= addr && addr < hi;
        } else if inside && let Some(kb) = line.strip_prefix("Locked:") {
            let kb: u64 = kb.trim().trim_end_matches("kB").trim().parse().unwrap_or(0);
            return u16::from(kb > 0);
        }
    }
    0
}

#[inline(never)]
fn deep(n: usize) -> u64 {
    let mut a = [0u8; 4096];
    a[n % 4096] = n as u8;
    let a = std::hint::black_box(a);
    if n == 0 {
        a[0] as u64
    } else {
        a[1] as u64 + deep(n - 1)
    }
}

#[test]
fn memory_wired_in_place_is_counted_read_back_and_unwired_on_drop() {
    let page = os::page_size();
    let total0 = os::LockedRegion::live_wired_bytes();
    let r0 = os::wired_range_bytes();

    // wire_range on an unwired anonymous region: rounded out to whole pages.
    let region = os::LockedRegion::map(3 * page).unwrap();
    let p = region.as_bytes().as_ptr();
    // SAFETY: inside `region`, which outlives the guard (dropped below, before the region).
    let w = unsafe { os::wire_range(p.wrapping_add(page / 2), page + 1) }
        .expect("mlock (no limit in a test)");
    assert_eq!(
        w.len(),
        2 * page,
        "[page/2, page/2 + page + 1) rounds to two pages"
    );
    assert_eq!(w.start_addr(), p as usize);
    assert_eq!(os::wired_range_bytes(), r0 + 2 * page);
    assert_eq!(
        os::LockedRegion::live_wired_bytes(),
        total0 + 2 * page,
        "the process total includes ranges"
    );
    // The VM map's wired count is read through `os::vm_region_info` on macOS and `/proc/self/smaps`' `Locked:` on
    // Linux: the read-back runs there; the counters above and below run on every OS.
    let vm_map = cfg!(any(target_os = "macos", target_os = "linux"));
    if vm_map {
        assert!(
            wired_count(p as usize) >= 1,
            "the VM map does not read the range wired"
        );
    } else {
        eprintln!(
            "wired_range: the VM map read-back is skipped: os::vm_region_info is not read on this OS"
        );
    }
    drop(w);
    assert_eq!(os::wired_range_bytes(), r0);
    if vm_map {
        assert_eq!(
            wired_count(p as usize),
            0,
            "the guard's drop left the range wired (no munlock)"
        );
    }
    // An empty range: nothing, no syscall.
    // SAFETY: a zero-length range names no memory.
    let e = unsafe { os::wire_range(p, 0) }.unwrap();
    assert!(e.is_empty());
    drop(e);
    drop(region);

    // A shm mapping (the bridge's Region / ChildPage view): idempotent, counted, unwired before the unmap.
    // The mapping rounds its length up to `page.max(bridge::PAGE)` (16 KiB on 4K/16K, 64 KiB on 64K kernels).
    let (m, _fd) = runecraft_ipc::bridge::Mapping::create(5 * page).unwrap();
    let gran = page.max(runecraft_ipc::bridge::PAGE);
    let len = (5 * page).div_ceil(gran) * gran;
    assert_eq!(m.wired_bytes(), 0);
    assert_eq!(m.wire().unwrap(), len);
    assert_eq!(m.wire().unwrap(), len, "idempotent");
    assert_eq!(m.wired_bytes(), len);
    assert_eq!(
        os::wired_range_bytes(),
        r0 + len,
        "wired once, counted once"
    );
    drop(m);
    assert_eq!(os::wired_range_bytes(), r0, "the mapping's drop unwired it");

    // The stack: on a thread of its own, the top K wired, clamped to the stack; the high-water mark of a probe.
    std::thread::Builder::new()
        .stack_size(1 << 20)
        .spawn(move || {
            let (top, size) = os::stack_bounds().expect("pthread stack bounds");
            // Windows reports the stack less the 64 KiB it keeps above the reservation's bottom (the guard page and
            // the stack-overflow guarantee region are never named), by design; elsewhere the whole stack.
            #[cfg(windows)]
            const KEEP: usize = 64 * 1024;
            #[cfg(not(windows))]
            const KEEP: usize = 0;
            assert!(size + KEEP >= 1 << 20, "{size}");
            let w = os::wire_stack_top(64 * 1024).expect("mlock of the stack top");
            assert_eq!(w.len(), 64 * 1024);
            assert_eq!(
                w.start_addr() + w.len(),
                top & !(page - 1),
                "the top K, ending at the stack's top"
            );
            // Read back where the VM map is read (macOS, Linux); see the Windows gap test below.
            if vm_map {
                assert!(
                    wired_count(w.start_addr()) >= 1,
                    "the stack top is not read back wired"
                );
            }
            drop(w);
            // Clamped: more than the stack asks for the stack less a page.
            let all = os::wire_stack_top(usize::MAX).expect("mlock of the whole stack");
            assert_eq!(all.len(), (size - page) & !(page - 1));
            assert!(
                all.start_addr() > top - size,
                "the bottom page is never named"
            );
            drop(all);
            let shallow = os::stack_high_water(|| {
                std::hint::black_box(1 + 1);
            })
            .unwrap();
            let deep_w = os::stack_high_water(|| {
                std::hint::black_box(deep(40)); // about 40 x 4 KiB frames
            })
            .unwrap();
            assert!(shallow.used <= shallow.floor + 16 * 1024, "{shallow:?}");
            assert!(
                deep_w.used >= 40 * 4096,
                "the painter missed the probe's frames: {deep_w:?}"
            );
            assert!(deep_w.used < size, "{deep_w:?}");
            eprintln!("stack high water: shallow {shallow:?}, 40 x 4 KiB frames {deep_w:?}");
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(os::wired_range_bytes(), r0, "every stack guard unwired");
}

/// The documented gap: Windows has no wired read-back yet (`os::vm_region_info` is None there), so the read-backs
/// above are skipped on Windows. When the Windows body lands, this test fails, by design: then drop it and the gate.
#[cfg(windows)]
#[test]
fn the_wired_read_back_is_not_yet_read_on_windows() {
    let page = os::page_size();
    let v = vec![0u8; 2 * page];
    assert!(
        os::vm_region_info(v.as_ptr() as usize).is_none(),
        "Windows reads the VM map now: update this test and wired_range"
    );
}
