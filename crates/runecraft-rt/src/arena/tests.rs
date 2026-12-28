//! `RtArena`'s unit tests: each makes its own arena (leaked: handles name a `&'static RtArena`), so its accounting is
//! exact while other tests run in parallel. The realtime-drop and unwind tests are their own binary,
//! `tests/arena_unwind.rs`; the 0-memlock fallback is `tests/arena_unwired.rs`.

use super::*;
use std::cell::Cell as StdCell;

fn arena() -> &'static RtArena {
    Box::leak(Box::new(RtArena::new()))
}

fn arena_capped(bytes: u64) -> &'static RtArena {
    Box::leak(Box::new(RtArena::with_soft_cap(bytes)))
}

fn at(a: &'static RtArena) -> Place {
    Place::new(Owner::Control).in_arena(a)
}

fn addr<T>(r: &T) -> usize {
    r as *const T as usize
}

fn slice_addr<T>(s: &[T]) -> usize {
    s.as_ptr() as usize
}

/// The live counters agree with a model: bytes, blocks, owners, and the unwired gauge within the live bytes.
fn consistent(a: &RtArena, bytes: u64, blocks: u64) {
    let s = a.stats();
    assert_eq!(s.live_bytes, bytes, "{s:?}");
    assert_eq!(s.live_blocks, blocks, "{s:?}");
    assert_eq!(
        s.live_by_owner.iter().sum::<u64>(),
        s.live_bytes + s.offline_bytes,
        "{s:?}"
    );
    assert!(s.unwired_bytes <= s.live_bytes, "{s:?}");
    assert!(s.wired_bytes <= s.mapped_bytes, "{s:?}");
    assert!(
        s.mapped_bytes >= s.chunks as u64 * CHUNK_BYTES as u64,
        "{s:?}"
    );
}

fn class_of(size: usize) -> usize {
    size.next_power_of_two().max(16)
}

#[test]
fn every_class_allocates_frees_and_reuses_its_block() {
    let a = arena();
    let mut size = 1;
    while size < LARGE_BYTES {
        let s1 = ArenaSlice::<u8>::filled(at(a), size, 7);
        let p1 = slice_addr(&s1);
        assert!(s1.iter().all(|&b| b == 7));
        consistent(a, class_of(size) as u64, 1);
        assert_eq!(a.contains(p1 as *const u8, size), Some(true));
        drop(s1);
        consistent(a, 0, 0);
        let s2 = ArenaSlice::<u8>::filled(at(a), size, 9);
        assert_eq!(
            slice_addr(&s2),
            p1,
            "class {}: the freed block is reused first",
            class_of(size)
        );
        drop(s2);
        size = size * 2 + 1;
    }
    let s = a.stats();
    assert_eq!(
        s.large_blocks, 0,
        "no size below 64 KiB took the large path: {s:?}"
    );
    assert_eq!(s.lock_refused, 0, "{s:?}");
    assert_eq!(s.over_cap, 0, "{s:?}");
    assert_eq!(s.unwired_bytes, 0, "{s:?}");
}

#[test]
fn blocks_honour_their_alignment_and_the_line_option() {
    #[repr(align(64))]
    struct A64(#[allow(dead_code)] u8);
    #[repr(align(4096))]
    struct A4k(#[allow(dead_code)] u8);
    let a = arena();
    let mut keep = Vec::new();
    for _ in 0..50 {
        let b1 = ArenaBox::new(at(a), 1u8);
        let b2 = ArenaBox::new(at(a), 2u16);
        let b8 = ArenaBox::new(at(a), 3u64);
        let b16 = ArenaBox::new(at(a), 4u128);
        let b64 = ArenaBox::new(at(a), A64(5));
        let b4k = ArenaBox::new(at(a), A4k(6));
        assert_eq!(addr(&*b2) % 2, 0);
        assert_eq!(addr(&*b8) % 8, 0);
        assert_eq!(addr(&*b16) % 16, 0);
        assert_eq!(addr(&*b64) % 64, 0);
        assert_eq!(addr(&*b4k) % 4096, 0);
        let line = ArenaBox::new(at(a).line_aligned(), std::sync::atomic::AtomicU32::new(0));
        assert_eq!(
            addr(&*line) % CACHE_LINE,
            0,
            "a line-aligned block starts a line"
        );
        let lines = ArenaSlice::from_fn(at(a).line_aligned(), 3, |_| 0u8);
        assert_eq!(slice_addr(&lines) % CACHE_LINE, 0);
        keep.push((b1, b2, b8, b16, b64, b4k, line, lines));
    }
    // Line-aligned blocks own whole lines: no two of them, and no small block, share one.
    let line_owned: std::collections::HashSet<usize> = keep
        .iter()
        .flat_map(|k| [addr(&*k.6) / CACHE_LINE, slice_addr(&k.7) / CACHE_LINE])
        .collect();
    assert_eq!(
        line_owned.len(),
        100,
        "two line-aligned blocks share a line"
    );
    for k in &keep {
        for l in [addr(&*k.0), addr(&*k.1), addr(&*k.2), addr(&*k.3)] {
            assert!(
                !line_owned.contains(&(l / CACHE_LINE)),
                "a small block shares a line-aligned block's line"
            );
        }
    }
    assert_eq!(*keep[0].0, 1);
    assert_eq!(*keep[0].3, 4);
}

#[test]
#[should_panic(expected = "alignments up to a page")]
fn an_alignment_above_a_page_is_refused_before_any_allocation() {
    // Above the page on each target (16 KiB on Apple silicon, 4 KiB on Windows). Windows takes 16 KiB: an x86_64 MSVC
    // stack value aligned to 32 KiB or more crashes the thread (STATUS_ACCESS_VIOLATION, reproduced outside the crate:
    // the realignment moves the stack pointer past the guard page without a probe).
    #[cfg_attr(not(windows), repr(align(65536)))]
    #[cfg_attr(windows, repr(align(16384)))]
    struct Huge(#[allow(dead_code)] u8);
    let a = arena();
    let _ = ArenaBox::new(at(a), Huge(0));
}

#[test]
fn a_block_of_64_kib_or_more_is_its_own_region() {
    let a = arena();
    let below = ArenaSlice::<u8>::filled(at(a), LARGE_BYTES - 1, 1);
    let s = a.stats();
    assert_eq!(s.large_blocks, 0, "{s:?}");
    assert_eq!(s.live_bytes, LARGE_BYTES as u64);
    let large = ArenaSlice::<f32>::filled(at(a), LARGE_BYTES / 4, 0.5);
    let big = ArenaSlice::<u8>::filled(at(a), 3 << 20, 2);
    let s = a.stats();
    assert_eq!(s.large_blocks, 2, "{s:?}");
    let page = os::page_size() as u64;
    let large_mapped =
        (LARGE_BYTES as u64).div_ceil(page) * page + (3u64 << 20).div_ceil(page) * page;
    assert_eq!(s.live_bytes, LARGE_BYTES as u64 + large_mapped, "{s:?}");
    assert_eq!(
        s.mapped_bytes,
        s.chunks as u64 * CHUNK_BYTES as u64 + large_mapped,
        "{s:?}"
    );
    assert_eq!(
        s.wired_bytes, s.mapped_bytes,
        "everything wired with no limit: {s:?}"
    );
    assert_eq!(
        slice_addr(&large) % page as usize,
        0,
        "a large block is page-aligned"
    );
    assert_eq!(a.contains(big.as_ptr(), big.len()), Some(true));
    assert!(large.iter().all(|&x| x == 0.5) && big.iter().all(|&x| x == 2));
    let mapped = s.mapped_bytes;
    drop(big);
    let s = a.stats();
    assert_eq!(s.large_blocks, 1, "{s:?}");
    assert_eq!(
        s.mapped_bytes,
        mapped - (3u64 << 20).div_ceil(page) * page,
        "a freed large block unmaps"
    );
    drop((below, large));
    consistent(a, 0, 0);
    assert_eq!(a.stats().large_blocks, 0);
}

#[test]
fn past_the_soft_cap_chunks_are_unwired_and_counted_never_refused() {
    // A cap of two chunks: the third and later are left unwired.
    let a = arena_capped(2 * CHUNK_BYTES as u64);
    let n = 5 * CHUNK_BYTES / 4096;
    let blocks: Vec<ArenaSlice<u32>> = (0..n)
        .map(|i| ArenaSlice::filled(at(a), 1024, i as u32))
        .collect();
    let s = a.stats();
    assert_eq!(s.soft_cap, 2 * CHUNK_BYTES as u64);
    assert_eq!(s.chunks, 5, "{s:?}");
    assert_eq!(s.wired_bytes, 2 * CHUNK_BYTES as u64, "{s:?}");
    assert_eq!(s.over_cap, 3, "{s:?}");
    assert_eq!(
        s.unwired_bytes,
        3 * CHUNK_BYTES as u64,
        "the gauge is the live bytes on unwired chunks: {s:?}"
    );
    assert_eq!(s.lock_refused, 0, "{s:?}");
    // Usable: every block holds its value.
    for (i, b) in blocks.iter().enumerate() {
        assert!(b.iter().all(|&x| x == i as u32));
    }
    let unwired = blocks
        .iter()
        .filter(|b| a.contains(b.as_ptr().cast(), 4096) == Some(false))
        .count();
    assert_eq!(unwired, 3 * CHUNK_BYTES / 4096);
    // A large block past the cap: unwired, counted, usable.
    let big = ArenaSlice::<u8>::filled(at(a), 1 << 20, 3);
    let s2 = a.stats();
    assert_eq!(s2.over_cap, 4, "{s2:?}");
    assert_eq!(a.contains(big.as_ptr(), big.len()), Some(false));
    assert_eq!(s2.unwired_regions, 4, "{s2:?}");
    assert!(!big.is_wired() && blocks[0].is_wired() && !blocks[n - 1].is_wired());
    assert!(big.iter().all(|&x| x == 3));
    // The cap still holds when retried.
    assert_eq!(a.retry_unwired(), 0);
    drop(big);
    drop(blocks);
    let s = a.stats();
    assert_eq!(s.unwired_bytes, 0, "the gauge recovers: {s:?}");
    assert_eq!(s.chunks, 1, "one reserve kept, the rest returned: {s:?}");
    assert_eq!(
        s.unwired_regions,
        s.chunks - u32::from(s.wired_bytes > 0),
        "{s:?}"
    );
    assert_eq!(s.chunks_released, 4, "{s:?}");
}

#[test]
fn a_retry_with_nothing_unwired_is_a_no_op() {
    let a = arena();
    let b = ArenaSlice::<u8>::filled(at(a), 100, 1);
    assert!(b.is_wired());
    assert_eq!(a.retry_unwired(), 0);
    assert_eq!(a.stats().unwired_regions, 0);
    let r = ArenaSlice::<u8>::filled(Place::new(Owner::Render).in_arena(a), 100, 1);
    assert!(!r.is_wired(), "a render block is never wired");
    assert_eq!(r.owner(), Some(Owner::Render));
}

#[test]
fn the_default_soft_cap_is_min_128_mib_and_ram_over_64() {
    let a = arena();
    let _b = ArenaBox::new(at(a), 1u32);
    let ram = os::physical_memory().expect("hw.memsize");
    assert_eq!(a.stats().soft_cap, (128u64 << 20).min(ram / 64));
}

#[test]
fn one_empty_chunk_is_kept_in_reserve_and_grow_ahead_maps_one() {
    let a = arena();
    assert!(a.grow_ahead(), "a fresh arena has no reserve");
    assert!(!a.grow_ahead(), "one reserve is enough");
    let s = a.stats();
    assert_eq!((s.chunks, s.reserve_chunks), (1, 1), "{s:?}");
    // The first allocation takes the reserve: no new mapping.
    let b = ArenaBox::new(at(a), [0u8; 16]);
    let s = a.stats();
    assert_eq!((s.chunks, s.reserve_chunks), (1, 0), "{s:?}");
    // Freed, the empty chunk becomes the reserve again (no munmap), and serves another class.
    drop(b);
    let s = a.stats();
    assert_eq!(
        (s.chunks, s.reserve_chunks, s.chunks_released),
        (1, 1, 0),
        "{s:?}"
    );
    let b = ArenaBox::new(at(a), [0u8; 1000]);
    let s = a.stats();
    assert_eq!(
        (s.chunks, s.reserve_chunks),
        (1, 0),
        "the reserve served a 1 KiB class: {s:?}"
    );
    // At a chunk boundary: fill the 1 KiB chunk, add one more (a second chunk), remove it again: no churn.
    let per = CHUNK_BYTES / 1024;
    let mut fill: Vec<_> = (1..per)
        .map(|_| ArenaBox::new(at(a), [0u8; 1000]))
        .collect();
    assert_eq!(a.stats().chunks, 1);
    for _ in 0..10 {
        let extra = ArenaBox::new(at(a), [0u8; 1000]);
        drop(extra);
    }
    let s = a.stats();
    assert_eq!(s.chunks, 2, "{s:?}");
    assert_eq!(
        s.chunks_released, 0,
        "add/remove at the boundary returned a chunk: {s:?}"
    );
    fill.clear();
    drop(b);
    let s = a.stats();
    assert_eq!(
        (s.chunks, s.reserve_chunks),
        (1, 1),
        "past the reserve, an empty chunk is returned: {s:?}"
    );
    assert_eq!(s.chunks_released, 1, "{s:?}");
    consistent(a, 0, 0);
}

#[test]
fn allocation_prefers_wired_chunks() {
    // Cap of one chunk: chunk 0 wired, chunk 1 unwired. Free a block of each; the next allocation takes the wired one.
    let a = arena_capped(CHUNK_BYTES as u64);
    let per = CHUNK_BYTES / 4096;
    let mut v: Vec<_> = (0..per + 2)
        .map(|_| ArenaSlice::<u8>::filled(at(a), 4096, 0))
        .collect();
    let wired_ix = v
        .iter()
        .position(|b| a.contains(b.as_ptr(), 4096) == Some(true))
        .unwrap();
    let unwired_ix = v
        .iter()
        .position(|b| a.contains(b.as_ptr(), 4096) == Some(false))
        .unwrap();
    let wired_addr = slice_addr(&v[wired_ix]);
    let (hi, lo) = (wired_ix.max(unwired_ix), wired_ix.min(unwired_ix));
    v.remove(hi);
    v.remove(lo);
    let n = ArenaSlice::<u8>::filled(at(a), 4096, 1);
    assert_eq!(
        slice_addr(&n),
        wired_addr,
        "the allocation took an unwired chunk while a wired one had room"
    );
}

#[test]
fn the_counters_follow_a_long_mixed_sequence() {
    let a = arena();
    let mut rng = 0x5eed_u64;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let page = os::page_size() as u64;
    let mut live: Vec<(ArenaSlice<u8>, u64)> = Vec::new();
    let (mut bytes, mut offline) = (0u64, 0u64);
    for step in 0..20_000 {
        if live.is_empty() || next() % 3 != 0 {
            let size = match next() % 100 {
                0 => 64 * 1024 + (next() % (256 * 1024)) as usize,
                1..=10 => 1 + (next() % 60_000) as usize,
                _ => 1 + (next() % 512) as usize,
            };
            let render = next() % 17 == 0;
            let place = if render {
                Place::new(Owner::Render).in_arena(a)
            } else {
                at(a)
            };
            let s = ArenaSlice::<u8>::filled(place, size, (step % 251) as u8);
            let cost = if render {
                size as u64
            } else if size >= LARGE_BYTES {
                (size as u64).div_ceil(page) * page
            } else {
                class_of(size) as u64
            };
            if render {
                offline += cost;
                assert_eq!(
                    a.contains(s.as_ptr(), size),
                    None,
                    "a render block sits outside the arena"
                );
            } else {
                bytes += cost;
            }
            live.push((s, if render { 0 } else { cost }));
        } else {
            let i = (next() % live.len() as u64) as usize;
            let (s, cost) = live.swap_remove(i);
            if cost == 0 {
                offline -= s.len() as u64;
            } else {
                bytes -= cost;
            }
        }
        if step % 500 == 0 {
            consistent(a, bytes, live.len() as u64);
            assert_eq!(a.stats().offline_bytes, offline);
        }
    }
    // Every live block still holds its own value.
    for (s, _) in &live {
        let v = s[0];
        assert!(s.iter().all(|&x| x == v));
    }
    live.clear();
    consistent(a, 0, 0);
    let s = a.stats();
    assert_eq!(
        (s.offline_bytes, s.unwired_bytes, s.large_blocks),
        (0, 0, 0),
        "{s:?}"
    );
    assert!(s.chunks <= 1, "only the reserve outlives its blocks: {s:?}");
}

#[test]
fn no_two_live_blocks_overlap() {
    let a = arena();
    let mut rng = 0xfeed_u64;
    let mut ranges = Vec::new();
    let mut keep = Vec::new();
    for i in 0..6000 {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let size = match i % 7 {
            0 => 1 + (rng >> 40) as usize % 70_000,
            _ => 1 + (rng >> 40) as usize % 2000,
        };
        let s = ArenaSlice::<u8>::filled(at(a), size, 0);
        // Free some along the way, so reuse is exercised too.
        if i % 3 == 0 {
            drop(s);
            continue;
        }
        let cost = if size >= LARGE_BYTES {
            size
        } else {
            class_of(size)
        };
        ranges.push((slice_addr(&s), cost));
        assert_eq!(a.contains(s.as_ptr(), size), Some(s.is_wired()));
        keep.push(s);
    }
    ranges.sort_unstable();
    for w in ranges.windows(2) {
        assert!(
            w[0].0 + w[0].1 <= w[1].0,
            "blocks overlap: {:x}+{} and {:x}",
            w[0].0,
            w[0].1,
            w[1].0
        );
    }
}

#[test]
fn zero_sized_values_and_empty_slices_take_no_block() {
    let a = arena();
    let z = ArenaBox::new(at(a), ());
    let e = ArenaSlice::<f32>::from_fn(at(a), 0, |_| 0.0);
    let zs = ArenaSlice::<()>::from_fn(at(a), 1000, |_| ());
    let ea = ArenaArc::<[u64]>::from_fn(at(a), 0, |_| 0);
    assert_eq!(zs.len(), 1000);
    assert!(e.is_empty() && ea.is_empty());
    assert_eq!(z.owner(), None);
    consistent(a, 0, 0);
    assert_eq!(a.stats().chunks, 0, "nothing was mapped");
}

thread_local! {
    static DROPS: StdCell<usize> = const { StdCell::new(0) };
}

struct Counted(#[allow(dead_code)] u64);
impl Drop for Counted {
    fn drop(&mut self) {
        DROPS.with(|d| d.set(d.get() + 1));
    }
}

#[test]
fn values_are_dropped_once_and_the_shared_slice_frees_with_its_last_owner() {
    let a = arena();
    DROPS.with(|d| d.set(0));
    let b = ArenaBox::new(at(a), Counted(1));
    let s = ArenaSlice::from_fn(at(a), 10, |i| Counted(i as u64));
    drop((b, s));
    assert_eq!(DROPS.with(|d| d.get()), 11);
    let arc = ArenaArc::<[Counted]>::from_fn(at(a), 5, |i| Counted(i as u64));
    let c2 = arc.clone();
    let c3 = c2.clone();
    assert_eq!(ArenaArc::strong_count(&arc), 3);
    assert!(ArenaArc::ptr_eq(&arc, &c3));
    drop(arc);
    drop(c2);
    assert_eq!(DROPS.with(|d| d.get()), 11, "dropped with owners left");
    assert_eq!(a.stats().live_blocks, 1);
    drop(c3);
    assert_eq!(DROPS.with(|d| d.get()), 16);
    consistent(a, 0, 0);
    let shared = ArenaArc::<[u32]>::from_slice(at(a), &[1, 2, 3]);
    let t = std::thread::spawn({
        let s = shared.clone();
        move || s.iter().sum::<u32>()
    });
    assert_eq!(t.join().unwrap(), 6);
    drop(shared);
    consistent(a, 0, 0);
}

#[test]
fn a_panic_while_filling_drops_the_prefix_and_returns_the_block() {
    let a = arena();
    DROPS.with(|d| d.set(0));
    // No crash log: a unit test catching its own deliberate panic (no production site).
    let r = std::panic::catch_unwind(|| {
        ArenaSlice::from_fn(at(a), 8, |i| {
            if i == 5 {
                panic!("fill");
            }
            Counted(i as u64)
        })
    });
    assert!(r.is_err());
    assert_eq!(DROPS.with(|d| d.get()), 5);
    // No crash log: a unit test catching its own deliberate panic (no production site).
    let r = std::panic::catch_unwind(|| {
        ArenaArc::<[Counted]>::from_fn(at(a), 8, |i| {
            if i == 3 {
                panic!("fill");
            }
            Counted(i as u64)
        })
    });
    assert!(r.is_err());
    assert_eq!(DROPS.with(|d| d.get()), 8);
    consistent(a, 0, 0);
}

#[test]
fn a_full_orphan_ring_leaks_and_counts() {
    let a = arena();
    a.init();
    let blocks: Vec<ArenaBox<u64>> = (0..ORPHAN_SLOTS as u64 + 76)
        .map(|i| ArenaBox::new(at(a), i))
        .collect();
    let addrs: Vec<usize> = blocks.iter().map(|b| addr(&**b)).collect();
    {
        let _rt = alloc_guard::RealtimeScope::enter();
        // (No guarded allocator in the unit tests: the Vec's own buffer may be freed here.)
        drop(blocks);
    }
    let s = a.stats();
    assert_eq!(s.orphans_pending, ORPHAN_SLOTS as u64, "{s:?}");
    assert_eq!(s.orphaned, 76, "{s:?}");
    assert_eq!(
        s.live_blocks,
        ORPHAN_SLOTS as u64 + 76,
        "nothing reached the free list on the realtime thread"
    );
    assert_eq!(a.drain_orphans(), ORPHAN_SLOTS);
    let s = a.stats();
    assert_eq!(
        (s.orphans_pending, s.orphans_reclaimed, s.live_blocks),
        (0, ORPHAN_SLOTS as u64, 76),
        "{s:?}"
    );
    // A leaked block is never handed out again.
    let leaked: std::collections::HashSet<usize> = addrs[ORPHAN_SLOTS..].iter().copied().collect();
    let again: Vec<ArenaBox<u64>> = (0..ORPHAN_SLOTS as u64 * 2)
        .map(|i| ArenaBox::new(at(a), i))
        .collect();
    assert!(
        again.iter().all(|b| !leaked.contains(&addr(&**b))),
        "a leaked block was reused"
    );
}

#[test]
fn threads_allocate_and_free_concurrently() {
    let a = arena();
    let hs: Vec<_> = (0..4)
        .map(|t| {
            std::thread::spawn(move || {
                let mut v = Vec::new();
                for i in 0..3000usize {
                    v.push(ArenaSlice::<u32>::filled(
                        at(a),
                        1 + (i * 7 + t) % 300,
                        t as u32,
                    ));
                    if i % 2 == 0 {
                        v.swap_remove((i * 31) % v.len());
                    }
                }
                assert!(v.iter().all(|s| s.iter().all(|&x| x == t as u32)));
                v.len()
            })
        })
        .collect();
    let n: usize = hs.into_iter().map(|h| h.join().unwrap()).sum();
    assert_eq!(n, 4 * 1500);
    consistent(a, 0, 0);
}

#[test]
fn the_host_owner_is_wired_and_counted_and_survives_the_orphan_ring() {
    let a = arena();
    a.init();
    let p = Place::new(Owner::Host).in_arena(a);
    let b = ArenaBox::new(p, [3u64; 4]);
    let s = ArenaSlice::<f32>::filled(p, 100, 1.0);
    assert_eq!(
        (b.owner(), s.owner()),
        (Some(Owner::Host), Some(Owner::Host))
    );
    let st = a.stats();
    assert_eq!(st.live_by_owner[Owner::Host as usize], 32 + 512, "{st:?}");
    assert_eq!(
        st.live_by_owner.iter().sum::<u64>(),
        st.live_bytes,
        "{st:?}"
    );
    assert_eq!(a.contains(addr(&*b) as *const u8, 32), Some(true));
    // Through the orphan ring (the owner's 3 bits round-trip): the drain gives the bytes back to Host.
    {
        let _rt = alloc_guard::RealtimeScope::enter();
        drop(b);
    }
    assert_eq!(a.drain_orphans(), 1);
    assert_eq!(a.stats().live_by_owner[Owner::Host as usize], 512);
    drop(s);
    consistent(a, 0, 0);
}

#[test]
fn orphan_ring_wraps_across_isize_max_and_usize_max_without_panicking() {
    for start in [
        (isize::MAX as usize) - 4,
        usize::MAX - (ORPHAN_SLOTS + 8),
        usize::MAX - 4,
    ] {
        let ring = OrphanRing::new();
        ring.head.0.store(start, Ordering::Relaxed);
        ring.tail.0.store(start, Ordering::Relaxed);
        let mask = ORPHAN_SLOTS - 1;
        for step in 0..ORPHAN_SLOTS {
            let pos = start.wrapping_add(step);
            ring.slots[pos & mask].seq.store(pos, Ordering::Relaxed);
        }
        assert_eq!(ring.pending(), 0);

        for i in 0..ORPHAN_SLOTS {
            let ptr = NonNull::new(((i + 1) * 16) as *mut u8).unwrap();
            assert!(ring.push(Block {
                ptr,
                loc: Loc::Small {
                    chunk: i as u32,
                    shift: 4,
                },
                owner: Owner::Control,
            }));
        }
        assert_eq!(ring.pending(), ORPHAN_SLOTS as u64);
        let overflow_ptr = NonNull::new(0x1000 as *mut u8).unwrap();
        assert!(
            !ring.push(Block {
                ptr: overflow_ptr,
                loc: Loc::Small { chunk: 0, shift: 4 },
                owner: Owner::Control,
            }),
            "full ring rejects push across wraparound at {start:#x}"
        );

        for i in 0..ORPHAN_SLOTS {
            let b = ring.pop().expect("popped across wraparound");
            assert_eq!(b.ptr.as_ptr() as usize, (i + 1) * 16);
            assert_eq!(
                b.loc,
                Loc::Small {
                    chunk: i as u32,
                    shift: 4
                }
            );
        }
        assert!(ring.pop().is_none());
        assert_eq!(ring.pending(), 0);

        // One more lap after draining proves slot sequences were advanced cleanly.
        for i in 0..16 {
            let ptr = NonNull::new(((i + 1) * 32) as *mut u8).unwrap();
            assert!(ring.push(Block {
                ptr,
                loc: Loc::Large { slot: i as u32 },
                owner: Owner::Host,
            }));
        }
        assert_eq!(ring.pending(), 16);
        for i in 0..16 {
            let b = ring.pop().expect("second lap pop");
            assert_eq!(b.loc, Loc::Large { slot: i as u32 });
            assert_eq!(b.owner, Owner::Host);
        }
        assert_eq!(ring.pending(), 0);
    }
}

#[test]
fn the_process_arena_is_one_static() {
    let b = ArenaBox::new(Owner::Log, 5u32);
    assert_eq!(b.owner(), Some(Owner::Log));
    assert_eq!(
        RtArena::global().contains(addr(&*b) as *const u8, 4),
        Some(true)
    );
    assert!(std::ptr::eq(RtArena::global(), RtArena::global()));
}

const _: () = assert_rt_mem::<ArenaSlice<[f32; 2]>>();
const _: () = assert_rt_mem::<ArenaBox<LineAligned<std::sync::atomic::AtomicU64>>>();
const _: () = assert_rt_mem::<ArenaArc<[(u32, f64)]>>();
const _: () = assert_rt_mem::<(u8, Option<std::num::NonZeroU32>, [bool; 3])>();
