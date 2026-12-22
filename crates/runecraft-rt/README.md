![Runecraft](../../docs/images/audio-core.png)

# runecraft-rt

**The realtime floor: the no-allocation guard, a wired arena, lock-free handovers, a one-word lock, the host clock,
flush-to-zero scopes and the thread and memory calls a realtime thread needs.**

`runecraft-rt` is the crate that holds the realtime-safety primitives in
[Runecraft](https://signalsandsorcery.com/components/runecraft-audio-core/). It is part of
[Signals & Sorcery](https://signalsandsorcery.com/), a platform for creating and playing interactive music, and one of
the open-source audio components its apps are built from.

## What it is

An audio callback must never allocate, lock, block or make a slow system call. This crate gives you the tools to keep
that promise and to prove it in tests:

| Module | What it holds |
|---|---|
| `alloc_guard` | `GuardedAlloc`, a counting global allocator for debug and test builds: a thread inside a `RealtimeScope` that allocates, reallocates or frees stops the process at once with a clear message. Release builds keep the system allocator untouched. |
| `arena` | `RtArena`, a process-wide allocator of wired (non-pageable) memory for everything the realtime path touches: owning handles, O(1) size classes, a large-object path, and a deferred free, so a handle dropped on the audio thread is freed later on a control thread. |
| `handoff` | The control to callback handovers: `mailbox` (a single-slot publisher with an epoch rule), `ring` (wait-free single-producer single-consumer rings with batch push and bounded drain), the owner word and the capture ring. Model-checked with loom. |
| `rt_lock` | `WiredLock`, a one-word lock that can live in wired memory: `try_lock` is one compare-and-swap on the realtime side, other threads spin and yield. No OS mutex, no allocation. |
| `fpu` | `FzScope` and `with_fz`: flush-to-zero for the callback and render threads (FPCR.FZ on arm64; FTZ and DAZ on x86_64), restored on exit. |
| `clock` | The host clock (`mach_absolute_time`; `QueryPerformanceCounter` on Windows) and its tick and nanosecond conversions. |
| `os` | Memory queries, prefaulting, wired regions and ranges, stack wiring and limits, a thread's QoS class and time-constraint policy, a raw stderr write. Typed refusals: `LockError`, `MapError`, `RoleDenied`. |
| `stderr` | `safe_eprintln!` and `safe_println!`: a diagnostic line writer that never panics on a closed pipe. Not for the audio callback. |

## How it fits

It sits in Runecraft's bottom layer above [`runecraft-contracts`](../runecraft-contracts/README.md) and depends only
on `libc` (and `windows-sys` on Windows). [`runecraft-ipc`](../runecraft-ipc/README.md) and
[`runecraft-log`](../runecraft-log/README.md) build on it; Summoner uses the rings, the arena, the clock and the
thread calls on both sides of its plugin host. It does no audio processing, owns no device and starts no thread of
its own.

## Quick start

An audio-style thread hands each block's peak to a control thread through a `ring`, never blocking and never
allocating on its side; a full ring drops the reading instead of waiting.

```rust
//! A realtime handover: an audio-style thread hands each block's peak to a control thread through the wait-free
//! single-producer, single-consumer ring (`handoff::ring`), never blocking and never allocating on its side; a full
//! ring drops the reading rather than wait. Run it with `cargo run -p runecraft-rt --example meter_ring`.
use runecraft_rt::handoff::ring;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// One block's reading, a plain `Copy` value (nothing to free on either side).
#[derive(Clone, Copy, Debug)]
struct Peak {
    block: u64,
    peak: f32,
}

const BLOCKS: u64 = 2_000;

fn main() {
    // The ring is made on the control side, before the realtime thread starts: its one allocation.
    let (mut tx, mut rx) = ring::<Peak>(256);
    let done = Arc::new(AtomicBool::new(false));
    let producer_done = done.clone();
    let audio = std::thread::spawn(move || {
        let mut buf = [0.0f32; 64];
        let mut dropped = 0u64;
        for block in 0..BLOCKS {
            // "Render" a block: a ramp whose height follows the block number.
            let h = (block % 100) as f32 / 100.0;
            for (i, s) in buf.iter_mut().enumerate() {
                *s = h * i as f32 / 63.0;
            }
            let peak = buf.iter().fold(0.0f32, |m, s| m.max(s.abs()));
            // Wait-free: a full ring gives the value back instead of blocking.
            if tx.push(Peak { block, peak }).is_err() {
                dropped += 1;
            }
            if block % 64 == 0 {
                std::thread::yield_now();
            }
        }
        producer_done.store(true, Ordering::Release);
        dropped
    });
    let (mut got, mut last, mut max) = (0u64, None::<u64>, 0.0f32);
    loop {
        let finished = done.load(Ordering::Acquire);
        while let Some(p) = rx.pop() {
            // Readings arrive in order; a dropped one leaves a gap, never a reorder.
            assert!(
                last.is_none_or(|l| p.block > l),
                "out of order at {}",
                p.block
            );
            last = Some(p.block);
            max = max.max(p.peak);
            got += 1;
        }
        // `finished` was read before this drain, so every reading pushed before it was set has been taken.
        if finished {
            break;
        }
        std::thread::yield_now();
    }
    let dropped = audio.join().expect("the audio thread");
    assert_eq!(
        got + dropped,
        BLOCKS,
        "every block is either received or counted as dropped"
    );
    println!("{got} readings received, {dropped} dropped by a full ring, the loudest {max:.2}");
}

#[test]
fn the_example_runs() {
    main();
}
```

```sh
cargo run -p runecraft-rt --example meter_ring
```

To guard a binary's callbacks, opt in once and mark the realtime sections:

```text
#[global_allocator]
static ALLOC: runecraft_rt::alloc_guard::GuardedAlloc = runecraft_rt::alloc_guard::GuardedAlloc;

// in the audio callback:
let _rt = runecraft_rt::alloc_guard::RealtimeScope::enter(); // an allocation here stops a debug build
let _fz = runecraft_rt::fpu::FzScope::enter();               // denormals flush to zero until the scope ends
```

## Realtime and safety

- Each public function's documentation says which thread may call it and whether it may allocate, lock, block or
  make a system call. The handovers, `WiredLock::try_lock`, the clock reads and the FPU scopes are callback-safe;
  making a ring, a mailbox or an arena is not (do it on a control thread first).
- This is one of the few crates allowed to hold `unsafe` code. Each module states its safety contract, and each
  `unsafe` block states why it holds (`#![deny(unsafe_op_in_unsafe_fn)]`).
- An unsupported target fails at compile time instead of compiling a silent stub.
- The `lab-death` feature (tests only) makes a deliberate guard violation exit with a distinctive code instead of
  aborting, so a test can assert it without a crash report.

## Platform support

macOS (Apple silicon) today, where it runs daily. The Windows code paths exist (the clock, the FPU scope, memory and
thread calls); Windows and Linux are in progress.

## Licence

MIT. See [LICENSE](../../LICENSE).

## Related

- [The repository's README](../../README.md)
- [Runecraft](https://signalsandsorcery.com/components/runecraft-audio-core/) ·
  [Orrery](https://signalsandsorcery.com/components/orrery-musical-time/) ·
  [Summoner](https://signalsandsorcery.com/components/summoner-plugin-host/) ·
  [all components](https://signalsandsorcery.com/components/)
