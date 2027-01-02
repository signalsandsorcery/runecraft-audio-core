![Runecraft](docs/images/audio-core.png)

# Runecraft

**The realtime floor: shared contracts, realtime safety, process isolation and logging.**

Part of [Signals & Sorcery](https://signalsandsorcery.com/), a platform for creating and playing interactive music. Runecraft is one of
the open-source audio components its apps are built from, and it works on its own in your application.

**Status: [Ready to use](https://signalsandsorcery.com/components/#what-the-status-means).** Version 0.4.1 (`runecraft-ipc` 0.4.3), tested automatically on macOS, Windows and Linux; the other components and more than 20 of our [example apps](https://signalsandsorcery.com/examples/) are built on it. Five crates cover shared contracts, realtime primitives, IPC and logging.

[Runecraft docs](https://signalsandsorcery.com/components/runecraft-audio-core/) · [Grimoire](https://github.com/signalsandsorcery/grimoire-daw-engine) · [Lab](https://github.com/signalsandsorcery/studio) · [All components](https://signalsandsorcery.com/components/) · [For agents](https://signalsandsorcery.com/#for-agents) · [llms.txt](https://signalsandsorcery.com/llms.txt)

## What it does

Every audio component needs the same small, sharp set of tools: types that two crates (or two processes) agree on,
a way to prove the audio thread never allocates, a way to hand data to and from that thread without locks, and a way
to talk to a helper process without sharing its fate. Runecraft is that set, written once, with every `unsafe` block
in one place and every safety contract written down.

It has four parts.

### 1. Shared contracts

Plain data types and traits with no dependencies and no unsafe code:

- **Log records and levels**: six levels, area keys whose enabled check is one relaxed atomic load (safe on the audio
  thread), structured records with an explicit correlation id, and a `LogSink` trait. A crate that writes records
  names these types, never a particular logger.
- **A fixed realtime event record**: 64 bytes, so a realtime thread can push it into a ring without formatting or
  allocating.
- **A state digest trait**: a host that hands bytes to its application (a plugin's saved state, say) asks an injected
  hasher for their digest, so it carries no hash implementation of its own.

The contracts will grow to cover audio buffers and channel layouts, timestamped events, parameter identifiers with
units and ranges, and the processor lifecycle (prepare, process, reset). Those parts are planned. The rule stays the
same: data and traits only, no threads, no I/O, no project types.

### 2. Realtime safety

- **An allocation guard.** A counting global allocator for debug and test builds. A thread inside a `RealtimeScope`
  that allocates, reallocates or frees stops the process at once with a clear message. Release builds keep the system
  allocator untouched.
- **A wired arena.** A process-wide allocator of locked (non-pageable) memory for everything the realtime path
  touches, with owning handles, O(1) size classes, and a deferred free: a handle dropped on the audio thread is queued
  and freed later on a control thread.
- **Handoffs between control and the audio thread.** A single-slot mailbox with an epoch rule for publishing a new
  schedule, single-producer single-consumer rings with batch push and bounded drain, and an owner word. They are
  model-checked with loom.
- **A one-word realtime lock.** `try_lock` is one compare-and-swap on the realtime side; other threads spin and yield.
  No OS mutex, no allocation, and it can live in wired memory.
- **Floating-point scopes.** Flush-to-zero for the audio callback and render threads (FPCR on arm64, FTZ and DAZ on
  x86_64), restored on exit.
- **Thread and memory calls.** Thread priority and time-constraint policy, prefaulting, memory locking and memory
  queries.
- **A host clock** with tick and nanosecond conversions.
- **A stderr writer** that never panics on a closed pipe.

### 3. Process isolation

The pieces a supervisor needs to run untrusted code in a child process:

- **Shared memory**: unlinked mappings (no name outlives the call that made them), accessed only through bounds-checked
  atomics, so a misbehaving peer can race on atomics but never on plain memory. Every value read is untrusted.
- **A doorbell and waits**: the audio thread wakes its peer with one call that allocates nothing; the waiting is done
  by non-realtime threads.
- **Child processes**: spawn, exit status, process groups (so a whole probe can be killed), and a watch that lets a
  child notice its parent is gone.
- **A control channel** to the child, split into owned send and receive halves so a blocked reader never wedges a
  sender. Frames can carry OS objects (descriptors) to the peer. A failed send poisons its half, so no frame is ever
  written behind a partial one.
- **Peer credentials** on local sockets, and a random instance id for each shared region.

### 4. Realtime-safe logging

A diagnostic log built on the contracts above. Non-realtime code formats a record only after the level check and
sends it to a bounded queue; a full queue drops and counts, and the caller never blocks. Realtime threads push fixed
records into their own rings. One drainer thread formats everything as JSON Lines and writes rotating files with
size, count and age caps.

## The crates

| Crate | What it holds |
|---|---|
| [`runecraft-contracts`](crates/runecraft-contracts/README.md) | part 1: the log's levels, areas, records, realtime event layout and sink trait; the state digest trait. No dependencies, no unsafe code |
| [`runecraft-core`](crates/runecraft-core/README.md) | the portable half of part 2: the handoffs, the one-word lock, the realtime-thread marker, the floating-point scopes. It makes no operating-system call and has no dependencies. `runecraft-rt` re-exports it |
| [`runecraft-rt`](crates/runecraft-rt/README.md) | part 2: the allocation guard, the wired arena, the handoffs, the one-word lock, the floating-point scopes, the host clock, the thread and memory calls, the stderr writer |
| [`runecraft-ipc`](crates/runecraft-ipc/README.md) | part 3: shared memory, the doorbell and waits, child processes and groups, the control channel, peer credentials, the instance id, folder-descriptor file calls, SHA-256 |
| [`runecraft-log`](crates/runecraft-log/README.md) | part 4: the realtime-safe diagnostic log, built on the other three |

Each crate's README has its own quick start; every Rust block in them is one of the crate's examples, which
`cargo test` builds and runs.

## How it is used

Most users meet Runecraft indirectly, through a component above it. You use it directly when you write your own
realtime code and want the same guarantees. The five crates are on crates.io (`runecraft-contracts`, `runecraft-core`,
`runecraft-rt`, `runecraft-ipc` and `runecraft-log`). To follow this branch instead, add them as git dependencies on
this repository.

A realtime handover with `runecraft-rt`: an audio-style thread hands each block's peak to a control thread through a
wait-free ring, never blocking and never allocating on its side.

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

To check that a callback never allocates, a binary opts in to the guard once
(`#[global_allocator] static A: runecraft_rt::alloc_guard::GuardedAlloc = runecraft_rt::alloc_guard::GuardedAlloc;`)
and marks each realtime section with `RealtimeScope::enter()`; `fpu::FzScope::enter()` flushes denormals to zero for
the same section. A supervisor of a helper process uses `runecraft-ipc`: an unlinked `Mapping`, a `Doorbell`, a
`channel_pair` bound into owned halves, and `spawn_child`; its README shows a region from both sides.

## Design principles

- **Realtime rules are written down and tested.** Each module says which thread may call each function and whether
  it may allocate, lock, block or make a system call. Tests run realtime code inside the allocation guard, and the
  handoffs are model-checked. The code cites the rules by number (N1 to N12): [the realtime rules](docs/realtime-rules.md)
  says what each one is.
- **Unsafe code lives here and only here.** Components above Runecraft can be `#![forbid(unsafe_code)]`. Each unsafe
  module states its safety contract, and each `unsafe` block states why it holds.
- **No hidden dependencies.** The realtime floor depends on `libc` (and `windows-sys` on Windows). The contracts depend
  on nothing.
- **No global state you didn't ask for.** The one process-wide object, the wired arena, is explicit. Everything else is
  a value you create and own.
- **Fail closed.** An unsupported target fails at compile time instead of compiling a silent stub. A channel that
  failed once refuses to send again.
- **Headless.** Nothing here knows about windows or user interfaces.

## Platform support

| Part | macOS | Linux | Windows |
|---|---|---|---|
| Shared contracts | yes | yes, tested in CI | yes, compile-checked in CI |
| Realtime safety | yes, used daily on Apple silicon | yes: memory locking, stack bounds, the flush-to-zero scope and the realtime thread grant (SCHED_FIFO, else RealtimeKit), tested in CI | code paths exist for memory locking, stack bounds and the flush-to-zero scope, and pass on a Windows machine; tested in CI |
| Process isolation | yes: spawn, process-group kill, parent-death watch | spawn, process-group kill and parent-death watch, tested in CI; **no OS sandbox for the child yet** | spawn in a job object, an AppContainer sandbox with no capabilities, a named-pipe channel: code paths exist and pass on a Windows machine; tested in CI |
| Doorbell (cross-process wake) | yes: a kernel wait on a shared word | yes: a shared futex on the low 32 bits of each word, tested in CI | event objects, one per ring group: code paths exist and pass on a Windows machine; tested in CI |
| Logging | yes | yes, tested in CI | pointer files for the current and previous log: code paths exist and pass on a Windows machine; tested in CI |

The tests of the whole workspace pass on macOS (Apple silicon), on Linux (x86_64) and on Windows (x86_64), and CI runs
them on every push. The tests of a file link or a unix signal run on unix only; Windows has tests of its own for those
parts.

macOS is where the code is exercised day to day. On Linux, an OS sandbox for the child process is not built yet. The
contracts are pure Rust, so they are a natural first candidate for a WebAssembly build; the realtime and process parts
don't apply in a browser, and mapping them onto Web Audio's worklet model is a later exploration.

## How it fits

Runecraft is the bottom row of Signals & Sorcery, next to [Orrery](https://github.com/signalsandsorcery/orrery-musical-time).
It depends on no other component. Everything else may depend on it. Summoner and Aethergate already do:

- [Summoner](https://github.com/signalsandsorcery/summoner-plugin-host) uses the contracts, the realtime helpers and the whole
  process-isolation part to run plugins in a helper process.
- [Leyline](https://github.com/signalsandsorcery/leyline-audio-graph) will use the arena and the handoffs to publish new graphs to
  the audio thread without locks.
- [Aethergate](https://github.com/signalsandsorcery/aethergate-audio-platform) uses the allocation guard, the clock and the thread calls in
  its device backends.
- [Grimoire](https://github.com/signalsandsorcery/grimoire-daw-engine) will install the log and wire every component's records to
  it.

What Runecraft deliberately doesn't do:

- **No audio processing.** There is no DSP here, not even a gain.
- **No devices, files or projects.** Those live in the components above.
- **No async runtime.** Threads, rings and waits are explicit.
- **No competing with good crates.** Where an existing crate does the job (rtrb, basedrop, assert_no_alloc), a user
  can pick it instead; Runecraft's parts exist because the other components need them to fit together and to share one
  set of rules.

## Measured handoff speed

Cross-core two-thread SPSC throughput (**1,000,000 messages**, Apple M4, macOS, `rustc 1.100.1`, `opt-level = 3`, `lto = "thin"`):

| Ring | Median | p99 | Comparison |
|---|---:|---:|---|
| `handoff::ring` (2T cross-core) | **11.45 ns/msg** | **12.91 ns** | **1.20× faster** median, **1.87× tighter** p99 vs C++17 `std::atomic` (`13.75 ns`, p99 `24.08 ns`) |
| `handoff::ring` (1T push+pop) | **1.02 ns/pair** | `1.10 ns` | **1.90× faster** vs C++17 `std::atomic` (`1.94 ns/pair`) |
| `MeterSnapshotRing` (2T cross-core) | **15.39 ns/msg** | **16.93 ns** | **7.86× faster** median, **10.9× tighter** p99 vs unpadded false-sharing layout (`120.99 ns`, p99 `184.14 ns`) |

All ring atomics are padded to 64-byte cache lines (`#[repr(align(64))]`) and model-checked with loom.

## The Signals & Sorcery components

Signals & Sorcery is a platform for creating and playing interactive music
([signalsandsorcery.com](https://signalsandsorcery.com)). An artist writes a song in Lab, the desktop app, or in
[Web Lab](https://signalsandsorceryapi.com/lab/), its edition for the browser. Web Lab exports it as one `.sasplay` file or
publishes it, and a listener chooses a path through it in the Minstrel player. Lab's current installers export linear audio;
their interactive export is in the source and comes with a later release.

The apps are built from the open-source components below. Each one is useful on its own, and together they make a
complete engine for audio applications and DAWs. Components meet at small published interfaces (traits, plain data
types, a wire protocol and documented file formats), never at each other's internals, so any one of them can be
replaced by another crate or by your own code.

| Component | Repository | Role |
|---|---|---|
| [Runecraft](https://signalsandsorcery.com/components/runecraft-audio-core/) | [runecraft-audio-core](https://github.com/signalsandsorcery/runecraft-audio-core) | Shared contracts, realtime safety, process isolation and realtime-safe logging: the floor every other component stands on |
| [Orrery](https://signalsandsorcery.com/components/orrery-musical-time/) | [orrery-musical-time](https://github.com/signalsandsorcery/orrery-musical-time) | Tempo and meter, transports, bar, beat and sample maths, timed MIDI |
| [Summoner](https://signalsandsorcery.com/components/summoner-plugin-host/) | [summoner-plugin-host](https://github.com/signalsandsorcery/summoner-plugin-host) | Out-of-process VST3 and Audio Unit plugin hosting with crash isolation |
| [Aethergate](https://signalsandsorcery.com/components/aethergate-audio-platform/) | [aethergate-audio-platform](https://github.com/signalsandsorcery/aethergate-audio-platform) | Audio devices: CoreAudio, cpal, WASAPI and simulated devices |
| [Leyline](https://signalsandsorcery.com/components/leyline-audio-graph/) | [leyline-audio-graph](https://github.com/signalsandsorcery/leyline-audio-graph) | A realtime audio graph with delay compensation and frame-timed events |
| [Cantrips](https://signalsandsorcery.com/components/cantrips-audio-dsp/) | [cantrips-audio-dsp](https://github.com/signalsandsorcery/cantrips-audio-dsp) | Effects, a sampler, time-stretch, meters and a synth kit, on plain audio buffers |
| [Scriptorium](https://signalsandsorcery.com/components/scriptorium-audio-media/) | [scriptorium-audio-media](https://github.com/signalsandsorcery/scriptorium-audio-media) | WAV, AIFF, FLAC and MIDI files, crash-safe recording, streaming from disk and a sample store |
| [Tapestry](https://signalsandsorcery.com/components/tapestry-session-model/) | [tapestry-session-model](https://github.com/signalsandsorcery/tapestry-session-model) | A crash-safe project store (tracks, clips, scenes and undo planned) |
| [Procession](https://signalsandsorcery.com/components/procession-timeline-engine/) | [procession-timeline-engine](https://github.com/signalsandsorcery/procession-timeline-engine) | What plays in each block: regions, notes, automation, launches |
| [Grimoire](https://signalsandsorcery.com/components/grimoire-daw-engine/) | [grimoire-daw-engine](https://github.com/signalsandsorcery/grimoire-daw-engine) | The assembled engine and its headless JSON-RPC protocol |
| [Familiar](https://signalsandsorcery.com/components/familiar-plugin-sdk/) | [familiar-plugin-sdk](https://github.com/signalsandsorcery/familiar-plugin-sdk) | Extension SDK: processors, instruments and panel permission checks (next: a panel API) |
| [Glyphwork](https://signalsandsorcery.com/components/glyphwork-audio-ui/) | [glyphwork-audio-ui](https://github.com/signalsandsorcery/glyphwork-audio-ui) | Audio widgets for web pages: knobs, faders, meters, piano keys, a piano roll, waveforms |

The interactive side has its own repositories.
[Wayfinder](https://github.com/signalsandsorcery/wayfinder-interactive-music) chooses and times the change from one
part of a song to the next, [Minstrel](https://github.com/signalsandsorcery/minstrel-audio-player) is the player,
a developer preview, and the [`.sasplay` contract](https://github.com/signalsandsorcery/runepact-contract) defines the file
between them.

Dependencies point down, never up. A component may depend on components in the rows below it, never on one above
it, and most need far less than everything below them.

```text
Extend and display   Familiar, Glyphwork
The engine           Grimoire
Musical structure    Tapestry, Procession
Signal flow          Leyline
Sound and devices    Cantrips, Scriptorium, Aethergate, Summoner
The floor            Runecraft, Orrery
```

## Questions, bugs and changes

Ask in [Discussions](https://github.com/orgs/signalsandsorcery/discussions). Report a bug in [this repository's issues](https://github.com/signalsandsorcery/runecraft-audio-core/issues).
Before you send a change, read [how to contribute](https://github.com/signalsandsorcery/.github/blob/main/CONTRIBUTING.md). A security problem goes by
[this way](https://github.com/signalsandsorcery/.github/blob/main/SECURITY.md), not into an issue.

## Licence

MIT. See [LICENSE](LICENSE).
