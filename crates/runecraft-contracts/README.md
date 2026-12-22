![Runecraft](../../docs/images/audio-core.png)

# runecraft-contracts

**The plain types two crates, or two processes, must agree on: no dependencies, no behaviour, no unsafe code.**

`runecraft-contracts` is the crate that holds the shared contracts in
[Runecraft](https://signalsandsorcery.com/components/runecraft-audio-core/). It is part of
[Signals & Sorcery](https://signalsandsorcery.com/), a platform for creating and playing interactive music, and one of
the open-source audio components its apps are built from.

## What it is

A crate that writes diagnostic records, or hands bytes to its application, should not have to pick a logger or a
hash implementation. `runecraft-contracts` gives it the types to name instead:

- **`log`**: the diagnostic log's contract.
  - `Level`: the six levels in order (`Off`, `Error`, `Warn`, `Info`, `Debug`, `Trace`), with their words.
  - `AreaKey`: an area's 4 bits in a level word the application owns. `AreaKey::enabled` is one relaxed atomic load
    and a compare, inlined: safe on the audio thread.
  - `Area`, `Event` and `Vocab`: an area's id, one row of the application's realtime event table, and the
    application's words (16 area names, the folder, the environment variables, the names on stderr). A log names
    nothing of its own; `Vocab::check` and `check_words` refuse a bad vocabulary at compile time in a `const`.
  - `Record` and `Value`: one non-realtime record, with its correlation id as explicit data, never thread state.
    `Value::Hashed` marks a name or path from the user's document, which a sink writes as a keyed hash.
  - `LogSink`: where records go; `NullSink` drops them.
  - `RtEvent`: the fixed 64-byte `#[repr(C)]` record a realtime thread pushes into its ring (the layout is checked
    at compile time).
  - `MAX_CORR_BYTES` and `corr_ok`: the correlation id's grammar, which every hop checks.
- **`digest`**: `StateHasher`, the injected digest of bytes a host hands to its application (a plugin's saved state,
  for example), and `NoStateHash` for a host that needs none.

## How it fits

It is the bottom of the bottom row: it depends on nothing, and every other Runecraft crate and Summoner build on it.
[`runecraft-log`](../runecraft-log/README.md) is one implementation of the log contract; a test can use its own sink,
or `NullSink`. The planned contracts (audio buffers and channel layouts, timestamped events, parameter identifiers,
the processor lifecycle) will follow the same rule: data and traits only, no threads, no I/O.

## Quick start

A library that logs through the contract alone, and an application that owns the level word and the sink.

```rust
//! A library that logs through the contract alone: it names `LogSink`, `Record` and an `AreaKey`, never a particular
//! logger, and checks the level with one relaxed load before it builds a record. The application owns the level word
//! and the sink. Run it with `cargo run -p runecraft-contracts --example runecraft_contracts_quickstart`.
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use runecraft_contracts::log::{AreaKey, Level, LogSink, Record, Value, corr_ok};

/// The application's level word: 4 bits per area, every area at `warn` (2).
static LEVELS: AtomicU64 = AtomicU64::new(0x2222_2222_2222_2222);
/// The library's area: nibble 3 of the word.
static NET: AreaKey = AreaKey::new(&LEVELS, 3);

/// The library side: a retry loop that reports through whatever sink it is given.
fn connect(sink: &dyn LogSink, attempts: u32, corr: &str) {
    for attempt in 1..=attempts {
        if NET.enabled(Level::Info) {
            sink.record(&Record {
                level: Level::Info,
                area: NET,
                msg: "retrying".into(),
                fields: vec![("attempt", Value::from(attempt))],
                corr: corr_ok(corr).then_some(corr),
            });
        }
    }
    if NET.enabled(Level::Warn) {
        sink.record(&Record {
            level: Level::Warn,
            area: NET,
            msg: "gave up".into(),
            fields: vec![("attempts", attempts.into())],
            corr: Some(corr),
        });
    }
}

/// The application side: a sink that keeps one line per record.
#[derive(Default)]
struct Lines(Mutex<Vec<String>>);

impl LogSink for Lines {
    fn record(&self, r: &Record<'_>) {
        let line = format!(
            "{} area {} {} {:?} corr {:?}",
            r.level.name(),
            r.area.nibble(),
            r.msg,
            r.fields,
            r.corr
        );
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(line);
    }
}

fn main() {
    let sink = Lines::default();
    // At the default `warn`, only the final warning is built.
    connect(&sink, 3, "req-1");
    // Raise the library's area to `info` (nibble 3 = 3) and the retries appear too.
    LEVELS.store(0x2222_2222_2222_3222, Ordering::Relaxed);
    connect(&sink, 2, "req-2");
    let lines = sink.0.into_inner().unwrap_or_else(|e| e.into_inner());
    assert_eq!(lines.len(), 1 + 3);
    for l in &lines {
        println!("{l}");
    }
}

#[test]
fn the_example_runs() {
    main();
}
```

```sh
cargo run -p runecraft-contracts --example runecraft_contracts_quickstart
```

## Realtime and safety

- `#![forbid(unsafe_code)]`, no dependencies.
- `AreaKey::enabled`, `Area::id` and `AreaKey::nibble` are realtime-safe. Building a `Record` allocates: do it on a
  non-realtime thread, after the level check. A realtime thread writes `RtEvent`s instead.

## Platform support

Pure Rust, so it builds wherever Rust does. Exercised daily on macOS (Apple silicon); Windows and Linux are in
progress across Runecraft.

## Licence

MIT. See [LICENSE](../../LICENSE).

## Related

- [The repository's README](../../README.md)
- [Runecraft](https://signalsandsorcery.com/components/runecraft-audio-core/) ·
  [Orrery](https://signalsandsorcery.com/components/orrery-musical-time/) ·
  [Summoner](https://signalsandsorcery.com/components/summoner-plugin-host/) ·
  [all components](https://signalsandsorcery.com/components/)
