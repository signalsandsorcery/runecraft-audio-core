![Runecraft](../../docs/images/audio-core.png)

# runecraft-log

**An opt-in diagnostic log for a realtime process: one level word, a bounded queue, per-thread realtime rings, one
drainer thread, JSON Lines files with rotation and caps.**

`runecraft-log` is the crate that holds the realtime-safe log in
[Runecraft](https://signalsandsorcery.com/components/runecraft-audio-core/). It is part of
[Signals & Sorcery](https://signalsandsorcery.com/), a platform for creating and playing interactive music, and one of
the open-source audio components its apps are built from.

## What it is

- **One switch.** `enabled(area, level)` reads one `AtomicU64` holding a level per area (4 bits for each of 16
  areas): a disabled site costs one relaxed load and a branch. The default is `warn` everywhere. `parse_levels`
  reads a level spec (`warn,audio=debug`), `set_levels` applies it, `describe` prints it.
- **Non-realtime sites** use `log!`: it formats only after the level check, then hands one record to a bounded queue.
  A full queue drops and counts; the caller never blocks. `CorrScope` attaches a correlation id to a thread's records.
- **Realtime sites** never format, allocate, lock or make a system call: each owns an `RtLog` (from `rt_pair`, or
  `RtLog::new` once the log is installed), a ring of fixed 64-byte records whose `code` names a row of the
  application's event table. A full ring counts a drop.
- **The drainer** is one named thread with no async runtime. It pulls every ring, formats JSON Lines into a reused
  buffer and appends them inside the folder it holds open. It flushes on each warning or error, regularly, and at
  exit (`flush_bounded`, `shutdown`).
- **Files**: one per session, rotated at a size, with `current` and `previous` links, a lock on the active file,
  per-component caps (`Caps`: files, bytes, age) and a free-disk rule (`DiskRule`).
- **Words**: the log names nothing itself. Every word it writes (the areas, the realtime rows, the folder, the
  environment variables, the drainer thread's name, the stderr prefixes) is the application's `Vocab`, passed in
  `Config`.
- **Privacy**: names and paths from the user's document go through `Value::hashed` (a keyed hash with a
  per-install salt). Values the application does not pass are never logged.
- **Helper processes**: `child_args` and `child_env` hand a spawned helper the same levels and salt, so its records
  join the parent's.

## How it fits

It implements the log contract of [`runecraft-contracts`](../runecraft-contracts/README.md) and uses
[`runecraft-rt`](../runecraft-rt/README.md)'s rings and [`runecraft-ipc`](../runecraft-ipc/README.md)'s folder and
digest calls; on macOS it has no third-party dependency. An application installs it once (`install`, or
`install_deferred`); libraries only write records. Summoner's host program logs through it.

## Quick start

The level switch and a realtime ring, without a file (pass `--install` to also start the drainer and write files).

```rust
//! The log's two halves without a file: the level switch a non-realtime site checks, and a realtime ring whose fixed
//! records a drainer formats later. Every word the log writes comes from the application's vocabulary. With
//! `--install` it also installs the log (one drainer thread, JSON Lines files under the user's log folder). Run it
//! with `cargo run -p runecraft-log --example runecraft_log_quickstart`.
use runecraft_contracts::log::{Area, Event, Level, Vocab};
use runecraft_log::{
    Config, DEFAULT_LEVELS, describe, enabled, install, parse_levels, rt_pair, set_levels,
};

const AUDIO: Area = Area::from_u8_const(0);
const CONTROL: Area = Area::from_u8_const(1);

/// The realtime rows: a record's `code` is its row here.
static EVENTS: [Event; 1] = [Event {
    name: "audio.late",
    area: AUDIO,
    level: Level::Info,
    fields: &["frames", "budget"],
}];

/// The application's words: 16 area names, the area of the log's own records, the rows, and the names it writes.
static VOCAB: Vocab = Vocab::new(
    [
        "audio", "control", "disk", "net", "midi", "plugin", "ui", "rpc", "edit", "save", "scan",
        "meter", "render", "clock", "host", "misc",
    ],
    CONTROL,
    &EVENTS,
)
.with_folder("Example App")
.with_env("EXAMPLE_LOG", "EXAMPLE_LOG_SALT")
.with_stderr("example-log", "example-log", "example-");

const _: () = assert!(VOCAB.check().is_ok());

fn main() {
    if std::env::args().any(|a| a == "--install") {
        match install(Config::new("example", &VOCAB)) {
            Ok(i) => println!("logging to {:?}", i.file),
            Err(e) => eprintln!("no log: {}", e.as_str()),
        }
    }
    // The launch spec's grammar: every area at `warn`, the audio area at `info`.
    let word = parse_levels(&VOCAB, "warn,audio=info", DEFAULT_LEVELS).expect("a valid spec");
    set_levels(word, None);
    assert!(enabled(AUDIO, Level::Info) && !enabled(CONTROL, Level::Info));
    println!("levels: {}", describe(&VOCAB, word));

    // A non-realtime site: formats only after the level check, never blocks.
    runecraft_log::log!(CONTROL, Level::Warn, "quick start", areas = 16u32);

    // A realtime site: made on the control thread; `event` neither formats, allocates nor locks.
    let (mut rt, mut reader) = rt_pair(&EVENTS, "audio", 64);
    rt.event(0, 0, [96, 128, 0, 0, 0]);
    let n = reader.drain(|ev| {
        let row = &EVENTS[ev.code as usize];
        println!(
            "{} {}={} {}={}",
            row.name, row.fields[0], ev.a[0], row.fields[1], ev.a[1]
        );
    });
    assert_eq!((n, rt.drops()), (1, 0));
    runecraft_log::shutdown();
}

#[test]
fn the_example_runs() {
    main();
}
```

```sh
cargo run -p runecraft-log --example runecraft_log_quickstart
```

## Realtime and safety

- `enabled`, `RtLog::event` and `RtLog::drops` are callback-safe. `rt_pair` and `RtLog::new` prefault their ring on
  the calling thread: call them on a control thread.
- `#![forbid(unsafe_code)]`: the system calls are `runecraft-rt`'s and `runecraft-ipc`'s.
- The log writes only inside the folder descriptor it opened, opens its files with `O_NOFOLLOW`, and stops
  writing below a free-disk floor.

## Platform support

macOS (Apple silicon) today. Elsewhere the name hash uses the `sha2` crate; Windows and Linux are in progress.

## Licence

MIT. See [LICENSE](../../LICENSE).

## Related

- [The repository's README](../../README.md)
- [Runecraft](https://signalsandsorcery.com/components/runecraft-audio-core/) ·
  [Orrery](https://signalsandsorcery.com/components/orrery-musical-time/) ·
  [Summoner](https://signalsandsorcery.com/components/summoner-plugin-host/) ·
  [all components](https://signalsandsorcery.com/components/)
