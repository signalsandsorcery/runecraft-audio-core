![Runecraft](../../docs/images/audio-core.png)

# runecraft-ipc

**The cross-process floor: unlinked shared memory, the doorbell and its waits, child processes and process groups,
the control channel with descriptor passing, peer credentials and the instance id.**

`runecraft-ipc` is the crate that holds the process-isolation primitives in
[Runecraft](https://signalsandsorcery.com/components/runecraft-audio-core/). It is part of
[Signals & Sorcery](https://signalsandsorcery.com/), a platform for creating and playing interactive music, and one of
the open-source audio components its apps are built from.

## What it is

The pieces a supervisor needs to run untrusted code, such as third-party plugins, in a helper process without
sharing its fate:

| Module | What it holds |
|---|---|
| `bridge` | `Mapping`, an unlinked shared-memory region (no name outlives the call that made it), read and written only through bounds-checked atomics (`u32`, `u64`, `u32s`), and wired on request; `Doorbell` and `Waker`, the wake-up an audio thread rings with one call that allocates nothing, and the waits non-realtime threads do; the mach port messages a helper registers with. |
| `process` | A child's spawn (`Spawn`, `spawn_child`, `spawn_group`), its exit (`Child::wait`, `ChildExit`), a process group a whole probe can be killed with (`GroupLeader::kill_group`), the parent watch (`EntryParent`, `parent_gone`), process listings. |
| `channel` | The control channel to a spawned child: `channel_pair`, then `ParentEnd::bind` into owned send and receive halves (`ChanTx`, `ChanRx`), so a blocked reader never wedges a sender. Frames carry OS objects (`Transferable`). A failed send poisons its half, so no frame is ever written behind a partial one. |
| `uds` | A Unix socket's peer credentials and `SCM_RIGHTS` descriptor passing. |
| `instance` | `instance_id`, the random id a region header and a load request carry. |
| `dirfd` | File operations relative to a held folder descriptor, so a log or a store walks no path after it opened its folder. |
| `digest` | `Sha256` through the system's CommonCrypto (macOS). |

Errors: `Error` for calls that refuse with a reason, the typed `GroupKillError`, `TooManyWaiters` and `WakeError`
(`Copy`, for the audio callback); every other call answers `std::io::Error`.

## How it fits

It builds on [`runecraft-rt`](../runecraft-rt/README.md) and `libc`, nothing else. Summoner's supervisor uses all of
it to spawn its plugin host, hand it the region and the doorbell, and watch it; [`runecraft-log`](../runecraft-log/README.md)
uses the folder-descriptor calls and the digest. It knows nothing about audio, plugins or any protocol: what the bytes
in a region or a frame mean is the caller's.

## Quick start

A shared-memory region as both sides see it (here in one process).

```rust
//! A shared-memory region as two processes see it: one side creates an unlinked mapping and gets the object that
//! hands it to a peer (over the control channel, as a descriptor); the peer maps it from that object. Both sides
//! touch the region only through bounds-checked atomics, so a misbehaving peer can race on values but never on plain
//! memory. Here both views live in one process. Run it with `cargo run -p runecraft-ipc --example runecraft_ipc_quickstart`.
use std::sync::atomic::Ordering;

use runecraft_ipc::bridge::Mapping;
use runecraft_ipc::instance::instance_id;

const LEN: usize = 4096;

fn main() -> std::io::Result<()> {
    // The supervisor's side: no name ever exists in the file system.
    let (ours, handle) = Mapping::create(LEN)?;
    // The peer's side: what it builds from the object it received.
    let theirs = Mapping::from_transferable(handle, LEN)?;

    // A header word the peer checks, then a counter the two sides share.
    let id = instance_id();
    ours.u64(0).store(id, Ordering::Release);
    ours.u32(8).store(7, Ordering::Release);
    assert_eq!(theirs.u64(0).load(Ordering::Acquire), id);
    theirs.u32(8).fetch_add(1, Ordering::AcqRel);
    assert_eq!(ours.u32(8).load(Ordering::Acquire), 8);

    // Every value read from the region is untrusted: copy it out, then check it.
    let mut bytes = Vec::with_capacity(16);
    for w in ours.u32s(8, 4) {
        bytes.extend_from_slice(&w.load(Ordering::Acquire).to_le_bytes());
    }
    let sum: u32 = bytes.iter().map(|&b| u32::from(b)).sum();
    println!(
        "region of {} bytes, instance {id:016x}, counter {}, byte sum {sum}",
        ours.len(),
        ours.u32(8).load(Ordering::Acquire)
    );
    Ok(())
}

#[test]
fn the_example_runs() {
    main().expect("the example runs");
}
```

```sh
cargo run -p runecraft-ipc --example runecraft_ipc_quickstart
```

## Realtime and safety

- Every value read from a region or a channel is untrusted: the region is reachable only through atomics, so a
  misbehaving peer can race on values but never cause undefined behaviour in your process.
- `Waker::wake` and `Waker::ring` are callback-safe (one system call, no allocation, no lock); everything else here
  is for control threads.
- This is one of the few crates allowed to hold `unsafe` code. Each module states its safety contract, and each
  `unsafe` block states why it holds (`#![deny(unsafe_op_in_unsafe_fn)]`).

## Platform support

macOS (Apple silicon) today. Parts are unix-wide (`process::unix`, the channel's descriptor passing); Linux and
Windows are in progress.

## Licence

MIT. See [LICENSE](../../LICENSE).

## Related

- [The repository's README](../../README.md)
- [Runecraft](https://signalsandsorcery.com/components/runecraft-audio-core/) ·
  [Orrery](https://signalsandsorcery.com/components/orrery-musical-time/) ·
  [Summoner](https://signalsandsorcery.com/components/summoner-plugin-host/) ·
  [all components](https://signalsandsorcery.com/components/)
