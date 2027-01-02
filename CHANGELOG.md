# Changelog

Runecraft is pre-1.0: a minor release may change the public API. Each such change is listed here.

## Unreleased

### Added

- **`no_std`.** `runecraft-contracts` does without `std` when its default feature `std` is off, on 32-bit microcontrollers without
  64-bit atomics too.

### Fixed

- `runecraft-ipc`: shared memory is sized in whole pages of the system also where a page is 64 KiB, as on some 64-bit Arm Linux.

## runecraft-core and runecraft-rt 0.4.2

The other three crates stay as they are. Everybody who uses 0.4.1 of these two should update: `cargo update` is enough.

### Added

- **`no_std`.** `runecraft-core` does without `std` when its default feature `std` is off, on 32-bit microcontrollers without
  64-bit atomics too.
- `FzScope` flushes denormals on Intel Macs, on 32-bit Arm with a floating-point unit and on 32-bit x86 with SSE. It did nothing there
  before.
- `runecraft-rt`: `capture_rings` takes up to 256 channels (`MAX_CAPTURE_CHANNELS`).

### Fixed

- `runecraft-core` and `runecraft-rt`: **a mailbox could free a header that was still being read,** without any `unsafe` in the
  caller. It happened when the `Publisher` was dropped while the `Taker` held a `Peek`, and when `clear_drop_list` was called
  with the `ControlGuard` of something else. Such headers now stay until the `Taker` is done with them, and its last read is
  over before they are freed on processors that reorder memory accesses, too. Version 0.4.1 has this fault. No public API
  change.
- `runecraft-core`: two threads that push to one `MeterSnapshotRing` at once, or pop from it, no longer race. The second push
  gives `false` and counts as dropped, the second pop gives `None`.
- `runecraft-core`: after a panic in a realtime scope inside another one, the thread no longer counts as realtime while it
  unwinds. Freeing the panic's own message could abort the process.
- `runecraft-rt` on Linux: the clock reads `CLOCK_MONOTONIC` itself. It counted from its first use in the process before.
- `runecraft-rt` on Windows: locking memory, and releasing it, no longer takes the process's other pages away. The call
  that makes room for a lock carried a low upper limit, and Windows took every unlocked page over it from the process at
  once: the code and the data of a callback running meanwhile came back one page fault at a time (measured: a 1 ms
  thread that needs 7 us once took 1.3 ms). The upper limit now stays above what the process has. No public API change.

## runecraft-ipc 0.4.3 (2026-12-26)

The other four crates stay at 0.4.1.

### Added

- `runecraft-ipc`: `MachSend::as_raw_port(&self) -> u32` borrows the underlying Mach send-right port name on macOS (returns
  `0` on non-macOS targets) without transferring ownership, unblocking `os_workgroup_create_with_port` in callers that
  forbid `unsafe`.

### Fixed

- `runecraft-ipc` on Linux: shared-memory segments created via `memfd_create` are sealed with
  `F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` so a child process cannot `ftruncate` the mapping to trigger `SIGBUS` in the
  host.
- `runecraft-ipc` on Windows: a child's stderr no longer loses its end. The queue between the child and the caller held 64
  writes, however small, and dropped the newest: of 20 KB written in short lines two thirds were gone, the last line, which
  says why the child failed, among them. It now holds 256 KiB and drops the oldest. `stderr_dropped` counts them as
  before. No public API change.

## runecraft-ipc 0.4.2 (2026-12-24)

The other four crates stay at 0.4.1.

### Changed

- `runecraft-ipc` on Windows: `ParentEnd::bind` and `bind_by` fail at once (`BrokenPipe`) when the child ends before it
  connects, for example because it refused an option. They waited out the registration window (10 s) and failed
  `TimedOut`. A child still running that never connects is `TimedOut` as before. No public API change.

## 0.4.1

### Fixed

- `runecraft-ipc` on Windows: a non-elevated user could not open a folder through `dirfd::open_dir_path_nofollow_any`,
  nor a read-only file in a folder they can't write (anything under `C:\Program Files`) through
  `process::windows::open_read_nofollow_nonblocking`. The walk opened the volume root and every folder on the way
  with the held-folder access (add file, add subfolder, delete child), which a standard user does not hold on `C:\`
  or `C:\Users`, so every path was refused; the read opened the file's parent with that access too. The root, every
  intermediate folder and the read's parent are now opened with list, traverse, read attributes and synchronize
  only; the final folder keeps the held-folder access, a reparse point in any component is still refused, and a
  path naming the volume root still opens it with the held-folder access. CI runs elevated and never saw it: a new
  test checks the access each component asks for. No public API change.

### Added

- New crate `runecraft-core`: the portable half of `runecraft-rt` (`handoff`'s mailbox, rings and owner word, `rt_lock`, the realtime
  scope and `fpu`). `runecraft-rt` re-exports it under the old paths, so existing code needs no change.
- Linux: `runecraft_rt::os::promote_current(ThreadClass::Realtime { .. })` (and `set_time_constraint`) grants a
  realtime policy to the calling thread: SCHED_FIFO (reset on fork) directly where `RLIMIT_RTPRIO` allows it, else
  SCHED_RR through RealtimeKit over the system bus, else denied with `RoleDenied { error: Some(EPERM) }`. It was
  always denied on Linux. The timing is checked as on macOS and Windows (a zero period or computation, or a
  computation over the constraint, is refused up front, `error: None`); `Granted::Deadline` on Linux means that
  realtime policy, not a deadline. **The RealtimeKit path lowers the process-wide `RLIMIT_RTTIME`** (180 ms soft,
  200 ms hard; only once the bus answers, and never restored): a realtime thread that runs that long without
  blocking gets `SIGXCPU`, which kills the process by default. The whole RealtimeKit exchange ends within 2 s, a lower
  priority is asked for only after an explicit refusal, and the reply reader is bounded and refuses malformed and
  hostile replies. No public API change.
- `runecraft_rt::os::demote_current()`: the calling thread back to the normal class after a realtime grant (Linux:
  SCHED_OTHER, the reset-on-fork flag kept; false and unchanged elsewhere), for a realtime thread that must stop being
  one while it runs, such as one found never to block. One system call, no allocation, no lock: callable from the
  realtime thread itself on a fault path.

### Changed

- `alloc_guard::GuardedAlloc` lets a panicking thread allocate inside a `RealtimeScope`: a panic's own machinery (a
  formatted message, the payload's box) allocates before any panic hook runs, and ended the process instead of
  unwinding to the caller's `catch_unwind`. The window is the unwind: once the panic is caught, the guard applies
  again. Allocation outside a panic is caught exactly as before.

## 0.4.0

### Added

- `runecraft_ipc::dirfd::windows` (Windows only; a Windows extension module that may change in 0.x): `facts` (an
  open handle's `Facts`, read from the handle itself: disk or not, folder, reparse point, its final paths in the
  drive-letter and volume-GUID forms, its volume serial and file id, every name it has, its granted access and
  `grants_write`), `link` (a handle-relative hard link that never replaces an existing name) and `rename_between`
  (a rename between two held folders). `Facts` is `#[non_exhaustive]` with accessors; every call returns the
  crate's `Error` (`Refused` with the reason, `Os` with the OS code).
- Windows: a hub set's ring groups share one waiter-slot table, so a waiter's event serves it in every group
  (no public API change).

### Changed

- CI: the Windows job also runs the tests of `runecraft-rt`.

### Fixed

- `runecraft-ipc` on Linux: a doorbell `wait_timeout` with no ring returned `TimedOut` after one 1 ms sleep,
  whatever its timeout; it now polls the shared word every 1 ms until the word changes (`Woken`) or the timeout
  passes (`TimedOut`), and is never `TimedOut` before its deadline.

## 0.3.0

### Added

- Linux bodies (no public API change): `runecraft_rt::os::process_memory_of`, `available_memory` and
  `memory_pressure_level` read `/proc/<pid>/statm`, `/proc/meminfo` and the pressure-stall information
  (`/proc/pressure/memory`), each file read bounded and parsed strictly (they were None on Linux); the x86_64 FTZ/DAZ
  scope (`runecraft_rt::fpu`) covers x86_64 Linux as it does Windows; `runecraft-ipc`'s process queries and the
  entry-parent adoption rule have Linux bodies; `runecraft_rt::os::stack_bounds` reads a thread's stack on Linux
  (a checked `pthread_getattr_np`), so `wire_stack_top` and `stack_high_water` work there.
- Windows bodies of the floor (`runecraft-ipc`: the shared region, the doorbells, the control channel, the child in
  its job and the sandboxed child, the folder-relative file calls; `runecraft-rt`: the process error mode;
  `runecraft-log`: a log in an explicit folder). Windows-only items appear on Windows only.
- `runecraft_log::resolve_current` and `resolve_previous`: the file a log folder's `current` / `previous` names (a
  link on unix, a pointer file on Windows), read the same way on every OS.

### Fixed

- `runecraft-ipc`: the wired-range test expected a mapping of 5 OS pages; a mapping is rounded up to the bridge's
  16 KiB page, which differs on Linux (4 KiB pages). It now runs whole on Linux too (the wired read-back from
  `/proc/self/smaps`); on Windows the wired read-back is skipped (no body yet: a test asserts the gap) and the
  stack size allows the 64 KiB Windows keeps above the reservation's bottom. Test only.

## 0.2.0

### Changed (breaking)

- `runecraft_ipc::bridge::sync::Waited` is `#[non_exhaustive]` and gains `Failed(WaitError)`: a doorbell wait the OS
  refuses (an errno that is neither an interruption nor the timeout) says so, where it used to read as a wake.
  `WaitError` is `Copy` and allocation-free, as `WakeError`; the wake path (the callback's ring) is unchanged.

### Added

- `runecraft_ipc::bridge::HubSet` (`create`, `from_transferables`, `groups`, `doorbell`) and
  `Doorbell::receive_endpoint`: a child page's ring groups' FanOut doorbells as one set, for the Windows port
  (one section of registration masks). On unix it is no object: `create` returns none, each group's doorbell is
  today's FanOut doorbell and `receive_endpoint` is `FanOutEndpoint::from_transferables`, so behaviour and bytes are
  unchanged.
- `docs/realtime-rules.md`: the realtime rules N1 to N12 that the comments of Runecraft, Orrery and Summoner cite.
- A public-API drift test (`runecraft-contracts`' `tests/public_api.rs`): the crates' surfaces must equal their
  `api/` snapshots.

### Changed

- Documentation and test messages explain the design in words instead of citing internal design labels and
  documents. No public API change.

## 0.1.1

### Fixed

- `runecraft-ipc`: a test opened the default temp folder through a symbolic link (macOS's `/var`), which
  `open_dir_path_nofollow_any` refuses by contract; it now opens the folder's real path. Test only.

## 0.1.0

The first public release.
