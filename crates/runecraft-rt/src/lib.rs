//! `runecraft-rt`: the realtime floor. One of the few crates allowed to hold `unsafe` code; each module states its
//! safety contract and each `unsafe` block states why it holds.
//!
//! - [`alloc_guard`]: the counting allocator that aborts on an allocation inside the audio callback (debug builds;
//!   test builds with the `lab-death` feature `_exit` with a distinctive code instead, so no crash report).
//! - [`arena`]: `RtArena`, the process-wide wired allocator of the realtime path's memory (owning handles, size classes
//!   with O(1) free lists, a large-object path, the orphan ring a realtime `Drop` uses), and the `RtMem` marker.
//! - [`clock`]: the host clock (`mach_absolute_time`; Windows `QueryPerformanceCounter`), its timebase and the tick /
//!   ns conversions; ungated, so a crate that reads the clock builds under `--cfg loom`.
//! - [`fpu`]: the FPCR.FZ scope of the callback and the render workers (MXCSR FTZ + DAZ on Windows x86_64).
//! - [`handoff`]: the control <-> callback handovers: mailbox + epoch, SPSC rings, the owner word, the capture ring.
//! - [`os`]: the memory queries, prefaulting, wired regions and ranges, stack wiring and limits, a thread's QoS class
//!   and time-constraint policy, the raw stderr write.
//! - [`rt_lock`]: `WiredLock`, a one-word lock that can live in wired memory: `try_lock` only on the realtime side (one
//!   compare-exchange), a spin-and-yield `lock` for everyone else; no OS mutex, no allocation.
//! - [`stderr`]: `safe_eprintln!` / `safe_println!`, the diagnostic line writer that never panics on a closed pipe (a
//!   stack buffer, the stream's lock, `write_all`, errors ignored); safe code, never on the audio callback.
//! - Errors: one typed refusal per OS reading, in [`os`]: [`os::LockError`] (wiring memory), [`os::MapError`] (a
//!   mapping) and [`os::RoleDenied`] (a thread role); the handoff's full / late outcomes are values, not errors.
#![deny(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::print_stderr, clippy::print_stdout)]

// Per-OS bodies: every function has a macOS/iOS body, a Linux/Android body and a Windows body
// (`cfg(any(target_os = "macos", target_os = "ios"))` / `cfg(any(target_os = "linux", target_os = "android"))` /
// `cfg(windows)`, or `cfg(unix)` for a body the unix targets share; never "not macOS"); any other target fails here,
// loudly, before a silent stub compiles.
#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "linux",
    target_os = "android",
    windows
)))]
compile_error!(
    "runecraft-rt: no implementation for this target (macOS, iOS, Linux, Android and Windows bodies only)"
);

pub use runecraft_core::{fpu, rt_lock};

pub mod alloc_guard;
pub mod arena;
pub mod clock;
pub mod handoff;
pub mod os;
pub mod stderr;
