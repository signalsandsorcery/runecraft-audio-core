//! `runecraft-core`: the part of Runecraft's realtime floor that needs no operating system, so it can run wherever Rust
//! does: on a desktop, in a browser's audio worklet, on a phone.
//!
//! - [`handoff`]: lock-free handovers between a control thread and the audio callback.
//! - [`rt_lock`]: a lock of one atomic word that the callback only ever tries.
//! - [`scope`]: the marker of a thread that is running realtime code.
//! - [`fpu`]: flushing denormals to zero during a block (arm64, and x86_64 on Windows and Linux; a no-op elsewhere).
//!
//! `runecraft-rt` re-exports all of it and adds what does need the operating system: threads, locked memory, the clock
//! and the allocation guard.
#![cfg_attr(not(feature = "std"), no_std)]
#![deny(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::print_stderr, clippy::print_stdout)]

extern crate alloc;

pub(crate) mod atomic64;
pub mod fpu;
pub mod handoff;
pub mod meter;
#[doc(hidden)]
pub mod prefault;
pub mod rt_lock;
pub mod scope;
