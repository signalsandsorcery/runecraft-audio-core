//! `runecraft-contracts`: the plain types two crates (or two processes) must agree on, with no dependencies and no
//! behaviour beyond what the types need. A crate that writes records names these types, never a particular log's.
#![cfg_attr(not(feature = "std"), no_std)]
#![deny(missing_docs)]
#![forbid(unsafe_code)]
#![deny(clippy::print_stderr, clippy::print_stdout)]

extern crate alloc;

pub mod digest;
pub mod log;
