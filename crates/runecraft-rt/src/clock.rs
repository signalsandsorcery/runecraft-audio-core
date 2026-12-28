//! The host clock: `mach_absolute_time` ticks, the `mach_timebase_info` timebase and the two
//! conversions. Its own module, outside the `cfg(not(loom))` gates of `bridge` and `shm` (which
//! re-export these names, so their callers are unchanged): a crate that only reads the clock (the log crate's records) must
//! build under `--cfg loom` too, because the loom models of the crates above it (the region
//! exchange, the handover) link it. Nothing here is loom-typed: the clock is not model-checked, and the two
//! `OnceLock`s are std's in every build (a loom model never reads the timebase from more than one model thread).

#[cfg_attr(any(target_os = "macos", target_os = "ios"), path = "clock/macos.rs")]
#[cfg_attr(
    any(target_os = "linux", target_os = "android"),
    path = "clock/linux.rs"
)]
#[cfg_attr(windows, path = "clock/windows.rs")]
mod platform;

#[cfg(test)]
mod qpc;

/// The host clock in ticks (`mach_absolute_time`: a user-space counter read on arm64, no syscall). Windows:
/// `QueryPerformanceCounter`, the system-wide counter (one clock for every process, so an engine and its child read
/// the same one; 13.6 ns a call at 10 MHz on the lab machine).
#[inline]
pub fn host_ticks() -> u64 {
    platform::host_ticks()
}

/// The host-time timebase `(numer, denom)` for the header: macOS `mach_timebase_info` (host ticks × numer / denom =
/// ns); Windows `10^9 / QueryPerformanceFrequency`, reduced ((100, 1) at the usual 10 MHz); Linux (1, 1), host times
/// being nanoseconds.
pub fn host_timebase() -> (u32, u32) {
    platform::host_timebase()
}

/// Host ticks to nanoseconds (the timebase is read once).
pub fn ticks_to_ns(ticks: u64) -> u64 {
    use std::sync::OnceLock;
    static TB: OnceLock<(u32, u32)> = OnceLock::new();
    let (n, d) = *TB.get_or_init(host_timebase);
    ((ticks as u128 * n as u128) / d.max(1) as u128) as u64
}

/// Nanoseconds to host ticks.
pub fn ns_to_ticks(ns: u64) -> u64 {
    use std::sync::OnceLock;
    static TB: OnceLock<(u32, u32)> = OnceLock::new();
    let (n, d) = *TB.get_or_init(host_timebase);
    ((ns as u128 * d as u128) / n.max(1) as u128) as u64
}
