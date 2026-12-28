//! The per-OS bodies of the realtime role grant, chosen once here.

/// Linux and Android: SCHED_FIFO, then RealtimeKit over the system bus (Linux), then denied.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) mod linux;
