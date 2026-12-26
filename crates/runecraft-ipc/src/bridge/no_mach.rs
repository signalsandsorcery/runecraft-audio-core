//! The mach channel where there are no Mach ports (Linux, Windows): `Unsupported`.

use super::{MachMessage, MachReceive, MachSend};
use std::io;

impl MachReceive {
    /// Unsupported here (no Mach ports): always `ErrorKind::Unsupported`.
    pub fn new() -> io::Result<MachReceive> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    /// Unsupported here (no Mach ports): always `ErrorKind::Unsupported`.
    pub fn make_send(&self) -> io::Result<MachSend> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    /// Unsupported here (no Mach ports): always `ErrorKind::Unsupported`.
    pub fn check_in(_: &str) -> io::Result<MachReceive> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    /// Unsupported here (no Mach ports): always `ErrorKind::Unsupported`.
    pub fn recv(&self, _: u32) -> io::Result<MachMessage> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

impl MachSend {
    /// No Mach ports on this platform: always `0` (`MachSend` cannot be constructed here).
    #[inline]
    pub fn as_raw_port(&self) -> u32 {
        0
    }
    /// Unsupported here (no Mach ports): always `ErrorKind::Unsupported`.
    pub fn look_up(_: &str) -> io::Result<MachSend> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    /// Unsupported here (no Mach ports): always `ErrorKind::Unsupported`.
    pub fn send(&self, _: u64, _: Option<&MachSend>, _: u32) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    /// Unsupported here (no Mach ports): always `ErrorKind::Unsupported`.
    pub fn send_making(&self, _: u64, _: &MachReceive, _: u32) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

/// No port is ever registered: always `None`.
pub(super) fn take_registered_port() -> Option<MachSend> {
    None
}

/// Nothing to register: always `Ok`.
#[allow(dead_code)] // the unix spawn calls it, the Windows one does not
pub(crate) fn register_ports(_: Option<&MachSend>) -> io::Result<()> {
    Ok(())
}
