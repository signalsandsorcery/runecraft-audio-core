//! The unix extension of [`Mapping`]: the child side by descriptor.

use super::Mapping;
use std::os::fd::BorrowedFd;

mod sealed {
    pub trait Sealed {}
}
impl sealed::Sealed for Mapping {}

/// [`Mapping`] from a descriptor (the portable path is [`Mapping::from_transferable`]).
pub trait MappingExt: sealed::Sealed + Sized {
    /// Map a received descriptor of at least `len` bytes (the length the caller's geometry gives), after `fstat`
    /// proves the object is that long.
    fn from_fd(fd: BorrowedFd<'_>, len: usize) -> std::io::Result<Self>;
}

impl MappingExt for Mapping {
    fn from_fd(fd: BorrowedFd<'_>, len: usize) -> std::io::Result<Mapping> {
        Mapping::from_fd_unix(fd, len)
    }
}
