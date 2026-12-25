//! The macOS extension of the spawn: route B's mach registration window.

use super::{Child, Spawn, spawn_stdio_only};

/// [`super::spawn_child`] with `register`'s send right registered with `mach_ports_register` just before the spawn
/// and unregistered just after, on every return path (route B).
pub fn spawn_child_registering(
    s: &Spawn<'_>,
    end: crate::channel::ChildEnd,
    register: &crate::bridge::MachSend,
) -> std::io::Result<Child> {
    use std::os::fd::AsFd;
    spawn_stdio_only(s.program, s.args, s.env, end.as_fd(), Some(register)).map(Child::from_spawned)
}
