//! The mach channel (macOS): the registered port, the bootstrap name, the port messages and the two rights.
//!
//! SAFETY contract: the parent module's.

use super::{MachMessage, MachReceive, MachSend};
use std::io;

mod mach {
    pub type Port = u32;
    pub const NULL: Port = 0;
    pub const RIGHT_SEND: u32 = 0;
    pub const RIGHT_RECEIVE: u32 = 1;
    pub const MOVE_SEND: u32 = 17;
    pub const COPY_SEND: u32 = 19;
    pub const MAKE_SEND: u32 = 20;
    pub const MSGH_BITS_COMPLEX: u32 = 0x8000_0000;
    pub const PORT_DESCRIPTOR: u8 = 0;
    pub const SEND_MSG: i32 = 1;
    pub const RCV_MSG: i32 = 2;
    pub const SEND_TIMEOUT: i32 = 0x10;
    pub const RCV_TIMEOUT: i32 = 0x100;
    /// MACH_RCV_TRAILER_TYPE(FORMAT_0) | MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT).
    pub const RCV_TRAILER_AUDIT: i32 = 3 << 24;
    /// The mach message id of the bridge's port message: historical wire magic, opaque (its four bytes spell no name
    /// the code reads; kept as they are, as the state blob's magic is).
    pub const BRIDGE_MSG_MAGIC: i32 = 0x5341_5342;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct Header {
        pub bits: u32,
        pub size: u32,
        pub remote: Port,
        pub local: Port,
        pub voucher: Port,
        pub id: i32,
    }

    #[repr(C, packed(4))]
    #[derive(Clone, Copy, Default)]
    pub struct PortDescriptor {
        pub name: Port,
        pub pad1: u32,
        pub pad2: u16,
        pub disposition: u8,
        pub kind: u8,
    }

    /// One port and one token: what every message of the channel is.
    #[repr(C, packed(4))]
    #[derive(Clone, Copy, Default)]
    pub struct PortMsg {
        pub header: Header,
        pub descriptors: u32,
        pub port: PortDescriptor,
        pub token: u64,
    }

    #[repr(C, packed(4))]
    #[derive(Clone, Copy, Default)]
    pub struct AuditTrailer {
        pub kind: u32,
        pub size: u32,
        pub seqno: u32,
        pub sender: [u32; 2],
        pub audit: [u32; 8],
    }

    #[repr(C, packed(4))]
    #[derive(Clone, Copy, Default)]
    pub struct PortMsgRecv {
        pub msg: PortMsg,
        pub trailer: AuditTrailer,
        /// Room for a larger foreign message, so it is received (and destroyed) instead of failing with TOO_LARGE.
        pub spare: [u32; 32],
    }

    const _: () = assert!(std::mem::size_of::<Header>() == 24);
    const _: () = assert!(std::mem::size_of::<PortDescriptor>() == 12);
    const _: () = assert!(std::mem::size_of::<PortMsg>() == 48);
    const _: () = assert!(std::mem::size_of::<AuditTrailer>() == 52);

    unsafe extern "C" {
        pub static mach_task_self_: Port;
        pub static bootstrap_port: Port;
        pub fn mach_port_allocate(task: Port, right: u32, name: *mut Port) -> i32;
        pub fn mach_port_insert_right(task: Port, name: Port, right: Port, kind: u32) -> i32;
        pub fn mach_port_mod_refs(task: Port, name: Port, right: u32, delta: i32) -> i32;
        pub fn mach_port_deallocate(task: Port, name: Port) -> i32;
        pub fn mach_ports_register(task: Port, ports: *mut Port, count: u32) -> i32;
        pub fn mach_ports_lookup(task: Port, ports: *mut *mut Port, count: *mut u32) -> i32;
        pub fn mach_msg(
            msg: *mut Header,
            option: i32,
            send_size: u32,
            rcv_size: u32,
            rcv_name: Port,
            timeout: u32,
            notify: Port,
        ) -> i32;
        pub fn mach_msg_destroy(msg: *mut Header);
        pub fn bootstrap_check_in(bp: Port, name: *const libc::c_char, sp: *mut Port) -> i32;
        pub fn bootstrap_look_up(bp: Port, name: *const libc::c_char, sp: *mut Port) -> i32;
    }

    pub fn task() -> Port {
        // SAFETY: mach_task_self_ is the process-global task port name, set before main and never changed.
        unsafe { mach_task_self_ }
    }
}

fn kr_err(what: &str, kr: i32) -> io::Error {
    io::Error::other(format!("{what}: kern_return {kr:#x}"))
}

impl MachReceive {
    /// A new receive right in this task (`mach_port_allocate`; dropped, the right and its port are destroyed).
    pub fn new() -> io::Result<MachReceive> {
        let mut name = mach::NULL;
        // SAFETY: name is a live out-parameter; the task port is ours.
        let kr = unsafe { mach::mach_port_allocate(mach::task(), mach::RIGHT_RECEIVE, &mut name) };
        if kr != 0 {
            return Err(kr_err("mach_port_allocate", kr));
        }
        Ok(MachReceive { name })
    }

    /// A new send right to this port.
    pub fn make_send(&self) -> io::Result<MachSend> {
        // SAFETY: we own the receive right `name`; MAKE_SEND adds one send reference under the same name.
        let kr = unsafe {
            mach::mach_port_insert_right(mach::task(), self.name, self.name, mach::MAKE_SEND)
        };
        if kr != 0 {
            return Err(kr_err("mach_port_insert_right", kr));
        }
        Ok(MachSend { name: self.name })
    }

    /// Route A: check in a one-shot bootstrap name; the receive right is ours and the name dies with it.
    pub fn check_in(service: &str) -> io::Result<MachReceive> {
        let c = std::ffi::CString::new(service).map_err(|_| io::Error::other("NUL in name"))?;
        let mut name = mach::NULL;
        // SAFETY: c is NUL-terminated and live; name is a live out-parameter; bootstrap_port is the task's.
        let kr = unsafe { mach::bootstrap_check_in(mach::bootstrap_port, c.as_ptr(), &mut name) };
        if kr != 0 {
            return Err(kr_err("bootstrap_check_in", kr));
        }
        Ok(MachReceive { name })
    }

    /// Receive one channel message, waiting at most `timeout_ms` (0 = poll). A message that is not ours (wrong id or
    /// shape) is destroyed and reported as `InvalidData`.
    pub fn recv(&self, timeout_ms: u32) -> io::Result<MachMessage> {
        let mut m = mach::PortMsgRecv::default();
        // SAFETY: m is a live buffer of the size passed; the kernel writes at most that many bytes into it.
        let kr = unsafe {
            mach::mach_msg(
                &mut m.msg.header,
                mach::RCV_MSG | mach::RCV_TIMEOUT | mach::RCV_TRAILER_AUDIT,
                0,
                std::mem::size_of::<mach::PortMsgRecv>() as u32,
                self.name,
                timeout_ms,
                mach::NULL,
            )
        };
        if kr == 0x1000_4003 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "mach_msg receive timed out",
            ));
        }
        if kr != 0 {
            return Err(kr_err("mach_msg(receive)", kr));
        }
        let h = m.msg.header;
        let ok = h.id == mach::BRIDGE_MSG_MAGIC
            && h.bits & mach::MSGH_BITS_COMPLEX != 0
            && h.size as usize == std::mem::size_of::<mach::PortMsg>()
            && { m.msg.descriptors } == 1
            && { m.msg.port.kind } == mach::PORT_DESCRIPTOR;
        if !ok {
            // SAFETY: the kernel filled a well-formed message header in m; destroy releases every right it carries.
            unsafe { mach::mach_msg_destroy(&mut m.msg.header) };
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a foreign mach message",
            ));
        }
        let pname = m.msg.port.name;
        let trailer = m.trailer;
        Ok(MachMessage {
            token: m.msg.token,
            port: (pname != mach::NULL).then_some(MachSend { name: pname }),
            sender_pid: trailer.audit[5] as i32,
        })
    }
}

impl MachSend {
    /// Route A, the child: look up the supervisor's one-shot name.
    pub fn look_up(service: &str) -> io::Result<MachSend> {
        let c = std::ffi::CString::new(service).map_err(|_| io::Error::other("NUL in name"))?;
        let mut name = mach::NULL;
        // SAFETY: c is NUL-terminated and live; name is a live out-parameter.
        let kr = unsafe { mach::bootstrap_look_up(mach::bootstrap_port, c.as_ptr(), &mut name) };
        if kr != 0 {
            return Err(kr_err("bootstrap_look_up", kr));
        }
        Ok(MachSend { name })
    }

    /// Send `token` and (a copy of) `carry` to this port, waiting at most `timeout_ms` for queue space.
    pub fn send(&self, token: u64, carry: Option<&MachSend>, timeout_ms: u32) -> io::Result<()> {
        self.send_raw(token, carry.map(|c| (c.name, mach::COPY_SEND)), timeout_ms)
    }

    /// Send `token` and a new send right to `port` (MAKE_SEND), e.g. the child's own receive port.
    pub fn send_making(&self, token: u64, port: &MachReceive, timeout_ms: u32) -> io::Result<()> {
        self.send_raw(token, Some((port.name, mach::MAKE_SEND)), timeout_ms)
    }

    fn send_raw(&self, token: u64, carry: Option<(u32, u32)>, timeout_ms: u32) -> io::Result<()> {
        let (pname, disp) = carry.unwrap_or((mach::NULL, mach::COPY_SEND));
        let mut m = mach::PortMsg {
            header: mach::Header {
                bits: mach::COPY_SEND | mach::MSGH_BITS_COMPLEX,
                size: std::mem::size_of::<mach::PortMsg>() as u32,
                remote: self.name,
                local: mach::NULL,
                voucher: mach::NULL,
                id: mach::BRIDGE_MSG_MAGIC,
            },
            descriptors: 1,
            port: mach::PortDescriptor {
                name: pname,
                pad1: 0,
                pad2: 0,
                disposition: disp as u8,
                kind: mach::PORT_DESCRIPTOR,
            },
            token,
        };
        // SAFETY: m is a complete, live message of the size passed; the remote is a send right we own; the carried
        // name is a right we own with the disposition that matches it (COPY_SEND of a send right, MAKE_SEND of a
        // receive right), so the kernel's copyin is valid and our own reference is unchanged.
        let kr = unsafe {
            mach::mach_msg(
                &mut m.header,
                mach::SEND_MSG | mach::SEND_TIMEOUT,
                std::mem::size_of::<mach::PortMsg>() as u32,
                0,
                mach::NULL,
                timeout_ms,
                mach::NULL,
            )
        };
        if kr != 0 {
            return Err(kr_err("mach_msg(send)", kr));
        }
        Ok(())
    }

    /// Borrows the underlying Mach send-right port name (`mach_port_t`) without transferring ownership.
    ///
    /// The `MachSend` remains responsible for deallocating the send right on drop; callers passing this
    /// name to OS APIs that borrow a send right (such as `os_workgroup_create_with_port`) must not
    /// deallocate it separately.
    #[inline]
    pub fn as_raw_port(&self) -> u32 {
        self.name
    }

    /// The raw name (for `os::spawn_stdio_only`'s registration only).
    pub(crate) fn raw(&self) -> u32 {
        self.name
    }
}

/// [`super::take_registered_port`].
pub(super) fn take_registered_port() -> Option<MachSend> {
    let mut ports: *mut u32 = std::ptr::null_mut();
    let mut n: u32 = 0;
    // SAFETY: both are live out-parameters; on success the kernel gives us a vm array of n names.
    let kr = unsafe { mach::mach_ports_lookup(mach::task(), &mut ports, &mut n) };
    if kr != 0 || ports.is_null() {
        return None;
    }
    let mut first = None;
    for i in 0..n as usize {
        // SAFETY: i < n, inside the array the kernel returned.
        let name = unsafe { *ports.add(i) };
        if name == mach::NULL {
            continue;
        }
        if i == 0 {
            first = Some(MachSend { name });
        } else {
            // SAFETY: a send right the lookup gave us; we release it.
            unsafe { mach::mach_port_deallocate(mach::task(), name) };
        }
    }
    // SAFETY: the array was vm-allocated by the kernel for n names; it is released once.
    unsafe {
        libc::vm_deallocate(
            mach::task(),
            ports as libc::vm_address_t,
            (n as usize * std::mem::size_of::<u32>()) as libc::vm_size_t,
        );
        mach::mach_ports_register(mach::task(), std::ptr::null_mut(), 0);
    }
    first
}

/// `mach_ports_register` of one send right (Some) or none (None): only `os::spawn_stdio_only` calls it.
pub(crate) fn register_ports(port: Option<&MachSend>) -> io::Result<()> {
    let kr = match port {
        Some(p) => {
            let mut arr = [p.raw()];
            // SAFETY: arr is a live array of one send right we own; the kernel copies it.
            unsafe { mach::mach_ports_register(mach::task(), arr.as_mut_ptr(), 1) }
        }
        // SAFETY: a null array with count 0 clears the registration.
        None => unsafe { mach::mach_ports_register(mach::task(), std::ptr::null_mut(), 0) },
    };
    if kr != 0 {
        return Err(kr_err("mach_ports_register", kr));
    }
    Ok(())
}

impl Drop for MachReceive {
    fn drop(&mut self) {
        // SAFETY: we own exactly this receive right; dropping it also destroys the port (and a route A name).
        unsafe { mach::mach_port_mod_refs(mach::task(), self.name, mach::RIGHT_RECEIVE, -1) };
    }
}

impl Drop for MachSend {
    fn drop(&mut self) {
        // SAFETY: we own exactly one user reference of this send right.
        unsafe { mach::mach_port_deallocate(mach::task(), self.name) };
    }
}

const _: u32 = mach::RIGHT_SEND + mach::MOVE_SEND;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_port_message_carries_a_right_and_the_senders_pid() {
        let a = MachReceive::new().unwrap();
        let to_a = a.make_send().unwrap();
        let b = MachReceive::new().unwrap();
        let to_b = b.make_send().unwrap();
        to_a.send(42, Some(&to_b), 100).unwrap();
        let m = a.recv(100).unwrap();
        assert_eq!(m.token, 42);
        assert_eq!(m.sender_pid, std::process::id() as i32);
        // The carried right reaches b.
        m.port.unwrap().send(43, None, 100).unwrap();
        let m2 = b.recv(100).unwrap();
        assert_eq!(m2.token, 43);
        assert!(m2.port.is_none());
        assert_eq!(
            a.recv(0).unwrap_err().kind(),
            io::ErrorKind::TimedOut,
            "nothing left"
        );
    }

    #[test]
    fn as_raw_port_returns_nonzero_name() {
        let rx = MachReceive::new().unwrap();
        let tx = rx.make_send().unwrap();
        assert_ne!(tx.as_raw_port(), 0);
    }
}
