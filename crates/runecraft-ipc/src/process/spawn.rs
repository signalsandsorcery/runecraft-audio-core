//! The spawn that macOS and Linux share (`posix_spawn`), with the mach registration window.
//!
//! SAFETY contract: the parent module's.

#[cfg(any(test, feature = "test-ledger"))]
use super::posix::ledger;
use super::sys;
use super::unix::cpath;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, BorrowedFd};
use std::path::Path;

/// The opt-ins of one spawn. `Default` is the live child's spawn (none).
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct SpawnOptions {
    pub(super) own_group: bool,
    /// A descriptor the caller keeps open for the duration of the spawn (the borrow in the public function).
    pub(super) stderr: Option<libc::c_int>,
}

pub(super) fn spawn_impl(
    program: &Path,
    args: &[std::ffi::OsString],
    env: &[(std::ffi::OsString, std::ffi::OsString)],
    fd3: BorrowedFd<'_>,
    register: Option<&crate::bridge::MachSend>,
    opts: SpawnOptions,
) -> std::io::Result<u32> {
    use std::io;
    let prog = cpath(program).ok_or_else(|| io::Error::other("NUL in the program path"))?;
    let mut argv_c: Vec<CString> = vec![prog.clone()];
    for a in args {
        argv_c
            .push(CString::new(a.as_bytes()).map_err(|_| io::Error::other("NUL in an argument"))?);
    }
    let mut env_c: Vec<CString> = Vec::with_capacity(env.len());
    for (k, v) in env {
        let mut kv = k.as_bytes().to_vec();
        kv.push(b'=');
        kv.extend_from_slice(v.as_bytes());
        env_c.push(CString::new(kv).map_err(|_| io::Error::other("NUL in the environment"))?);
    }
    let mut argv: Vec<*mut libc::c_char> = argv_c.iter().map(|c| c.as_ptr() as *mut _).collect();
    argv.push(std::ptr::null_mut());
    let mut envp: Vec<*mut libc::c_char> = env_c.iter().map(|c| c.as_ptr() as *mut _).collect();
    envp.push(std::ptr::null_mut());

    // SAFETY: zeroed values are the documented pre-init state of both opaque types on Darwin (pointers); each is
    // initialised by its _init call below and destroyed exactly once at the end.
    let mut fa: libc::posix_spawn_file_actions_t = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    let mut attr: libc::posix_spawnattr_t = unsafe { std::mem::zeroed() };
    // SAFETY: fa and attr are live out-parameters.
    if unsafe { libc::posix_spawn_file_actions_init(&mut fa) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above.
    if unsafe { libc::posix_spawnattr_init(&mut attr) } != 0 {
        // SAFETY: fa was initialised.
        unsafe { libc::posix_spawn_file_actions_destroy(&mut fa) };
        return Err(io::Error::last_os_error());
    }
    let raw3 = fd3.as_raw_fd();
    // SAFETY: both were initialised above; the descriptors are the callers' borrows, open until this returns.
    let rc = unsafe { sys::child_descriptors(&mut fa, &mut attr, raw3, opts) };
    let mut pid: libc::pid_t = 0;
    // The registration is task-wide: one spawn at a time in this process, so a child inherits only its own
    // supervisor's right (the supervisor is the only thread that spawns; several supervisors, e.g. a scan
    // child's or parallel tests', take turns here). A spawn by other means (std::process::Command) inside the window
    // would inherit the right too; the host application spawns nothing else.
    static SPAWN: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _turn = SPAWN.lock().unwrap_or_else(|p| p.into_inner());
    let result = if rc != 0 {
        Err(io::Error::other("posix_spawn file actions / attributes"))
    } else {
        let reg = crate::bridge::register_ports(register);
        let spawned = match reg {
            Err(e) if register.is_some() => Err(e),
            _ => {
                // SAFETY: every pointer is live for the call: the program and the NUL-terminated argv / envp arrays
                // of live CStrings, the initialised file actions and attributes, and pid.
                let r = unsafe {
                    libc::posix_spawn(
                        &mut pid,
                        prog.as_ptr(),
                        &fa,
                        &attr,
                        argv.as_ptr(),
                        envp.as_ptr(),
                    )
                };
                if r == 0 {
                    #[cfg(any(test, feature = "test-ledger"))]
                    ledger::spawned(pid as u32);
                    Ok(pid as u32)
                } else {
                    Err(io::Error::from_raw_os_error(r))
                }
            }
        };
        if register.is_some() {
            // Unregister on every path.
            let _ = crate::bridge::register_ports(None);
        }
        spawned
    };
    // SAFETY: both were initialised above and are destroyed once.
    unsafe {
        libc::posix_spawn_file_actions_destroy(&mut fa);
        libc::posix_spawnattr_destroy(&mut attr);
    }
    result
}
