//! The macOS (and iOS) bodies of [`crate::os`]: the memory queries, the stack's bounds, the wire limits, the main image's
//! segments and the VM map, a thread's QoS class and its time-constraint policy.
//!
//! SAFETY contract: the parent module's, and its sections' (the main image).

use super::{
    Granted, ImageSegment, ProcessMemory, QosClass, RoleDenied, RoleGrant, ThreadClass,
    VmRegionInfo,
};
use crate::clock::ns_to_ticks;
use std::time::Duration;

pub(super) use super::unix::*;

/// The resource argument's type of `getrlimit` / `setrlimit`.
pub(super) type RlimitResource = libc::c_int;

/// [`super::physical_memory`].
pub(super) fn physical_memory() -> Option<u64> {
    let mut v: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    // SAFETY: the name is a NUL-terminated literal; v and len are live, len holds v's size.
    let rc = unsafe {
        libc::sysctlbyname(
            c"hw.memsize".as_ptr(),
            (&mut v as *mut u64).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && len == std::mem::size_of::<u64>() && v > 0).then_some(v)
}

/// [`super::memory_pressure_level`].
pub(super) fn memory_pressure_level() -> Option<u32> {
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    // SAFETY: the name is a NUL-terminated literal; v and len are live, len holds v's size.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.memorystatus_vm_pressure_level".as_ptr(),
            (&mut v as *mut libc::c_int).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (rc == 0 && len == std::mem::size_of::<libc::c_int>()).then_some(v as u32)
}

/// [`super::process_memory`].
pub(super) fn process_memory() -> Option<ProcessMemory> {
    rusage(std::process::id() as libc::c_int)
}

/// [`super::process_memory_of`].
pub(super) fn process_memory_of(pid: u32) -> Option<ProcessMemory> {
    rusage(libc::c_int::try_from(pid).ok().filter(|p| *p > 0)?)
}

/// `proc_pid_rusage(pid, RUSAGE_INFO_V2)`; None when it fails.
#[cfg(target_os = "macos")]
fn rusage(pid: libc::c_int) -> Option<ProcessMemory> {
    // SAFETY: an all-zero rusage_info_v2 (plain integers) is a valid out-parameter.
    let mut ri: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
    // SAFETY: ri is a live rusage_info_v2, which is what the RUSAGE_INFO_V2 flavour writes; the kernel checks the
    // pid and the caller's right to read it (an error return, never a write).
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V2,
            (&mut ri as *mut libc::rusage_info_v2).cast(),
        )
    };
    (rc == 0).then_some(ProcessMemory {
        resident: ri.ri_resident_size,
        footprint: ri.ri_phys_footprint,
        wired: ri.ri_wired_size,
    })
}

/// iOS has no `proc_pid_rusage`.
#[cfg(target_os = "ios")]
fn rusage(_pid: libc::c_int) -> Option<ProcessMemory> {
    None
}

/// [`super::available_memory`].
pub(super) fn available_memory() -> Option<u64> {
    unsafe extern "C" {
        static mach_task_self_: libc::mach_port_t;
        fn mach_port_deallocate(task: libc::mach_port_t, name: libc::mach_port_t) -> i32;
        // libc's binding is deprecated in favour of the mach2 crate; one declaration here keeps the dependency
        // list as it is (deps.md). `<mach/mach_init.h>`: `mach_port_t mach_host_self(void)`.
        fn mach_host_self() -> libc::mach_port_t;
    }
    // SAFETY: mach_host_self has no preconditions; it returns a send right (a user reference) that is released
    // below on every path.
    let host = unsafe { mach_host_self() };
    // SAFETY: an all-zero vm_statistics64 (plain integers) is a valid out-parameter.
    let mut st: libc::vm_statistics64 = unsafe { std::mem::zeroed() };
    let mut count = libc::HOST_VM_INFO64_COUNT;
    // SAFETY: st is a live vm_statistics64 and count its size in integer_t units, which is what HOST_VM_INFO64
    // writes (at most count units; count is updated to what was written).
    let kr = unsafe {
        libc::host_statistics64(
            host,
            libc::HOST_VM_INFO64,
            (&mut st as *mut libc::vm_statistics64).cast(),
            &mut count,
        )
    };
    // SAFETY: the host send right from mach_host_self above, released once; mach_task_self_ is the process-global
    // task port name, set before main and never changed.
    unsafe {
        mach_port_deallocate(mach_task_self_, host);
    }
    if kr != 0 {
        return None;
    }
    let free = u64::from(st.free_count);
    let spec = u64::from(st.speculative_count);
    let purge = u64::from(st.purgeable_count);
    let inactive = u64::from(st.inactive_count);
    let pages = free
        .saturating_add(spec)
        .saturating_add(purge)
        .saturating_add(inactive);
    Some(pages.saturating_mul(page_size() as u64))
}

/// [`super::stack_bounds`].
pub(super) fn stack_bounds() -> Option<(usize, usize)> {
    // SAFETY: pthread_self is the calling thread, alive for the call; both calls only read its pthread struct.
    let (top, size) = unsafe {
        let t = libc::pthread_self();
        (
            libc::pthread_get_stackaddr_np(t) as usize,
            libc::pthread_get_stacksize_np(t),
        )
    };
    (top > 0 && size > 0).then_some((top, size))
}

/// [`super::user_wire_limits`].
pub(super) fn user_wire_limits() -> (Option<u64>, Option<u64>) {
    (
        sysctl_uint(c"vm.user_wire_limit"),
        sysctl_uint(c"vm.global_user_wire_limit"),
    )
}

/// An unsigned sysctl of 4 or 8 bytes, by name.
fn sysctl_uint(name: &std::ffi::CStr) -> Option<u64> {
    let mut v: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    // SAFETY: the name is NUL-terminated and live; v and len are live, len holds v's size (the kernel writes at most
    // len bytes and sets len to what it wrote).
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            (&mut v as *mut u64).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    match (rc, len) {
        // Little-endian: a 4-byte value lands in v's low half, the high half stays 0.
        (0, 4) | (0, 8) => Some(v),
        _ => None,
    }
}

unsafe extern "C" {
    /// `<mach/mach_init.h>`: the task's own port name, set before main and never changed (as `bridge.rs` reads it).
    static mach_task_self_: libc::mach_port_t;
    /// `<mach-o/dyld.h>`; the header is opaque here (only handed back to `getsegmentdata`).
    fn _dyld_get_image_header(image_index: u32) -> *const libc::c_void;
    fn getsegmentdata(
        mhp: *const libc::c_void,
        segname: *const libc::c_char,
        size: *mut libc::c_ulong,
    ) -> *mut u8;
    fn mach_vm_region(
        target_task: libc::mach_port_t,
        address: *mut u64,
        size: *mut u64,
        flavor: libc::c_int,
        info: *mut libc::c_int,
        info_cnt: *mut u32,
        object_name: *mut libc::mach_port_t,
    ) -> libc::c_int;
}

/// [`super::image_segments`].
pub(super) fn image_segments() -> Vec<ImageSegment> {
    // SAFETY: image 0 is the main executable, mapped for the process's life (section contract).
    let mh = unsafe { _dyld_get_image_header(0) };
    if mh.is_null() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (name, c) in [
        ("__TEXT", c"__TEXT"),
        ("__DATA_CONST", c"__DATA_CONST"),
        ("__DATA", c"__DATA"),
    ] {
        let mut size: libc::c_ulong = 0;
        // SAFETY: mh is the live 64-bit header (the host application's targets are 64-bit); the name is NUL-terminated; size is
        // a live out-parameter.
        let p = unsafe { getsegmentdata(mh, c.as_ptr(), &mut size) };
        if !p.is_null() && size > 0 {
            out.push(ImageSegment {
                name,
                addr: p as usize,
                size: size as usize,
            });
        }
    }
    out
}

#[repr(C, packed(4))]
#[derive(Clone, Copy, Default)]
struct BasicInfo64 {
    protection: i32,
    max_protection: i32,
    inheritance: u32,
    shared: i32,
    reserved: i32,
    offset: u64,
    behavior: i32,
    user_wired_count: u16,
}

#[repr(C, packed(4))]
#[derive(Clone, Copy, Default)]
struct ExtendedInfo {
    protection: i32,
    user_tag: u32,
    pages_resident: u32,
    pages_shared_now_private: u32,
    pages_swapped_out: u32,
    pages_dirtied: u32,
    ref_count: u32,
    shadow_depth: u16,
    external_pager: u8,
    share_mode: u8,
    pages_reusable: u32,
}

/// [`super::vm_region_info`].
pub(super) fn vm_region_info(addr: usize) -> Option<VmRegionInfo> {
    const VM_REGION_BASIC_INFO_64: libc::c_int = 9;
    const VM_REGION_EXTENDED_INFO: libc::c_int = 13;
    let mut a = addr as u64;
    let mut size = 0u64;
    let mut basic = BasicInfo64::default();
    let mut cnt = (std::mem::size_of::<BasicInfo64>() / 4) as u32;
    let mut obj: libc::mach_port_t = 0;
    // SAFETY: section contract: a read of our own task's map into a live struct of `cnt` 4-byte words.
    let kr = unsafe {
        mach_vm_region(
            mach_task_self_,
            &mut a,
            &mut size,
            VM_REGION_BASIC_INFO_64,
            (&mut basic as *mut BasicInfo64).cast(),
            &mut cnt,
            &mut obj,
        )
    };
    if kr != 0 {
        return None;
    }
    let start = a;
    let mut ext = ExtendedInfo::default();
    let mut cnt = (std::mem::size_of::<ExtendedInfo>() / 4) as u32;
    let mut a2 = start;
    let mut size2 = 0u64;
    // SAFETY: as above, the extended flavour into its own struct.
    let kr = unsafe {
        mach_vm_region(
            mach_task_self_,
            &mut a2,
            &mut size2,
            VM_REGION_EXTENDED_INFO,
            (&mut ext as *mut ExtendedInfo).cast(),
            &mut cnt,
            &mut obj,
        )
    };
    if kr != 0 {
        return None;
    }
    Some(VmRegionInfo {
        start,
        size,
        protection: basic.protection,
        share_mode: ext.share_mode,
        user_wired_count: basic.user_wired_count,
        pages_resident: ext.pages_resident,
        pages_shared_now_private: ext.pages_shared_now_private,
        pages_swapped_out: ext.pages_swapped_out,
        pages_dirtied: ext.pages_dirtied,
        ref_count: ext.ref_count,
    })
}

/// [`super::set_thread_qos_user_initiated`].
pub(super) fn set_thread_qos_user_initiated() -> bool {
    // SAFETY: applies to the calling thread only; no pointers.
    unsafe {
        libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_USER_INITIATED, 0) == 0
    }
}

/// [`super::set_thread_qos_user_interactive`].
pub(super) fn set_thread_qos_user_interactive() -> bool {
    // SAFETY: applies to the calling thread only; no pointers.
    unsafe {
        libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_USER_INTERACTIVE, 0) == 0
    }
}

/// [`super::set_thread_qos_utility`].
pub(super) fn set_thread_qos_utility() -> std::io::Result<()> {
    // SAFETY: applies to the calling thread only; no pointers. The call returns 0 or an errno value, read as such.
    let rc =
        unsafe { libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_UTILITY, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::from_raw_os_error(rc))
    }
}

/// [`super::thread_qos_class`].
pub(super) fn thread_qos_class() -> Option<QosClass> {
    let mut raw = std::mem::MaybeUninit::<u32>::uninit();
    let mut rel: libc::c_int = 0;
    // SAFETY: `raw` is a live, writable 4-byte local and `qos_class_t` is `repr(u32)`, so the call's one 4-byte
    // write lands in it; it is read back as a plain `u32` (never as the Rust enum, so a value the enum does not
    // name is no invalid discriminant). `rel` is a live local; nothing is retained.
    let rc = unsafe {
        libc::pthread_get_qos_class_np(
            libc::pthread_self(),
            raw.as_mut_ptr().cast::<libc::qos_class_t>(),
            &mut rel,
        )
    };
    if rc != 0 {
        return None;
    }
    // SAFETY: the call returned 0, so it wrote the class into `raw`.
    Some(QosClass::from_raw(unsafe { raw.assume_init() }))
}

/// [`super::set_time_constraint`].
pub(super) fn set_time_constraint(
    period: Duration,
    computation: Duration,
    constraint: Duration,
) -> bool {
    let t = |d: Duration| ns_to_ticks(d.as_nanos() as u64).min(u32::MAX as u64) as u32;
    let mut p = libc::thread_time_constraint_policy {
        period: t(period),
        computation: t(computation),
        constraint: t(constraint),
        preemptible: 1,
    };
    // SAFETY: pthread_mach_thread_np returns this thread's port without a new reference; p is a live policy
    // struct of the declared flavour and count.
    let kr = unsafe {
        libc::thread_policy_set(
            libc::pthread_mach_thread_np(libc::pthread_self()),
            libc::THREAD_TIME_CONSTRAINT_POLICY as libc::thread_policy_flavor_t,
            (&mut p as *mut libc::thread_time_constraint_policy).cast(),
            libc::THREAD_TIME_CONSTRAINT_POLICY_COUNT,
        )
    };
    kr == 0
}

/// [`super::demote_current`].
pub(super) fn demote_current() -> bool {
    false
}

/// A deadline: the Mach time-constraint policy.
pub(super) fn promote_deadline(
    class: ThreadClass,
    period: Duration,
    computation: Duration,
    constraint: Duration,
) -> Result<RoleGrant, RoleDenied> {
    granted(
        class,
        set_time_constraint(period, computation, constraint),
        Granted::Deadline,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os::promote_current;

    /// The role API reports what today's calls report: on macOS each QoS class is granted and reads back, and a
    /// time constraint whose computation exceeds its constraint is refused by the kernel and denied here.
    #[test]
    fn the_role_api_reports_what_the_calls_report() {
        std::thread::spawn(|| {
            for (class, qos) in [
                (ThreadClass::UserInitiated, QosClass::UserInitiated),
                (ThreadClass::Interactive, QosClass::UserInteractive),
                (ThreadClass::Utility, QosClass::Utility),
            ] {
                let g = promote_current(class).expect("granted");
                assert_eq!(g.got(), Granted::Class(qos));
                assert_eq!(thread_qos_class(), Some(qos));
            }
            let ms = Duration::from_millis;
            let bad = ThreadClass::Realtime {
                period: ms(10),
                computation: ms(20),
                constraint: ms(5),
            };
            assert_eq!(
                promote_current(bad),
                Err(RoleDenied {
                    class: bad,
                    error: None
                })
            );
            let ok = promote_current(ThreadClass::Realtime {
                period: ms(10),
                computation: ms(5),
                constraint: ms(10),
            })
            .expect("a sane time constraint");
            assert_eq!(ok.got(), Granted::Deadline);
        })
        .join()
        .unwrap();
    }

    /// The scan child at QoS utility: the setter moves only the thread that calls it. A caller thread puts
    /// itself in a known class (user-initiated), spawns a fresh thread that sets utility and reads it back, and then
    /// reads its own class back unchanged. The fresh thread is first moved to user-initiated too, so the utility it
    /// reads afterwards can only come from the setter, whatever class a new thread starts in.
    #[test]
    fn qos_utility_moves_only_the_calling_thread() {
        let caller = std::thread::spawn(|| {
            assert!(set_thread_qos_user_initiated(), "the caller's known class");
            assert_eq!(thread_qos_class(), Some(QosClass::UserInitiated));
            let fresh = std::thread::spawn(|| {
                let start = thread_qos_class();
                assert!(set_thread_qos_user_initiated());
                let before = thread_qos_class();
                set_thread_qos_utility().expect("utility");
                (start, before, thread_qos_class())
            })
            .join()
            .unwrap();
            (fresh, thread_qos_class())
        })
        .join()
        .unwrap();
        let ((start, before, after), caller_after) = caller;
        assert!(start.is_some(), "the fresh thread's class reads back");
        assert_eq!(before, Some(QosClass::UserInitiated));
        assert_eq!(
            after,
            Some(QosClass::Utility),
            "the fresh thread is at utility"
        );
        assert_eq!(
            caller_after,
            Some(QosClass::UserInitiated),
            "the calling thread is untouched"
        );
    }
}
