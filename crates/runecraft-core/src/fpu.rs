//! FPCR.FZ for the audio callback and the render workers.
//!
//! arm64 replaces x86's FTZ/DAZ with FPCR.FZ (bit 24): denormal inputs and outputs of f32/f64 arithmetic flush to zero.
//! The scope sets this bit (mask `1 << 24`, Arm's FPCR.FZ) on every device callback and on render, so every block
//! flushes denormals the same way: a determinism and null-test choice (N8), not a speed one (FZ costs 10-14 % on a dependent scalar
//! `fmul`->`fadd` chain on P-cores and nothing on fused or vector code).
//!
//! [`FzScope::enter`] reads FPCR (`mrs`), sets FZ (`msr`) and restores the saved value on drop, because CoreAudio code
//! runs after the IOProc on the same thread. A fresh `std::thread` starts at FPCR = 0, so a render worker enters
//! the scope per block like the callback. [`FzScope::debug_assert_mode`] checks at entry that `fpcr & MASK == FZ`:
//! round-to-nearest, and FEAT_AFP's AH (bit 1) and FIZ (bit 0) clear. On the M4 (FEAT_AFP = 1) AH changes what FZ does
//! (with AH set, FZ no longer flushes inputs), so the assert is not decorative.
//!
//! **x86_64 and 32-bit x86 with SSE** have the same scope over MXCSR: [`FzScope::enter`] saves MXCSR (`stmxcsr`), sets
//! FTZ (bit 15) and DAZ (bit 6), the pair that flushes denormal outputs and inputs as FPCR.FZ does, and restores the
//! saved value on drop; [`fpcr`] reads MXCSR there, and the entry assert checks FTZ and DAZ set and RC (bits 14:13)
//! round-to-nearest. MXCSR's control bits are nonvolatile in the Windows x64 calling convention and callee-saved in the
//! System V x86/x86-64 ABIs, so code the scope calls runs with them, and the restore puts back exactly what the thread
//! had. A fresh thread starts at the default 0x1F80 (no flush) on Windows; on Linux it starts with its creating
//! thread's MXCSR (`clone` copies the FPU state), so a thread made inside a scope flushes until it changes MXCSR
//! itself.
//!
//! **32-bit Arm with VFPv2+** has the same scope over FPSCR: [`FzScope::enter`] reads FPSCR (`vmrs`), sets FZ (bit 24)
//! (`vmsr`) and restores the saved value on drop; [`fpcr`] reads FPSCR there, and the entry assert checks FZ set and
//! RMode (bits 23:22) round-to-nearest (bits 1:0 of 32-bit FPSCR are sticky exception status flags `DZC`/`IOC`, not
//! FEAT_AFP's `AH`/`FIZ`).
//!
//! On every other target the scope is a no-op and [`fpcr`] reads 0. On arm64 it is always on:
//! FZ is an invariant of the binary, with no switch (no environment variable or setting turns it off). Only this module's tests make a scope that does
//! nothing, through the private `FzScope::enter_if(false)`.
//!
//! SAFETY contract of this module: [`exp10f`] and [`exp10`] each call a pure libm function. Otherwise the only
//! instructions are `mrs x, fpcr` and `msr fpcr, x` (x86_64 and x86+SSE: `stmxcsr` and `ldmxcsr`, each through a
//! pointer to a live 4-byte local; 32-bit Arm+VFPv2: `vmrs r, fpscr` and `vmsr fpscr, r`; the value written is the
//! saved control register, or that value with the flush bits set, so no reserved bit is ever set). The scope writes either
//! the saved value with bit 24 set, or the saved value itself; no other bit is ever changed (the SDK's `fenv.h` calls
//! changing bits outside its trap, rounding and FZ mask undefined). FPCR is per thread (the kernel saves it in
//! `__darwin_arm_neon_state64`), so the write affects only the calling thread, and the guard is `!Send` so the restore
//! runs on the thread that entered. The asm is neither `nomem` nor `pure`, so the compiler orders it against memory
//! accesses. It can still move pure register float arithmetic across the write (the Rust/LLVM FP-environment
//! caveat), so callers wrap an opaque call, the block's work (see [`with_fz`]), never inline float code.

use core::marker::PhantomData;

/// FPCR.FZ / FPSCR.FZ: flush denormal inputs and outputs to zero (bit 24).
pub const FZ: u64 = 1 << 24;
/// FPCR.AH (FEAT_AFP): alternate handling; with it set, FZ flushes outputs only.
pub const AH: u64 = 1 << 1;
/// FPCR.FIZ (FEAT_AFP): flush denormal inputs to zero.
pub const FIZ: u64 = 1 << 0;
/// FPCR.RMode / FPSCR.RMode (bits 23:22); 0 = round to nearest.
pub const RMODE: u64 = 0b11 << 22;
/// The bits the arm64 entry assert checks: `fpcr & MASK == FZ`.
pub const MASK: u64 = FZ | AH | FIZ | RMODE;

#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn read_fpcr() -> u64 {
    let v: u64;
    // SAFETY: reading FPCR has no side effects; no memory is touched; see the module contract.
    unsafe { core::arch::asm!("mrs {}, fpcr", out(reg) v, options(nostack, preserves_flags)) };
    v
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
fn write_fpcr(v: u64) {
    // SAFETY: `v` is the thread's saved FPCR, or that value with FZ set (the only two callers); see the module contract.
    unsafe { core::arch::asm!("msr fpcr, {}", in(reg) v, options(nostack, preserves_flags)) };
}

/// MXCSR.FTZ (x86_64 and x86 with SSE): flush denormal results to zero (bit 15).
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse")
))]
pub const MXCSR_FTZ: u64 = 1 << 15;
/// MXCSR.DAZ (x86_64 and x86 with SSE): denormal inputs read as zero (bit 6).
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse")
))]
pub const MXCSR_DAZ: u64 = 1 << 6;
/// MXCSR.RC (bits 14:13); 0 = round to nearest.
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse")
))]
pub const MXCSR_RC: u64 = 0b11 << 13;

/// The bits [`FzScope::enter`] sets, and the entry assert's `(mask, want)`: FPCR.FZ on arm64, FPSCR.FZ on 32-bit
/// Arm+VFPv2, MXCSR FTZ + DAZ on x86_64 and x86+SSE (unused where the scope is a no-op).
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse")
))]
const ENTER: u64 = MXCSR_FTZ | MXCSR_DAZ;
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse")
))]
const CHECK_TEXT: (&str, &str) = ("MXCSR", "FTZ and DAZ set, RC round-to-nearest");
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse")
))]
const CHECK: (u64, u64) = (MXCSR_FTZ | MXCSR_DAZ | MXCSR_RC, MXCSR_FTZ | MXCSR_DAZ);

#[cfg(all(target_arch = "arm", target_feature = "vfp2"))]
const ENTER: u64 = FZ;
#[cfg(all(target_arch = "arm", target_feature = "vfp2"))]
const CHECK: (u64, u64) = (FZ | RMODE, FZ);
#[cfg(all(target_arch = "arm", target_feature = "vfp2"))]
const CHECK_TEXT: (&str, &str) = ("FPSCR", "FZ set, RMode 0");

#[cfg(not(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse"),
    all(target_arch = "arm", target_feature = "vfp2")
)))]
const ENTER: u64 = FZ;
#[cfg(not(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse"),
    all(target_arch = "arm", target_feature = "vfp2")
)))]
const CHECK: (u64, u64) = (MASK, FZ);
/// The entry assert's register name and expectation, as its message prints them.
#[cfg(not(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse"),
    all(target_arch = "arm", target_feature = "vfp2")
)))]
const CHECK_TEXT: (&str, &str) = ("FPCR", "FZ set, RMode 0, AH and FIZ clear");

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse")
))]
#[inline(always)]
fn read_fpcr() -> u64 {
    let mut v: u32 = 0;
    // SAFETY: `stmxcsr` stores MXCSR into the live 4-byte local `v` and touches nothing else; see the module contract.
    unsafe { core::arch::asm!("stmxcsr [{}]", in(reg) &mut v, options(nostack, preserves_flags)) };
    u64::from(v)
}

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse")
))]
#[inline(always)]
fn write_fpcr(v: u64) {
    let m = v as u32;
    // SAFETY: `m` is the thread's saved MXCSR, or that value with FTZ and DAZ set (the only two callers), read from a
    // live local; see the module contract.
    unsafe {
        core::arch::asm!("ldmxcsr [{}]", in(reg) &m, options(nostack, preserves_flags, readonly))
    };
}

#[cfg(all(target_arch = "arm", target_feature = "vfp2"))]
#[inline(always)]
fn read_fpcr() -> u64 {
    let v: u32;
    // SAFETY: reading FPSCR into a GPR has no side effects and touches no memory; see the module contract.
    unsafe { core::arch::asm!("vmrs {}, fpscr", out(reg) v, options(nostack, preserves_flags)) };
    u64::from(v)
}

#[cfg(all(target_arch = "arm", target_feature = "vfp2"))]
#[inline(always)]
fn write_fpcr(v: u64) {
    let m = v as u32;
    // SAFETY: `m` is the thread's saved FPSCR, or that value with FZ set (the only two callers); see the module contract.
    unsafe { core::arch::asm!("vmsr fpscr, {}", in(reg) m, options(nostack, preserves_flags)) };
}

#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse"),
    all(target_arch = "arm", target_feature = "vfp2")
)))]
#[inline(always)]
fn read_fpcr() -> u64 {
    0
}

#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse"),
    all(target_arch = "arm", target_feature = "vfp2")
)))]
#[inline(always)]
fn write_fpcr(_v: u64) {}

/// The calling thread's FPCR (x86_64 / x86+SSE: its MXCSR; 32-bit Arm+VFPv2: its FPSCR; 0 on other targets).
pub fn fpcr() -> u64 {
    read_fpcr()
}

/// Whether the FZ scope is real on this target (arm64, 32-bit Arm+VFPv2, x86_64, 32-bit x86+SSE) or a no-op.
pub const ACTIVE: bool = cfg!(any(
    target_arch = "aarch64",
    target_arch = "x86_64",
    all(target_arch = "x86", target_feature = "sse"),
    all(target_arch = "arm", target_feature = "vfp2")
));

/// Sets FPCR.FZ until dropped, then restores the saved FPCR. Not `Send`: the restore must run on the entering thread.
pub struct FzScope {
    saved: u64,
    active: bool,
    _not_send: PhantomData<*const ()>,
}

impl FzScope {
    /// Saves FPCR and sets FZ (one `mrs`, one `msr`).
    #[inline]
    pub fn enter() -> FzScope {
        FzScope::enter_if(true)
    }

    /// `active == false` (a scope that reads and writes nothing) is for this module's tests only; the binary always
    /// enters with FZ.
    #[inline]
    fn enter_if(active: bool) -> FzScope {
        if !active {
            return FzScope {
                saved: 0,
                active: false,
                _not_send: PhantomData,
            };
        }
        let saved = read_fpcr();
        write_fpcr(saved | ENTER);
        let scope = FzScope {
            saved,
            active: true,
            _not_send: PhantomData,
        };
        scope.debug_assert_mode();
        scope
    }

    /// The FPCR value that the drop restores.
    pub fn saved(&self) -> u64 {
        self.saved
    }

    /// Debug builds: `fpcr & MASK == FZ` (FZ set, round-to-nearest, AH and FIZ clear; x86_64 (Windows, Linux): FTZ and DAZ
    /// set, RC round-to-nearest). A no-op where the scope is, and in release.
    #[inline]
    pub fn debug_assert_mode(&self) {
        if cfg!(debug_assertions) && ACTIVE && self.active {
            let v = read_fpcr();
            debug_assert!(
                v & CHECK.0 == CHECK.1,
                "{} {v:#x}: expected {}",
                CHECK_TEXT.0,
                CHECK_TEXT.1
            );
        }
    }
}

impl Drop for FzScope {
    #[inline]
    fn drop(&mut self) {
        if self.active {
            write_fpcr(self.saved);
        }
    }
}

/// Runs `f` inside an [`FzScope`] behind an opaque (never inlined) call, the form the caveat above asks for: the compiler cannot
/// move `f`'s float arithmetic across the FPCR writes.
#[inline(never)]
pub fn with_fz<R>(f: impl FnOnce() -> R) -> R {
    let _fz = FzScope::enter();
    opaque_call(f)
}

#[inline(never)]
fn opaque_call<R>(f: impl FnOnce() -> R) -> R {
    f()
}

#[cfg_attr(any(target_os = "macos", feature = "std"), allow(dead_code))]
fn exp10_nostd(x: f64) -> f64 {
    const POW10_EXACT: [f64; 23] = [
        1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16,
        1e17, 1e18, 1e19, 1e20, 1e21, 1e22,
    ];
    if x.is_nan() {
        return f64::NAN;
    }
    if x == 0.0 {
        return 1.0;
    }
    if x > 308.254_715_559_916_75 {
        return f64::INFINITY;
    }
    if x < -323.607_245_338_779_8 {
        return 0.0;
    }
    if (0.0..=22.0).contains(&x) {
        let idx = x as usize;
        if (idx as f64) == x {
            return POW10_EXACT[idx];
        }
    }
    // Cody-Waite range reduction: 10^x = 2^k * e^(d * ln(10)), where d = x - k * log10(2), |k| <= 1075.
    // LOG10_2_HI has its low 12 mantissa bits cleared so `kf * LOG10_2_HI` is exact in IEEE-754 f64.
    const LOG2_10: f64 = f64::from_bits(0x400a_934f_0979_a371);
    const LOG10_2_HI: f64 = f64::from_bits(0x3fd3_4413_509f_7000);
    const LOG10_2_LO: f64 = f64::from_bits(0x3d43_fde6_23e2_566b);
    const LN_10_HI: f64 = f64::from_bits(0x4002_6bb1_bbb0_0000);
    const LN_10_LO: f64 = f64::from_bits(0x3de5_5456_0b75_2b6b);

    let y = x * LOG2_10;
    let k = (if y >= 0.0 { y + 0.5 } else { y - 0.5 }) as i32;
    let kf = k as f64;
    let d_hi = x - kf * LOG10_2_HI;
    let d = d_hi - kf * LOG10_2_LO;
    let r = d * LN_10_HI + d * LN_10_LO;

    // 14-term Horner series for e^r on |r| <= 0.5 * ln(2) ~= 0.346574 (< 0.6 ULP in f64).
    const EXP_COEFFS: [f64; 14] = [
        1.605_904_383_682_161_3e-10,
        2.087_675_698_786_81e-9,
        2.505_210_838_544_172e-8,
        2.755_731_922_398_589e-7,
        2.755_731_922_398_589_3e-6,
        2.480_158_730_158_73e-5,
        1.984_126_984_126_984e-4,
        1.388_888_888_888_889e-3,
        8.333_333_333_333_333e-3,
        4.166_666_666_666_666_4e-2,
        1.666_666_666_666_666_6e-1,
        0.5,
        1.0,
        1.0,
    ];
    let mut poly = 1.147_074_559_772_972_5e-11;
    for &c in &EXP_COEFFS {
        poly = poly * r + c;
    }

    // Scale by 2^k in two normal f64 steps so subnormals down to 2^-1074 work without branches.
    let k1 = k / 2;
    let k2 = k - k1;
    let s1 = f64::from_bits(((k1 + 1023) as u64) << 52);
    let s2 = f64::from_bits(((k2 + 1023) as u64) << 52);
    (poly * s1) * s2
}

#[cfg_attr(any(target_os = "macos", feature = "std"), allow(dead_code))]
#[inline]
fn exp10f_nostd(x: f32) -> f32 {
    exp10_nostd(f64::from(x)) as f32
}

/// `10^x` in f32 as libm's `__exp10f` computes it: clang rewrites a C++ `std::pow (10.0f, x)` into a call of
/// `__exp10f`, which can differ from `powf(10, x)` in the last bit. The built-ins call this so
/// the fader law is bit-comparable for a null test. Pure: no state, no allocation, no syscall.
#[inline]
pub fn exp10f(x: f32) -> f32 {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn __exp10f(x: f32) -> f32;
        }
        // SAFETY: a pure libm function of one f32 (libsystem_m); no pointers, no global state.
        unsafe { __exp10f(x) }
    }
    #[cfg(all(not(target_os = "macos"), feature = "std"))]
    {
        10f32.powf(x)
    }
    #[cfg(all(not(target_os = "macos"), not(feature = "std")))]
    {
        exp10f_nostd(x)
    }
}

/// `10^x` in f64 as libm's `__exp10` computes it: clang rewrites a C++ `std::pow (10.0, x)` (a decibel-to-gain
/// conversion) into a call of `__exp10`, which can differ from `pow (10, x)` in the last bit.
/// Pure: no state, no allocation, no syscall.
#[inline]
pub fn exp10(x: f64) -> f64 {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn __exp10(x: f64) -> f64;
        }
        // SAFETY: a pure libm function of one f64 (libsystem_m); no pointers, no global state.
        unsafe { __exp10(x) }
    }
    #[cfg(all(not(target_os = "macos"), feature = "std"))]
    {
        10f64.powf(x)
    }
    #[cfg(all(not(target_os = "macos"), not(feature = "std")))]
    {
        exp10_nostd(x)
    }
}

/// The denormal scope of the toolkit's name: today's [`FzScope`] (FPCR.FZ on aarch64, FPSCR.FZ on 32-bit Arm+VFPv2,
/// MXCSR FTZ + DAZ on x86_64 and x86+SSE).
pub type DenormalScope = FzScope;

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        all(target_arch = "x86", target_feature = "sse"),
        all(target_arch = "arm", target_feature = "vfp2")
    ))]
    use core::hint::black_box;

    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        all(target_arch = "x86", target_feature = "sse"),
        all(target_arch = "arm", target_feature = "vfp2")
    ))]
    #[inline(never)]
    fn half_min_positive() -> f32 {
        black_box(black_box(f32::MIN_POSITIVE) / black_box(2.0f32))
    }

    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        all(target_arch = "x86", target_feature = "sse"),
        all(target_arch = "arm", target_feature = "vfp2")
    ))]
    #[inline(never)]
    fn subnormal_input_times_big() -> f32 {
        // 0x1000 is subnormal; times 2^24 the exact result 0x07000000 is normal, so only an input flush gives 0.
        black_box(black_box(f32::from_bits(0x1000)) * black_box(16_777_216.0f32))
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn fz_flushes_a_subnormal_result_and_drop_restores_fpcr() {
        let before = fpcr();
        assert_eq!(
            before & MASK,
            0,
            "a test thread starts in the default FP mode"
        );
        assert_eq!(
            half_min_positive().to_bits(),
            0x0040_0000,
            "IEEE subnormal outside the scope"
        );
        {
            let scope = FzScope::enter();
            assert_eq!(scope.saved(), before);
            assert_eq!(fpcr() & FZ, FZ);
            assert_eq!(
                half_min_positive().to_bits(),
                0,
                "FZ flushes a subnormal result"
            );
            assert_eq!(
                subnormal_input_times_big().to_bits(),
                0,
                "FZ (AH clear) flushes a subnormal input"
            );
        }
        assert_eq!(fpcr(), before, "drop restores FPCR exactly");
        assert_eq!(half_min_positive().to_bits(), 0x0040_0000);
        assert_eq!(subnormal_input_times_big().to_bits(), 0x0700_0000);
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn nested_scopes_restore_in_order_and_with_fz_is_opaque() {
        let before = fpcr();
        let r = with_fz(|| {
            let inner = FzScope::enter();
            assert_eq!(inner.saved() & FZ, FZ);
            drop(inner);
            assert_eq!(
                fpcr() & FZ,
                FZ,
                "the inner drop restores the outer scope's FZ"
            );
            half_min_positive()
        });
        assert_eq!(r.to_bits(), 0);
        assert_eq!(fpcr(), before);
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn an_inactive_scope_touches_nothing_and_enter_is_always_fz() {
        // The test-only inactive scope (no process-wide flag exists to flip: FZ is always on in the binary).
        let before = fpcr();
        let s = FzScope::enter_if(false);
        assert_eq!(
            half_min_positive().to_bits(),
            0x0040_0000,
            "no flush in an inactive scope"
        );
        assert_eq!(fpcr(), before);
        drop(s);
        assert_eq!(fpcr(), before);
        let on = FzScope::enter();
        assert_eq!(fpcr() & FZ, FZ, "enter always sets FZ");
        drop(on);
        assert_eq!(fpcr(), before);
    }

    #[test]
    fn exp10f_is_ten_to_the_x() {
        assert_eq!(exp10f(0.0), 1.0);
        assert_eq!(exp10f(1.0), 10.0);
        assert!((exp10f(0.3) - exp10f_nostd(0.3)).abs() <= f32::EPSILON * 2.0);
    }

    #[test]
    fn exp10_is_ten_to_the_x() {
        assert_eq!(exp10(0.0), 1.0);
        assert_eq!(exp10(2.0), 100.0);
        assert!((exp10(-0.35) - exp10_nostd(-0.35)).abs() <= f64::EPSILON * 2.0);
    }

    #[test]
    fn exp10_nostd_matches_reference_across_audio_and_ieee_range() {
        assert_eq!(exp10_nostd(0.0), 1.0);
        assert_eq!(exp10_nostd(1.0), 10.0);
        assert_eq!(exp10_nostd(2.0), 100.0);
        assert_eq!(exp10f_nostd(0.0), 1.0);
        assert_eq!(exp10f_nostd(1.0), 10.0);
        assert!(exp10_nostd(f64::NAN).is_nan());
        assert_eq!(exp10_nostd(f64::INFINITY), f64::INFINITY);
        assert_eq!(exp10_nostd(f64::NEG_INFINITY), 0.0);
        for step in -240..=120 {
            let x = step as f64 * 0.25;
            let got = exp10_nostd(x);
            let want = exp10(x);
            let rel = (got - want).abs() / want;
            assert!(rel <= f64::EPSILON * 4.0, "x={x}: got={got}, want={want}");
            if (-37.0..=38.0).contains(&x) {
                let xf = x as f32;
                let got_f = exp10f_nostd(xf);
                let want_f = exp10f(xf);
                let rel_f = (got_f - want_f).abs() / want_f;
                assert!(
                    rel_f <= f32::EPSILON * 2.0,
                    "xf={xf}: got={got_f}, want={want_f}"
                );
            }
        }
    }

    #[test]
    #[cfg(all(target_arch = "aarch64", feature = "std"))]
    fn a_fresh_thread_starts_at_fpcr_zero() {
        let _outer = FzScope::enter();
        let child = std::thread::spawn(fpcr).join().unwrap();
        assert_eq!(
            child & MASK,
            0,
            "FPCR is not inherited by a new thread, so workers enter the scope themselves"
        );
    }

    /// x86_64 and 32-bit x86+SSE: the scope sets FTZ and DAZ, flushes a subnormal result and a subnormal input, and
    /// the drop restores MXCSR exactly.
    #[test]
    #[cfg(any(
        target_arch = "x86_64",
        all(target_arch = "x86", target_feature = "sse")
    ))]
    fn mxcsr_ftz_daz_flush_and_drop_restores_mxcsr() {
        let before = fpcr();
        assert_eq!(
            before & CHECK.0,
            0,
            "a test thread starts without FTZ / DAZ"
        );
        assert_eq!(
            half_min_positive().to_bits(),
            0x0040_0000,
            "IEEE subnormal outside the scope"
        );
        {
            let scope = FzScope::enter();
            assert_eq!(scope.saved(), before);
            assert_eq!(fpcr() & CHECK.0, CHECK.1);
            assert_eq!(
                half_min_positive().to_bits(),
                0,
                "FTZ flushes a subnormal result"
            );
            assert_eq!(
                subnormal_input_times_big().to_bits(),
                0,
                "DAZ flushes a subnormal input"
            );
        }
        assert_eq!(fpcr(), before, "drop restores MXCSR exactly");
        assert_eq!(half_min_positive().to_bits(), 0x0040_0000);
        assert_eq!(subnormal_input_times_big().to_bits(), 0x0700_0000);
    }

    #[test]
    #[cfg(all(
        feature = "std",
        any(
            target_arch = "x86_64",
            all(target_arch = "x86", target_feature = "sse")
        )
    ))]
    fn mxcsr_nested_scopes_restore_in_order_and_a_fresh_thread_starts_clean() {
        let before = fpcr();
        let r = with_fz(|| {
            let inner = FzScope::enter();
            assert_eq!(inner.saved() & ENTER, ENTER);
            drop(inner);
            assert_eq!(
                fpcr() & ENTER,
                ENTER,
                "the inner drop restores the outer scope's flags"
            );
            let child = std::thread::spawn(fpcr).join().unwrap();
            let _ = child;
            // Windows starts a thread at the default MXCSR; Linux's clone copies the creating thread's, so a thread
            // made inside a scope starts with FTZ and DAZ set (a worker enters the scope itself either way).
            #[cfg(windows)]
            assert_eq!(
                child, 0x1F80,
                "MXCSR is not inherited: a new thread starts at the default"
            );
            #[cfg(target_os = "linux")]
            assert_eq!(
                child,
                0x1F80 | ENTER,
                "Linux: a new thread inherits the creating thread's MXCSR"
            );
            half_min_positive()
        });
        assert_eq!(r.to_bits(), 0);
        assert_eq!(fpcr(), before);
        let off = FzScope::enter_if(false);
        assert_eq!(
            half_min_positive().to_bits(),
            0x0040_0000,
            "no flush in an inactive scope"
        );
        drop(off);
        assert_eq!(fpcr(), before);
    }

    #[test]
    #[cfg(all(target_arch = "arm", target_feature = "vfp2"))]
    fn vfp_fz_flushes_and_drop_restores_fpscr() {
        let before = fpcr();
        assert_eq!(before & CHECK.0, 0, "a test thread starts without FZ");
        assert_eq!(
            half_min_positive().to_bits(),
            0x0040_0000,
            "IEEE subnormal outside the scope"
        );
        {
            let scope = FzScope::enter();
            assert_eq!(scope.saved(), before);
            assert_eq!(fpcr() & CHECK.0, CHECK.1);
            assert_eq!(
                half_min_positive().to_bits(),
                0,
                "FZ flushes a subnormal result"
            );
            assert_eq!(
                subnormal_input_times_big().to_bits(),
                0,
                "FZ flushes a subnormal input"
            );
        }
        assert_eq!(fpcr(), before, "drop restores FPSCR exactly");
        assert_eq!(half_min_positive().to_bits(), 0x0040_0000);
        assert_eq!(subnormal_input_times_big().to_bits(), 0x0700_0000);
    }

    #[test]
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        all(target_arch = "x86", target_feature = "sse"),
        all(target_arch = "arm", target_feature = "vfp2")
    )))]
    fn the_scope_is_a_no_op_off_arm64() {
        let s = FzScope::enter();
        assert_eq!(s.saved(), 0);
        drop(s);
        assert_eq!(fpcr(), 0);
    }
}
