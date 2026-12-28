//! 32-bit `AtomicU32`-paired fallback for 64-bit counters and slot values on MCU targets without
//! `target_has_atomic = "64"` (such as Cortex-M0/M4 and `riscv32imac`).

#![cfg_attr(target_has_atomic = "64", allow(dead_code))]

use core::sync::atomic::{AtomicU32, Ordering};

/// A 64-bit value/counter backed by two [`AtomicU32`] words.
///
/// `hi` stores `(upper_31_bits << 1) | carry_in_progress`, so single-writer increments across the
/// 32-bit wrap boundary (`0xFFFF_FFFF -> 0x1_0000_0000`) are wait-free and tear-free to concurrent
/// [`load`](Self::load) callers.
pub(crate) struct AtomicU64Fallback {
    lo: AtomicU32,
    hi: AtomicU32,
}

impl AtomicU64Fallback {
    pub(crate) const fn new(v: u64) -> Self {
        Self {
            lo: AtomicU32::new(v as u32),
            hi: AtomicU32::new(((v >> 32) as u32) << 1),
        }
    }

    #[inline]
    pub(crate) fn load(&self, order: Ordering) -> u64 {
        let acq = match order {
            Ordering::Relaxed => Ordering::Acquire,
            _ => Ordering::Acquire,
        };
        let h1 = self.hi.load(acq);
        if h1 & 1 == 1 {
            return (((h1 >> 1).wrapping_add(1)) as u64) << 32;
        }
        let l = self.lo.load(order);
        let h2 = self.hi.load(acq);
        if h1 == h2 {
            ((h1 >> 1) as u64) << 32 | (l as u64)
        } else {
            (((h1 >> 1).wrapping_add(1)) as u64) << 32
        }
    }

    /// Stores `v` when serialized by an external SPSC guard (such as `MeterSnapshotRing` slots).
    #[inline]
    pub(crate) fn store(&self, v: u64, order: Ordering) {
        self.lo.store(v as u32, order);
        self.hi.store(((v >> 32) as u32) << 1, order);
    }

    /// Increments by 1 when a unique writer owns mutation (such as `Taker::end_cycle(&mut self)`).
    /// Uses only atomic `load` and `store` so even Cortex-M0 (`thumbv6m`) compiles without CAS.
    #[inline]
    pub(crate) fn inc_single_writer(&self, order: Ordering) {
        let rel = match order {
            Ordering::Relaxed => Ordering::Relaxed,
            _ => Ordering::Release,
        };
        let l = self.lo.load(Ordering::Relaxed);
        if l < u32::MAX {
            self.lo.store(l + 1, rel);
        } else {
            let h = self.hi.load(Ordering::Relaxed);
            self.hi.store(h.wrapping_add(1), Ordering::Release);
            self.lo.store(0, rel);
            self.hi.store(h.wrapping_add(2), Ordering::Release);
        }
    }

    /// Increments a diagnostic counter by 1 (`dropped`, `late_calls`).
    #[inline]
    pub(crate) fn fetch_add_one(&self, order: Ordering) {
        #[cfg(target_has_atomic = "32")]
        {
            let prev = self.lo.fetch_add(1, order);
            if prev == u32::MAX {
                self.hi.fetch_add(2, Ordering::AcqRel);
            }
        }
        #[cfg(not(target_has_atomic = "32"))]
        {
            self.inc_single_writer(order);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_wraps_cleanly_across_32_bit_boundary() {
        let c = AtomicU64Fallback::new(u64::from(u32::MAX) - 1);
        assert_eq!(c.load(Ordering::Acquire), 0xFFFF_FFFE);
        c.inc_single_writer(Ordering::Release);
        assert_eq!(c.load(Ordering::Acquire), 0xFFFF_FFFF);
        c.inc_single_writer(Ordering::Release);
        assert_eq!(c.load(Ordering::Acquire), 0x1_0000_0000);
        c.inc_single_writer(Ordering::Release);
        assert_eq!(c.load(Ordering::Acquire), 0x1_0000_0001);

        let d = AtomicU64Fallback::new(u64::from(u32::MAX));
        d.fetch_add_one(Ordering::Relaxed);
        assert_eq!(d.load(Ordering::Relaxed), 0x1_0000_0000);

        d.store(0x1234_5678_9ABC_DEF0, Ordering::Relaxed);
        assert_eq!(d.load(Ordering::Relaxed), 0x1234_5678_9ABC_DEF0);
    }
}
