//! Lock-free, zero-allocation meter snapshot transport (`MeterSnapshotRing`).
//!
//! DSP meter computation belongs in `Cantrips`; this module transports computed
//! [`MeterSnapshot`]s from the realtime audio thread to a UI/control reader.

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// A single audio-block meter snapshot produced by `Cantrips` and transported by `Runecraft`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MeterSnapshot {
    /// Sample frame index at the end of the measured block.
    pub frame: u64,
    /// Linear peak amplitude (`0.0..`).
    pub peak: f32,
    /// Linear RMS amplitude (`0.0..`).
    pub rms: f32,
}

struct AtomicSlot {
    frame: AtomicU64,
    peak_bits: AtomicU32,
    rms_bits: AtomicU32,
}

impl AtomicSlot {
    fn new() -> Self {
        Self {
            frame: AtomicU64::new(0),
            peak_bits: AtomicU32::new(0),
            rms_bits: AtomicU32::new(0),
        }
    }
}

/// Fixed-capacity lock-free SPSC ring for [`MeterSnapshot`]s.
///
/// `push` and `pop` allocate nothing and never block. When full, `push` drops the new
/// snapshot and increments `dropped()` rather than blocking the audio callback.
pub struct MeterSnapshotRing {
    slots: Vec<AtomicSlot>,
    capacity: usize,
    write_pos: AtomicUsize,
    read_pos: AtomicUsize,
    dropped: AtomicU64,
}

impl MeterSnapshotRing {
    /// Creates a ring with `capacity` usable slots (minimum 2).
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(2) + 1;
        let slots = (0..cap).map(|_| AtomicSlot::new()).collect();
        Self {
            slots,
            capacity: cap,
            write_pos: AtomicUsize::new(0),
            read_pos: AtomicUsize::new(0),
            dropped: AtomicU64::new(0),
        }
    }

    /// Pushes `snapshot` from the audio thread. Returns `false` if the ring is full.
    pub fn push(&self, snapshot: MeterSnapshot) -> bool {
        let r = self.read_pos.load(Ordering::Acquire);
        let w = self.write_pos.load(Ordering::Relaxed);
        let next = (w + 1) % self.capacity;
        if next == r {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let slot = &self.slots[w];
        slot.frame.store(snapshot.frame, Ordering::Relaxed);
        slot.peak_bits
            .store(snapshot.peak.to_bits(), Ordering::Relaxed);
        slot.rms_bits
            .store(snapshot.rms.to_bits(), Ordering::Relaxed);
        self.write_pos.store(next, Ordering::Release);
        true
    }

    /// Pops the oldest unread [`MeterSnapshot`] from the control/UI thread.
    pub fn pop(&self) -> Option<MeterSnapshot> {
        let w = self.write_pos.load(Ordering::Acquire);
        let r = self.read_pos.load(Ordering::Relaxed);
        if r == w {
            return None;
        }
        let slot = &self.slots[r];
        let snap = MeterSnapshot {
            frame: slot.frame.load(Ordering::Relaxed),
            peak: f32::from_bits(slot.peak_bits.load(Ordering::Relaxed)),
            rms: f32::from_bits(slot.rms_bits.load(Ordering::Relaxed)),
        };
        let next = (r + 1) % self.capacity;
        self.read_pos.store(next, Ordering::Release);
        Some(snap)
    }

    /// Total number of snapshots dropped due to ring overflow.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meter_snapshot_ring_spsc_and_overflow_drop_counter() {
        let ring = MeterSnapshotRing::new(4);
        assert!(ring.pop().is_none());

        for i in 1..=4 {
            assert!(ring.push(MeterSnapshot {
                frame: i * 128,
                peak: 0.5,
                rms: 0.25,
            }));
        }
        // Full -> drops without blocking
        assert!(!ring.push(MeterSnapshot {
            frame: 640,
            peak: 1.0,
            rms: 0.5,
        }));
        assert_eq!(ring.dropped(), 1);

        let first = ring.pop().unwrap();
        assert_eq!(first.frame, 128);
        assert!((first.peak - 0.5).abs() < 1e-6);
        assert!((first.rms - 0.25).abs() < 1e-6);
    }

    #[test]
    fn meter_snapshot_ring_concurrent_wraparound_never_tears_fields() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let ring = Arc::new(MeterSnapshotRing::new(8));
        let done = Arc::new(AtomicBool::new(false));
        let prod_ring = Arc::clone(&ring);
        let prod_done = Arc::clone(&done);

        let producer = std::thread::spawn(move || {
            for i in 1..=10_000u64 {
                let expected_peak = (i % 100) as f32 * 0.01;
                let expected_rms = expected_peak * 0.5;
                let _ = prod_ring.push(MeterSnapshot {
                    frame: i,
                    peak: expected_peak,
                    rms: expected_rms,
                });
            }
            prod_done.store(true, Ordering::Release);
        });

        let mut prev_frame = 0u64;
        let mut read_count = 0u64;
        loop {
            if let Some(snap) = ring.pop() {
                assert!(snap.frame > prev_frame, "frame must be strictly monotonic");
                prev_frame = snap.frame;
                let expected_peak = (snap.frame % 100) as f32 * 0.01;
                let expected_rms = expected_peak * 0.5;
                assert_eq!(
                    snap.peak.to_bits(),
                    expected_peak.to_bits(),
                    "torn peak on frame {}",
                    snap.frame
                );
                assert_eq!(
                    snap.rms.to_bits(),
                    expected_rms.to_bits(),
                    "torn rms on frame {}",
                    snap.frame
                );
                read_count += 1;
            } else if done.load(Ordering::Acquire) {
                break;
            } else {
                std::thread::yield_now();
            }
        }
        producer.join().unwrap();
        assert_eq!(read_count + ring.dropped(), 10_000);
    }
}
