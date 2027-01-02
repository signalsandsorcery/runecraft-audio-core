//! Loom models of `runecraft_rt::handoff`, run as
//! `RUSTFLAGS="--cfg loom" cargo test -p runecraft-rt --release --test loom_handoff`.
//! loom 0.7 at its defaults (no preemption bound), each model both ways (`both_ways`): every interleaving and every Acquire/Release outcome is explored;
//! each model prints its iteration count (`-- --nocapture`).
//!
//! - mailbox: publish, settle and retract against peek, CAS and epoch: no use-after-free (the header's drop writes
//!   the `due` cell that the callback reads, so a free racing a read is a loom causality violation), no double drop,
//!   every parcel dropped on control, newest wins, taken implies adopted;
//! - the SPSC ring at capacity 1 with deferral when full (return ring and command ring shapes);
//! - a batch of commands pushed in one publication (`push_all`): a drain (`Consumer::drain`, one
//!   load of `tail`) takes all of a batch or none of it, across the ring's wrap; and, as a `should_panic` model, the
//!   per-entry mutant: loom must find the drain that takes part of a batch;
//! - the drain's window (A (ii)): a producer that publishes a second batch, and a third
//!   that needs the slots the drain is reading, between the drain's `tail` load and its one `head` store: that drain
//!   sees none of them, the next sees all of them, and no slot is written while the drain can still read it;
//! - the owner word: control's claim against a late IOProc call, which touches nothing but its output;
//! - and, as a `should_panic` model, the plain-load (no pin) mailbox mutant: loom must find its use-after-free.
#![cfg(loom)]

mod both_ways;

use both_ways::{model, mutant};
use loom::cell::UnsafeCell;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use runecraft_rt::handoff::{self, Exclusive, Settled};
use std::cell::Cell;

loom::thread_local! {
    static ON_CALLBACK: Cell<bool> = Cell::new(false);
}

/// The header: only `due`, in a loom cell so that a read racing the free is caught.
struct Due(UnsafeCell<u64>);
// SAFETY (test): the header is written only at construction and by Drop (the simulated free).
unsafe impl Sync for Due {}

impl Due {
    fn new(v: u64) -> Due {
        Due(UnsafeCell::new(v))
    }
    fn read(&self) -> u64 {
        // SAFETY (test): a shared read; loom checks it against the drop's write.
        self.0.with(|p| unsafe { *p })
    }
}

impl Clone for Due {
    fn clone(&self) -> Due {
        Due::new(self.read())
    }
}

impl Drop for Due {
    fn drop(&mut self) {
        assert!(
            !ON_CALLBACK.with(|f| f.get()),
            "a header was dropped on the callback"
        );
        // The simulated free: a write that loom orders against every read of the cell.
        // SAFETY (test): `drop` has `&mut self`, so no other reference to the cell exists; loom's `with_mut` checks the
        // write against every read it could race with.
        self.0.with_mut(|p| unsafe { *p = u64::MAX });
    }
}

/// The payload: its generation; dropped only on control, and exactly once.
struct Payload {
    g: u64,
    drops: Arc<AtomicUsize>,
}

impl Drop for Payload {
    fn drop(&mut self) {
        assert!(
            !ON_CALLBACK.with(|f| f.get()),
            "a payload was dropped on the callback"
        );
        self.drops.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn mailbox_publish_settle_retract_against_peek_take_epoch() {
    model(
        "mailbox_publish_settle_retract_against_peek_take_epoch",
        || {
            let drops = Arc::new(AtomicUsize::new(0));
            let (mut publ, mut taker) = handoff::mailbox::<Due, Payload>(4);
            publ.publish(
                Due::new(1),
                Payload {
                    g: 1,
                    drops: drops.clone(),
                },
            );

            // The callback: two cycles. Each peeks, reads `due`, takes when due (every box is due here), ends the cycle.
            let cb = both_ways::spawn(move || {
                ON_CALLBACK.with(|f| f.set(true));
                let mut taken = Vec::new();
                for _ in 0..2 {
                    if let Some(peek) = taker.peek() {
                        let due = peek.header().read();
                        assert_ne!(due, u64::MAX, "read a freed header");
                        if let Some(t) = peek.take() {
                            assert_eq!(t.payload().g, due, "the box won is the box peeked");
                            taken.push(t);
                        }
                    }
                    taker.end_cycle();
                }
                ON_CALLBACK.with(|f| f.set(false));
                (taker, taken)
            });

            // Control: settle (newest wins), publish generation 2, reclaim on its tick.
            let mut retracted = Vec::new();
            let mut adopted_before_2 = false;
            match publ.settle().unwrap() {
                Settled::Retracted(h, p) => {
                    assert_eq!(h.read(), p.g);
                    retracted.push(p.g);
                }
                Settled::Adopted => adopted_before_2 = true,
            }
            publ.publish(
                Due::new(2),
                Payload {
                    g: 2,
                    drops: drops.clone(),
                },
            );
            publ.reclaim();

            let (_taker, taken) = cb.join().unwrap();
            let taken_gens: Vec<u64> = taken.iter().map(|t| t.payload().g).collect();
            // Newest wins and the order holds: taken generations rise, 1 only if it was adopted before 2 was published.
            assert!(taken_gens.windows(2).all(|w| w[0] < w[1]));
            assert_eq!(
                taken_gens.contains(&1),
                adopted_before_2,
                "taken implies adopted, and adopted implies taken"
            );
            assert!(!(taken_gens.contains(&1) && retracted.contains(&1)));
            // Final settle on control: 2 is either taken (Adopted) or still there (Retracted).
            match publ.settle().unwrap() {
                Settled::Adopted => assert!(taken_gens.contains(&2)),
                Settled::Retracted(_, p) => {
                    assert!(!taken_gens.contains(&2));
                    retracted.push(p.g);
                }
            }
            let mut all: Vec<u64> = taken_gens.iter().chain(retracted.iter()).copied().collect();
            all.sort_unstable();
            assert_eq!(
                all,
                vec![1, 2],
                "every generation is taken or retracted, exactly once"
            );
            drop(taken); // control drops the boxes that came back through the return ring
            drop(retracted);
            drop(publ);
            assert_eq!(
                drops.load(Ordering::Relaxed),
                2,
                "every payload dropped exactly once, on control"
            );
        },
    );
}

#[test]
fn retracted_header_outlives_the_cycle_that_pinned_it() {
    // Control retracts and then reclaims as soon as the epoch moves; the callback reads `due` once per cycle. The
    // header's drop writes the cell, so a free before the reading cycle ends is a causality violation.
    model("retracted_header_outlives_the_cycle_that_pinned_it", || {
        let drops = Arc::new(AtomicUsize::new(0));
        let (mut publ, mut taker) = handoff::mailbox::<Due, Payload>(4);
        publ.publish(
            Due::new(7),
            Payload {
                g: 7,
                drops: drops.clone(),
            },
        );
        let cb = both_ways::spawn(move || {
            ON_CALLBACK.with(|f| f.set(true));
            for _ in 0..2 {
                if let Some(peek) = taker.peek() {
                    // Never due: the callback only reads the header.
                    assert_eq!(peek.header().read(), 7);
                }
                taker.end_cycle();
            }
            ON_CALLBACK.with(|f| f.set(false));
            taker
        });
        let settled = publ.settle().unwrap();
        assert!(matches!(settled, Settled::Retracted(..)));
        drop(settled);
        for _ in 0..3 {
            if publ.reclaim() == 0 {
                break;
            }
            loom::thread::yield_now();
        }
        let mut taker = cb.join().unwrap();
        // A retract read after the callback's last cycle waits for one more cycle (conservative, never early).
        taker.end_cycle();
        assert_eq!(publ.reclaim(), 0, "freed once a later cycle ends");
    });
}

#[test]
fn headers_outlive_a_taker_that_is_dropped_while_the_publisher_is() {
    // Both ends go at once, one header retracted and one still in the slot. Whoever is last frees them, never under a read.
    model(
        "headers_outlive_a_taker_that_is_dropped_while_the_publisher_is",
        || {
            let drops = Arc::new(AtomicUsize::new(0));
            let payload = |g| Payload {
                g,
                drops: drops.clone(),
            };
            let (mut publ, mut taker) = handoff::mailbox::<Due, Payload>(4);
            publ.publish(Due::new(7), payload(7));
            let end = both_ways::spawn(move || {
                if let Some(peek) = taker.peek() {
                    assert_ne!(peek.header().read(), u64::MAX, "read a freed header");
                }
                // No `end_cycle`: only the taker's own drop says that it has finished reading.
                drop(taker);
            });
            drop(publ.settle().unwrap());
            publ.publish(Due::new(8), payload(8));
            drop(publ);
            end.join().unwrap();
            assert_eq!(
                drops.load(Ordering::Relaxed),
                2,
                "every payload dropped exactly once"
            );
        },
    );
}

/// The plain-load mailbox (`Taker::peek_plain_load_mutant`, the
/// pin replaced by `load(Acquire)`, compiled only under `cfg(loom)`) in the model above. That is the store-buffering
/// shape (control: swap the slot, read the epoch; callback: bump the epoch, read the slot): control may read an `e0`
/// that misses the callback's increment while the callback's next cycle still reads the retracted pointer, so control
/// frees the header under that read. loom must find the use-after-free (a causality violation on the header's cell);
/// if this test ever passes without panicking, the model no longer detects the bug the pin exists for.
#[test]
#[should_panic(expected = "Causality violation")]
fn plain_load_mutant_without_the_pin_is_a_use_after_free() {
    mutant(None, || {
        let drops = Arc::new(AtomicUsize::new(0));
        let (publ, mut taker) = handoff::mailbox::<Due, Payload>(4);
        // Not dropped while unwinding: the free that loom flags panics inside `reclaim`, which leaves that parcel on
        // the drop list, and the publisher's drop would free it a second time (a double panic, which aborts).
        let mut publ = std::mem::ManuallyDrop::new(publ);
        publ.publish(
            Due::new(7),
            Payload {
                g: 7,
                drops: drops.clone(),
            },
        );
        let cb = both_ways::spawn(move || {
            ON_CALLBACK.with(|f| f.set(true));
            for _ in 0..2 {
                if let Some(peek) = taker.peek_plain_load_mutant() {
                    assert_eq!(peek.header().read(), 7);
                }
                taker.end_cycle();
            }
            ON_CALLBACK.with(|f| f.set(false));
            taker
        });
        let settled = publ.settle().unwrap();
        drop(settled);
        for _ in 0..3 {
            if publ.reclaim() == 0 {
                break;
            }
            loom::thread::yield_now();
        }
        let mut taker = cb.join().unwrap();
        taker.end_cycle();
        publ.reclaim();
        drop(std::mem::ManuallyDrop::into_inner(publ));
    });
}

#[test]
fn ring_capacity_one_defers_when_full_and_loses_nothing() {
    model(
        "ring_capacity_one_defers_when_full_and_loses_nothing",
        || {
            let (mut tx, mut rx) = handoff::ring::<Box<u32>>(1);
            assert_eq!(tx.capacity(), 1);
            // The callback produces (the return-ring shape): two items, each tried in up to two blocks; a full ring defers.
            let producer = both_ways::spawn(move || {
                let mut deferred = 0;
                let mut sent = 0u32;
                let mut held: Option<Box<u32>> = None;
                for block in 0..4 {
                    let item = held
                        .take()
                        .or_else(|| if sent < 2 { Some(Box::new(sent)) } else { None });
                    let Some(item) = item else { break };
                    let v = *item;
                    match tx.push(item) {
                        Ok(()) => sent = v + 1,
                        Err(back) => {
                            deferred += 1;
                            held = Some(back);
                        }
                    }
                    let _ = block;
                    loom::thread::yield_now();
                }
                (tx, sent, held, deferred)
            });
            let mut got = Vec::new();
            for _ in 0..2 {
                if let Some(v) = rx.pop() {
                    got.push(*v);
                }
            }
            let (_tx, sent, held, _deferred) = producer.join().unwrap();
            while let Some(v) = rx.pop() {
                got.push(*v);
            }
            // FIFO and nothing lost: what arrived is exactly 0..sent, in order; a deferred item is still held, not dropped.
            assert_eq!(got, (0..sent).collect::<Vec<_>>());
            if let Some(h) = held {
                assert_eq!(*h, sent, "the deferred item is the next one");
            }
        },
    );
}

#[test]
fn command_ring_pod_round_trip_at_capacity_one() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    struct Cmd {
        g: u64,
        index: u32,
        kind: u32,
        value: f64,
    }
    model("command_ring_pod_round_trip_at_capacity_one", || {
        let (mut tx, mut rx) = handoff::ring::<Cmd>(1);
        let c = Cmd {
            g: 3,
            index: 1,
            kind: 0,
            value: 0.5,
        };
        let p = both_ways::spawn(move || {
            let first = tx.push(c).is_ok();
            let second = tx.push(Cmd { value: 0.25, ..c }).is_ok();
            (tx, first, second)
        });
        let early = rx.pop();
        let (_tx, first, second) = p.join().unwrap();
        assert!(first, "an empty ring of one has room");
        let mut got: Vec<Cmd> = early.into_iter().collect();
        while let Some(x) = rx.pop() {
            got.push(x);
        }
        let expect: Vec<Cmd> = if second {
            vec![c, Cmd { value: 0.25, ..c }]
        } else {
            vec![c]
        };
        assert_eq!(got, expect);
        // The second push can succeed only if the first was already consumed.
        if second {
            assert_eq!(early, Some(c));
        }
    });
}

#[test]
fn owner_word_claim_against_a_late_ioproc() {
    model("owner_word_claim_against_a_late_ioproc", || {
        // The context: a loom cell, so a callback touch during control's ownership is a causality violation.
        let ctx = Exclusive::new_shared(UnsafeCell::new(0u64));
        let cb_ctx = ctx.clone();
        // The IOProc: two calls; each enters, bumps the context, exits; a Late call writes only its own output.
        let cb = both_ways::spawn(move || {
            let mut outputs = [1.0f32; 2];
            let mut ran = 0;
            for out in outputs.iter_mut() {
                match cb_ctx.enter() {
                    Ok(mut g) => {
                        // SAFETY (test): `enter` succeeded, so the callback owns the context for this call (control
                        // cannot hold it at the same time); loom checks the write against control's accesses.
                        g.with(|c| c.with_mut(|p| unsafe { *p += 1 }));
                        ran += 1;
                    }
                    Err(handoff::Late) => *out = 0.0, // zero the output, touch nothing else
                }
            }
            (ran, outputs)
        });
        // Control: after "AudioDeviceStop returned", claims on its tick (never waits), then owns the context.
        let mut claimed = None;
        for _ in 0..2 {
            if let Some(g) = Exclusive::claim(&ctx) {
                claimed = Some(g);
                break;
            }
            loom::thread::yield_now();
        }
        let saw = claimed.as_mut().map(|g| {
            g.with(|c| {
                // SAFETY (test): `claim` succeeded, so control owns the context and no callback is inside it; loom
                // checks the access against the callback's.
                c.with_mut(|p| unsafe {
                    *p += 100;
                    *p
                })
            })
        });
        let (ran, outputs) = cb.join().unwrap();
        let late = ctx.late_calls() as usize;
        assert_eq!(ran + late, 2, "every call either ran or was counted late");
        assert_eq!(
            outputs.iter().filter(|o| **o == 0.0).count(),
            late,
            "a late call zeroes its output"
        );
        if let Some(v) = saw {
            // Control saw every cycle that ran before its claim, and none ran while it held the word.
            assert!((100..=102).contains(&v));
        }
        drop(claimed); // "just before AudioDeviceStart": back to Idle
        let mut g = ctx.enter().expect("Idle after control's release");
        // SAFETY (test): the callback thread has been joined and `enter` succeeded, so this is the only access.
        let total = g.with(|c| c.with(|p| unsafe { *p }));
        assert_eq!(total, ran as u64 + if saw.is_some() { 100 } else { 0 });
    });
}

/// The callback drains the command ring at each block start (`Consumer::drain`: what was published
/// when the drain began, one load of `tail`), so a batch published at once lands in one block. Two batches of three
/// into a ring of four (the second wraps, and fits only once the first is drained); the consumer drains twice, as two
/// block starts would. Every drain ends on a batch boundary.
fn batch_model(per_entry: bool) {
    let (mut tx, mut rx) = handoff::ring::<u32>(4);
    let p = both_ways::spawn(move || {
        let push = |tx: &mut handoff::Producer<u32>, b: &[u32]| {
            if per_entry {
                tx.push_all_per_entry_mutant(b)
            } else {
                tx.push_all(b)
            }
        };
        let first = push(&mut tx, &[1, 2, 3]);
        let second = push(&mut tx, &[4, 5, 6]);
        (tx, first, second)
    });
    let mut got = Vec::new();
    for _ in 0..2 {
        got.extend(rx.drain());
        assert!(got.len() % 3 == 0, "a drain saw part of a batch: {got:?}");
    }
    let (_tx, first, second) = p.join().unwrap();
    while let Some(v) = rx.pop() {
        got.push(v);
    }
    assert!(first, "an empty ring of four has room for three");
    let expect: Vec<u32> = if second {
        vec![1, 2, 3, 4, 5, 6]
    } else {
        vec![1, 2, 3]
    };
    assert_eq!(
        got, expect,
        "FIFO, nothing lost, a refused batch writes nothing"
    );
}

#[test]
fn command_ring_batch_is_one_publication_across_the_wrap() {
    model(
        "command_ring_batch_is_one_publication_across_the_wrap",
        || batch_model(false),
    );
}

/// The per-entry mutant (`push_all_per_entry_mutant`, compiled only under `cfg(loom)`): one publication per command,
/// the flush before the batch. Loom must find a drain that takes part of a batch (a gate close one block after
/// its clocks' stop).
#[test]
#[should_panic(expected = "a drain saw part of a batch")]
fn per_entry_mutant_lets_a_drain_take_part_of_a_batch() {
    mutant(None, || batch_model(true));
}

/// How the window model's consumer drains: the drain as built, the pop loop it replaced, or the head-first mutant.
#[derive(Clone, Copy)]
enum DrainBy {
    Drain,
    PopLoop,
    HeadFirst,
}

/// **the case the bounded drain exists for**, which `batch_model` cannot reach (its
/// second batch fits only once the first drain's `head` store has freed the slots, so it can never land inside a
/// drain). Ring of 8; batch A = [1, 2, 3] is published before the drain. The consumer begins a drain (its one `tail`
/// load) and only then raises `loaded`; the producer waits for `loaded`, so everything it publishes comes after that
/// load, and loom interleaves it with every read of the drain, before and after the drain's `head` store. It publishes
/// batch B = [4, 5, 6] (it fits beside A: 2 slots stay free) and then C = [7, 8, 9], which needs one of A's slots and
/// so is retried until that drain's `head` store hands them back. Asserted: that drain takes exactly A, none of B or C
/// (its end is the `tail` it loaded); the next drain takes B and C whole; and C's writes into A's old slots never race
/// the drain's reads of them (loom's cell tracking: the slot cells are `loom::cell::UnsafeCell`s, so a write before
/// the drain's read is out would be a causality violation).
#[test]
fn a_batch_published_between_the_drains_tail_load_and_its_head_store_waits_for_the_next_drain() {
    model(
        "a_batch_published_between_the_drains_tail_load_and_its_head_store_waits_for_the_next_drain",
        || window_model(DrainBy::Drain),
    );
}

/// The window model against the pop loop the bounded drain replaced (`while let Some(v) = pop()`, which reloads `tail`
/// when it catches up): loom must find the run where it takes batch B too (the chase).
#[test]
#[should_panic(expected = "the drain took a batch published after its tail load")]
fn the_pop_loop_takes_a_batch_published_mid_drain() {
    mutant(None, || window_model(DrainBy::PopLoop));
}

/// The window model against `drain_head_first_mutant` (the `head` store before the reads, compiled only under
/// `cfg(loom)`): loom must find batch C written into a slot of A the drain has not read yet (A (i)'s order).
#[test]
#[should_panic(expected = "Causality violation")]
fn a_drain_that_releases_head_before_reading_lets_the_producer_overwrite_a_slot() {
    mutant(None, || window_model(DrainBy::HeadFirst));
}

fn window_model(by: DrainBy) {
    let (mut tx, mut rx) = handoff::ring::<u32>(8);
    assert!(tx.push_all(&[1, 2, 3]));
    let loaded = Arc::new(loom::sync::atomic::AtomicBool::new(false));
    let seen = loaded.clone();
    let p = both_ways::spawn(move || {
        while !seen.load(Ordering::Acquire) {
            loom::thread::yield_now();
        }
        assert!(tx.push_all(&[4, 5, 6]), "B fits beside A");
        while !tx.push_all(&[7, 8, 9]) {
            loom::thread::yield_now();
        }
        tx
    });
    let first: Vec<u32> = match by {
        DrainBy::Drain => {
            let d = rx.drain();
            loaded.store(true, Ordering::Release);
            d.collect()
        }
        DrainBy::HeadFirst => {
            let d = rx.drain_head_first_mutant();
            loaded.store(true, Ordering::Release);
            d.collect()
        }
        DrainBy::PopLoop => {
            let mut got = vec![rx.pop().unwrap()];
            loaded.store(true, Ordering::Release);
            while let Some(v) = rx.pop() {
                got.push(v);
            }
            got
        }
    };
    assert_eq!(
        first,
        vec![1, 2, 3],
        "the drain took a batch published after its tail load"
    );
    let _tx = p.join().unwrap();
    assert_eq!(
        rx.drain().collect::<Vec<_>>(),
        vec![4, 5, 6, 7, 8, 9],
        "the next drain takes both batches whole"
    );
    assert_eq!(rx.drain().next(), None);
}
