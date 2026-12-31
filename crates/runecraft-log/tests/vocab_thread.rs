//! The re-entry guard of `flush_bounded` knows the drainer by the installed vocabulary's thread name, not by a literal:
//! a flush asked on a thread with that name returns at once without flushing (the drainer can never
//! wait for itself), and one asked on any other thread flushes. The flush interval is a minute, so nothing else
//! flushes in between. The mutant `--cfg mutant_drainer_thread_literal` (a literal name) must fail it.
#[path = "common/example_vocab.rs"]
mod example_vocab;
#[path = "common/scratch.rs"]
mod scratch;

use example_vocab::*;
use runecraft_log::{Config, Level, log};
use std::time::{Duration, Instant};

#[test]
fn the_drainer_is_known_by_the_vocabularys_thread_name() {
    let home = scratch::home("runecraft-log-vocab-thread");
    let mut cfg = Config::new("core", &EXAMPLE);
    cfg.dir = Some(scratch::log_dir(&EXAMPLE, &home));
    cfg.levels =
        runecraft_log::parse_levels(&EXAMPLE, "info", runecraft_log::DEFAULT_LEVELS).unwrap();
    cfg.flush_every = Duration::from_secs(60);
    cfg.echo_stderr = false;
    let file = runecraft_log::install(cfg).unwrap().file.unwrap();
    assert_ne!(
        EXAMPLE.thread, "log",
        "the vocabulary's name is not the neutral default"
    );
    let has = |m: &str| std::fs::read_to_string(&file).unwrap().contains(m);

    log!(CTL, Level::Info, "vocab.thread.first");
    let named = std::thread::Builder::new()
        .name(EXAMPLE.thread.into())
        .spawn(|| {
            let t = Instant::now();
            runecraft_log::flush_bounded(Duration::from_secs(5));
            t.elapsed()
        })
        .unwrap()
        .join()
        .unwrap();
    assert!(
        named < Duration::from_millis(50),
        "the guard returned at once: {named:?}"
    );
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        !has("vocab.thread.first"),
        "a flush on the drainer's name must not flush"
    );

    let other = std::thread::Builder::new()
        .name("log".into())
        .spawn(|| runecraft_log::flush_bounded(Duration::from_secs(5)))
        .unwrap();
    other.join().unwrap();
    assert!(
        has("vocab.thread.first"),
        "a flush on another thread flushes"
    );
    runecraft_log::shutdown();
    let _ = std::fs::remove_dir_all(&home);
}
