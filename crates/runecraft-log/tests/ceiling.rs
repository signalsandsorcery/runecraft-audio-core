//! At the file's hard ceiling (a rotation that cannot open its file), the drops are coalesced:
//! one `log.dropped` per source at once, the rest summed to the end; the loss records themselves are not counted
//! again, so the log never loops on its own loss (and stderr gets no 20/s stream).
use runecraft_log::{Config, Level, log};
#[path = "common/example_vocab.rs"]
mod example_vocab;
#[path = "common/scratch.rs"]
mod scratch;
use example_vocab::*;
use std::time::{Duration, Instant};

#[test]
fn drops_at_the_ceiling_are_coalesced_and_do_not_feed_themselves() {
    let home = scratch::home("runecraft-log-ceiling");
    let mut cfg = Config::new("core", &EXAMPLE);
    cfg.dir = Some(scratch::log_dir(&EXAMPLE, &home));
    cfg.levels =
        runecraft_log::parse_levels(&EXAMPLE, "info", runecraft_log::DEFAULT_LEVELS).unwrap();
    cfg.rotate_bytes = 4096;
    cfg.echo_stderr = false;
    let file = runecraft_log::install(cfg).unwrap().file.unwrap();
    // Every rotation's name is taken by a folder: each rotation fails.
    let stem = file.file_stem().unwrap().to_str().unwrap().to_string();
    for n in 1..=50 {
        std::fs::create_dir(file.with_file_name(format!("{stem}-{n}.log"))).unwrap();
    }
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(2) {
        for i in 0..200u32 {
            log!(CTL, Level::Info, "fill", i = i, pad = "x".repeat(80));
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    runecraft_log::shutdown();
    let size = std::fs::metadata(&file).unwrap().len();
    assert!(size <= 2 * 4096 + 1024, "the ceiling: {size}");
    let text = std::fs::read_to_string(&file).unwrap();
    let dropped: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("\"msg\":\"log.dropped\""))
        .collect();
    assert!(dropped.len() <= 4, "coalesced: {} records", dropped.len());
    let drops = runecraft_log::info().drops;
    assert!(drops > 1000, "{drops}");
}
