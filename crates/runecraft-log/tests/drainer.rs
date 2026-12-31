//! The log end to end through the one installed drainer (one per process, so one test): the session's file, the
//! schema, levels and their expiry, the realtime ring, flush on error, the bounded flush, disk-low stop and resume,
//! drops of a full queue, and `session.end` at shutdown.
use runecraft_log::{Config, Level, RtLog, Value, log};
#[path = "common/example_vocab.rs"]
mod example_vocab;
#[path = "common/scratch.rs"]
mod scratch;
use example_vocab::*;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static FREE: AtomicU64 = AtomicU64::new(100 << 30);

fn free(_: scratch::Folder<'_>) -> Option<u64> {
    Some(FREE.load(Ordering::Relaxed))
}

fn lines(p: &Path) -> Vec<serde_json::Value> {
    let text = std::fs::read_to_string(p).unwrap();
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect()
}

fn wait_for(p: &Path, what: impl Fn(&[serde_json::Value]) -> bool) -> Vec<serde_json::Value> {
    let t = Instant::now();
    loop {
        let v = lines(p);
        if what(&v) {
            return v;
        }
        assert!(
            t.elapsed() < Duration::from_secs(5),
            "timed out; have {v:#?}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn msgs(v: &[serde_json::Value]) -> Vec<String> {
    v.iter()
        .map(|l| l["msg"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn one_session_through_the_drainer() {
    let home = scratch::home("runecraft-log-drainer");
    let mut cfg = Config::new("core", &EXAMPLE);
    cfg.dir = Some(scratch::log_dir(&EXAMPLE, &home));
    cfg.levels =
        runecraft_log::parse_levels(&EXAMPLE, "info,sound=debug", runecraft_log::DEFAULT_LEVELS)
            .unwrap();
    cfg.free_bytes = free;
    cfg.disk_every = Duration::from_millis(20);
    cfg.echo_stderr = false;
    let inst = runecraft_log::install(cfg).unwrap();
    let file = inst.file.clone().unwrap();
    assert!(file.starts_with(home.join("Library/Logs/Example App/core")));
    assert_eq!(inst.previous, None);
    assert!(
        runecraft_log::install(Config::new("core", &EXAMPLE)).is_err(),
        "once per process"
    );

    // session.start is the first line, written at install.
    let v = wait_for(&file, |v| !v.is_empty());
    assert_eq!(v[0]["msg"], "session.start");
    for k in [
        "ts", "mono", "level", "area", "thread", "seq", "pid", "comp", "corr", "msg", "fields",
    ] {
        assert!(v[0].get(k).is_some(), "the record schema: {k}");
    }
    assert_eq!(v[0]["comp"], "core");
    assert_eq!(v[0]["pid"], std::process::id());

    // Levels: info on, debug off (wire); a debug record is never formatted.
    log!(NET, Level::Debug, "never", x = 1u32);
    {
        let _c = runecraft_log::CorrScope::enter(Some("i-42"));
        log!(
            NET,
            Level::Info,
            "wire.call",
            method = "transport.play",
            ms = 1.5f64,
            track = Value::hashed("Secret Track")
        );
    }
    // An error flushes at once (no 250 ms wait).
    log!(CTL, Level::Error, "boom", code = -32603i64);
    let v = wait_for(&file, |v| msgs(v).contains(&"boom".to_string()));
    let m = msgs(&v);
    assert!(!m.contains(&"never".to_string()));
    let call = v.iter().find(|l| l["msg"] == "wire.call").unwrap();
    assert_eq!(call["corr"], "i-42");
    assert_eq!(call["fields"]["method"], "transport.play");
    assert!(call["fields"]["track"].as_str().unwrap().starts_with("h:"));
    assert!(
        !std::fs::read_to_string(&file).unwrap().contains("Secret"),
        "names are hashed"
    );
    let seqs: Vec<u64> = v.iter().map(|l| l["seq"].as_u64().unwrap()).collect();
    assert!(
        seqs.windows(2).all(|w| w[1] == w[0] + 1),
        "seq is dense: {seqs:?}"
    );

    // The realtime ring: registered with the drainer, pulled within 50 ms + a flush.
    let mut rt = RtLog::new("audio").expect("a drainer runs");
    rt.event(
        code::ADOPT,
        runecraft_log::corr_hash("i-42"),
        [7, 1024, 0, 0, 0],
    );
    rt.event(code::BLOCK, 0, [1, 2, 3, 0, 0]); // trace: off for sound=debug
    runecraft_log::flush_bounded(Duration::from_secs(2));
    let v = lines(&file);
    let adopt = v.iter().find(|l| l["msg"] == "ev.adopt").expect("adopt");
    assert_eq!(adopt["thread"], "audio");
    assert_eq!(adopt["fields"]["generation"], 7);
    assert_eq!(adopt["fields"]["frame"], 1024);
    assert!(adopt["fields"]["corrHash"].is_string());
    assert!(!msgs(&v).contains(&"ev.block".to_string()));
    drop(rt);

    // system.setLog with an expiry: trace now, the launch levels again after it.
    runecraft_log::set_levels(
        runecraft_log::uniform(Level::Trace),
        Some(Duration::from_millis(200)),
    );
    assert!(runecraft_log::enabled(NET, Level::Trace));
    let i = runecraft_log::info();
    assert!(i.expires_in_ms.is_some());
    assert_eq!(i.file.as_deref(), Some(file.as_path()));
    let v = wait_for(&file, |v| {
        v.iter()
            .any(|l| l["msg"] == "log.levels" && l["fields"]["reason"] == "expired")
    });
    assert!(!runecraft_log::enabled(NET, Level::Debug));
    assert!(runecraft_log::enabled(SOUND, Level::Debug));
    assert!(msgs(&v).contains(&"log.levels".to_string()));

    // A full queue drops and counts; the caller never blocks.
    let t = Instant::now();
    for i in 0..50_000u32 {
        log!(CTL, Level::Info, "flood", i = i);
    }
    assert!(t.elapsed() < Duration::from_secs(5));
    runecraft_log::flush_bounded(Duration::from_secs(2));

    // Disk low: one log.stopped, nothing written while stopped, log.resumed above the ceiling.
    FREE.store(1 << 30, Ordering::Relaxed);
    wait_for(&file, |v| v.iter().any(|l| l["msg"] == "log.stopped"));
    assert!(runecraft_log::info().stopped);
    let n = lines(&file).len();
    log!(CTL, Level::Error, "while stopped");
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(lines(&file).len(), n, "nothing written below the floor");
    FREE.store(10 << 30, Ordering::Relaxed);
    let v = wait_for(&file, |v| v.iter().any(|l| l["msg"] == "log.resumed"));
    let stopped = v.iter().find(|l| l["msg"] == "log.stopped").unwrap();
    assert_eq!(stopped["fields"]["reason"], "diskLow");

    runecraft_log::shutdown();
    let v = lines(&file);
    assert_eq!(v.last().unwrap()["msg"], "session.end");
    let m = msgs(&v);
    let drops = runecraft_log::info().drops;
    if drops > 0 {
        assert!(
            m.contains(&"log.dropped".to_string()),
            "drops are written: {drops}"
        );
    }
    assert!(!m.contains(&"while stopped".to_string()));
}
