//! The golden rig: every byte the log puts on disk, on a child's command line or environment, or accepts as a level
//! spec, as one text, for a vocabulary. One installed drainer per process, so one call per test binary. The inputs are
//! built from the vocabulary's own words (by nibble and by row), so two vocabularies give texts that differ only in
//! their words. Run-dependent parts are normalised: `ts`, `mono`, `pid` and the file's UTC stamp.
#![allow(dead_code)]

use runecraft_log::{Config, Level, RtLog, Value, Vocab, log};
use std::fmt::Write as _;

use super::scratch;

fn free(_: scratch::Folder<'_>) -> Option<u64> {
    Some(100 << 30)
}

pub const SALT: &str = "00112233445566778899aabbccddeeff";

fn norm_line(l: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}"));
    let ts = v["ts"].as_str().unwrap().to_string();
    let mono = v["mono"].to_string();
    let pid = v["pid"].to_string();
    l.replacen(&format!("\"ts\":\"{ts}\""), "\"ts\":\"TS\"", 1)
        .replacen(&format!("\"mono\":{mono}"), "\"mono\":0", 1)
        .replacen(&format!("\"pid\":{pid}"), "\"pid\":0", 1)
}

/// A path as the golden text writes it, with `/` on every OS.
fn slashes(p: std::borrow::Cow<'_, str>) -> String {
    if cfg!(windows) {
        p.replace('\\', "/")
    } else {
        p.into_owned()
    }
}

/// The golden text of `v`, from a drainer installed in this process (`tag` names the scratch home).
pub fn golden_text(v: &'static Vocab, tag: &str) -> String {
    let w = |i: usize| v.areas[i];
    let home = scratch::home(&format!("{tag}-golden"));
    let mut out = String::new();

    // The folder, and the session's file name (its UTC stamp normalised).
    let (fd, dir) = scratch::log_dir(v, &home);
    writeln!(
        out,
        "dir {}",
        slashes(dir.strip_prefix(&home).unwrap().to_string_lossy())
    )
    .unwrap();
    let mut cfg = Config::new("core", v);
    cfg.dir = Some((fd, dir.clone()));
    cfg.levels = runecraft_log::parse_levels(v, "trace", runecraft_log::DEFAULT_LEVELS).unwrap();
    cfg.salt = Some(SALT.into());
    cfg.free_bytes = free;
    cfg.echo_stderr = false;
    let inst = runecraft_log::install(cfg).unwrap();
    let file = inst.file.clone().unwrap();
    let name = file.file_name().unwrap().to_string_lossy().into_owned();
    let stamp = name
        .strip_prefix("core-")
        .and_then(|r| r.strip_suffix(&format!("-{}.log", std::process::id())))
        .expect("<comp>-<UTC>-<pid>.log");
    assert!(
        stamp.len() == 16 && stamp.ends_with('Z') && stamp.as_bytes()[8] == b'T',
        "{stamp}"
    );
    writeln!(
        out,
        "file core-<UTC>-<pid>.log ({} stamp chars)",
        stamp.len()
    )
    .unwrap();

    // The children's flag and environment.
    assert!(runecraft_log::set_child_log_dir(dir.join("child")));
    for a in runecraft_log::child_args() {
        writeln!(
            out,
            "child arg {}",
            slashes(
                a.to_string_lossy()
                    .replace(&*home.to_string_lossy(), "<HOME>")
                    .into()
            )
        )
        .unwrap();
    }
    for (k, val) in runecraft_log::with_child_env(vec![
        (v.env_levels.into(), "old".into()),
        ("KEEP".into(), "1".into()),
    ]) {
        writeln!(
            out,
            "child env {}={}",
            k.to_string_lossy(),
            val.to_string_lossy()
        )
        .unwrap();
    }

    // The records: one per area (its word and its nibble), every value kind, the corr, the name hash.
    let t = std::thread::Builder::new()
        .name("golden".into())
        .spawn(move || {
            for i in 0..16u8 {
                let a = runecraft_log::Area::from_u8(i).expect("16 areas");
                log!(a, Level::Info, "golden.area", nibble = u64::from(i));
            }
            let _c = runecraft_log::CorrScope::enter(Some("i-42"));
            log!(
                v.area(v.areas[6]).unwrap(),
                Level::Warn,
                "golden.values",
                u = 7u64,
                i = -3i64,
                f = 1.5f64,
                nan = f64::NAN,
                b = true,
                s = "quote \" back \\ tab \t nl \n ctl \u{1} é",
                name = Value::hashed("My Plugin"),
                none = Value::Null,
            );
        })
        .unwrap();
    t.join().unwrap();
    let chain_block = v.events.iter().position(|e| e.name == "chain.block");
    let mut rt = RtLog::new("golden-rt").expect("a ring");
    for c in 0..v.events.len() as u16 {
        rt.event(
            c,
            if Some(c as usize) == chain_block {
                runecraft_log::corr_hash("r:7")
            } else {
                0
            },
            [1, 2, 3, 4, 5],
        );
    }
    drop(rt);
    runecraft_log::shutdown();

    let text = std::fs::read_to_string(&file).unwrap();
    let names: Vec<&str> = v.events.iter().map(|e| e.name).collect();
    for l in text.lines() {
        let j: serde_json::Value = serde_json::from_str(l).unwrap();
        let msg = j["msg"].as_str().unwrap();
        if msg.starts_with("golden.") || names.contains(&msg) {
            writeln!(out, "line {}", norm_line(l)).unwrap();
        }
    }

    // The level grammar, all or nothing, and `describe`.
    for spec in [
        String::new(),
        "trace".into(),
        "off".into(),
        format!("info,{}=debug", w(4)),
        format!("{}=trace,{}=info,{}=error", w(6), w(11), w(12)),
        "all=debug".into(),
        format!("{}=trace, {}=warn", w(0), w(1)),
        "nope=debug".into(),
        format!("{}=loud", w(6)),
        w(6).into(),
        "=info".into(),
        "info,,debug".into(),
        format!("{}=info", w(11).to_uppercase()),
    ] {
        match runecraft_log::parse_levels(v, &spec, runecraft_log::DEFAULT_LEVELS) {
            Ok(word) => writeln!(
                out,
                "spec {spec:?} ok {word:016x} {}",
                runecraft_log::describe(v, word)
            )
            .unwrap(),
            Err(e) => writeln!(out, "spec {spec:?} refused {e}").unwrap(),
        }
    }
    let long = "a".repeat(runecraft_log::MAX_SPEC_BYTES + 1);
    writeln!(
        out,
        "spec <{} bytes> {:?}",
        long.len(),
        runecraft_log::parse_levels(v, &long, 0).err()
    )
    .unwrap();
    for i in 0..16u8 {
        let a = runecraft_log::Area::from_u8(i).unwrap();
        let word = runecraft_log::with_level(runecraft_log::DEFAULT_LEVELS, a, Level::Trace);
        writeln!(
            out,
            "area {i} {} {}",
            v.area_name(a),
            runecraft_log::describe(v, word)
        )
        .unwrap();
        assert_eq!(v.area(v.area_name(a)), Some(a));
        assert_eq!(runecraft_log::level_of(word, a), Level::Trace);
    }
    assert_eq!(runecraft_log::Area::from_u8(16), None);
    for l in runecraft_log::LEVELS {
        writeln!(out, "level {} {}", l as u8, l.name()).unwrap();
    }

    // The name hash and the correlation id's vectors.
    let salt = runecraft_log::parse_salt(SALT).unwrap();
    for s in ["My Plugin", "", "/Library/Audio/Plug-Ins/VST3/X.vst3", "é"] {
        writeln!(out, "hash {s:?} {}", runecraft_log::hash_keyed(&salt, s)).unwrap();
    }
    for c in [
        "i-42",
        "r:7",
        "",
        "a b",
        &"x".repeat(64),
        &"x".repeat(65),
        "ü",
    ] {
        writeln!(
            out,
            "corr {c:?} ok {} hash {:016x}",
            runecraft_log::corr_ok(c),
            runecraft_log::corr_hash(c)
        )
        .unwrap();
    }
    writeln!(out, "flag {}", runecraft_log::CHILD_LOG_DIR_FLAG).unwrap();
    writeln!(out, "subdir {}", v.folder.unwrap()).unwrap();
    for e in v.events {
        writeln!(
            out,
            "event {} {} {} {:?}",
            e.name,
            v.area_name(e.area),
            e.level.name(),
            e.fields
        )
        .unwrap();
    }
    let _ = std::fs::remove_dir_all(&home);
    out
}

/// `got` against the golden text, line by line (the first different line named).
pub fn assert_golden(got: &str, want: &str) {
    let (g, w): (Vec<&str>, Vec<&str>) = (got.lines().collect(), want.lines().collect());
    for (i, (a, b)) in g.iter().zip(&w).enumerate() {
        assert_eq!(a, b, "golden line {i}");
    }
    assert_eq!(g.len(), w.len(), "golden line count");
}
