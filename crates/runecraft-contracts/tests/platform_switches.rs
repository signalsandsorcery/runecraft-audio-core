//! Code for one operating system stays in that system's file (`linux.rs`, `macos.rs`, `windows.rs`, `unix.rs`), and a
//! shared file only chooses between them. `platform-switches.txt` says how many switches by system each source file
//! has: `cfg(…)`, `cfg_attr(…)` and `cfg!(…)` that name a system. A file with more fails this test, and so does one
//! with fewer, until its number is lowered: what was split stays split.
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

/// What a predicate says to name a system.
const SYSTEMS: [&str; 5] = [
    "unix",
    "windows",
    "target_os",
    "target_family",
    "target_vendor",
];
const COUNTS: &str = include_str!("platform-switches.txt");

/// The source without its comments and without what is inside its strings.
fn code(source: &str) -> String {
    let (mut out, mut rest) = (String::new(), source);
    while let Some(c) = rest.chars().next() {
        let prefix = rest.len() - rest.trim_start_matches(['b', 'c']).len();
        let raw = rest[prefix..].strip_prefix('r').map(|r| {
            let quote = r.trim_start_matches('#');
            (r.len() - quote.len(), quote)
        });
        let in_word = out.ends_with(|c: char| c.is_alphanumeric() || c == '_');
        let end = |text: &str, mark: &str| text.find(mark).map_or(text.len(), |at| at + mark.len());
        if rest.starts_with("//") {
            rest = &rest[rest.find('\n').unwrap_or(rest.len())..];
        } else if rest.starts_with("/*") {
            let (mut depth, mut at) = (1, 2);
            while depth > 0 && at < rest.len() {
                let (open, close) = (rest[at..].find("/*"), rest[at..].find("*/"));
                let Some(close) = close else {
                    at = rest.len();
                    break;
                };
                let opens = open.is_some_and(|open| open < close);
                at += 2 + if opens { open.unwrap_or(0) } else { close };
                depth = if opens { depth + 1 } else { depth - 1 };
            }
            rest = &rest[at..];
        } else if let Some((marks, quote)) = raw.filter(|(_, q)| !in_word && q.starts_with('"')) {
            rest = &quote[1 + end(&quote[1..], &format!("\"{}", "#".repeat(marks)))..];
        } else if c == '"' {
            let mut escaped = false;
            let close = rest[1..].find(|c| {
                let closes = c == '"' && !escaped;
                escaped = c == '\\' && !escaped;
                closes
            });
            rest = &rest[close.map_or(rest.len(), |at| at + 2)..];
        } else if let Some(quote) = ["'\"'", "'\\\"'", "'\\''", "'\\\\'"]
            .into_iter()
            .find(|quote| rest.starts_with(quote))
        {
            rest = &rest[quote.len()..];
        } else {
            out.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    out
}

/// How many switches by system a source has.
fn switches(source: &str) -> usize {
    let code = code(source);
    let words = |text: &str, wanted: &[&str]| {
        text.split(|c: char| !c.is_alphanumeric() && c != '_')
            .any(|word| wanted.contains(&word))
    };
    let mut count = 0;
    for (at, _) in code.match_indices("cfg") {
        let before = code[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_');
        let after = code[at + 3..].trim_start_matches("_attr");
        let after = after.trim_start_matches(['!', ' ']);
        if before || !after.starts_with('(') {
            continue;
        }
        let mut depth = 0;
        let close = after.find(|c| {
            depth += i32::from(c == '(') - i32::from(c == ')');
            depth == 0
        });
        count += usize::from(words(&after[..close.unwrap_or(after.len())], &SYSTEMS));
    }
    count
}

fn sources(folder: &Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(folder).expect("a source folder") {
        let path = entry.expect("a source file").path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|e| e == "rs") {
            found.push(path);
        }
    }
}

#[test]
fn no_file_has_other_switches_by_system_than_it_is_allowed() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for entry in std::fs::read_dir(&crates).expect("the crates") {
        sources(&entry.expect("a crate").path().join("src"), &mut files);
    }
    let mut counts = BTreeMap::new();
    for file in files {
        let source = std::fs::read_to_string(&file).expect("a source file");
        let name = file.strip_prefix(&crates).expect("a file of a crate");
        let name = name.to_string_lossy().replace('\\', "/");
        counts.insert(name, switches(&source));
    }
    let mut allowed = BTreeMap::new();
    for line in COUNTS.lines().filter(|line| !line.starts_with('#')) {
        let (count, name) = line.split_once(' ').expect("a count and a file");
        let count: usize = count.parse().expect("a count");
        allowed.insert(name.to_string(), count);
    }
    let mut wrong = String::new();
    let names: std::collections::BTreeSet<_> = counts.keys().chain(allowed.keys()).collect();
    for name in names {
        let of = |counts: &BTreeMap<String, usize>| counts.get(name).copied().unwrap_or(0);
        let (now, most) = (of(&counts), of(&allowed));
        let what = match now.cmp(&most) {
            std::cmp::Ordering::Greater => "put the new code into the file of its system",
            std::cmp::Ordering::Less => "lower its number in tests/platform-switches.txt",
            std::cmp::Ordering::Equal => continue,
        };
        let _ = writeln!(wrong, "{now} {name} (allowed: {most}): {what}");
    }
    assert!(wrong.is_empty(), "switches by system:\n{wrong}");
}

#[test]
fn switches_are_counted_and_nothing_else_is() {
    for (source, count) in [
        ("#[cfg(unix)] fn a() {}", 1),
        ("#![cfg(windows)]", 1),
        (
            "#[cfg(all(\n  not(loom),\n  target_os = \"linux\"\n))]\nmod a;",
            1,
        ),
        ("#[cfg_attr(windows, path = \"a.rs\")] mod a;", 1),
        ("if cfg!(target_os = \"macos\") || cfg! (unix) {}", 2),
        (
            "let c = '\"'; #[cfg(unix)] let d = '\\''; #[cfg(windows)] x",
            2,
        ),
        ("let a = r#\"\"#; #[cfg(unix)] b", 1),
        ("let a = \"\\\\\"; #[cfg(unix)] b", 1),
        ("/* a /* b */ c */ #[cfg(unix)] d", 1),
        ("#[cfg(loom)] #[cfg(test)] #[cfg(feature = \"unix\")] a", 0),
        ("#[cfg_attr(loom, path = \"windows.rs\")] mod a;", 0),
        ("// #[cfg(unix)]\n/// cfg!(windows)\nfn a() {}", 0),
        ("/* /* */ #[cfg(unix)] */ a", 0),
        (
            "\"#[cfg(unix)]\" r#\"\" #[cfg(unix)] \"# b\"\\\" cfg!(unix)\"",
            0,
        ),
        ("#[cfg(unixy)] my_cfg!(unix); mod windows; cfg unix", 0),
    ] {
        assert_eq!(switches(source), count, "{source}");
    }
}
