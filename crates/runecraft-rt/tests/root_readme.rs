//! The repository's README shows real code: its one `rust` block is, byte for byte, `examples/meter_ring.rs`, which
//! `cargo test` builds. Change the example, then paste it into the README.
#![forbid(unsafe_code)]
// A test of the README, never on a realtime thread: a realtime clippy list does not bind it.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::path::Path;

const EXAMPLE: &str = include_str!("../examples/meter_ring.rs");

#[test]
fn the_repository_readme_shows_the_example() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if !root.join("Cargo.toml").is_file() {
        return; // The crate alone, as a registry unpacks it: there is no repository README to check.
    }
    let readme =
        std::fs::read_to_string(root.join("README.md")).expect("the repository's README.md");
    let blocks = readme.lines().filter(|l| l.starts_with("```rust")).count();
    assert_eq!(blocks, 1, "a new rust block needs a check of its own");
    assert!(
        readme.contains(&format!("\n```rust\n{EXAMPLE}```\n")),
        "README.md's rust block is not examples/meter_ring.rs byte for byte"
    );
}
