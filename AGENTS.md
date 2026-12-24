# Notes for agents and contributors

The floor: shared contracts, realtime primitives, process isolation and realtime-safe logging, in five crates.

Read [README.md](README.md) first: it says what exists today and what is planned. Do not use or document a planned API.

## Rules

- **The audio callback never allocates, frees, locks, waits or makes a system call.** Build what it needs beforehand and hand it over.
- **`runecraft-contracts` has no dependencies and no unsafe code.** Neither has `runecraft-log` any unsafe code.
- **No audio processing, no files, no async runtime.**
- **It depends on no other component.**
- **A change comes with the test that fails without it.**

## Before you push

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
cargo test --workspace --locked --no-fail-fast -- --test-threads 2
```

These are the commands of [the CI workflow](.github/workflows/ci.yml). `rust-toolchain.toml` pins the Rust version, and `rustup` installs it on first use.

On Windows, CI runs the tests of three crates only:

```sh
cargo test -p runecraft-ipc -p runecraft-log -p runecraft-rt --locked --no-fail-fast -- --test-threads 2
```
