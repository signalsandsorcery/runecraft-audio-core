# Third-party sources

Nothing third-party is committed to this repository. The build fetches, at pinned revisions:

- the crates.io dependencies, at the versions in `Cargo.lock`.

The direct dependencies of the published crates are `libc`, `windows-sys` on Windows, and `sha2` in `runecraft-log` on every
system except macOS. `loom` is used only by the concurrency tests.
