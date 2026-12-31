//! A fresh home for one test and a log folder in it, the same two levels down on every OS. On unix the folder is the one
//! [`runecraft_log::lab_dir`] derives from the home; Windows takes explicit folders only, so there it is made and given.
#![allow(unused_imports)] // (not every test names the folder types)

use std::path::{Path, PathBuf};

#[cfg(unix)]
pub use std::os::fd::{BorrowedFd as Folder, OwnedFd as OwnedFolder};
#[cfg(windows)]
pub use std::os::windows::io::{BorrowedHandle as Folder, OwnedHandle as OwnedFolder};

/// An empty folder of this process, by its canonical path.
pub fn home(tag: &str) -> PathBuf {
    let home = std::env::temp_dir().join(format!("{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    let home = std::fs::canonicalize(home).unwrap();
    // Windows answers in the extended form, which an explicit folder is not given in.
    PathBuf::from(home.to_string_lossy().trim_start_matches(r"\\?\"))
}

/// The folder of `core`'s log below `home`, held.
#[cfg(unix)]
pub fn log_dir(v: &'static runecraft_log::Vocab, home: &Path) -> (OwnedFolder, PathBuf) {
    runecraft_log::lab_dir(v, home, "core").unwrap()
}
#[cfg(windows)]
pub fn log_dir(v: &'static runecraft_log::Vocab, home: &Path) -> (OwnedFolder, PathBuf) {
    let dir = home.join("Library").join("Logs").join(v.folder.unwrap());
    let dir = dir.join("core");
    std::fs::create_dir_all(&dir).unwrap();
    runecraft_ipc::process::windows::resolve_explicit_dir(&dir).unwrap()
}
