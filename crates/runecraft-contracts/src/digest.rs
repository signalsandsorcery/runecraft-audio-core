//! A content digest a host computes for bytes it hands to its application (a plugin's state blob), injected by the
//! application, so the host carries no hash implementation of its own.

use alloc::string::String;

/// SHA-256 of a byte string, as the application implements it.
pub trait StateHasher: Send + Sync {
    /// The SHA-256 of `bytes` as 64 lowercase hex digits, or an empty string when this hasher has none (the
    /// application then hashes the bytes itself).
    fn sha256_hex(&self, bytes: &[u8]) -> String;
}

impl core::fmt::Debug for dyn StateHasher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("dyn StateHasher")
    }
}

/// No digest: every hash is empty.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoStateHash;

impl StateHasher for NoStateHash {
    fn sha256_hex(&self, _bytes: &[u8]) -> String {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn no_state_hash_is_empty() {
        let h: &dyn StateHasher = &NoStateHash;
        assert_eq!(h.sha256_hex(b"abc"), "");
        assert_eq!(format!("{h:?}"), "dyn StateHasher");
    }
}
