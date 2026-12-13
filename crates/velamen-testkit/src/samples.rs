//! The samples built by `cargo xtask samples build`. Tests that need them are
//! `#[ignore]`d and fail without them rather than pass without checking anything.

use std::env;
use std::path::{Path, PathBuf};

/// `VELAMEN_SAMPLES`, which must be absolute, else `samples` in the Cargo target directory.
fn root() -> PathBuf {
    if let Some(dir) = env::var_os("VELAMEN_SAMPLES") {
        let dir = PathBuf::from(dir);
        assert!(
            dir.is_absolute(),
            "VELAMEN_SAMPLES must be an absolute path, not {}",
            dir.display()
        );
        return dir;
    }
    env::var_os("CARGO_TARGET_DIR")
        .map_or_else(
            || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"),
            PathBuf::from,
        )
        .join("samples")
}

/// `relative` in the samples directory, which must exist.
pub fn require(relative: impl AsRef<Path>) -> PathBuf {
    let path = root().join(relative);
    assert!(
        path.exists(),
        "{} is missing; build it with `cargo xtask samples build` or set \
         VELAMEN_SAMPLES",
        path.display()
    );
    path
}

/// The bytes of `relative` in the samples directory.
pub fn read(relative: impl AsRef<Path>) -> Vec<u8> {
    std::fs::read(require(relative)).unwrap()
}
