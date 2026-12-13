//! Host queries the stable standard library does not provide.
#![cfg_attr(not(windows), forbid(unsafe_code))]
#![cfg_attr(windows, deny(unsafe_code))]

use std::fs::Metadata;
use std::io;
use std::path::Path;

#[cfg_attr(
    windows,
    path = "windows.rs",
    expect(
        unsafe_code,
        reason = "the Win32 calls that the standard library does not wrap"
    )
)]
#[cfg_attr(unix, path = "unix.rs")]
mod sys;

/// Equal for every name that reaches one file, such as its hard links, and different for files
/// that exist at the same time.
///
/// On Windows this is the 128-bit file ID: the 64-bit file index is not unique on `ReFS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    volume: u64,
    file: sys::Identifier,
}

impl FileId {
    /// `Some` on Unix, `None` on Windows, where [`FileId::of_path`] has to query it.
    #[must_use]
    pub fn from_metadata(metadata: &Metadata) -> Option<Self> {
        sys::from_metadata(metadata)
    }

    /// Does not follow a final symbolic link (on Windows, any reparse point). Pass only regular
    /// files or directories: opening a pipe or device may block or have side effects.
    ///
    /// # Errors
    ///
    /// Fails when `path` cannot be opened, and on Windows when its file system reports no
    /// 128-bit file ID.
    pub fn of_path(path: &Path) -> io::Result<Self> {
        sys::file_id(path)
    }
}

/// The machine Windows runs on natively, as an `IMAGE_FILE_MACHINE_*` value, also from an
/// emulated process (unlike `PROCESSOR_ARCHITECTURE`).
///
/// # Errors
///
/// Fails when Windows cannot answer, and with [`io::ErrorKind::Unsupported`] on other hosts.
pub fn native_machine() -> io::Result<u16> {
    sys::native_machine()
}
