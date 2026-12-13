//! NUL-terminated UTF-16 strings, as the system functions take them.

#[cfg(target_arch = "x86_64")]
use std::os::windows::ffi::OsStrExt;
#[cfg(target_arch = "x86_64")]
use std::path::Path;

pub(crate) fn terminated(units: &[u16]) -> Vec<u16> {
    [units, &[0]].concat()
}

/// One allocation: a string has at most as many UTF-16 units as bytes.
pub(crate) fn from_str(text: &str) -> Vec<u16> {
    let mut wide = Vec::with_capacity(text.len() + 1);
    wide.extend(text.encode_utf16());
    wide.push(0);
    wide
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn from_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}
