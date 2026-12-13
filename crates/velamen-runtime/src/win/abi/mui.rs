//! `RtlGetFileMUIPath`, which `GetFileMUIPath` calls, measured on build 26300.
//!
//! A call that finds a file writes the language when the caller's buffer holds it with its
//! terminator, and the path when its buffer does; otherwise it reports the path's length with
//! the terminator and still succeeds. It leaves the lengths it was given alone otherwise, and
//! moves the enumerator on only when both buffers are given. Past the last file it fails with
//! `STATUS_NO_MORE_FILES` and writes only the enumerator; any other failure writes nothing.

use windows_sys::Win32::Foundation::{STATUS_NO_MORE_FILES, STATUS_SUCCESS};
use windows_sys::core::NTSTATUS;

use super::entry::entry;
use super::out::{buffer, copy_terminated};
use super::text::Char;
use crate::win::file_service::FileService;
use crate::win::mui::paths;
use crate::win::outcome::Outcome;
use crate::win::sys::version::RtlGetFileMUIPath;

/// # Safety
///
/// Called through the Windows ABI with the arguments `RtlGetFileMUIPath` defines.
#[must_use]
pub(crate) unsafe extern "system" fn rtl_get_file_mui_path(
    flags: u32,
    path: *const u16,
    language: *mut u16,
    language_len: *mut u32,
    mui_path: *mut u16,
    mui_path_len: *mut u32,
    enumerator: *mut u64,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        RtlGetFileMUIPath::intercepted(
            flags,
            path,
            language,
            language_len,
            mui_path,
            mui_path_len,
            enumerator,
        )
    };
    entry(call, |service: &FileService, call| {
        // Windows judges missing arguments itself.
        if language_len.is_null() || mui_path_len.is_null() || enumerator.is_null() {
            return call.pass();
        }
        // SAFETY: the ABI passes null or a terminated path.
        let Some(units) = (unsafe { u16::units(path) }) else {
            return call.pass();
        };
        // SAFETY: the ABI passes readable and writable lengths and enumerator.
        let language_capacity = unsafe { language_len.read_unaligned() };
        // SAFETY: as above.
        let path_capacity = unsafe { mui_path_len.read_unaligned() };
        // SAFETY: as above.
        let cursor = unsafe { enumerator.read_unaligned() };
        // SAFETY: the ABI passes null or a buffer of the length given.
        let language_buffer = unsafe { buffer(language, language_capacity as usize) };
        let named = language_buffer.as_deref().and_then(|units| {
            let end = units.iter().position(|&unit| unit == 0)?;
            units.get(..end).filter(|named| !named.is_empty())
        });
        let next = match paths::next(service, flags, units, named, cursor) {
            Outcome::PassThrough => return call.pass(),
            Outcome::Fail(status) => return call.fail(status),
            Outcome::Done(next) => next,
        };
        if next.found.is_none() || !language.is_null() && !mui_path.is_null() {
            // SAFETY: as above.
            unsafe { enumerator.write_unaligned(next.enumerator) };
        }
        let Some((name, found)) = next.found else {
            return call.done(STATUS_NO_MORE_FILES);
        };
        if let Some(buffer) = language_buffer.filter(|buffer| buffer.len() > name.len()) {
            copy_terminated(&name, buffer);
        }
        // SAFETY: the ABI passes null or a buffer of the length given.
        match unsafe { buffer(mui_path, path_capacity as usize) } {
            Some(buffer) if buffer.len() > found.len() => {
                copy_terminated(&found, buffer);
            }
            _ => {
                let needed = u32::try_from(found.len() + 1).unwrap_or(u32::MAX);
                // SAFETY: as above.
                unsafe { mui_path_len.write_unaligned(needed) };
            }
        }
        call.done(STATUS_SUCCESS)
    })
}
