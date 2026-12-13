//! ntdll's existence check and path searches: `RtlDoesFileExists_U`, `RtlDosSearchPath_U` and
//! `RtlDosSearchPath_Ustr`, which kernelbase's `SearchPathW` calls. They query each name inside
//! ntdll, where no hook sees it. A search that looks up a name the package owns therefore
//! checks every name in Windows' order against the merged view: Windows searching first would
//! find a later directory's file before an earlier package one. A name the package does not own
//! is searched by the original alone, given a search path of that one directory, and a name the
//! package has is completed by the function Windows completes a found name with.

use std::ptr;

use velamen_path::units::SEMICOLON;
use velamen_path::{SearchForm, is_searched};
use windows_sys::Win32::Foundation::{
    STATUS_NAME_TOO_LONG, STATUS_NO_SUCH_FILE, STATUS_SUCCESS, UNICODE_STRING,
};
use windows_sys::core::NTSTATUS;

use super::entry::entry;
use super::out::Out;
use super::text::{Char, counted_units};
use crate::win::dll_search::{candidates, exists_on_disk};
use crate::win::file_service::{FileService, counted_string};
use crate::win::sys::files::{RtlDoesFileExists_U, RtlDosSearchPath_U, RtlDosSearchPath_Ustr};
use crate::win::wide::terminated;

/// `RTL_DOS_SEARCH_PATH_FLAG_APPLY_ISOLATION_REDIRECTION`: a relative name is looked up in the
/// activation context first.
const ISOLATION_REDIRECTION: u32 = 0x1;
/// `RTL_DOS_SEARCH_PATH_FLAG_DISALLOW_DOT_RELATIVE_PATH_SEARCH`.
const SKIP_DOT_RELATIVE: u32 = 0x2;
/// `RTL_DOS_SEARCH_PATH_FLAG_APPLY_DEFAULT_EXTENSION_WHEN_NOT_RELATIVE_PATH_EVEN_IF_FILE_HAS_EXTENSION`.
const EXTENSION_ALWAYS: u32 = 0x4;
/// Any other flag fails the call before a name is looked up (measured).
const FLAGS: u32 = ISOLATION_REDIRECTION | SKIP_DOT_RELATIVE | EXTENSION_ALWAYS;
/// A search path of one empty directory, which stands for the name alone.
const CURRENT_DIRECTORY: &[u16] = &[SEMICOLON];

#[link(name = "ntdll.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    /// What `RtlDosSearchPath_U` returns for the name it found.
    fn RtlGetFullPathName_U(
        name: *const u16,
        size: u32,
        buffer: *mut u16,
        file_part: *mut *mut u16,
    ) -> u32;
    /// What `RtlDosSearchPath_Ustr` completes the name it found with.
    fn RtlGetFullPathName_UstrEx(
        name: *const UNICODE_STRING,
        static_string: *mut UNICODE_STRING,
        dynamic_string: *mut UNICODE_STRING,
        string_used: *mut *mut UNICODE_STRING,
        file_part_prefix: *mut usize,
        name_invalid: *mut u8,
        path_type: *mut i32,
        bytes_required: *mut usize,
    ) -> NTSTATUS;
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `RtlDoesFileExists_U` defines.
#[must_use]
pub(crate) unsafe extern "system" fn rtl_does_file_exists_u(path: *const u16) -> u8 {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { RtlDoesFileExists_U::intercepted(path) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        let Some(path) = (unsafe { u16::units(path) }) else {
            return call.pass();
        };
        match service.exists(path, true) {
            Some(exists) => call.done(u8::from(exists)),
            None => call.pass(),
        }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `RtlDosSearchPath_U` defines.
#[must_use]
pub(crate) unsafe extern "system" fn rtl_dos_search_path_u(
    path: *const u16,
    name: *const u16,
    extension: *const u16,
    size: u32,
    buffer: *mut u16,
    file_part: *mut *mut u16,
) -> u32 {
    // SAFETY: the entry passes its caller's arguments on.
    let call =
        unsafe { RtlDosSearchPath_U::intercepted(path, name, extension, size, buffer, file_part) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or NUL-terminated strings.
        let (Some(search_path), Some(units)) =
            (unsafe { u16::units(path) }, unsafe { u16::units(name) })
        else {
            return call.pass();
        };
        // SAFETY: the caller's buffer and file part are Windows' to fill; the name is
        // NUL-terminated.
        let complete =
            |found: *const u16| unsafe { RtlGetFullPathName_U(found, size, buffer, file_part) };
        if !is_searched(units, false) {
            return match service.exists(units, true) {
                Some(true) => call.done(complete(name)),
                Some(false) => call.done(0),
                None => call.pass(),
            };
        }
        // SAFETY: the ABI passes null or a NUL-terminated extension.
        let default_extension = unsafe { u16::units(extension) }.unwrap_or_default();
        let Some(candidates) = candidates(
            service,
            SearchForm::Terminated,
            search_path,
            units,
            default_extension,
        ) else {
            return call.pass();
        };
        for candidate in candidates {
            let found = match candidate.exists {
                Some(true) => complete(terminated(&candidate.name).as_ptr()),
                Some(false) => 0,
                // To this search, an empty search path is one empty directory.
                None => {
                    let directory = terminated(candidate.directory);
                    // SAFETY: the directory is NUL-terminated, and the other arguments are
                    // the caller's.
                    unsafe {
                        RtlDosSearchPath_U::call(
                            directory.as_ptr(),
                            name,
                            extension,
                            size,
                            buffer,
                            file_part,
                        )
                    }
                }
            };
            if found != 0 {
                return call.done(found);
            }
        }
        call.done(0)
    })
}

/// A call of `RtlDosSearchPath_Ustr`, whose outputs it clears before it looks for anything.
/// The pointers are the caller's, as the ABI passes them: each output is null or writable.
struct CountedSearch {
    flags: u32,
    name: *const UNICODE_STRING,
    extension: *const UNICODE_STRING,
    static_string: *mut UNICODE_STRING,
    dynamic_string: *mut UNICODE_STRING,
    full_name: *mut *mut UNICODE_STRING,
    file_part_size: *mut usize,
    length_needed: *mut usize,
}

impl CountedSearch {
    /// The original, given `path` for the caller's search path.
    fn original(&self, path: &UNICODE_STRING) -> NTSTATUS {
        // SAFETY: the arguments but `path` are the caller's.
        unsafe {
            RtlDosSearchPath_Ustr::call(
                self.flags,
                path,
                self.name,
                self.extension,
                self.static_string,
                self.dynamic_string,
                self.full_name,
                self.file_part_size,
                self.length_needed,
            )
        }
    }

    fn clear(&self) {
        // SAFETY: the output is null or writable.
        unsafe { Out::new(self.full_name) }.set(ptr::null_mut());
        // SAFETY: as above.
        unsafe { Out::new(self.file_part_size) }.set(0);
        // SAFETY: as above.
        unsafe { Out::new(self.length_needed) }.set(0);
        // SAFETY: as above.
        unsafe { Out::new(self.dynamic_string) }.set(UNICODE_STRING::default());
    }

    /// Fills the outputs for the name found, as Windows does.
    fn complete(&self, name: &[u16]) -> NTSTATUS {
        let Ok(name) = counted_string(name) else {
            return STATUS_NAME_TOO_LONG;
        };
        let mut path_type = 0;
        // SAFETY: the name outlives the call, and the outputs are the caller's, which the
        // original passes on unchanged.
        let status = unsafe {
            RtlGetFullPathName_UstrEx(
                &raw const name,
                self.static_string,
                self.dynamic_string,
                self.full_name,
                self.file_part_size,
                ptr::null_mut(),
                &raw mut path_type,
                self.length_needed,
            )
        };
        if status >= 0 { STATUS_SUCCESS } else { status }
    }

    /// Looks `name` up as it is, then with `extension` unless it has one of its own; `None`
    /// when the package owns neither name.
    fn as_is(&self, service: &FileService, name: &[u16], extension: &[u16]) -> Option<NTSTATUS> {
        let extended = (!extension.is_empty()
            && (self.flags & EXTENSION_ALWAYS != 0 || SearchForm::Counted.takes_extension(name)))
        .then(|| {
            let extended = [name, extension].concat();
            let exists = service.exists(&extended, true);
            (extended, exists)
        });
        let exists = service.exists(name, true);
        if exists.is_none() && extended.as_ref().is_none_or(|(_, exists)| exists.is_none()) {
            return None;
        }
        self.clear();
        if exists.unwrap_or_else(|| exists_on_disk(name)) {
            return Some(self.complete(name));
        }
        Some(match extended {
            Some((name, exists)) if exists.unwrap_or_else(|| exists_on_disk(&name)) => {
                self.complete(&name)
            }
            _ => STATUS_NO_SUCH_FILE,
        })
    }

    /// Looks `name` up in each directory of `path`; `None` when the package owns no name.
    fn in_directories(
        &self,
        service: &FileService,
        path: &[u16],
        name: &[u16],
        extension: &[u16],
    ) -> Option<NTSTATUS> {
        let candidates = candidates(service, SearchForm::Counted, path, name, extension)?;
        if self.flags & ISOLATION_REDIRECTION == 0 {
            self.clear();
        } else {
            // The activation context comes before the search path: an empty search path
            // looks the name up there alone.
            let status = self.original(&UNICODE_STRING::default());
            if status != STATUS_NO_SUCH_FILE {
                return Some(status);
            }
        }
        for candidate in candidates {
            let status = match candidate.exists {
                Some(true) => self.complete(&candidate.name),
                Some(false) => STATUS_NO_SUCH_FILE,
                None => {
                    let directory = if candidate.directory.is_empty() {
                        CURRENT_DIRECTORY
                    } else {
                        candidate.directory
                    };
                    counted_string(directory)
                        .map_or(STATUS_NAME_TOO_LONG, |directory| self.original(&directory))
                }
            };
            if status != STATUS_NO_SUCH_FILE {
                return Some(status);
            }
        }
        Some(STATUS_NO_SUCH_FILE)
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `RtlDosSearchPath_Ustr` defines.
#[must_use]
pub(crate) unsafe extern "system" fn rtl_dos_search_path_ustr(
    flags: u32,
    path: *const UNICODE_STRING,
    name: *const UNICODE_STRING,
    extension: *const UNICODE_STRING,
    static_string: *mut UNICODE_STRING,
    dynamic_string: *mut UNICODE_STRING,
    full_name: *mut *mut UNICODE_STRING,
    file_part_size: *mut usize,
    length_needed: *mut usize,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        RtlDosSearchPath_Ustr::intercepted(
            flags,
            path,
            name,
            extension,
            static_string,
            dynamic_string,
            full_name,
            file_part_size,
            length_needed,
        )
    };
    entry(call, |service: &FileService, call| {
        // Windows fails these before it looks at a name.
        if flags & !FLAGS != 0
            || (!static_string.is_null() && !dynamic_string.is_null() && full_name.is_null())
        {
            return call.pass();
        }
        // SAFETY: the ABI passes null or readable counted strings.
        let search_path = unsafe { counted_units(path) };
        // SAFETY: as above.
        let units = unsafe { counted_units(name) };
        let (Some(search_path), Some(units)) = (search_path, units) else {
            return call.pass();
        };
        let default_extension = if extension.is_null() {
            &[]
        } else {
            // SAFETY: as above.
            match unsafe { counted_units(extension) } {
                Some(extension) => extension,
                None => return call.pass(),
            }
        };
        let search = CountedSearch {
            flags,
            name,
            extension,
            static_string,
            dynamic_string,
            full_name,
            file_part_size,
            length_needed,
        };
        let answer = if is_searched(units, flags & SKIP_DOT_RELATIVE != 0) {
            search.in_directories(service, search_path, units, default_extension)
        } else {
            search.as_is(service, units, default_extension)
        };
        match answer {
            Some(status) => call.done(status),
            None => call.pass(),
        }
    })
}
