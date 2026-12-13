//! A package search token is a heap address, not a kernel handle: `CloseHandle` on it fails as
//! on a real search handle, and `FindClose` on a package file handle fails.

use std::ffi::c_void;
use std::ptr;

use velamen_path::MAX_COMPONENT_UNITS;
use velamen_status::Win32Error;
use windows_sys::Win32::Foundation::{ERROR_INVALID_HANDLE, HANDLE, TRUE};
use windows_sys::Win32::Storage::FileSystem::{
    FIND_FIRST_EX_CASE_SENSITIVE, FIND_FIRST_EX_LARGE_FETCH, FIND_FIRST_EX_ON_DISK_ENTRIES_ONLY,
    FINDEX_INFO_LEVELS, FINDEX_SEARCH_OPS, FindExInfoBasic, FindExInfoStandard,
    FindExSearchLimitToDevices, FindExSearchLimitToDirectories, FindExSearchNameMatch,
    WIN32_FIND_DATAA, WIN32_FIND_DATAW,
};
use windows_sys::core::BOOL;

use super::entry::entry;
use super::out::{Out, copy_terminated};
use super::query::{filetime, halves};
use super::text::Char;
use crate::win::acp;
use crate::win::file_service::FileService;
use crate::win::outcome::Outcome;
use crate::win::query::{FindSearch, Meta, is_find_token, meta};
use crate::win::sys::files::{
    FindClose, FindFirstFileA, FindFirstFileExA, FindFirstFileExW, FindFirstFileW, FindNextFileA,
    FindNextFileW,
};
use crate::win::sys::{Call, Function};

const KNOWN_FIND_FLAGS: u32 =
    FIND_FIRST_EX_CASE_SENSITIVE | FIND_FIRST_EX_LARGE_FETCH | FIND_FIRST_EX_ON_DISK_ENTRIES_ONLY;

fn token_of(handle: HANDLE) -> usize {
    handle.expose_provenance()
}

fn handle_of(token: usize) -> HANDLE {
    ptr::with_exposed_provenance_mut::<c_void>(token)
}

fn copy_ansi(destination: &mut [i8], source: &[u8]) {
    let limit = destination.len().saturating_sub(1);
    for (slot, byte) in destination.iter_mut().zip(source).take(limit) {
        *slot = byte.cast_signed();
    }
}

trait FindData: Sized {
    fn new(meta: &Meta<'_>, basic: bool) -> Result<Self, Win32Error>;
}

impl FindData for WIN32_FIND_DATAW {
    fn new(meta: &Meta<'_>, basic: bool) -> Result<Self, Win32Error> {
        let (size_low, size_high) = halves(meta.size);
        let mut data = Self {
            dwFileAttributes: meta.attributes,
            ftCreationTime: filetime(meta.creation_time),
            ftLastAccessTime: filetime(meta.last_access_time),
            ftLastWriteTime: filetime(meta.last_write_time),
            nFileSizeHigh: size_high,
            nFileSizeLow: size_low,
            dwReserved0: meta.reparse_tag,
            ..Self::default()
        };
        copy_terminated(meta.name, &mut data.cFileName);
        if !basic {
            copy_terminated(meta.short_name, &mut data.cAlternateFileName);
        }
        Ok(data)
    }
}

impl FindData for WIN32_FIND_DATAA {
    fn new(meta: &Meta<'_>, basic: bool) -> Result<Self, Win32Error> {
        let (size_low, size_high) = halves(meta.size);
        let mut data = Self {
            dwFileAttributes: meta.attributes,
            ftCreationTime: filetime(meta.creation_time),
            ftLastAccessTime: filetime(meta.last_access_time),
            ftLastWriteTime: filetime(meta.last_write_time),
            nFileSizeHigh: size_high,
            nFileSizeLow: size_low,
            dwReserved0: meta.reparse_tag,
            ..Self::default()
        };
        copy_ansi(&mut data.cFileName, &acp::to_ansi(meta.name)?);
        if !basic {
            copy_ansi(
                &mut data.cAlternateFileName,
                &acp::to_ansi(meta.short_name)?,
            );
        }
        Ok(data)
    }
}

/// Writes and consumes the next item; `false` when none is left.
fn write_next_item<D: FindData>(search: &mut FindSearch, out: Out<D>) -> Result<bool, Win32Error> {
    let basic = search.basic();
    let Some(item) = search.peek() else {
        return Ok(false);
    };
    let mut name_buffer = [0_u16; MAX_COMPONENT_UNITS];
    out.set(D::new(&meta(&item, &mut name_buffer), basic)?);
    search.advance();
    Ok(true)
}

/// `level` and `flags` are those of `FindFirstFileExW`.
///
/// # Safety
///
/// `file_name` must be null or a NUL-terminated path, and `find_file_data` null or writable
/// for a `D`.
unsafe fn find_first<C: Char, D: FindData, F: Function<Output = HANDLE, Error = Win32Error>>(
    service: &FileService,
    file_name: *const C,
    find_file_data: *mut D,
    level: FINDEX_INFO_LEVELS,
    flags: u32,
    call: Call<F>,
) -> HANDLE {
    // SAFETY: the caller's guarantee.
    let Some(path) = (unsafe { C::decode(file_name) }) else {
        return call.pass();
    };
    // SAFETY: the caller's guarantee.
    let find_file_data = unsafe { Out::new(find_file_data) };
    if find_file_data.is_null() {
        return call.fail(Win32Error::INVALID_PARAMETER);
    }
    match service.plan_find(&path, level, flags) {
        Outcome::PassThrough => call.pass(),
        Outcome::Fail(error) => call.fail(error),
        Outcome::Done(mut search) => {
            match write_next_item(&mut search, find_file_data) {
                Ok(true) => {}
                Ok(false) => return call.fail(Win32Error::FILE_NOT_FOUND),
                Err(error) => return call.fail(error),
            }
            match service.install_find(search) {
                Ok(token) => call.done(handle_of(token)),
                Err(error) => call.fail(error.win32()),
            }
        }
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `FindFirstFileW` defines.
pub unsafe extern "system" fn find_first_file_w(
    file_name: *const u16,
    find_file_data: *mut WIN32_FIND_DATAW,
) -> HANDLE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { FindFirstFileW::intercepted(file_name, find_file_data) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path, and null or writable find data.
        unsafe {
            find_first(
                service,
                file_name,
                find_file_data,
                FindExInfoStandard,
                0,
                call,
            )
        }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `FindFirstFileA` defines.
pub unsafe extern "system" fn find_first_file_a(
    file_name: *const u8,
    find_file_data: *mut WIN32_FIND_DATAA,
) -> HANDLE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { FindFirstFileA::intercepted(file_name, find_file_data) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path, and null or writable find data.
        unsafe {
            find_first(
                service,
                file_name,
                find_file_data,
                FindExInfoStandard,
                0,
                call,
            )
        }
    })
}

fn check_ex_arguments(
    info_level: FINDEX_INFO_LEVELS,
    search_op: FINDEX_SEARCH_OPS,
    flags: u32,
) -> Option<Win32Error> {
    if info_level != FindExInfoStandard && info_level != FindExInfoBasic {
        return Some(Win32Error::INVALID_PARAMETER);
    }
    if search_op == FindExSearchLimitToDevices {
        return Some(Win32Error::NOT_SUPPORTED);
    }
    // Limiting to directories is advisory; NTFS ignores it.
    if search_op != FindExSearchNameMatch && search_op != FindExSearchLimitToDirectories {
        return Some(Win32Error::INVALID_PARAMETER);
    }
    if flags & !KNOWN_FIND_FLAGS != 0 {
        return Some(Win32Error::INVALID_PARAMETER);
    }
    None
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `FindFirstFileExW` defines.
pub unsafe extern "system" fn find_first_file_ex_w(
    file_name: *const u16,
    info_level: FINDEX_INFO_LEVELS,
    find_file_data: *mut c_void,
    search_op: FINDEX_SEARCH_OPS,
    search_filter: *const c_void,
    flags: u32,
) -> HANDLE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        FindFirstFileExW::intercepted(
            file_name,
            info_level,
            find_file_data,
            search_op,
            search_filter,
            flags,
        )
    };
    entry(call, |service: &FileService, call| {
        if let Some(error) = check_ex_arguments(info_level, search_op, flags) {
            return call.fail(error);
        }
        let data = find_file_data.cast::<WIN32_FIND_DATAW>();
        // SAFETY: the ABI passes null or a NUL-terminated path, and null or writable find data
        // of the standard or basic level.
        unsafe { find_first(service, file_name, data, info_level, flags, call) }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `FindFirstFileExA` defines.
pub unsafe extern "system" fn find_first_file_ex_a(
    file_name: *const u8,
    info_level: FINDEX_INFO_LEVELS,
    find_file_data: *mut c_void,
    search_op: FINDEX_SEARCH_OPS,
    search_filter: *const c_void,
    flags: u32,
) -> HANDLE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        FindFirstFileExA::intercepted(
            file_name,
            info_level,
            find_file_data,
            search_op,
            search_filter,
            flags,
        )
    };
    entry(call, |service: &FileService, call| {
        if let Some(error) = check_ex_arguments(info_level, search_op, flags) {
            return call.fail(error);
        }
        let data = find_file_data.cast::<WIN32_FIND_DATAA>();
        // SAFETY: the ABI passes null or a NUL-terminated path, and null or writable find data
        // of the standard or basic level.
        unsafe { find_first(service, file_name, data, info_level, flags, call) }
    })
}

fn find_next<D: FindData, F: Function<Output = BOOL, Error = Win32Error>>(
    service: &FileService,
    find_file: HANDLE,
    find_file_data: Out<D>,
    call: Call<F>,
) -> BOOL {
    if find_file_data.is_null() {
        return call.fail(Win32Error::INVALID_PARAMETER);
    }
    if service.owns(find_file) {
        return call.fail(Win32Error(ERROR_INVALID_HANDLE));
    }
    let token = token_of(find_file);
    match service.with_find(token, |search| write_next_item(search, find_file_data)) {
        None if is_find_token(token) => call.fail(Win32Error(ERROR_INVALID_HANDLE)),
        None => call.pass(),
        Some(Ok(true)) => call.done(TRUE),
        Some(Ok(false)) => call.fail(Win32Error::NO_MORE_FILES),
        Some(Err(error)) => call.fail(error),
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `FindNextFileW` defines.
pub unsafe extern "system" fn find_next_file_w(
    find_file: HANDLE,
    find_file_data: *mut WIN32_FIND_DATAW,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { FindNextFileW::intercepted(find_file, find_file_data) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or writable find data.
        let data = unsafe { Out::new(find_file_data) };
        find_next(service, find_file, data, call)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `FindNextFileA` defines.
pub unsafe extern "system" fn find_next_file_a(
    find_file: HANDLE,
    find_file_data: *mut WIN32_FIND_DATAA,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { FindNextFileA::intercepted(find_file, find_file_data) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or writable find data.
        let data = unsafe { Out::new(find_file_data) };
        find_next(service, find_file, data, call)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `FindClose` defines.
pub unsafe extern "system" fn find_close(find_file: HANDLE) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { FindClose::intercepted(find_file) };
    entry(call, |service: &FileService, call| {
        if service.owns(find_file) {
            return call.fail(Win32Error(ERROR_INVALID_HANDLE));
        }
        let token = token_of(find_file);
        if service.close_find(token) {
            call.done(TRUE)
        } else if is_find_token(token) {
            call.fail(Win32Error(ERROR_INVALID_HANDLE))
        } else {
            call.pass()
        }
    })
}
