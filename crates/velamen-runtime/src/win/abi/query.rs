use std::ffi::c_void;

use velamen_status::Win32Error;
use velamen_vfs::{EntryInfo, Verdict};
use windows_sys::Win32::Foundation::{ERROR_NOT_ENOUGH_MEMORY, FILETIME, HANDLE, TRUE};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, VOLUME_NAME_NONE, VOLUME_NAME_NT, WIN32_FILE_ATTRIBUTE_DATA,
};
use windows_sys::core::BOOL;

use super::entry::entry;
use super::out::{self, Out, copy_terminated};
use super::text::Char;
use crate::win::file_service::{FileService, system_path};
use crate::win::hook::abi::set_last_error;
use crate::win::outcome::Outcome;
use crate::win::sys::files::{
    GetFileAttributesA, GetFileAttributesExA, GetFileAttributesExW, GetFileAttributesW,
    GetFileInformationByHandle, GetFileTime, GetFinalPathNameByHandleA, GetFinalPathNameByHandleW,
    GetShortPathNameA, GetShortPathNameW,
};
use crate::win::sys::{Call, Function};
use crate::win::wide::terminated;

/// `(low, high)`.
pub(crate) fn halves(value: u64) -> (u32, u32) {
    ((value & 0xFFFF_FFFF) as u32, (value >> 32) as u32)
}

pub(crate) fn join(low: u32, high: u32) -> u64 {
    (u64::from(high) << 32) | u64::from(low)
}

pub(crate) fn filetime(value: u64) -> FILETIME {
    let (low, high) = halves(value);
    FILETIME {
        dwLowDateTime: low,
        dwHighDateTime: high,
    }
}

fn attribute_data(info: &EntryInfo) -> WIN32_FILE_ATTRIBUTE_DATA {
    let (size_low, size_high) = halves(info.size);
    WIN32_FILE_ATTRIBUTE_DATA {
        dwFileAttributes: info.attributes,
        ftCreationTime: filetime(info.creation_time),
        ftLastAccessTime: filetime(info.last_access_time),
        ftLastWriteTime: filetime(info.last_write_time),
        nFileSizeHigh: size_high,
        nFileSizeLow: size_low,
    }
}

/// # Safety
///
/// `file_name` must be null or a NUL-terminated path.
unsafe fn attributes<C: Char, F: Function<Output = u32, Error = Win32Error>>(
    service: &FileService,
    file_name: *const C,
    call: Call<F>,
) -> u32 {
    // SAFETY: the caller's guarantee.
    let Some(name) = (unsafe { C::decode(file_name) }) else {
        return call.pass();
    };
    match service.attributes(&name) {
        Verdict::PassThrough => call.pass(),
        Verdict::Fail(error) => call.fail(error.win32()),
        Verdict::Package(info) => call.done(info.attributes),
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `GetFileAttributesW` defines.
#[must_use]
pub unsafe extern "system" fn get_file_attributes_w(file_name: *const u16) -> u32 {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetFileAttributesW::intercepted(file_name) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        unsafe { attributes(service, file_name, call) }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `GetFileAttributesA` defines.
#[must_use]
pub unsafe extern "system" fn get_file_attributes_a(file_name: *const u8) -> u32 {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetFileAttributesA::intercepted(file_name) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        unsafe { attributes(service, file_name, call) }
    })
}

/// # Safety
///
/// `file_name` must be null or a NUL-terminated path, and `file_information` null or
/// writable for the structure of `info_level`.
unsafe fn attributes_ex<C: Char, F: Function<Output = BOOL, Error = Win32Error>>(
    service: &FileService,
    file_name: *const C,
    info_level: i32,
    file_information: *mut c_void,
    call: Call<F>,
) -> BOOL {
    // SAFETY: the caller's guarantee.
    let Some(name) = (unsafe { C::decode(file_name) }) else {
        return call.pass();
    };
    if info_level != 0 {
        return call.pass();
    }
    // SAFETY: the caller's guarantee; level 0 is `GetFileExInfoStandard`.
    let file_information =
        unsafe { Out::new(file_information.cast::<WIN32_FILE_ATTRIBUTE_DATA>()) };
    match service.attributes(&name) {
        Verdict::PassThrough => call.pass(),
        Verdict::Fail(error) => call.fail(error.win32()),
        Verdict::Package(info) => {
            if file_information.is_null() {
                return call.fail(Win32Error::INVALID_PARAMETER);
            }
            file_information.set(attribute_data(&info));
            call.done(TRUE)
        }
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `GetFileAttributesExW` defines.
pub unsafe extern "system" fn get_file_attributes_ex_w(
    file_name: *const u16,
    info_level: i32,
    file_information: *mut c_void,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call =
        unsafe { GetFileAttributesExW::intercepted(file_name, info_level, file_information) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path, and null or the writable
        // structure of the level.
        unsafe { attributes_ex(service, file_name, info_level, file_information, call) }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `GetFileAttributesExA` defines.
pub unsafe extern "system" fn get_file_attributes_ex_a(
    file_name: *const u8,
    info_level: i32,
    file_information: *mut c_void,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call =
        unsafe { GetFileAttributesExA::intercepted(file_name, info_level, file_information) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path, and null or the writable
        // structure of the level.
        unsafe { attributes_ex(service, file_name, info_level, file_information, call) }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `GetFileInformationByHandle` defines.
pub unsafe extern "system" fn get_file_information_by_handle(
    file: HANDLE,
    file_information: *mut BY_HANDLE_FILE_INFORMATION,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetFileInformationByHandle::intercepted(file, file_information) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a writable structure.
        let file_information = unsafe { Out::new(file_information) };
        match service.info(file) {
            Outcome::PassThrough => call.pass(),
            Outcome::Fail(error) => call.fail(error.win32()),
            Outcome::Done(info) => {
                if file_information.is_null() {
                    return call.fail(Win32Error::INVALID_PARAMETER);
                }
                let (size_low, size_high) = halves(info.size);
                let (index_low, index_high) = halves(info.file_index);
                file_information.set(BY_HANDLE_FILE_INFORMATION {
                    dwFileAttributes: info.attributes,
                    ftCreationTime: filetime(info.creation_time),
                    ftLastAccessTime: filetime(info.last_access_time),
                    ftLastWriteTime: filetime(info.last_write_time),
                    dwVolumeSerialNumber: service.volume_serial(),
                    nFileSizeHigh: size_high,
                    nFileSizeLow: size_low,
                    nNumberOfLinks: info.number_of_links,
                    nFileIndexHigh: index_high,
                    nFileIndexLow: index_low,
                });
                call.done(TRUE)
            }
        }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `GetFileTime` defines.
pub unsafe extern "system" fn get_file_time(
    file: HANDLE,
    creation_time: *mut FILETIME,
    last_access_time: *mut FILETIME,
    last_write_time: *mut FILETIME,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call =
        unsafe { GetFileTime::intercepted(file, creation_time, last_access_time, last_write_time) };
    entry(call, |service: &FileService, call| {
        match service.info(file) {
            Outcome::PassThrough => call.pass(),
            Outcome::Fail(error) => call.fail(error.win32()),
            Outcome::Done(info) => {
                // SAFETY: the ABI supplies null or a writable output.
                unsafe { Out::new(creation_time) }.set(filetime(info.creation_time));
                // SAFETY: the ABI supplies null or a writable output.
                unsafe { Out::new(last_access_time) }.set(filetime(info.last_access_time));
                // SAFETY: the ABI supplies null or a writable output.
                unsafe { Out::new(last_write_time) }.set(filetime(info.last_write_time));
                call.done(TRUE)
            }
        }
    })
}

fn short_path_units(service: &FileService, path: &[u16]) -> Outcome<Vec<u16>, Win32Error> {
    match service.short_path(path) {
        Verdict::PassThrough => Outcome::PassThrough,
        Verdict::Fail(error) => Outcome::Fail(error.win32()),
        Verdict::Package(split) => {
            if split == 0 {
                return Outcome::Done(path.to_vec());
            }
            let prefix = terminated(path.get(..split).unwrap_or_default());
            let short = system_path(|buffer, capacity| {
                // SAFETY: `prefix` is a NUL-terminated path; the buffer is null or holds
                // `capacity` units.
                unsafe { GetShortPathNameW::call(prefix.as_ptr(), buffer, capacity) }
            });
            let mut buffer = match short {
                Ok(buffer) => buffer,
                Err(error) => return Outcome::Fail(error),
            };
            let suffix = path.get(split..).unwrap_or_default();
            buffer.extend_from_slice(suffix);
            Outcome::Done(buffer)
        }
    }
}

/// `GetShortPathName`'s result: the length copied, or the size needed with the terminator.
fn copy_short_path<T: Copy + Default>(text: &[T], buffer: Option<&mut [T]>) -> u32 {
    match buffer.and_then(|buffer| copy_terminated(text, buffer)) {
        Some(copied) if copied == text.len() => u32::try_from(copied).unwrap_or(u32::MAX),
        _ => u32::try_from(text.len().saturating_add(1)).unwrap_or(u32::MAX),
    }
}

/// # Safety
///
/// `long_path` must be null or a NUL-terminated path, and `short_path` null or writable for
/// `capacity` units.
unsafe fn short_path_name<C: Char, F: Function<Output = u32, Error = Win32Error>>(
    service: &FileService,
    long_path: *const C,
    short_path: *mut C,
    capacity: u32,
    call: Call<F>,
) -> u32 {
    // The buffer may be the path itself, converted in place, so the path is read to its end
    // before the buffer is borrowed.
    let units = {
        // SAFETY: the caller's guarantee.
        let Some(path) = (unsafe { C::decode(long_path) }) else {
            return call.pass();
        };
        short_path_units(service, &path)
    };
    match units {
        Outcome::PassThrough => call.pass(),
        Outcome::Fail(error) => call.fail(error),
        Outcome::Done(units) => match C::encode(&units) {
            Ok(text) => {
                // SAFETY: the caller's guarantee; nothing borrows the path any longer.
                let short_path = unsafe { out::buffer(short_path, capacity as usize) };
                call.done(copy_short_path(&text, short_path))
            }
            Err(error) => call.fail(error),
        },
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `GetShortPathNameW` defines.
pub unsafe extern "system" fn get_short_path_name_w(
    long_path: *const u16,
    short_path: *mut u16,
    capacity: u32,
) -> u32 {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetShortPathNameW::intercepted(long_path, short_path, capacity) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path, and null or a writable buffer
        // of `capacity` units.
        unsafe { short_path_name(service, long_path, short_path, capacity, call) }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `GetShortPathNameA` defines.
pub unsafe extern "system" fn get_short_path_name_a(
    long_path: *const u8,
    short_path: *mut u8,
    capacity: u32,
) -> u32 {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetShortPathNameA::intercepted(long_path, short_path, capacity) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path, and null or a writable buffer
        // of `capacity` bytes.
        unsafe { short_path_name(service, long_path, short_path, capacity, call) }
    })
}

fn copy_whole<T: Copy + Default>(text: &[T], buffer: Option<&mut [T]>) -> Result<u32, u32> {
    let length = u32::try_from(text.len()).unwrap_or(u32::MAX);
    let target = buffer
        .and_then(|buffer| buffer.get_mut(..=text.len()))
        .ok_or(length)?;
    let (head, terminator) = target.split_at_mut(text.len());
    head.copy_from_slice(text);
    terminator.fill(T::default());
    Ok(length)
}

/// Answers a final path with the last error Windows leaves: it clears it when it names the volume
/// by a DOS or GUID name, as the mount manager's answer does (measured on build 26300).
fn found_final_path(flags: u32, length: u32) -> u32 {
    if flags & (VOLUME_NAME_NT | VOLUME_NAME_NONE) == 0 {
        set_last_error(0);
    }
    length
}

fn final_path_name<C: Char>(
    service: &FileService,
    file: HANDLE,
    path: Option<&mut [C]>,
    flags: u32,
) -> Outcome<Result<u32, u32>, Win32Error> {
    match service.final_path(file, flags) {
        Outcome::PassThrough => Outcome::PassThrough,
        Outcome::Fail(error) => Outcome::Fail(error),
        Outcome::Done(units) => match C::encode(&units) {
            Ok(text) => Outcome::Done(copy_whole(&text, path)),
            Err(error) => Outcome::Fail(error),
        },
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `GetFinalPathNameByHandleW` defines.
pub unsafe extern "system" fn get_final_path_name_by_handle_w(
    file: HANDLE,
    path: *mut u16,
    capacity: u32,
    flags: u32,
) -> u32 {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetFinalPathNameByHandleW::intercepted(file, path, capacity, flags) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a writable buffer of `capacity` units.
        let buffer = unsafe { out::buffer(path, capacity as usize) };
        // Windows asks for room for the terminator too, with `ERROR_NOT_ENOUGH_MEMORY` set
        // (measured on build 26300).
        match final_path_name(service, file, buffer, flags) {
            Outcome::PassThrough => call.pass(),
            Outcome::Fail(error) => call.fail(error),
            Outcome::Done(Ok(length)) => found_final_path(flags, call.done(length)),
            Outcome::Done(Err(length)) => {
                set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                length.saturating_add(1)
            }
        }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `GetFinalPathNameByHandleA` defines.
pub unsafe extern "system" fn get_final_path_name_by_handle_a(
    file: HANDLE,
    path: *mut u8,
    capacity: u32,
    flags: u32,
) -> u32 {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetFinalPathNameByHandleA::intercepted(file, path, capacity, flags) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a writable buffer of `capacity` bytes.
        let buffer = unsafe { out::buffer(path, capacity as usize) };
        // Windows answers a buffer too short as one that held the path, with the length the
        // terminator does not count in (measured on build 26300).
        match final_path_name(service, file, buffer, flags) {
            Outcome::PassThrough => call.pass(),
            Outcome::Fail(error) => call.fail(error),
            Outcome::Done(Ok(length) | Err(length)) => found_final_path(flags, call.done(length)),
        }
    })
}
