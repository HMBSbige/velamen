//! `VerQueryValue` is not intercepted: the caller gets the block Windows builds, which the
//! system parser reads in place as it reads one from disk, also through the `A` forms.
//!
//! The `A` and `W` forms of `GetFileVersionInfo` return the same UTF-16 block; the forms
//! without `Ex` pass [`version_service::DEFAULT_FLAGS`].

use std::ffi::c_void;

use velamen_status::Win32Error;
use windows_sys::Win32::Foundation::{HANDLE, TRUE};
use windows_sys::Win32::System::Memory::{LMEM_FIXED, LocalAlloc};
use windows_sys::core::BOOL;

use super::entry::entry;
use super::out::{self, Out};
use super::text::Char;
use crate::win::file_service::FileService;
use crate::win::hook::abi::set_last_error;
use crate::win::outcome::Outcome;
use crate::win::sys::version::{
    GetFileVersionInfoA, GetFileVersionInfoByHandle, GetFileVersionInfoExA, GetFileVersionInfoExW,
    GetFileVersionInfoSizeA, GetFileVersionInfoSizeExA, GetFileVersionInfoSizeExW,
    GetFileVersionInfoSizeW, GetFileVersionInfoW,
};
use crate::win::sys::{Call, Function};
use crate::win::version_service::{self, DEFAULT_FLAGS, MIN_BUFFER};

/// # Safety
///
/// `path` must be null or a NUL-terminated path, and `handle` null or writable.
unsafe fn size<C: Char, F: Function<Output = u32, Error = Win32Error>>(
    service: &FileService,
    flags: u32,
    path: *const C,
    handle: *mut u32,
    call: Call<F>,
) -> u32 {
    // SAFETY: the caller's guarantee.
    let name = unsafe { C::decode(path) };
    // SAFETY: the caller's guarantee.
    let handle = unsafe { Out::new(handle) };
    // Windows zeroes the handle on every path.
    handle.set(0);
    let Some(name) = name else {
        return call.pass();
    };
    match version_service::size(service, &name, flags) {
        Outcome::PassThrough => call.pass(),
        Outcome::Fail(error) => call.fail(error),
        // Also for a size of 0, which Windows reports for a block whose length is 0.
        Outcome::Done(size) => {
            set_last_error(0);
            size
        }
    }
}

/// # Safety
///
/// `path` must be null or a NUL-terminated path, and `data` null or writable for `length`
/// bytes.
unsafe fn info<C: Char, F: Function<Output = BOOL, Error = Win32Error>>(
    service: &FileService,
    flags: u32,
    path: *const C,
    data: *mut c_void,
    length: u32,
    call: Call<F>,
) -> BOOL {
    // SAFETY: the caller's guarantee.
    let Some(name) = (unsafe { C::decode(path) }) else {
        return call.pass();
    };
    // SAFETY: the caller's guarantee.
    let buffer = match unsafe { out::buffer(data.cast::<u8>(), length as usize) } {
        Some(buffer) => buffer,
        // Windows fails such a length before it uses the buffer.
        None if (length as usize) < MIN_BUFFER => &mut [],
        // Windows writes through the null pointer; a package file fails instead.
        None if version_service::owns(service, &name) => {
            return call.fail(Win32Error::INVALID_PARAMETER);
        }
        None => return call.pass(),
    };
    match version_service::read(service, &name, flags, buffer) {
        Outcome::PassThrough => call.pass(),
        Outcome::Fail(error) => call.fail(error),
        Outcome::Done(()) => {
            set_last_error(0);
            TRUE
        }
    }
}

#[must_use]
pub(crate) unsafe extern "system" fn get_file_version_info_size_w(
    path: *const u16,
    handle: *mut u32,
) -> u32 {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetFileVersionInfoSizeW::intercepted(path, handle) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path, and null or a writable handle.
        unsafe { size(service, DEFAULT_FLAGS, path, handle, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn get_file_version_info_size_a(
    path: *const u8,
    handle: *mut u32,
) -> u32 {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetFileVersionInfoSizeA::intercepted(path, handle) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path, and null or a writable handle.
        unsafe { size(service, DEFAULT_FLAGS, path, handle, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn get_file_version_info_size_ex_w(
    flags: u32,
    path: *const u16,
    handle: *mut u32,
) -> u32 {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetFileVersionInfoSizeExW::intercepted(flags, path, handle) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path, and null or a writable handle.
        unsafe { size(service, flags, path, handle, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn get_file_version_info_size_ex_a(
    flags: u32,
    path: *const u8,
    handle: *mut u32,
) -> u32 {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetFileVersionInfoSizeExA::intercepted(flags, path, handle) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path, and null or a writable handle.
        unsafe { size(service, flags, path, handle, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn get_file_version_info_w(
    path: *const u16,
    handle: u32,
    length: u32,
    data: *mut c_void,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetFileVersionInfoW::intercepted(path, handle, length, data) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path, and null or `length` writable
        // bytes.
        unsafe { info(service, DEFAULT_FLAGS, path, data, length, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn get_file_version_info_a(
    path: *const u8,
    handle: u32,
    length: u32,
    data: *mut c_void,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetFileVersionInfoA::intercepted(path, handle, length, data) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path, and null or `length` writable
        // bytes.
        unsafe { info(service, DEFAULT_FLAGS, path, data, length, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn get_file_version_info_ex_w(
    flags: u32,
    path: *const u16,
    handle: u32,
    length: u32,
    data: *mut c_void,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetFileVersionInfoExW::intercepted(flags, path, handle, length, data) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path, and null or `length` writable
        // bytes.
        unsafe { info(service, flags, path, data, length, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn get_file_version_info_ex_a(
    flags: u32,
    path: *const u8,
    handle: u32,
    length: u32,
    data: *mut c_void,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetFileVersionInfoExA::intercepted(flags, path, handle, length, data) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path, and null or `length` writable
        // bytes.
        unsafe { info(service, flags, path, data, length, call) }
    })
}

/// Returns the block in memory from `LocalAlloc`, which the caller frees with `LocalFree`.
#[must_use]
pub(crate) unsafe extern "system" fn get_file_version_info_by_handle(
    flags: u32,
    file: HANDLE,
    data: *mut *mut c_void,
    length: *mut u32,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetFileVersionInfoByHandle::intercepted(flags, file, data, length) };
    entry(call, |service: &FileService, call| {
        let Some(handle) = version_service::handle(service, file, flags) else {
            return call.pass();
        };
        if data.is_null() || length.is_null() {
            return call.fail(Win32Error::INVALID_PARAMETER);
        }
        let block = match version_service::by_handle(service, handle, flags) {
            Outcome::PassThrough => return call.pass(),
            Outcome::Fail(error) => return call.fail(error),
            Outcome::Done(block) => block,
        };
        let Ok(len) = u32::try_from(block.len()) else {
            return call.fail(Win32Error::NOT_ENOUGH_MEMORY);
        };
        // SAFETY: `LocalAlloc` takes any size and returns null on failure.
        let memory = unsafe { LocalAlloc(LMEM_FIXED, block.len()) };
        // SAFETY: a fixed allocation is its own address and holds `block.len()` bytes.
        let Some(target) = (unsafe { out::buffer(memory.cast::<u8>(), block.len()) }) else {
            return call.fail(Win32Error::NOT_ENOUGH_MEMORY);
        };
        target.copy_from_slice(&block);
        // SAFETY: the pointers were checked above and the ABI makes them writable.
        unsafe { Out::new(data) }.set(memory);
        // SAFETY: as above.
        unsafe { Out::new(length) }.set(len);
        set_last_error(0);
        TRUE
    })
}
