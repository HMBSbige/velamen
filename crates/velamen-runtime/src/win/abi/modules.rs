use std::ffi::{CStr, c_void};
use std::ptr;

use velamen_modules::{HandleFlags, HandleReference, LoadFlags};
use velamen_status::Win32Error;
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, HMODULE, NTSTATUS, STATUS_ACCESS_DENIED, STATUS_DLL_INIT_FAILED,
    STATUS_DLL_NOT_FOUND, STATUS_ENTRYPOINT_NOT_FOUND, STATUS_INVALID_IMAGE_FORMAT,
    STATUS_INVALID_PARAMETER, STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND, STATUS_SUCCESS, TRUE, UNICODE_STRING,
};
use windows_sys::Win32::System::Threading::ExitThread;
use windows_sys::core::BOOL;

use super::entry::entry;
use super::out::{self, Out, copy_terminated};
use super::text::{Char, counted_units};
use crate::win::hook::abi::set_last_error;
use crate::win::hook::reentry;
use crate::win::module_service::{ModuleService, ProcSymbol};
use crate::win::outcome::Outcome;
use crate::win::sys::modules::{
    FreeLibrary, FreeLibraryAndExitThread, GetModuleFileNameA, GetModuleFileNameW,
    GetModuleHandleA, GetModuleHandleExA, GetModuleHandleExW, GetModuleHandleW, GetProcAddress,
    LdrAddDllDirectory, LdrAddRefDll, LdrLoadDll, LdrRemoveDllDirectory,
    LdrSetDefaultDllDirectories, LdrUnloadDll, LoadLibraryA, LoadLibraryExA, LoadLibraryExW,
    LoadLibraryW, SetDllDirectoryA, SetDllDirectoryW,
};
use crate::win::sys::{Call, Function};

/// # Safety
///
/// `name` must be null or a NUL-terminated name.
unsafe fn load_library<C: Char, F: Function<Output = HMODULE, Error = Win32Error>>(
    service: &ModuleService,
    name: *const C,
    flags: u32,
    has_file: bool,
    call: Call<F>,
) -> HMODULE {
    // SAFETY: the caller's guarantee.
    match unsafe { C::decode(name) } {
        Some(name) => service.load(&name, LoadFlags(flags), has_file).answer(call),
        None => call.pass(),
    }
}

#[must_use]
pub(crate) unsafe extern "system" fn load_library_a(name: *const u8) -> HMODULE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { LoadLibraryA::intercepted(name) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated name.
        unsafe { load_library(service, name, 0, false, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn load_library_w(name: *const u16) -> HMODULE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { LoadLibraryW::intercepted(name) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated name.
        unsafe { load_library(service, name, 0, false, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn load_library_ex_a(
    name: *const u8,
    file: HMODULE,
    flags: u32,
) -> HMODULE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { LoadLibraryExA::intercepted(name, file, flags) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated name.
        unsafe { load_library(service, name, flags, !file.is_null(), call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn load_library_ex_w(
    name: *const u16,
    file: HMODULE,
    flags: u32,
) -> HMODULE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { LoadLibraryExW::intercepted(name, file, flags) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated name.
        unsafe { load_library(service, name, flags, !file.is_null(), call) }
    })
}

/// # Safety
///
/// `name` must be null, an ordinal, or a NUL-terminated export name.
unsafe fn proc_symbol<'a>(name: *const u8) -> Option<ProcSymbol<'a>> {
    if name.is_null() {
        return None;
    }
    if let Ok(ordinal) = u16::try_from(name.addr()) {
        return Some(ProcSymbol::Ordinal(ordinal));
    }
    // SAFETY: the caller's guarantee.
    let name = unsafe { CStr::from_ptr(name.cast()) };
    Some(ProcSymbol::Name(name.to_bytes()))
}

#[must_use]
pub(crate) unsafe extern "system" fn get_proc_address(
    module: HMODULE,
    name: *const u8,
) -> *const c_void {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetProcAddress::intercepted(module, name) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes an ordinal or a NUL-terminated export name.
        match unsafe { proc_symbol(name) } {
            Some(symbol) => service.get_proc_address(module, symbol).answer(call),
            None => call.pass(),
        }
    })
}

/// # Safety
///
/// `name` must be null or a NUL-terminated name.
unsafe fn get_module_handle<C: Char, F: Function<Output = HMODULE, Error = Win32Error>>(
    service: &ModuleService,
    name: *const C,
    call: Call<F>,
) -> HMODULE {
    // SAFETY: the caller's guarantee.
    match unsafe { C::decode(name) } {
        Some(name) => service.get_module_handle(&name).answer(call),
        None => call.pass(),
    }
}

#[must_use]
pub(crate) unsafe extern "system" fn get_module_handle_a(name: *const u8) -> HMODULE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetModuleHandleA::intercepted(name) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated name.
        unsafe { get_module_handle(service, name, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn get_module_handle_w(name: *const u16) -> HMODULE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetModuleHandleW::intercepted(name) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated name.
        unsafe { get_module_handle(service, name, call) }
    })
}

/// # Safety
///
/// Unless `flags` asks for an address, `name` must be null or a NUL-terminated name.
unsafe fn get_module_handle_ex<C: Char, F: Function<Output = BOOL, Error = Win32Error>>(
    service: &ModuleService,
    flags: u32,
    name: *const C,
    module: Out<HMODULE>,
    call: Call<F>,
) -> BOOL {
    if module.is_null() {
        return call.pass();
    }
    let flags = HandleFlags(flags);
    let outcome = if flags.0 & HandleFlags::FROM_ADDRESS.0 != 0 {
        service.get_module_handle_ex(flags, None, name.addr())
    } else {
        // SAFETY: the caller's guarantee.
        let Some(name) = (unsafe { C::decode(name) }) else {
            return call.pass();
        };
        service.get_module_handle_ex(flags, Some(&name), 0)
    };
    match outcome {
        Outcome::PassThrough => call.pass(),
        Outcome::Fail(error) => call.fail(error),
        Outcome::Done(handle) => {
            module.set(handle);
            call.done(TRUE)
        }
    }
}

#[must_use]
pub(crate) unsafe extern "system" fn get_module_handle_ex_a(
    flags: u32,
    name: *const u8,
    module: *mut HMODULE,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetModuleHandleExA::intercepted(flags, name, module) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes null or a writable handle.
        let module = unsafe { Out::new(module) };
        // SAFETY: the ABI passes an address, or null or a NUL-terminated name.
        unsafe { get_module_handle_ex(service, flags, name, module, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn get_module_handle_ex_w(
    flags: u32,
    name: *const u16,
    module: *mut HMODULE,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetModuleHandleExW::intercepted(flags, name, module) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes null or a writable handle.
        let module = unsafe { Out::new(module) };
        // SAFETY: the ABI passes an address, or null or a NUL-terminated name.
        unsafe { get_module_handle_ex(service, flags, name, module, call) }
    })
}

/// # Safety
///
/// `buffer` must be null or writable for `size` units.
unsafe fn get_module_file_name<C: Char, F: Function<Output = u32, Error = Win32Error>>(
    service: &ModuleService,
    module: HMODULE,
    buffer: *mut C,
    size: u32,
    call: Call<F>,
) -> u32 {
    let path = match service.module_file_name(module) {
        Outcome::PassThrough => return call.pass(),
        Outcome::Fail(error) => return call.fail(error),
        Outcome::Done(path) => path,
    };
    let text = match C::encode(&path) {
        Ok(text) => text,
        Err(error) => return call.fail(error),
    };
    if size == 0 {
        return call.fail(Win32Error(ERROR_INSUFFICIENT_BUFFER));
    }
    // SAFETY: the caller's guarantee.
    let buffer = unsafe { out::buffer(buffer, size as usize) };
    match buffer.and_then(|buffer| copy_terminated(&text, buffer)) {
        None => call.fail(Win32Error::INVALID_PARAMETER),
        Some(copied) if copied == text.len() => {
            call.done(u32::try_from(copied).unwrap_or(u32::MAX))
        }
        // Windows returns the truncated size, with `ERROR_INSUFFICIENT_BUFFER` set.
        Some(_) => {
            set_last_error(ERROR_INSUFFICIENT_BUFFER);
            size
        }
    }
}

#[must_use]
pub(crate) unsafe extern "system" fn get_module_file_name_w(
    module: HMODULE,
    buffer: *mut u16,
    size: u32,
) -> u32 {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetModuleFileNameW::intercepted(module, buffer, size) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes null or a writable buffer of `size` units.
        unsafe { get_module_file_name(service, module, buffer, size, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn get_module_file_name_a(
    module: HMODULE,
    buffer: *mut u8,
    size: u32,
) -> u32 {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetModuleFileNameA::intercepted(module, buffer, size) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes null or a writable buffer of `size` bytes.
        unsafe { get_module_file_name(service, module, buffer, size, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn free_library(module: HMODULE) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { FreeLibrary::intercepted(module) };
    entry(call, |service: &ModuleService, call| {
        match service.free_library(module) {
            Outcome::PassThrough => call.pass(),
            Outcome::Fail(error) => call.fail(error),
            Outcome::Done(()) => call.done(TRUE),
        }
    })
}

pub(crate) unsafe extern "system" fn free_library_and_exit_thread(module: HMODULE, code: u32) {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { FreeLibraryAndExitThread::intercepted(module, code) };
    entry(call, |service: &ModuleService, call| {
        service.free_library(module).answer(call);
    });
    // The original does not return; a package module ends its thread here.
    // SAFETY: ExitThread has no preconditions.
    unsafe { ExitThread(code) }
}

/// As `LdrLoadDll` fails a file load (measured on build 26300): a missing file or directory is
/// `STATUS_DLL_NOT_FOUND`, a file the caller may not read `STATUS_ACCESS_DENIED`.
fn nt_error(error: Win32Error) -> NTSTATUS {
    match error {
        Win32Error::ACCESS_DENIED => STATUS_ACCESS_DENIED,
        Win32Error::PROC_NOT_FOUND => STATUS_ENTRYPOINT_NOT_FOUND,
        Win32Error::BAD_EXE_FORMAT | Win32Error::FILE_INVALID => STATUS_INVALID_IMAGE_FORMAT,
        Win32Error::DLL_INIT_FAILED => STATUS_DLL_INIT_FAILED,
        Win32Error::INVALID_PARAMETER => STATUS_INVALID_PARAMETER,
        Win32Error::NOT_SUPPORTED => STATUS_NOT_SUPPORTED,
        _ => STATUS_DLL_NOT_FOUND,
    }
}

/// A non-null `SearchPath` is left to the loader: the service models only the `LoadLibraryEx`
/// search.
#[must_use]
pub(crate) unsafe extern "system" fn ldr_load_dll(
    search_path: *const u16,
    characteristics: *const u32,
    name: *const UNICODE_STRING,
    module: *mut HMODULE,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { LdrLoadDll::intercepted(search_path, characteristics, name, module) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes null or a writable handle.
        let module = unsafe { Out::new(module) };
        if !search_path.is_null() || module.is_null() {
            return call.pass();
        }
        // SAFETY: the ABI passes null or a readable counted string.
        let Some(units) = (unsafe { counted_units(name) }).filter(|units| !units.is_empty()) else {
            return call.pass();
        };
        // SAFETY: the ABI passes null or a readable `u32`.
        let flags = unsafe { characteristics.as_ref() }.copied().unwrap_or(0);
        match service.load(units, LoadFlags(flags), false) {
            Outcome::PassThrough => call.pass(),
            Outcome::Done(handle) => {
                module.set(handle);
                call.done(STATUS_SUCCESS)
            }
            Outcome::Fail(error) => {
                module.set(ptr::null_mut());
                set_last_error(error.0);
                nt_error(error)
            }
        }
    })
}

/// `LDR_ADDREF_DLL_PIN`.
const ADDREF_PIN: u32 = 1;

/// Any other flags fail with `STATUS_INVALID_PARAMETER` and add nothing (measured on build
/// 26300); a package image is loaded as far as the loader knows, so the original answers so.
#[must_use]
pub(crate) unsafe extern "system" fn ldr_add_ref_dll(flags: u32, module: HMODULE) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { LdrAddRefDll::intercepted(flags, module) };
    entry(call, |service: &ModuleService, call| {
        let reference = match flags {
            0 => HandleReference::Add,
            ADDREF_PIN => HandleReference::Pin,
            _ => return call.pass(),
        };
        match service.add_ref_dll(module, reference) {
            Outcome::PassThrough => call.pass(),
            Outcome::Done(()) => call.done(STATUS_SUCCESS),
            Outcome::Fail(error) => call.fail(nt_error(error)),
        }
    })
}

/// A package module releases one reference, as with `FreeLibrary`. The call a `FreeLibrary`
/// original makes for its module is nested and passes on: that release was counted, or passed
/// on, already. Anything else goes to the original, a data file's view included, which
/// `LdrUnloadDll` fails as no module of the loader's (measured on build 26300).
#[must_use]
pub(crate) unsafe extern "system" fn ldr_unload_dll(module: HMODULE) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { LdrUnloadDll::intercepted(module) };
    entry(call, |service: &ModuleService, call| {
        if reentry::claim(module.addr()) {
            return call.pass();
        }
        match service.unload_dll(module) {
            Outcome::PassThrough => call.pass(),
            Outcome::Done(()) => call.done(STATUS_SUCCESS),
            // `LdrUnloadDll` leaves the last error (measured), which a failed release sets.
            Outcome::Fail(error) => call.done(nt_error(error)),
        }
    })
}

/// # Safety
///
/// `path` must be null or a NUL-terminated path.
unsafe fn set_dll_directory<C: Char, F: Function<Output = BOOL>>(
    service: &ModuleService,
    path: *const C,
    call: Call<F>,
) -> BOOL {
    let result = call.pass();
    if result == 0 {
        return result;
    }
    if path.is_null() {
        service.set_dll_directory(None);
        return result;
    }
    // SAFETY: the caller's guarantee.
    if let Some(name) = unsafe { C::decode(path) } {
        service.set_dll_directory(Some(name.into_owned()));
    }
    result
}

#[must_use]
pub(crate) unsafe extern "system" fn set_dll_directory_w(path: *const u16) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { SetDllDirectoryW::intercepted(path) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        unsafe { set_dll_directory(service, path, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn set_dll_directory_a(path: *const u8) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { SetDllDirectoryA::intercepted(path) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        unsafe { set_dll_directory(service, path, call) }
    })
}

/// Windows registers a directory it finds, which the service records; it does not find one
/// only the package has (measured: `STATUS_OBJECT_NAME_NOT_FOUND`), which the service then
/// registers under a cookie of its own. Windows validates the path's form first: a relative
/// path fails with `STATUS_INVALID_PARAMETER` whether or not it exists.
#[must_use]
pub(crate) unsafe extern "system" fn ldr_add_dll_directory(
    directory: *const UNICODE_STRING,
    cookie: *mut *mut c_void,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { LdrAddDllDirectory::intercepted(directory, cookie) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes null or a readable counted string.
        let Some(path) = (unsafe { counted_units(directory) }) else {
            return call.pass();
        };
        // SAFETY: the ABI passes null or a writable cookie.
        let cookie = unsafe { Out::new(cookie) };
        let status = call.pass();
        if status >= 0 {
            // SAFETY: the original wrote the cookie of the directory it registered.
            if let Some(registered) = unsafe { cookie.written() } {
                service.add_dll_directory(registered.addr(), path.to_vec());
            }
            return status;
        }
        if cookie.is_null()
            || !matches!(
                status,
                STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND
            )
        {
            return status;
        }
        match service.add_package_dll_directory(path) {
            Outcome::PassThrough => status,
            Outcome::Fail(error) => error.into(),
            Outcome::Done(registered) => {
                cookie.set(ptr::without_provenance_mut(registered));
                STATUS_SUCCESS
            }
        }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn ldr_remove_dll_directory(cookie: *mut c_void) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { LdrRemoveDllDirectory::intercepted(cookie) };
    entry(call, |service: &ModuleService, call| {
        if service.remove_package_dll_directory(cookie.addr()) {
            return call.done(STATUS_SUCCESS);
        }
        let status = call.pass();
        if status >= 0 {
            service.remove_dll_directory(cookie.addr());
        }
        status
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn ldr_set_default_dll_directories(flags: u32) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { LdrSetDefaultDllDirectories::intercepted(flags) };
    entry(call, |service: &ModuleService, call| {
        let status = call.pass();
        if status >= 0 {
            service.set_default_dll_directories(LoadFlags(flags));
        }
        status
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_errors_map_to_the_statuses_ldr_load_dll_returns() {
        for (error, status) in [
            (Win32Error::ACCESS_DENIED, STATUS_ACCESS_DENIED),
            (Win32Error::FILE_NOT_FOUND, STATUS_DLL_NOT_FOUND),
            (Win32Error::PATH_NOT_FOUND, STATUS_DLL_NOT_FOUND),
            (Win32Error::MOD_NOT_FOUND, STATUS_DLL_NOT_FOUND),
        ] {
            assert_eq!(nt_error(error), status, "{error:?}");
        }
    }
}
