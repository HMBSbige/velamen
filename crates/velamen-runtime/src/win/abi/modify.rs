//! Modifications of package objects, refused without touching the disk objects they shadow.

use std::ffi::c_void;

use velamen_status::Win32Error;
use velamen_vfs::Modification;
use windows_sys::Win32::Foundation::{FILETIME, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::MOVEFILE_REPLACE_EXISTING;
use windows_sys::core::BOOL;

use super::entry::entry;
use super::text::Char;
use crate::win::file_service::FileService;
use crate::win::sys::files::{
    CreateDirectoryA, CreateDirectoryW, CreateHardLinkA, CreateHardLinkW, DeleteFileA, DeleteFileW,
    MoveFileA, MoveFileExA, MoveFileExW, MoveFileW, RemoveDirectory2A, RemoveDirectory2W,
    RemoveDirectoryA, RemoveDirectoryFromAppW, RemoveDirectoryW, ReplaceFileW, SetEndOfFile,
    SetFileAttributesA, SetFileAttributesW, SetFileTime,
};
use crate::win::sys::{Call, Function};

/// `None` passes the call to Windows, which also validates null, over-long or unconvertible
/// paths itself.
///
/// # Safety
///
/// `path` must be null or a NUL-terminated path, as the ABI requires of its callers.
unsafe fn reject<C: Char>(
    service: &FileService,
    path: *const C,
    modification: Modification,
) -> Option<Win32Error> {
    // SAFETY: the caller's guarantee.
    let name = unsafe { C::decode(path) }?;
    service
        .check_modification(&name, modification)
        .err()
        .map(|error| error.win32())
}

fn refuse<F: Function<Error = Win32Error>>(error: Option<Win32Error>, call: Call<F>) -> F::Output {
    match error {
        Some(error) => call.fail(error),
        None => call.pass(),
    }
}

fn is_package_object(service: &FileService, handle: HANDLE) -> bool {
    !handle.is_null() && handle != INVALID_HANDLE_VALUE && service.is_package_object(handle)
}

fn refuse_package<F: Function<Error = Win32Error>>(
    service: &FileService,
    file: HANDLE,
    call: Call<F>,
) -> F::Output {
    let error = is_package_object(service, file).then_some(Win32Error::ACCESS_DENIED);
    refuse(error, call)
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `SetEndOfFile` defines.
#[must_use]
pub unsafe extern "system" fn set_end_of_file(file: HANDLE) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { SetEndOfFile::intercepted(file) };
    entry(call, |service: &FileService, call| {
        refuse_package(service, file, call)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `SetFileTime` defines.
#[must_use]
pub unsafe extern "system" fn set_file_time(
    file: HANDLE,
    creation: *const FILETIME,
    access: *const FILETIME,
    write: *const FILETIME,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { SetFileTime::intercepted(file, creation, access, write) };
    entry(call, |service: &FileService, call| {
        refuse_package(service, file, call)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `DeleteFileW` defines.
#[must_use]
pub unsafe extern "system" fn delete_file_w(file_name: *const u16) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { DeleteFileW::intercepted(file_name) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        let error = unsafe { reject(service, file_name, Modification::Delete) };
        refuse(error, call)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `DeleteFileA` defines.
#[must_use]
pub unsafe extern "system" fn delete_file_a(file_name: *const u8) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { DeleteFileA::intercepted(file_name) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        let error = unsafe { reject(service, file_name, Modification::Delete) };
        refuse(error, call)
    })
}

/// # Safety
///
/// `existing` and `new` must be null or NUL-terminated paths.
unsafe fn move_file<C: Char, F: Function<Output = BOOL, Error = Win32Error>>(
    service: &FileService,
    existing: *const C,
    new: *const C,
    replace: bool,
    call: Call<F>,
) -> BOOL {
    if existing.is_null() || new.is_null() {
        return call.pass();
    }
    // SAFETY: the caller's guarantee.
    let source = unsafe { reject(service, existing, Modification::RenameSource) };
    let error = source.or_else(|| {
        // SAFETY: the caller's guarantee.
        unsafe { reject(service, new, Modification::RenameTarget { replace }) }
    });
    refuse(error, call)
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `MoveFileW` defines.
#[must_use]
pub unsafe extern "system" fn move_file_w(existing: *const u16, new: *const u16) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { MoveFileW::intercepted(existing, new) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or NUL-terminated paths.
        unsafe { move_file(service, existing, new, false, call) }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `MoveFileA` defines.
#[must_use]
pub unsafe extern "system" fn move_file_a(existing: *const u8, new: *const u8) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { MoveFileA::intercepted(existing, new) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or NUL-terminated paths.
        unsafe { move_file(service, existing, new, false, call) }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `MoveFileExW` defines.
#[must_use]
pub unsafe extern "system" fn move_file_ex_w(
    existing: *const u16,
    new: *const u16,
    flags: u32,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { MoveFileExW::intercepted(existing, new, flags) };
    entry(call, |service: &FileService, call| {
        let replace = flags & MOVEFILE_REPLACE_EXISTING != 0;
        // SAFETY: the ABI passes null or NUL-terminated paths.
        unsafe { move_file(service, existing, new, replace, call) }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `MoveFileExA` defines.
#[must_use]
pub unsafe extern "system" fn move_file_ex_a(
    existing: *const u8,
    new: *const u8,
    flags: u32,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { MoveFileExA::intercepted(existing, new, flags) };
    entry(call, |service: &FileService, call| {
        let replace = flags & MOVEFILE_REPLACE_EXISTING != 0;
        // SAFETY: the ABI passes null or NUL-terminated paths.
        unsafe { move_file(service, existing, new, replace, call) }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `ReplaceFileW` defines.
#[must_use]
pub unsafe extern "system" fn replace_file_w(
    replaced: *const u16,
    replacement: *const u16,
    backup: *const u16,
    flags: u32,
    exclude: *const c_void,
    reserved: *const c_void,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        ReplaceFileW::intercepted(replaced, replacement, backup, flags, exclude, reserved)
    };
    entry(call, |service: &FileService, call| {
        if replaced.is_null() || replacement.is_null() {
            return call.pass();
        }
        // SAFETY: the ABI passes null or NUL-terminated paths.
        let error = unsafe { reject(service, replaced, Modification::Replace) }
            .or_else(|| {
                // SAFETY: as above.
                unsafe { reject(service, replacement, Modification::Replace) }
            })
            .or_else(|| {
                let target = Modification::RenameTarget { replace: true };
                // SAFETY: as above.
                unsafe { reject(service, backup, target) }
            });
        refuse(error, call)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `SetFileAttributesW` defines.
#[must_use]
pub unsafe extern "system" fn set_file_attributes_w(
    file_name: *const u16,
    attributes: u32,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { SetFileAttributesW::intercepted(file_name, attributes) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        let error = unsafe { reject(service, file_name, Modification::SetAttributes) };
        refuse(error, call)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `SetFileAttributesA` defines.
#[must_use]
pub unsafe extern "system" fn set_file_attributes_a(file_name: *const u8, attributes: u32) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { SetFileAttributesA::intercepted(file_name, attributes) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        let error = unsafe { reject(service, file_name, Modification::SetAttributes) };
        refuse(error, call)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CreateDirectoryW` defines.
#[must_use]
pub unsafe extern "system" fn create_directory_w(
    path: *const u16,
    attributes: *const SECURITY_ATTRIBUTES,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { CreateDirectoryW::intercepted(path, attributes) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        let error = unsafe { reject(service, path, Modification::CreateDirectory) };
        refuse(error, call)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CreateDirectoryA` defines.
#[must_use]
pub unsafe extern "system" fn create_directory_a(
    path: *const u8,
    attributes: *const SECURITY_ATTRIBUTES,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { CreateDirectoryA::intercepted(path, attributes) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        let error = unsafe { reject(service, path, Modification::CreateDirectory) };
        refuse(error, call)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `RemoveDirectoryW` defines.
#[must_use]
pub unsafe extern "system" fn remove_directory_w(path: *const u16) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { RemoveDirectoryW::intercepted(path) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        let error = unsafe { reject(service, path, Modification::RemoveDirectory) };
        refuse(error, call)
    })
}

/// `RemoveDirectoryW` that an app container may have the file broker retry when it is denied
/// access. It opens the directory for deletion itself, which a package directory refuses
/// whether or not it is empty, so the merged view answers first, as for `RemoveDirectoryW`.
///
/// # Safety
///
/// Called through the Windows ABI with the arguments `RemoveDirectoryFromAppW` defines.
#[must_use]
pub unsafe extern "system" fn remove_directory_from_app_w(path: *const u16) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { RemoveDirectoryFromAppW::intercepted(path) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        let error = unsafe { reject(service, path, Modification::RemoveDirectory) };
        refuse(error, call)
    })
}

/// `RemoveDirectoryW` with flags. It opens the directory for deletion itself, as
/// [`remove_directory_from_app_w`] does, so the merged view answers first.
///
/// # Safety
///
/// Called through the Windows ABI with the arguments `RemoveDirectory2W` defines.
#[must_use]
pub unsafe extern "system" fn remove_directory_2_w(path: *const u16, flags: u32) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { RemoveDirectory2W::intercepted(path, flags) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        let error = unsafe { reject(service, path, Modification::RemoveDirectory) };
        refuse(error, call)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `RemoveDirectory2A` defines.
#[must_use]
pub unsafe extern "system" fn remove_directory_2_a(path: *const u8, flags: u32) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { RemoveDirectory2A::intercepted(path, flags) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        let error = unsafe { reject(service, path, Modification::RemoveDirectory) };
        refuse(error, call)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `RemoveDirectoryA` defines.
#[must_use]
pub unsafe extern "system" fn remove_directory_a(path: *const u8) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { RemoveDirectoryA::intercepted(path) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        let error = unsafe { reject(service, path, Modification::RemoveDirectory) };
        refuse(error, call)
    })
}

/// # Safety
///
/// `file_name` and `existing` must be null or NUL-terminated paths.
unsafe fn create_hard_link<C: Char, F: Function<Output = BOOL, Error = Win32Error>>(
    service: &FileService,
    file_name: *const C,
    existing: *const C,
    call: Call<F>,
) -> BOOL {
    if file_name.is_null() || existing.is_null() {
        return call.pass();
    }
    // SAFETY: the caller's guarantee.
    let link = unsafe {
        reject(
            service,
            file_name,
            Modification::LinkTarget { replace: false },
        )
    };
    let error = link.or_else(|| {
        // SAFETY: the caller's guarantee.
        unsafe { reject(service, existing, Modification::LinkSource) }
    });
    refuse(error, call)
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CreateHardLinkW` defines.
#[must_use]
pub unsafe extern "system" fn create_hard_link_w(
    file_name: *const u16,
    existing: *const u16,
    attributes: *const SECURITY_ATTRIBUTES,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { CreateHardLinkW::intercepted(file_name, existing, attributes) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or NUL-terminated paths.
        unsafe { create_hard_link(service, file_name, existing, call) }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CreateHardLinkA` defines.
#[must_use]
pub unsafe extern "system" fn create_hard_link_a(
    file_name: *const u8,
    existing: *const u8,
    attributes: *const SECURITY_ATTRIBUTES,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { CreateHardLinkA::intercepted(file_name, existing, attributes) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or NUL-terminated paths.
        unsafe { create_hard_link(service, file_name, existing, call) }
    })
}
