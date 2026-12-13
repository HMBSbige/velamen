//! `GetBinaryType[A/W]`, which create an image section of the file they classify; a package
//! file is classified by the file service from its headers. kernel32 implements both, and its
//! `GetBinaryTypeA` calls `GetBinaryTypeW` directly. It also exports `GetBinaryTypeA` as
//! `GetBinaryType`.

use velamen_status::Win32Error;
use windows_sys::Win32::Foundation::TRUE;
use windows_sys::core::BOOL;

use super::entry::entry;
use super::text::Char;
use crate::win::file_service::FileService;
use crate::win::outcome::Outcome;
use crate::win::sys::files::{GetBinaryType, GetBinaryTypeA, GetBinaryTypeW};
use crate::win::sys::{Call, Function};

/// # Safety
///
/// `application` must be null or a NUL-terminated path, and `binary_type` writable when the
/// path names a package file, as Windows writes it.
unsafe fn binary_type<C: Char, F: Function<Output = BOOL, Error = Win32Error>>(
    service: &FileService,
    application: *const C,
    binary_type: *mut u32,
    call: Call<F>,
) -> BOOL {
    // SAFETY: the caller's guarantee.
    let Some(path) = (unsafe { C::decode(application) }) else {
        return call.pass();
    };
    match service.binary_type(&path) {
        Outcome::PassThrough => call.pass(),
        Outcome::Done(value) => {
            // SAFETY: the caller's guarantee; Windows writes the type without checking the
            // pointer either.
            unsafe { binary_type.write_unaligned(value) };
            // kernel32 leaves the last error unchanged.
            call.done(TRUE)
        }
        Outcome::Fail(error) => call.fail(error),
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `GetBinaryTypeW` defines.
#[must_use]
pub(crate) unsafe extern "system" fn get_binary_type_w(
    application: *const u16,
    kind: *mut u32,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetBinaryTypeW::intercepted(application, kind) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path and the type's pointer.
        unsafe { binary_type(service, application, kind, call) }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `GetBinaryTypeA` defines.
#[must_use]
pub(crate) unsafe extern "system" fn get_binary_type_a(
    application: *const u8,
    kind: *mut u32,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetBinaryTypeA::intercepted(application, kind) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path and the type's pointer.
        unsafe { binary_type(service, application, kind, call) }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `GetBinaryTypeA` defines.
#[must_use]
pub(crate) unsafe extern "system" fn get_binary_type(
    application: *const u8,
    kind: *mut u32,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetBinaryType::intercepted(application, kind) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path and the type's pointer.
        unsafe { binary_type(service, application, kind, call) }
    })
}
