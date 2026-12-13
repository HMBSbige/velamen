//! The hooks patch the exports of `version.dll` and resolve its originals once, so they hold it:
//! measured without that, an application's release of the only other reference unloaded it under
//! both. This test binary does not import `version.dll`.

use std::ptr;

use velamen_testkit::{last_error, wide_z};
use windows_sys::Win32::Foundation::FreeLibrary;
use windows_sys::Win32::Storage::FileSystem::GetFileVersionInfoSizeW;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, LoadLibraryW};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

use crate::common::{Fixture, export};

pub(crate) fn stay_loaded() {
    let name = wide_z("version.dll");
    // SAFETY: `name` is NUL-terminated.
    assert!(unsafe { GetModuleHandleW(name.as_ptr()) }.is_null());
    // SAFETY: as above.
    let version = unsafe { LoadLibraryW(name.as_ptr()) };
    assert!(
        !version.is_null(),
        "loading version.dll failed: {}",
        last_error()
    );
    let fixture = Fixture::new();
    let mut hooks = fixture.install();

    // SAFETY: the reference was taken above and is released once.
    assert_ne!(unsafe { FreeLibrary(version) }, 0);
    // SAFETY: `name` is NUL-terminated.
    let loaded = unsafe { GetModuleHandleW(name.as_ptr()) };
    assert_eq!(loaded, version, "version.dll unloaded under the hooks");

    // The patched export passes a disk file through to the original it resolved.
    // SAFETY: the export has this signature.
    let size: GetFileVersionInfoSizeW = unsafe { export(version, c"GetFileVersionInfoSizeW") }
        .expect("version.dll exports GetFileVersionInfoSizeW");
    let mut path = [0u16; 260];
    // SAFETY: `path` is writable for its length.
    let length = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), 260) };
    let mut kernel32 = String::from_utf16(&path[..usize::try_from(length).unwrap()]).unwrap();
    kernel32.push_str(r"\kernel32.dll");
    // SAFETY: the path is NUL-terminated and no handle is asked for.
    let bytes = unsafe { size(wide_z(&kernel32).as_ptr(), ptr::null_mut()) };
    assert_ne!(bytes, 0, "GetFileVersionInfoSizeW failed: {}", last_error());

    hooks.restore().expect("restoring the hooks failed");
}
