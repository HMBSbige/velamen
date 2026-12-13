//! The loader's functions as the tests call them. `load_library`, `load_library_ex`,
//! `module_handle` and `proc` return null when the call fails, as the loader does, and
//! `load_searching` returns the error; the others fail the test. A [`Library`] releases its
//! reference when dropped, without checking that `FreeLibrary` succeeded.

use std::ffi::{CStr, OsString, c_void};
use std::io;
use std::mem::transmute;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr;

use velamen_testkit::{last_error, wide_z};
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleW, GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW, LoadLibraryW,
};

pub(crate) fn load_library(path: &[u16]) -> HMODULE {
    // SAFETY: `path` is NUL-terminated.
    unsafe { LoadLibraryW(path.as_ptr()) }
}

#[track_caller]
pub(crate) fn load(path: &[u16]) -> HMODULE {
    let module = load_library(path);
    assert!(!module.is_null(), "LoadLibraryW failed: {}", last_error());
    module
}

pub(crate) fn load_library_ex(path: &[u16], flags: u32) -> HMODULE {
    // SAFETY: `path` is NUL-terminated, and no file handle is passed.
    unsafe { LoadLibraryExW(path.as_ptr(), ptr::null_mut(), flags) }
}

#[track_caller]
pub(crate) fn load_ex(path: &[u16], flags: u32) -> HMODULE {
    let module = load_library_ex(path, flags);
    assert!(!module.is_null(), "LoadLibraryExW failed: {}", last_error());
    module
}

pub(crate) fn load_searching(path: impl AsRef<Path>) -> io::Result<HMODULE> {
    let path = path.as_ref();
    let flags = if path.is_absolute() {
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32
    } else {
        LOAD_LIBRARY_SEARCH_SYSTEM32
    };
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let module = load_library_ex(&wide, flags);
    if module.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(module)
    }
}

pub(crate) struct Library(pub(crate) HMODULE);

impl Library {
    pub(crate) fn load_searching(path: impl AsRef<Path>) -> Self {
        let path = path.as_ref();
        Self(
            load_searching(path)
                .unwrap_or_else(|error| panic!("loading {} failed: {error}", path.display())),
        )
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: the handle holds one module reference, released once here.
        unsafe { FreeLibrary(self.0) };
    }
}

#[track_caller]
pub(crate) fn free(module: HMODULE) {
    // SAFETY: `module` holds a reference this test took.
    let freed = unsafe { FreeLibrary(module) };
    assert_ne!(freed, 0, "FreeLibrary failed: {}", last_error());
}

pub(crate) fn module_handle(name: &str) -> HMODULE {
    // SAFETY: `wide_z` is NUL-terminated.
    unsafe { GetModuleHandleW(wide_z(name).as_ptr()) }
}

pub(crate) fn module_path(module: HMODULE) -> PathBuf {
    // Room for the longest path Windows has.
    let mut buffer = vec![0u16; 32_768];
    // SAFETY: `buffer` is writable for its length.
    let length = unsafe {
        GetModuleFileNameW(
            module,
            buffer.as_mut_ptr(),
            u32::try_from(buffer.len()).unwrap(),
        )
    };
    let length = usize::try_from(length).unwrap();
    assert!(
        length > 0 && length < buffer.len(),
        "GetModuleFileNameW failed with {}",
        last_error()
    );
    PathBuf::from(OsString::from_wide(&buffer[..length]))
}

pub(crate) fn module_file_name(module: HMODULE) -> String {
    module_path(module)
        .into_os_string()
        .into_string()
        .expect("a Unicode module path")
}

pub(crate) fn proc(module: HMODULE, name: &CStr) -> *const c_void {
    // SAFETY: `module` is loaded and `name` is NUL-terminated.
    unsafe { GetProcAddress(module, name.as_ptr().cast()) }
        .map_or(ptr::null(), |function| function as *const c_void)
}

#[track_caller]
pub(crate) fn call(function: *const c_void) -> i32 {
    assert!(
        !function.is_null(),
        "GetProcAddress failed: {}",
        last_error()
    );
    // SAFETY: the fixtures export `extern "system" fn() -> i32` with the Windows x64 ABI.
    let function: extern "system" fn() -> i32 = unsafe { transmute(function) };
    function()
}
