//! The directory the bootstrap loads the runtime DLL from stays a placeholder directory once
//! the runtime has started: a module put there later fails to load as a damaged image.

use std::fs;

use velamen_testkit::Scratch;
use windows_sys::Win32::Foundation::ERROR_BAD_EXE_FORMAT;

use crate::common::{build, command_in, pack_with_runtime};

const APP: &str = r#"
use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::PathBuf;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut u8;
    fn GetModuleFileNameW(module: *mut u8, name: *mut u16, size: u32) -> u32;
    fn LoadLibraryW(name: *const u16) -> *mut u8;
    fn GetLastError() -> u32;
}

fn main() {
    let module = std::env::args_os().nth(1).unwrap();
    let name: Vec<u16> = "velamen-runtime.dll\0".encode_utf16().collect();
    let runtime = unsafe { GetModuleHandleW(name.as_ptr()) };
    assert!(!runtime.is_null(), "the runtime DLL is not loaded");
    let mut path = [0u16; 1024];
    let length = unsafe { GetModuleFileNameW(runtime, path.as_mut_ptr(), 1024) } as usize;
    let beside = PathBuf::from(OsString::from_wide(&path[..length])).with_file_name("planted.dll");
    std::fs::copy(module, &beside).unwrap();
    let wide: Vec<u16> = beside.as_os_str().encode_wide().chain([0]).collect();
    let loaded = unsafe { LoadLibraryW(wide.as_ptr()) };
    let error = if loaded.is_null() { unsafe { GetLastError() } } else { 0 };
    std::process::exit(error as i32);
}
"#;

const MODULE: &str = r#"
#[unsafe(no_mangle)]
pub extern "system" fn answer() -> i32 {
    42
}
"#;

#[test]
#[ignore = "needs the x64 runtime image: cargo xtask build"]
fn a_module_put_beside_the_runtime_dll_fails_to_load() {
    let scratch = Scratch::new("startup-directory");
    let static_crt = ["-C", "target-feature=+crt-static"];
    let module = build(
        &scratch,
        "module.dll",
        MODULE,
        &["--crate-type", "cdylib", static_crt[0], static_crt[1]],
        &[],
    );
    let app = build(&scratch, "app.exe", APP, &static_crt, &[]);
    let disk = scratch.dir("disk");
    let entry = disk.join("app.exe");
    fs::copy(app, &entry).unwrap();
    // A package module, which has the runtime install its loader hooks.
    fs::copy(&module, disk.join("plugin.dll")).unwrap();
    let product = pack_with_runtime(&scratch, &entry, &["plugin.dll"]);
    let output = command_in(&scratch, &product)
        .arg(&module)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(ERROR_BAD_EXE_FORMAT.cast_signed()),
        "{output:?}"
    );
}
