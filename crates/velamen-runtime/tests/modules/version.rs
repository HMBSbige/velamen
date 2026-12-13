use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;
use std::slice;

use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::last_error;
use velamen_testkit::package::{file, module, write_package};
use velamen_testkit::{Scratch, ascii_z, wide_z};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_RESOURCE_DATA_NOT_FOUND};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_VER_GET_LOCALISED, FILE_VER_GET_NEUTRAL, GetFileVersionInfoA, GetFileVersionInfoExW,
    GetFileVersionInfoSizeA, GetFileVersionInfoSizeExW, GetFileVersionInfoSizeW,
    GetFileVersionInfoW, VerQueryValueW,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryA;

use crate::loader::load;
use crate::service::service;

struct Samples {
    dir: PathBuf,
    hostfxr: Vec<u8>,
    coreclr: Vec<u8>,
    probe: Vec<u8>,
    createdump: Vec<u8>,
    settings: Vec<u8>,
}

fn samples() -> Samples {
    let dir = velamen_testkit::samples::require("x64/avalonia/net10.0/multifile-scd");
    let file = |name: &str| fs::read(dir.join(name)).unwrap();
    Samples {
        hostfxr: file("hostfxr.dll"),
        coreclr: file("coreclr.dll"),
        probe: file("AvaloniaProbe.dll"),
        // A native EXE and a data file: package files that are not package modules.
        createdump: file("createdump.exe"),
        settings: file("appsettings.json"),
        dir,
    }
}

fn size_w(path: &[u16]) -> (u32, u32, u32) {
    let mut handle = 0xFFFF_FFFF;
    // SAFETY: `path` is NUL-terminated and `handle` is writable.
    let size = unsafe { GetFileVersionInfoSizeW(path.as_ptr(), &raw mut handle) };
    (size, handle, last_error())
}

fn info_w(path: &[u16], size: u32) -> (Vec<u8>, bool, u32) {
    let mut data = vec![0u8; usize::try_from(size).expect("a size")];
    // SAFETY: `path` is NUL-terminated and `data` holds `size` bytes.
    let ok = unsafe { GetFileVersionInfoW(path.as_ptr(), 0, size, data.as_mut_ptr().cast()) };
    (data, ok != 0, last_error())
}

fn size_ex_w(flags: u32, path: &[u16]) -> (u32, u32, u32) {
    let mut handle = 0xFFFF_FFFF;
    // SAFETY: `path` is NUL-terminated and `handle` is writable.
    let size = unsafe { GetFileVersionInfoSizeExW(flags, path.as_ptr(), &raw mut handle) };
    (size, handle, last_error())
}

fn info_ex_w(flags: u32, path: &[u16], size: u32) -> (Vec<u8>, bool, u32) {
    let mut data = vec![0u8; usize::try_from(size).expect("a size")];
    // SAFETY: `path` is NUL-terminated and `data` holds `size` bytes.
    let ok =
        unsafe { GetFileVersionInfoExW(flags, path.as_ptr(), 0, size, data.as_mut_ptr().cast()) };
    (data, ok != 0, last_error())
}

fn size_a(path: &[u8]) -> (u32, u32) {
    let mut handle = 0xFFFF_FFFF;
    // SAFETY: `path` is NUL-terminated and `handle` is writable.
    let size = unsafe { GetFileVersionInfoSizeA(path.as_ptr(), &raw mut handle) };
    (size, last_error())
}

fn info_a(path: &[u8], size: u32) -> (Vec<u8>, bool, u32) {
    let mut data = vec![0u8; usize::try_from(size).expect("a size")];
    // SAFETY: `path` is NUL-terminated and `data` holds `size` bytes.
    let ok = unsafe { GetFileVersionInfoA(path.as_ptr(), 0, size, data.as_mut_ptr().cast()) };
    (data, ok != 0, last_error())
}

fn query(block: &mut [u8], sub: &str) -> (*mut c_void, u32) {
    let sub = wide_z(sub);
    let mut pointer: *mut c_void = ptr::null_mut();
    let mut len = 0u32;
    // SAFETY: `block` holds the version block and `sub` is NUL-terminated.
    let ok = unsafe {
        VerQueryValueW(
            block.as_mut_ptr().cast(),
            sub.as_ptr(),
            &raw mut pointer,
            &raw mut len,
        )
    };
    assert!(ok != 0, "VerQueryValueW failed with {}", last_error());
    assert!(!pointer.is_null());
    (pointer, len)
}

fn query_bytes(block: &mut [u8], sub: &str) -> Vec<u8> {
    let (pointer, len) = query(block, sub);
    // SAFETY: the call returned `len` bytes at `pointer`.
    unsafe { slice::from_raw_parts(pointer.cast::<u8>(), len as usize) }.to_vec()
}

fn query_units(block: &mut [u8], sub: &str) -> Vec<u16> {
    let (pointer, len) = query(block, sub);
    // SAFETY: a string value holds `len` UTF-16 units at `pointer`.
    unsafe { slice::from_raw_parts(pointer.cast::<u16>(), len as usize) }.to_vec()
}

/// Found through `\VarFileInfo\Translation`, as `FileVersionInfo` finds it.
fn product_version(block: &mut [u8]) -> Vec<u16> {
    let translation = query_bytes(block, "\\VarFileInfo\\Translation");
    let lang = u16::from_le_bytes([translation[0], translation[1]]);
    let code = u16::from_le_bytes([translation[2], translation[3]]);
    query_units(
        block,
        &format!("\\StringFileInfo\\{lang:04x}{code:04x}\\ProductVersion"),
    )
}

fn check_module(scratch: &Scratch, dir: &Path, name: &str) {
    let directory = wide_z(dir.join(name).to_str().expect("a Unicode path"));
    let package = wide_z(scratch.path(name).to_str().expect("a Unicode path"));

    let (directory_size, directory_handle, directory_error) = size_w(&directory);
    assert_ne!(
        directory_size, 0,
        "{name}: no version resource in the directory"
    );
    assert_eq!(directory_handle, 0);
    assert_eq!(directory_error, 0);

    let (size, handle, error) = size_w(&package);
    assert_eq!(size, directory_size, "{name}: GetFileVersionInfoSizeW");
    assert_eq!(handle, 0);
    assert_eq!(error, 0);

    let (directory_bytes, directory_ok, directory_info_error) = info_w(&directory, directory_size);
    assert!(directory_ok, "{name}: directory GetFileVersionInfoW failed");
    assert_eq!(directory_info_error, 0);
    let (bytes, ok, info_error) = info_w(&package, size);
    assert!(ok, "{name}: package GetFileVersionInfoW failed");
    assert_eq!(info_error, 0);
    assert_eq!(bytes, directory_bytes, "{name}: GetFileVersionInfoW bytes");

    // The extended form .NET's FileVersionInfo calls.
    let (directory_ex_size, _, directory_ex_error) = size_ex_w(FILE_VER_GET_LOCALISED, &directory);
    assert_eq!(directory_ex_error, 0);
    let (ex_size, _, ex_error) = size_ex_w(FILE_VER_GET_LOCALISED, &package);
    assert_eq!(
        ex_size, directory_ex_size,
        "{name}: GetFileVersionInfoSizeExW"
    );
    assert_eq!(ex_error, 0);
    let flags = FILE_VER_GET_LOCALISED | FILE_VER_GET_NEUTRAL;
    let (directory_ex, directory_ex_ok, directory_ex_info_error) =
        info_ex_w(flags, &directory, directory_ex_size);
    assert!(
        directory_ex_ok,
        "{name}: directory GetFileVersionInfoExW failed"
    );
    assert_eq!(directory_ex_info_error, 0);
    let (ex_bytes, ex_ok, ex_info_error) = info_ex_w(flags, &package, ex_size);
    assert!(ex_ok, "{name}: package GetFileVersionInfoExW failed");
    assert_eq!(ex_info_error, 0);
    assert_eq!(
        ex_bytes, directory_ex,
        "{name}: GetFileVersionInfoExW bytes"
    );

    if scratch.to_str().is_some_and(str::is_ascii) {
        let ansi = ascii_z(scratch.path(name).to_str().expect("a Unicode path"));
        let (ansi_size, ansi_error) = size_a(&ansi);
        assert_eq!(ansi_size, size, "{name}: GetFileVersionInfoSizeA");
        assert_eq!(ansi_error, 0);
        let (ansi_bytes, ansi_ok, ansi_info_error) = info_a(&ansi, ansi_size);
        assert!(ansi_ok, "{name}: package GetFileVersionInfoA failed");
        assert_eq!(ansi_info_error, 0);
        assert_eq!(
            ansi_bytes, directory_bytes,
            "{name}: GetFileVersionInfoA bytes"
        );
    }

    let mut directory_block = directory_bytes;
    let mut package_block = bytes;
    assert_eq!(
        query_bytes(&mut directory_block, "\\"),
        query_bytes(&mut package_block, "\\"),
        "{name}: VS_FIXEDFILEINFO"
    );
    let directory_product = product_version(&mut directory_block);
    let package_product = product_version(&mut package_block);
    assert_eq!(package_product, directory_product, "{name}: ProductVersion");
    if name == "hostfxr.dll" {
        assert!(
            !package_product.is_empty(),
            "hostfxr.dll: ProductVersion is empty"
        );
    }
}

/// Windows truncates the block to fit a short buffer.
fn check_short_buffer(scratch: &Scratch, dir: &Path, name: &str) {
    let directory = wide_z(dir.join(name).to_str().expect("a Unicode path"));
    let package = wide_z(scratch.path(name).to_str().expect("a Unicode path"));
    let (size, _, _) = size_w(&package);
    for short in [size / 4, size / 2, size - 1] {
        let expected = info_w(&directory, short);
        assert!(
            expected.1,
            "{name}: directory GetFileVersionInfoW of {short} bytes failed"
        );
        assert_eq!(info_w(&package, short), expected, "{name}: {short} bytes");
    }
}

fn check_without_version(scratch: &Scratch, dir: &Path, name: &str) {
    let directory = wide_z(dir.join(name).to_str().expect("a Unicode path"));
    let package = wide_z(scratch.path(name).to_str().expect("a Unicode path"));
    let (directory_size, _, directory_error) = size_w(&directory);
    let (size, _, error) = size_w(&package);
    assert_eq!(directory_size, 0);
    assert_eq!(size, 0);
    assert_eq!(
        error, directory_error,
        "{name}: error for a file without version"
    );
    assert_eq!(error, ERROR_RESOURCE_DATA_NOT_FOUND);
}

pub(crate) fn run() {
    let samples = samples();
    let scratch = Scratch::new("version");
    let package = scratch.path("package.bin");
    let hostfxr_len = u64::try_from(samples.hostfxr.len()).expect("a length");
    write_package(
        &package,
        &[
            module("hostfxr.dll", &samples.hostfxr),
            module("coreclr.dll", &samples.coreclr),
            module("AvaloniaProbe.dll", &samples.probe),
            file("createdump.exe", &samples.createdump),
            file("appsettings.json", &samples.settings),
        ],
    );
    // Loaded before the hooks, as a .NET host starts. `version.dll` reaches its ANSI entry
    // points through its own import of the API set, so a hook on that import would make a
    // pass-through call land in the hook that made it.
    let _version = load(&wide_z("version.dll"));
    let system = system_version_dll();
    let expected = size_a(&system);
    assert!(
        expected.0 > 0,
        "the system version.dll has version information: error {}",
        expected.1
    );

    let service = service(&package, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");

    // The check `FileVersionInfo.GetVersionInfo` makes before any version call.
    let metadata = fs::metadata(scratch.path("hostfxr.dll")).expect("the package file exists");
    assert_eq!(metadata.len(), hostfxr_len);

    check_module(&scratch, &samples.dir, "hostfxr.dll");
    check_module(&scratch, &samples.dir, "coreclr.dll");
    check_module(&scratch, &samples.dir, "AvaloniaProbe.dll");
    check_short_buffer(&scratch, &samples.dir, "hostfxr.dll");

    check_module(&scratch, &samples.dir, "createdump.exe");

    check_without_version(&scratch, &samples.dir, "appsettings.json");

    let outside = scratch
        .parent()
        .expect("a parent")
        .join(format!("missing-{}.dll", std::process::id()));
    assert!(!outside.exists());
    let outside = wide_z(outside.to_str().expect("a Unicode path"));
    let (size, _, error) = size_w(&outside);
    assert_eq!(size, 0);
    assert_eq!(error, ERROR_FILE_NOT_FOUND);

    // The same pass-through, on the ANSI entry point the system module implements by
    // jumping through the slot the hooks must leave alone.
    assert_eq!(
        size_a(&system),
        expected,
        "the ANSI entry point passes through"
    );

    hooks.restore().expect("restoring the hooks failed");
}

fn system_version_dll() -> Vec<u8> {
    let mut buffer = [0u8; 260];
    // SAFETY: `buffer` is writable for its length.
    let length = unsafe { GetSystemDirectoryA(buffer.as_mut_ptr(), 260) };
    let length = usize::try_from(length).expect("a length");
    assert!(length > 0 && length < 260, "reading the system directory");
    let mut path = buffer[..length].to_vec();
    path.extend_from_slice(b"\\version.dll\0");
    path
}
