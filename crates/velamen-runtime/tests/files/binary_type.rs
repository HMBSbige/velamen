//! `GetBinaryType` classifies packaged files as it classifies the deployed ones: Windows images
//! of either width, DLLs, damaged images, MS-DOS, 16-bit Windows and OS/2 programs, PIFs, `.com`
//! files and scripts, crafted here and classified on disk in the same run.

use std::path::Path;
use std::sync::LazyLock;

use velamen_testkit::package::{Item, dir, file};
use velamen_testkit::pe::{AMD64, ARM64, FILE_HEADER, I386, Image, NT_HEADERS, OPTIONAL_HEADER};
use velamen_testkit::{ascii_z, last_error, wide_z};
use windows_sys::Win32::Foundation::SetLastError;
use windows_sys::Win32::Storage::FileSystem::{GetBinaryTypeA, GetBinaryTypeW};
use windows_sys::Win32::System::Diagnostics::Debug::{
    IMAGE_FILE_32BIT_MACHINE, IMAGE_FILE_DLL, IMAGE_FILE_EXECUTABLE_IMAGE,
    IMAGE_FILE_LARGE_ADDRESS_AWARE,
};
use windows_sys::core::BOOL;

use crate::common::{export, module};
use crate::twins::{Answers, BEFORE, Twins, at};

// kernel32 also exports `GetBinaryTypeA` without its suffix, as its own export.
#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    #[link_name = "GetBinaryType"]
    fn GetBinaryTypeUnsuffixed(application: *const u8, binary_type: *mut u32) -> BOOL;
}

type GetBinaryTypeFn = unsafe extern "system" fn(*const u8, *mut u32) -> BOOL;

const UNSET: u32 = 0xDEAD;
const DLL: u16 = IMAGE_FILE_DLL | IMAGE_FILE_EXECUTABLE_IMAGE;

fn image(machine: u16) -> Image {
    Image::new(machine).section(".text", 0x1000, vec![0xC3; 16])
}

fn patched(mut bytes: Vec<u8>, offset: usize, value: &[u8]) -> Vec<u8> {
    bytes[offset..offset + value.len()].copy_from_slice(value);
    bytes
}

fn x64() -> Vec<u8> {
    image(AMD64).build()
}

fn mz(header: &[u8], len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len.max(0x40 + header.len())];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[0x3C..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
    bytes[0x40..0x40 + header.len()].copy_from_slice(header);
    bytes
}

/// A 16-bit NE header for `system` (`ne_exetyp`: 1 for OS/2, 2 for Windows) expecting
/// Windows `version` (`ne_expver`).
fn ne(system: u8, version: u16) -> Vec<u8> {
    let mut header = vec![0; 0x40];
    header[..2].copy_from_slice(b"NE");
    header[0x36] = system;
    header[0x3E..].copy_from_slice(&version.to_le_bytes());
    header
}

static ITEMS: LazyLock<Vec<Item>> = LazyLock::new(|| {
    let section_table = OPTIONAL_HEADER + 0xF0;
    vec![
        file("x64.exe", &x64()),
        file("x86.exe", &image(I386).build()),
        file("x64.com", &x64()),
        file("arm64.exe", &image(ARM64).build()),
        file("x64.dll", &image(AMD64).characteristics(DLL).build()),
        file(
            "x86.dll",
            &image(I386)
                .characteristics(DLL | IMAGE_FILE_32BIT_MACHINE)
                .build(),
        ),
        file("posix.exe", &image(AMD64).subsystem(7).build()),
        file("x86-posix.exe", &image(I386).subsystem(7).build()),
        file("native.exe", &image(AMD64).subsystem(1).build()),
        file(
            "not-executable.exe",
            &image(AMD64)
                .characteristics(IMAGE_FILE_LARGE_ADDRESS_AWARE)
                .build(),
        ),
        file(
            "pe32-magic.exe",
            &patched(x64(), OPTIONAL_HEADER, &0x10B_u16.to_le_bytes()),
        ),
        file(
            "ia64.exe",
            &patched(x64(), FILE_HEADER, &0x200_u16.to_le_bytes()),
        ),
        file("odd-base.exe", &image(AMD64).base(0x1_4000_1000).build()),
        file(
            "file-alignment.exe",
            &patched(x64(), OPTIONAL_HEADER + 36, &0x100_u32.to_le_bytes()),
        ),
        // The section does not start where the headers end.
        file(
            "gap.exe",
            &patched(x64(), section_table + 12, &0x2000_u32.to_le_bytes()),
        ),
        file(
            "no-image-size.exe",
            &patched(x64(), OPTIONAL_HEADER + 56, &[0; 4]),
        ),
        file("table-cut.exe", &x64()[..section_table + 20]),
        file("data-cut.exe", &x64()[..0x500]),
        // MZ headers without a PE image.
        file("headers-cut.exe", &x64()[..NT_HEADERS + 0x100]),
        file(
            "odd-offset.exe",
            &patched(x64(), 0x3C, &0x82_u32.to_le_bytes()),
        ),
        file("signature.exe", &patched(x64(), NT_HEADERS + 3, &[1])),
        file("dos.exe", &mz(&[0xB4, 0x4C, 0xCD, 0x21], 0x200)),
        file("windows-16.exe", &mz(&ne(2, 0x030A), 0x400)),
        file("windows-3.exe", &mz(&ne(0, 0x0300), 0x400)),
        file("windows-4.exe", &mz(&ne(0, 0x0400), 0x400)),
        file("windows-16-cut.exe", &mz(&ne(2, 0x030A), 0x140)),
        file("os2.exe", &mz(&ne(1, 0x030A), 0x400)),
        file("le.exe", &mz(b"LE", 0x400)),
        file("lx.exe", &mz(b"LX", 0x400)),
        file("mz.exe", b"MZ"),
        file("program.com", &[0xB4, 0x4C, 0xCD, 0x21]),
        file("UPPER.COM", &[0xB4, 0x4C, 0xCD, 0x21]),
        file("settings.pif", &[0; 545]),
        file("text.exe", b"hello"),
        file("script.bat", b"@echo off\r\n"),
        file("script.cmd", b"@echo off\r\n"),
        file("notes.txt", b"hello"),
        file("no-extension", b"hello"),
        file("empty.exe", b""),
        dir("d"),
        file(r"d\inner.exe", &x64()),
    ]
});

fn wide(path: &str) -> String {
    let mut kind = UNSET;
    // SAFETY: SetLastError writes one thread-local value.
    unsafe { SetLastError(BEFORE) };
    // SAFETY: the path is NUL-terminated and the type writable.
    let ok = unsafe { GetBinaryTypeW(wide_z(path).as_ptr(), &raw mut kind) };
    format!("{ok} {kind:#x} {:#x}", last_error())
}

fn ansi(path: &str) -> String {
    ansi_with(GetBinaryTypeA, path)
}

fn ansi_with(function: GetBinaryTypeFn, path: &str) -> String {
    let mut kind = UNSET;
    // SAFETY: SetLastError writes one thread-local value.
    unsafe { SetLastError(BEFORE) };
    // SAFETY: the path is NUL-terminated and the type writable.
    let ok = unsafe { function(ascii_z(path).as_ptr(), &raw mut kind) };
    format!("{ok} {kind:#x} {:#x}", last_error())
}

fn exported() -> GetBinaryTypeFn {
    // SAFETY: the export is `GetBinaryTypeA`'s code, with its signature.
    unsafe { export(module("kernel32.dll"), c"GetBinaryType") }.unwrap()
}

fn types_on(root: &Path) -> Answers {
    let mut answers: Answers = ITEMS
        .iter()
        .map(|item| (item.path.to_owned(), wide(&at(root, item.path))))
        .collect();
    for (label, answer) in [
        ("missing", wide(&at(root, "missing.exe"))),
        (r"missing\x.exe", wide(&at(root, r"missing\x.exe"))),
        ("trailing dot", wide(&at(root, "program.com."))),
        ("ANSI", ansi(&at(root, "x86.exe"))),
        ("ANSI .com", ansi(&at(root, "program.com"))),
        (
            "unsuffixed import",
            ansi_with(GetBinaryTypeUnsuffixed, &at(root, r"d\inner.exe")),
        ),
        (
            "unsuffixed export",
            ansi_with(exported(), &at(root, r"d\inner.exe")),
        ),
    ] {
        answers.push((label.to_owned(), answer));
    }
    answers
}

pub(crate) fn like_disk() {
    Twins::new(&ITEMS).compare(types_on);
}
