//! Hooked calls on a thread whose implicit TLS the loader has released, as on a thread that ends
//! the process by exiting during `DLL_PROCESS_DETACH`, behave as on any other thread.

use std::{ptr, slice};

use velamen_testkit::{last_error, wide_z};
use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, GetHandleInformation, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, OPEN_EXISTING, ReadFile,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_READ, MapViewOfFile, PAGE_READONLY, UnmapViewOfFile,
};
use windows_sys::Win32::System::Threading::CreateEventW;

use crate::tls::without_tls;
use crate::twins;

const PACKAGED: &[u8] = b"hello world";

fn close(event: &HANDLE) -> u32 {
    // SAFETY: the case passed an event handle that nothing else closes.
    u32::from(unsafe { CloseHandle(*event) } != 0)
}

pub(crate) fn calls_without_tls_reach_the_system(_root: &str) {
    // SAFETY: an unnamed, unsignaled, manual-reset event without attributes.
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    assert!(!event.is_null(), "CreateEventW failed: {}", last_error());
    assert_eq!(
        without_tls(close, &event),
        1,
        "CloseHandle failed without TLS"
    );
    let mut flags = 0;
    // SAFETY: the call only reads the handle's flags into `flags`.
    let open = unsafe { GetHandleInformation(event, &raw mut flags) };
    assert_eq!(open, 0, "the event is still open");
}

struct Files {
    packaged: HANDLE,
    path: Vec<u16>,
}

fn view_holds(mapping: HANDLE, expected: &[u8]) -> bool {
    // SAFETY: `mapping` is a read-only file mapping; the view is unmapped below.
    let view = unsafe { MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0) };
    if view.Value.is_null() {
        return false;
    }
    // SAFETY: the file is longer than what is compared.
    let holds =
        unsafe { slice::from_raw_parts(view.Value.cast::<u8>(), expected.len()) } == expected;
    // SAFETY: the view was mapped above.
    unsafe { UnmapViewOfFile(view) };
    holds
}

fn reads(handle: HANDLE, expected: &[u8]) -> bool {
    let mut buffer = [0u8; 32];
    let mut read = 0;
    // SAFETY: `buffer` is writable for its length, and the read is synchronous.
    let ok = unsafe {
        ReadFile(
            handle,
            buffer.as_mut_ptr(),
            32,
            &raw mut read,
            ptr::null_mut(),
        )
    };
    ok != 0 && buffer.get(..read as usize) == Some(expected)
}

fn use_files(files: &Files) -> u32 {
    if !reads(files.packaged, PACKAGED) {
        return 1;
    }
    // SAFETY: the path is NUL-terminated; the handle is closed below.
    let reopened = unsafe {
        CreateFileW(
            files.path.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if !reads(reopened, PACKAGED) {
        return 2;
    }
    // SAFETY: a read-only, unnamed mapping of the open file; closed below.
    let mapping =
        unsafe { CreateFileMappingW(reopened, ptr::null(), PAGE_READONLY, 0, 0, ptr::null()) };
    let mapped = !mapping.is_null() && view_holds(mapping, PACKAGED);
    // SAFETY: both handles are this function's own; closing a null mapping only fails.
    unsafe { CloseHandle(mapping) };
    // SAFETY: as above.
    unsafe { CloseHandle(reopened) };
    if mapped { 0 } else { 3 }
}

pub(crate) fn packaged_files_keep_working_without_tls(root: &str) {
    let path = wide_z(&format!(r"{root}\read.txt"));
    // SAFETY: the path is NUL-terminated; the case closes the handle.
    let packaged = unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    assert_ne!(packaged, INVALID_HANDLE_VALUE, "{}", last_error());
    let files = Files { packaged, path };
    assert_eq!(without_tls(use_files, &files), 0, "the step that failed");
    twins::close(packaged);
}
