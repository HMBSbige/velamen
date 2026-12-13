//! Writes and flushes of packaged files and directories fail as those of the deployed entries
//! through handles that may not write: the status, the status block, the count written and the
//! last error, also as Rust's `File::sync_all` and .NET's `RandomAccess.FlushToDisk`, which
//! calls `FlushFileBuffers`, observe them.

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::ptr;

use velamen_format::attributes;
use velamen_testkit::last_error;
use velamen_testkit::package::{Item, dir, file};
use velamen_vfs::{access, flags};
use windows_sys::Wdk::Storage::FileSystem::{
    NtFlushBuffersFile, NtFlushBuffersFileEx, NtWriteFile, ZwFlushBuffersFile,
};
use windows_sys::Win32::Foundation::{HANDLE, NTSTATUS, SetLastError};
use windows_sys::Win32::Storage::FileSystem::{FlushFileBuffers, WriteFile};
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, OVERLAPPED};

use crate::twins::{
    Answers, BEFORE, Twins, at, close, is_set, open, set_event, unwritten_block, written,
};

fn items() -> Vec<Item> {
    let read_only = attributes::READONLY | attributes::ARCHIVE;
    vec![
        file("f.txt", b"0123456789").with_attributes(read_only),
        dir("a"),
    ]
}

fn native(call: impl FnOnce(*mut IO_STATUS_BLOCK) -> NTSTATUS) -> String {
    let mut block = unwritten_block();
    let status = call(&raw mut block);
    format!("{:#010X} {:?}", status.cast_unsigned(), written(&block))
}

fn win32(call: impl FnOnce() -> i32) -> String {
    // SAFETY: SetLastError writes one thread-local value.
    unsafe { SetLastError(BEFORE) };
    let ok = call();
    format!("{ok} error {}", last_error())
}

fn flushes(handle: HANDLE, answers: &mut Answers, label: &str) {
    // SAFETY: the handle is open.
    let answer = win32(|| unsafe { FlushFileBuffers(handle) });
    answers.push((format!("{label}: FlushFileBuffers"), answer));
    // SAFETY: the status block is writable.
    let answer = native(|block| unsafe { NtFlushBuffersFile(handle, block) });
    answers.push((format!("{label}: NtFlushBuffersFile"), answer));
    // SAFETY: as above.
    let answer = native(|block| unsafe { ZwFlushBuffersFile(handle, block) });
    answers.push((format!("{label}: ZwFlushBuffersFile"), answer));
    // SAFETY: a null status block, which the call must refuse before it writes it.
    let status = unsafe { NtFlushBuffersFile(handle, ptr::null_mut()) };
    answers.push((
        format!("{label}: NtFlushBuffersFile without a status block"),
        format!("{:#010X}", status.cast_unsigned()),
    ));
    for flags in [0, 1, 2, 3, 4, 5, 6, 7, 8, 0x10, 0x8000_0000] {
        // SAFETY: as above.
        let answer =
            native(|block| unsafe { NtFlushBuffersFileEx(handle, flags, ptr::null(), 0, block) });
        answers.push((format!("{label}: NtFlushBuffersFileEx {flags:#x}"), answer));
    }
    let parameter = 0u64;
    let parameters: *const c_void = (&raw const parameter).cast();
    for (case, flags, parameters, size) in [
        ("parameters", 0, parameters, 8),
        ("parameters without a size", 0, parameters, 0),
        ("a size without parameters", 0, ptr::null(), 8),
        ("parameters and an invalid flag", 0x10, parameters, 8),
    ] {
        // SAFETY: the parameters are readable for their size, and the status block writable.
        let answer =
            native(|block| unsafe { NtFlushBuffersFileEx(handle, flags, parameters, size, block) });
        answers.push((format!("{label}: NtFlushBuffersFileEx with {case}"), answer));
    }
    // SAFETY: a null status block, which the call must refuse before it writes it.
    let status = unsafe { NtFlushBuffersFileEx(handle, 0x10, ptr::null(), 0, ptr::null_mut()) };
    answers.push((
        format!("{label}: NtFlushBuffersFileEx with an invalid flag and no status block"),
        format!("{:#010X}", status.cast_unsigned()),
    ));
}

fn writes(handle: HANDLE, answers: &mut Answers, label: &str) {
    let data = *b"x";
    for length in [1, 0] {
        let mut count = 0xCCCC_CCCC_u32;
        // SAFETY: the data holds a byte and the count is writable.
        let answer = win32(|| unsafe {
            WriteFile(
                handle,
                data.as_ptr(),
                length,
                &raw mut count,
                ptr::null_mut(),
            )
        });
        answers.push((
            format!("{label}: WriteFile of {length}"),
            format!("{answer} count {count:#x}"),
        ));
    }
    // SAFETY: the data holds a byte; no count, which a write that fails does not need.
    let answer =
        win32(|| unsafe { WriteFile(handle, data.as_ptr(), 1, ptr::null_mut(), ptr::null_mut()) });
    answers.push((format!("{label}: WriteFile without a count"), answer));
    let event = set_event();
    let mut overlapped = OVERLAPPED {
        Internal: 0x1111,
        InternalHigh: 0x2222,
        hEvent: event,
        ..OVERLAPPED::default()
    };
    let mut count = 0xCCCC_CCCC_u32;
    // SAFETY: the data holds a byte, and the count and OVERLAPPED are writable; the call
    // completes on a synchronous handle before it returns.
    let answer = win32(|| unsafe {
        WriteFile(
            handle,
            data.as_ptr(),
            1,
            &raw mut count,
            &raw mut overlapped,
        )
    });
    answers.push((
        format!("{label}: WriteFile with an OVERLAPPED"),
        format!(
            "{answer} count {count:#x} internal {:#x} {:#x} event set {}",
            overlapped.Internal,
            overlapped.InternalHigh,
            is_set(event)
        ),
    ));
    close(event);
    // SAFETY: the data holds a byte and the status block is writable.
    let answer = native(|block| unsafe {
        NtWriteFile(
            handle,
            ptr::null_mut(),
            None,
            ptr::null(),
            block,
            data.as_ptr().cast(),
            1,
            ptr::null(),
            ptr::null(),
        )
    });
    answers.push((format!("{label}: NtWriteFile"), answer));
}

fn rust_syncs(path: &str, answers: &mut Answers, label: &str) {
    let file = File::options()
        .read(true)
        .custom_flags(flags::BACKUP_SEMANTICS)
        .open(path)
        .unwrap();
    for (call, result) in [
        ("sync_all", file.sync_all()),
        ("sync_data", file.sync_data()),
    ] {
        answers.push((
            format!("{label}: Rust {call}"),
            format!("{:?}", result.map_err(|error| error.raw_os_error())),
        ));
    }
}

fn writes_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    let backup = flags::BACKUP_SEMANTICS;
    for (label, name, desired, flags) in [
        ("readable file", "f.txt", access::GENERIC_READ, 0),
        ("bare file", "f.txt", 0, 0),
        ("attributes file", "f.txt", access::FILE_READ_ATTRIBUTES, 0),
        ("data file", "f.txt", access::FILE_READ_DATA, 0),
        ("directory", "a", access::GENERIC_READ, backup),
        ("bare directory", "a", 0, backup),
    ] {
        let handle = open(&at(root, name), desired, flags);
        flushes(handle, &mut answers, label);
        writes(handle, &mut answers, label);
        close(handle);
    }
    rust_syncs(&at(root, "f.txt"), &mut answers, "file");
    rust_syncs(&at(root, "a"), &mut answers, "directory");
    answers
}

pub(crate) fn like_disk() {
    Twins::new(&items()).compare(writes_on);
}
