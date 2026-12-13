//! A duplicate of the handle of a packaged file shares the open as a duplicate of the deployed
//! file's handle does, whether made with `DuplicateHandle` or `NtDuplicateObject`: its position,
//! its access and its byte-range locks, which last until the last handle closes. A package handle
//! does not leave the process: it is never inherited, and duplicating it into another process is
//! refused.

use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::process::{Command, Stdio};
use std::ptr;

use velamen_format::attributes;
use velamen_testkit::package::{Item, dir, file};
use velamen_testkit::{last_error, wide_z};
use velamen_vfs::{access, flags};
use windows_sys::Wdk::Storage::FileSystem::{
    FileAccessInformation, NtDuplicateObject, NtQueryInformationFile,
};
use windows_sys::Wdk::System::SystemServices::DUPLICATE_SAME_ATTRIBUTES;
use windows_sys::Win32::Foundation::{
    CloseHandle, DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, DuplicateHandle,
    ERROR_INVALID_HANDLE, ERROR_NOT_SUPPORTED, GetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT,
    HANDLE_FLAG_PROTECT_FROM_CLOSE, INVALID_HANDLE_VALUE, OBJ_INHERIT, STATUS_NOT_SUPPORTED,
    SetHandleInformation,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, OVERLAPPED};

use crate::twins::{ALL, Answers, Twins, at, read, status, win32};

const CURRENT_PROCESS: HANDLE = -1_isize as HANDLE;
/// A handle value no call returns, to see whether a failed call wrote its out pointer.
const UNWRITTEN: HANDLE = 0x5A5A as HANDLE;

fn items() -> Vec<Item> {
    let read_only = attributes::READONLY | attributes::ARCHIVE;
    vec![
        file("f.txt", b"0123456789").with_attributes(read_only),
        dir("a"),
    ]
}

fn open(path: &str, desired_access: u32, share: u32, flags: u32) -> HANDLE {
    // SAFETY: the path is NUL-terminated; the other arguments are plain values.
    unsafe {
        CreateFileW(
            wide_z(path).as_ptr(),
            desired_access,
            share,
            ptr::null(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    }
}

fn close(handle: HANDLE) -> String {
    // SAFETY: the handle is the caller's to close; a closed one fails.
    win32(unsafe { CloseHandle(handle) })
}

fn lock(handle: HANDLE) -> String {
    let mut overlapped = OVERLAPPED::default();
    // SAFETY: the OVERLAPPED is writable and outlives the call, which completes on a synchronous
    // handle before it returns.
    win32(unsafe {
        LockFileEx(
            handle,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &raw mut overlapped,
        )
    })
}

fn exclusive_open(path: &str) -> String {
    let handle = open(path, access::GENERIC_READ, 0, 0);
    if handle == INVALID_HANDLE_VALUE {
        format!("error {}", last_error())
    } else {
        close(handle)
    }
}

fn left(copy: HANDLE) -> &'static str {
    match copy {
        UNWRITTEN => "untouched",
        copy if copy.is_null() => "null",
        _ => "a handle",
    }
}

fn duplicate(
    source: HANDLE,
    target_process: HANDLE,
    desired_access: u32,
    inherit: bool,
    options: u32,
) -> Result<HANDLE, String> {
    let mut copy = UNWRITTEN;
    // SAFETY: the out pointer is writable; the other arguments are plain values.
    let ok = unsafe {
        DuplicateHandle(
            CURRENT_PROCESS,
            source,
            target_process,
            &raw mut copy,
            desired_access,
            i32::from(inherit),
            options,
        )
    };
    if ok == 0 {
        return Err(format!("error {} copy {}", last_error(), left(copy)));
    }
    Ok(copy)
}

fn nt_duplicate(
    source: HANDLE,
    target_process: HANDLE,
    target: bool,
    desired_access: u32,
    attributes: u32,
    options: u32,
) -> Result<Option<HANDLE>, String> {
    let mut copy = UNWRITTEN;
    // SAFETY: the out pointer is null or writable; the other arguments are plain values.
    let code = unsafe {
        NtDuplicateObject(
            CURRENT_PROCESS,
            source,
            target_process,
            if target {
                &raw mut copy
            } else {
                ptr::null_mut()
            },
            desired_access,
            attributes,
            options,
        )
    };
    if code < 0 {
        return Err(format!("{} copy {}", status(code), left(copy)));
    }
    Ok(target.then_some(copy))
}

fn granted(handle: HANDLE) -> String {
    let mut block = IO_STATUS_BLOCK::default();
    let mut access = 0u32;
    // SAFETY: the status block and access are writable for the call.
    let code = unsafe {
        NtQueryInformationFile(
            handle,
            &raw mut block,
            (&raw mut access).cast(),
            4,
            FileAccessInformation,
        )
    };
    format!(" {} {access:#x}", status(code))
}

fn answer(result: &Result<HANDLE, String>) -> String {
    match result {
        Ok(_) => "ok".to_owned(),
        Err(error) => error.clone(),
    }
}

#[derive(Clone, Copy)]
enum Entry {
    Win32,
    Native,
}

impl Entry {
    fn name(self) -> &'static str {
        match self {
            Self::Win32 => "DuplicateHandle",
            Self::Native => "NtDuplicateObject",
        }
    }

    fn copy(self, source: HANDLE, desired_access: u32, options: u32) -> Result<HANDLE, String> {
        match self {
            Self::Win32 => duplicate(source, CURRENT_PROCESS, desired_access, false, options),
            Self::Native => nt_duplicate(source, CURRENT_PROCESS, true, desired_access, 0, options)
                .map(Option::unwrap),
        }
    }
}

fn shared_open(entry: Entry, path: &str, answers: &mut Answers) {
    let mut note = |label: &str, value: String| {
        answers.push((format!("{}: {label}", entry.name()), value));
    };
    let original = open(path, access::GENERIC_READ, ALL, 0);
    let copy = entry.copy(original, 0, DUPLICATE_SAME_ACCESS);
    note("same access", answer(&copy));
    let copy = copy.unwrap();
    note("read the original", read(original, 3));
    note("read the copy", read(copy, 3));
    note("lock through the copy", lock(copy));
    note("close the original", close(original));
    let other = open(path, access::GENERIC_READ, ALL, 0);
    note("lock through another open", lock(other));
    note("read the copy on", read(copy, 3));
    note("close the copy", close(copy));
    note("lock after the last close", lock(other));
    close(other);
}

fn access_and_options(entry: Entry, path: &str, answers: &mut Answers) {
    let mut note = |label: &str, value: String| {
        answers.push((format!("{}: {label}", entry.name()), value));
    };
    let original = open(path, access::GENERIC_READ, ALL, 0);
    let attributes = entry.copy(original, access::FILE_READ_ATTRIBUTES, 0);
    note("less access", answer(&attributes));
    if let Ok(attributes) = attributes {
        note("read with less access", read(attributes, 1));
        close(attributes);
    }
    for desired in [
        access::GENERIC_WRITE,
        access::MAXIMUM_ALLOWED,
        access::GENERIC_READ,
        access::MAXIMUM_ALLOWED | access::FILE_READ_DATA,
        0,
    ] {
        let copy = entry.copy(original, desired, 0);
        let granted = copy
            .as_ref()
            .map_or_else(|_| String::new(), |&copy| granted(copy));
        note(&format!("access {desired:#x}"), answer(&copy) + &granted);
        if let Ok(copy) = copy {
            close(copy);
        }
    }
    for options in [0x8, 0x10, 0x100, 0x8000_0000] {
        let invalid = entry.copy(original, 0, DUPLICATE_SAME_ACCESS | options);
        note(&format!("options {options:#x}"), answer(&invalid));
        if let Ok(invalid) = invalid {
            close(invalid);
        }
    }
    note("read after invalid options", read(original, 1));
    let moved = entry.copy(original, 0, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE);
    note("close the source", answer(&moved));
    let moved = moved.unwrap();
    note("read the moved handle", read(moved, 2));
    let failed = entry.copy(moved, access::GENERIC_WRITE, DUPLICATE_CLOSE_SOURCE);
    note("failed copy closing the source", answer(&failed));
    note("the source after the failed copy", close(moved));
    note(
        "an exclusive open after the failed copy",
        exclusive_open(path),
    );
}

fn native_targets(path: &str, answers: &mut Answers) {
    let mut note = |label: &str, value: String| answers.push((label.to_owned(), value));
    let original = open(path, access::GENERIC_READ, ALL, 0);
    let copy = nt_duplicate(
        original,
        CURRENT_PROCESS,
        false,
        0,
        0,
        DUPLICATE_SAME_ACCESS,
    );
    note("without an out pointer", format!("{copy:?}"));
    note(
        "an exclusive open after a copy without an out pointer",
        exclusive_open(path),
    );
    let only_close = nt_duplicate(original, ptr::null_mut(), false, 0, 0, 0);
    note("without a target", format!("{only_close:?}"));
    let with_pointer = nt_duplicate(original, ptr::null_mut(), true, 0, 0, DUPLICATE_SAME_ACCESS);
    note("without a target process", format!("{with_pointer:?}"));
    let closing = nt_duplicate(
        original,
        ptr::null_mut(),
        false,
        0,
        0,
        DUPLICATE_CLOSE_SOURCE,
    );
    note("closing the source only", format!("{closing:?}"));
    note("the source closed by NtDuplicateObject", close(original));
    let other = open(path, access::GENERIC_READ, ALL, 0);
    note("lock after closing the source only", lock(other));
    close(other);

    let original = open(path, access::GENERIC_READ, ALL, 0);
    let same = nt_duplicate(
        original,
        CURRENT_PROCESS,
        true,
        0,
        0,
        DUPLICATE_SAME_ACCESS | DUPLICATE_SAME_ATTRIBUTES,
    );
    note(
        "with the same attributes",
        format!("{:?}", same.as_ref().map(|_| ())),
    );
    if let Ok(Some(same)) = same {
        note("read with the same attributes", read(same, 2));
        close(same);
    }
    close(original);
}

fn duplicates_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    let path = at(root, "f.txt");
    for entry in [Entry::Win32, Entry::Native] {
        shared_open(entry, &path, &mut answers);
        access_and_options(entry, &path, &mut answers);
    }
    native_targets(&path, &mut answers);

    let directory = open(
        &at(root, "a"),
        access::GENERIC_READ,
        ALL,
        flags::BACKUP_SEMANTICS,
    );
    let copy = duplicate(directory, CURRENT_PROCESS, 0, false, DUPLICATE_SAME_ACCESS);
    answers.push(("a directory".to_owned(), answer(&copy)));
    if let Ok(copy) = copy {
        answers.push(("read the directory copy".to_owned(), read(copy, 1)));
        close(copy);
    }
    close(directory);
    answers
}

pub(crate) fn like_disk() {
    Twins::new(&items()).compare(duplicates_on);
}

fn inherits(handle: HANDLE) -> bool {
    let mut handle_flags = 0;
    // SAFETY: the flags are writable.
    let ok = unsafe { GetHandleInformation(handle, &raw mut handle_flags) };
    assert_ne!(ok, 0, "{}", last_error());
    handle_flags & HANDLE_FLAG_INHERIT != 0
}

pub(crate) fn stays_in_process(root: &str) {
    let path = format!(r"{root}\read.txt");
    let mut child = Command::new("cmd.exe")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let other: HANDLE = child.as_raw_handle();
    let not_supported = Err(format!("error {ERROR_NOT_SUPPORTED} copy null"));
    let native_not_supported = Err(format!("{} copy null", status(STATUS_NOT_SUPPORTED)));

    let handle = open(&path, access::GENERIC_READ, ALL, 0);
    assert_eq!(
        duplicate(handle, other, 0, false, DUPLICATE_SAME_ACCESS),
        not_supported
    );
    assert_eq!(
        nt_duplicate(handle, other, true, 0, 0, DUPLICATE_SAME_ACCESS),
        native_not_supported
    );
    for (copy, read_there) in [
        duplicate(handle, CURRENT_PROCESS, 0, true, DUPLICATE_SAME_ACCESS),
        nt_duplicate(
            handle,
            CURRENT_PROCESS,
            true,
            0,
            OBJ_INHERIT,
            DUPLICATE_SAME_ACCESS,
        )
        .map(Option::unwrap),
    ]
    .into_iter()
    .zip(["he", "ll"])
    {
        let copy = copy.unwrap();
        assert!(!inherits(copy));
        assert_eq!(read(copy, 2), read_there);
        assert_eq!(close(copy), "ok");
    }
    // SAFETY: the handle is open.
    let ok = unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
    assert_eq!((ok, last_error()), (0, ERROR_NOT_SUPPORTED));
    // SAFETY: as above.
    let ok = unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) };
    assert_ne!(ok, 0, "{}", last_error());
    assert!(!inherits(handle));
    assert_eq!(read(handle, 1), "o");
    // The source closes even though the copy is refused, as Windows closes it on any failure.
    assert_eq!(
        duplicate(
            handle,
            other,
            0,
            false,
            DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE
        ),
        not_supported
    );
    assert_eq!(close(handle), format!("error {ERROR_INVALID_HANDLE}"));
    assert_eq!(exclusive_open(&path), "ok");

    let inheritable = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap(),
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 1,
    };
    // SAFETY: the path is NUL-terminated and the attributes are readable.
    let handle = unsafe {
        CreateFileW(
            wide_z(&path).as_ptr(),
            access::GENERIC_READ,
            ALL,
            &raw const inheritable,
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    assert_ne!(handle, INVALID_HANDLE_VALUE, "{}", last_error());
    assert!(!inherits(handle));
    // Other handle flags pass to Windows.
    // SAFETY: as above.
    let ok = unsafe {
        SetHandleInformation(
            handle,
            HANDLE_FLAG_PROTECT_FROM_CLOSE,
            HANDLE_FLAG_PROTECT_FROM_CLOSE,
        )
    };
    assert_ne!(ok, 0, "{}", last_error());
    // SAFETY: as above.
    let ok = unsafe { SetHandleInformation(handle, HANDLE_FLAG_PROTECT_FROM_CLOSE, 0) };
    assert_ne!(ok, 0, "{}", last_error());
    assert_eq!(close(handle), "ok");

    child.kill().unwrap();
    child.wait().unwrap();
}
