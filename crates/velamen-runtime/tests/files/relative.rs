//! Native requests relative to the handle of a packaged file or directory answer as relative to
//! the deployed one: a file's handle names the file itself by an empty name, with or without a
//! buffer, and its streams by names starting with a colon, and `ReOpenFile`, which opens the
//! empty name relative to its handle, is a new open with its own access, share mode, position
//! and locks.

use std::path::Path;
use std::ptr;

use velamen_testkit::last_error;
use velamen_testkit::package::{Item, dir, file};
use velamen_vfs::{access, flags, options};
use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_IF};
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_BEGIN, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, ReOpenFile,
    SetFilePointerEx, UnlockFileEx,
};
use windows_sys::Win32::System::IO::OVERLAPPED;

use crate::twins::{
    ALL, Answers, READ_ATTRIBUTES, SYNC, Twins, at, close, handle, nt_create, nt_query, open, read,
    status, win32,
};

fn items() -> Vec<Item> {
    vec![
        file("f.txt", b"0123456789"),
        dir("a"),
        file(r"a\file.txt", b"in a"),
        dir(r"a\sub"),
    ]
}

fn relative_open(
    root: HANDLE,
    name: Option<&str>,
    desired: u32,
    create_options: u32,
    reads: bool,
) -> String {
    match nt_create(root, name, desired, FILE_OPEN, create_options) {
        Ok((opened, information)) => {
            let data = if reads {
                read(opened, 4)
            } else {
                String::new()
            };
            close(opened);
            format!("ok {information} {data}")
        }
        Err(code) => status(code),
    }
}

const NAMES: [Option<&str>; 22] = [
    None,
    Some(""),
    Some("::$DATA"),
    Some(":s"),
    Some(":s:$DATA"),
    Some(":$I30"),
    Some("child"),
    Some(r"missing\child"),
    Some(r"\child"),
    Some("::$INDEX_ALLOCATION"),
    Some(":$I30:$INDEX_ALLOCATION"),
    Some("::$BITMAP"),
    Some(":x:$INDEX_ALLOCATION"),
    Some("::$INDEX_ROOT"),
    Some(":"),
    Some("::"),
    Some("."),
    Some(".."),
    Some("child*"),
    Some("child\\"),
    Some("file.txt"),
    Some(r"sub\none"),
];

fn relative_to(root: HANDLE, file: bool, answers: &mut Answers) {
    let label = if file { "a file" } else { "a directory" };
    for name in NAMES {
        for (kind, desired, create_options) in [
            ("read", access::GENERIC_READ | access::SYNCHRONIZE, SYNC),
            ("attributes", READ_ATTRIBUTES, SYNC),
            (
                "non-directory",
                READ_ATTRIBUTES,
                SYNC | options::NON_DIRECTORY_FILE,
            ),
            ("directory", READ_ATTRIBUTES, SYNC | options::DIRECTORY_FILE),
        ] {
            let reads = file && kind == "read";
            answers.push((
                format!("NtCreateFile {kind} relative to {label}, {name:?}"),
                relative_open(root, name, desired, create_options, reads),
            ));
        }
        answers.push((
            format!("NtCreateFile open-if relative to {label}, {name:?}"),
            match name {
                // Creating a stream or a name changes the deployed file; the package refuses it.
                Some(
                    ":s" | ":s:$DATA" | ":$I30" | "child" | "child*" | "child\\" | r"sub\none",
                ) => "skipped".to_owned(),
                _ => match nt_create(root, name, READ_ATTRIBUTES, FILE_OPEN_IF, SYNC) {
                    Ok((opened, information)) => {
                        close(opened);
                        format!("ok {information}")
                    }
                    Err(code) => status(code),
                },
            },
        ));
        answers.push((
            format!("NtQueryAttributesFile relative to {label}, {name:?}"),
            nt_query(root, name),
        ));
    }
}

fn reopen(original: HANDLE, desired_access: u32, share: u32, flags: u32) -> HANDLE {
    // SAFETY: the handle is the caller's; the other arguments are plain values.
    unsafe { ReOpenFile(original, desired_access, share, flags) }
}

fn seek(handle: HANDLE, position: i64) {
    // SAFETY: the out pointer may be null.
    let ok = unsafe { SetFilePointerEx(handle, position, ptr::null_mut(), FILE_BEGIN) };
    assert_ne!(ok, 0, "{}", last_error());
}

fn lock(handle: HANDLE, lock: bool) -> String {
    let mut overlapped = OVERLAPPED::default();
    let overlapped = &raw mut overlapped;
    let flags = LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY;
    win32(if lock {
        // SAFETY: the OVERLAPPED is writable and outlives the call, which completes on a
        // synchronous handle before it returns.
        unsafe { LockFileEx(handle, flags, 0, 4, 0, overlapped) }
    } else {
        // SAFETY: as above.
        unsafe { UnlockFileEx(handle, 0, 4, 0, overlapped) }
    })
}

fn relative_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    let file = open(&at(root, "f.txt"), access::GENERIC_READ, 0);
    relative_to(file, true, &mut answers);
    let directory = open(
        &at(root, "a"),
        access::GENERIC_READ,
        flags::BACKUP_SEMANTICS,
    );
    relative_to(directory, false, &mut answers);

    let mut answer = |label: &str, value: String| answers.push((label.to_owned(), value));
    answer("read the original", read(file, 3));
    let reopened = reopen(file, access::GENERIC_READ, ALL, 0);
    answer("ReOpenFile", (reopened != INVALID_HANDLE_VALUE).to_string());
    answer("read the reopened file", read(reopened, 4));
    answer("read the original on", read(file, 2));
    answer("lock the original", lock(file, true));
    seek(reopened, 0);
    answer("read the locked bytes", read(reopened, 2));
    answer("lock them again", lock(reopened, true));
    answer("unlock the original", lock(file, false));
    seek(reopened, 0);
    answer("read the unlocked bytes", read(reopened, 2));
    close(reopened);
    answer(
        "ReOpenFile denying the original's read",
        handle(reopen(file, access::GENERIC_READ, 0, 0)),
    );
    answer(
        "ReOpenFile with backup semantics",
        handle(reopen(
            file,
            access::GENERIC_READ,
            ALL,
            flags::BACKUP_SEMANTICS,
        )),
    );
    answer("ReOpenFile without access", handle(reopen(file, 0, ALL, 0)));
    answer(
        "ReOpenFile of a directory",
        handle(reopen(directory, access::GENERIC_READ, ALL, 0)),
    );
    answer(
        "ReOpenFile of a directory with backup semantics",
        handle(reopen(
            directory,
            access::GENERIC_READ,
            ALL,
            flags::BACKUP_SEMANTICS,
        )),
    );
    close(directory);
    close(file);
    answers
}

pub(crate) fn like_disk() {
    Twins::new(&items()).compare(relative_on);
}
