//! Requests that would change a package directory fail as on the deployed directory: removing one
//! that is read-only or not empty in the merged view, and overwriting one with a native open.

use std::fs;
use std::path::Path;
use std::ptr;

use velamen_format::attributes::{ARCHIVE, HIDDEN, READONLY, SYSTEM};
use velamen_testkit::package::{Item, dir, file};
use velamen_testkit::{last_error, wide_z};
use velamen_vfs::{access, flags, options};
use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OVERWRITE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, RemoveDirectoryW, SetFileAttributesW, TRUNCATE_EXISTING,
};

use crate::common::text;
use crate::twins::{
    ALL, Answers, SYNC, Twins, at, attributes, close, handle, nt_create, nt_open, win32,
};

/// `mixed`, `filled` and `kept-*` are directories on disk too, `mixed` empty there and `filled`
/// empty in the package; the others exist only in the package. `kept-read-only` is read-only on
/// disk too, `kept-writable` only in the package.
fn items() -> Vec<Item> {
    vec![
        dir("full"),
        file(r"full\f.txt", b"f"),
        dir("dirs"),
        dir(r"dirs\child"),
        dir("mixed"),
        file(r"mixed\p.txt", b"p"),
        dir("filled"),
        dir("empty"),
        dir("read-only").with_attributes(ARCHIVE | READONLY),
        file(r"read-only\f.txt", b"f"),
        dir("read-only-empty").with_attributes(ARCHIVE | READONLY),
        dir("hidden").with_attributes(ARCHIVE | HIDDEN),
        file(r"hidden\f.txt", b"f"),
        dir("system").with_attributes(ARCHIVE | SYSTEM),
        file(r"system\f.txt", b"f"),
        dir("kept-read-only").with_attributes(ARCHIVE | READONLY),
        file(r"kept-read-only\f.txt", b"f"),
        dir("kept-writable").with_attributes(ARCHIVE | READONLY),
        file(r"kept-writable\f.txt", b"f"),
    ]
}

fn remove_directory(path: &str) -> String {
    // SAFETY: the path is NUL-terminated.
    win32(unsafe { RemoveDirectoryW(wide_z(path).as_ptr()) })
}

fn set_attributes(path: &Path, attributes: u32) {
    // SAFETY: the path is NUL-terminated.
    let ok = unsafe { SetFileAttributesW(wide_z(text(path)).as_ptr(), attributes) };
    assert_ne!(ok, 0, "{}", last_error());
}

fn requests_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    let mut answer = |label: &str, value: String| answers.push((label.to_owned(), value));
    let path = |name: &str| at(root, name);
    for name in [
        "full",
        "dirs",
        "mixed",
        "filled",
        r"full\f.txt",
        "read-only",
        "read-only-empty",
        "hidden",
        "system",
        "kept-read-only",
        "kept-writable",
    ] {
        answer(
            &format!("RemoveDirectoryW {name}"),
            remove_directory(&path(name)),
        );
    }
    answer(
        "fs::remove_dir full",
        fs::remove_dir(path("full")).map_or_else(
            |error| format!("error {}", error.raw_os_error().unwrap_or_default()),
            |()| "ok".to_owned(),
        ),
    );

    let write = access::GENERIC_WRITE | access::SYNCHRONIZE;
    let read = access::GENERIC_READ | access::SYNCHRONIZE;
    for (label, desired, create_options) in [
        ("write", write, SYNC),
        (
            "write for backup",
            write,
            SYNC | options::OPEN_FOR_BACKUP_INTENT,
        ),
        ("read", read, SYNC),
        ("write, directory", write, SYNC | options::DIRECTORY_FILE),
        ("write, file", write, SYNC | options::NON_DIRECTORY_FILE),
    ] {
        for name in ["full", "mixed"] {
            answer(
                &format!("NtCreateFile FILE_OVERWRITE {label} {name}"),
                nt_open(
                    ptr::null_mut(),
                    Some(&format!(r"\??\{}", path(name))),
                    desired,
                    FILE_OVERWRITE,
                    create_options,
                ),
            );
        }
    }
    let (directory, _) = nt_create(
        ptr::null_mut(),
        Some(&format!(r"\??\{}", text(root))),
        access::FILE_READ_DATA | access::SYNCHRONIZE,
        FILE_OPEN,
        SYNC | options::DIRECTORY_FILE,
    )
    .unwrap();
    answer(
        "NtCreateFile FILE_OVERWRITE relative",
        nt_open(directory, Some("full"), write, FILE_OVERWRITE, SYNC),
    );
    close(directory);
    for name in ["full", "mixed"] {
        // SAFETY: the path is NUL-terminated; the other arguments are plain values.
        let truncated = unsafe {
            CreateFileW(
                wide_z(&path(name)).as_ptr(),
                access::GENERIC_WRITE,
                ALL,
                ptr::null(),
                TRUNCATE_EXISTING,
                flags::BACKUP_SEMANTICS,
                ptr::null_mut(),
            )
        };
        answer(
            &format!("CreateFileW TRUNCATE_EXISTING {name}"),
            handle(truncated),
        );
    }
    answers
}

pub(crate) fn like_disk() {
    let twins = Twins::new(&items());
    for name in ["mixed", "kept-read-only", "kept-writable"] {
        fs::create_dir(twins.packaged.join(name)).unwrap();
    }
    set_attributes(&twins.packaged.join("kept-read-only"), READONLY);
    set_attributes(&twins.disk.join("kept-writable"), ARCHIVE);
    for root in [&twins.disk, &twins.packaged] {
        fs::create_dir_all(root.join("filled")).unwrap();
        fs::write(root.join(r"filled\disk.txt"), b"disk").unwrap();
    }
    twins.compare(requests_on);
}

/// A package directory that is empty cannot be removed: what the package holds cannot change.
pub(crate) fn empty() {
    let twins = Twins::new(&items());
    let root = &twins.packaged;
    twins.hooked(|| {
        assert_eq!(remove_directory(&at(root, "empty")), "error 5");
        assert_eq!(
            attributes(&at(root, "empty")),
            "ok",
            "the directory is still there"
        );
    });
}
