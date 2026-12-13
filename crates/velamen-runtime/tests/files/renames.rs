//! Renaming and linking an open file onto a name answers as in the deployment on disk, whose
//! packaged files are read-only there: `SetFileInformationByHandle` and the native rename and link
//! classes check the new name as `MoveFileEx` and `CreateHardLink` do. A packaged name is never
//! replaced, a new name in a package directory makes it a directory on disk, and the new name may
//! be relative to a directory handle, packaged ones included.

use std::ffi::c_void;
use std::fs;
use std::io;
use std::path::Path;
use std::ptr;

use velamen_format::attributes::{ARCHIVE, READONLY};
use velamen_testkit::package::{Item, dir, file};
use velamen_testkit::wide_z;
use velamen_vfs::access;
// The link classes share the flags of the rename classes.
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_RENAME_IGNORE_READONLY_ATTRIBUTE as IGNORE_READONLY_ATTRIBUTE,
    FILE_RENAME_POSIX_SEMANTICS as POSIX_SEMANTICS,
    FILE_RENAME_REPLACE_IF_EXISTS as REPLACE_IF_EXISTS, FileLinkInformation, FileLinkInformationEx,
    FileRenameInformation, FileRenameInformationEx, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FileRenameInfo, FileRenameInfoEx,
    MOVEFILE_COPY_ALLOWED, MOVEFILE_REPLACE_EXISTING, MoveFileExW, SetFileInformationByHandle,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use crate::common::{NAME_OFFSET, text};
use crate::twins::{Answers, Twins, at, close, nt_directory, on_disk, open, status, win32};

/// `ro*.txt` are read-only, as package files are; `only` exists only in the package and
/// `merged` on disk too.
fn items() -> Vec<Item> {
    let read_only = ARCHIVE | READONLY;
    vec![
        file("ro.txt", b"package").with_attributes(read_only),
        file("ro2.txt", b"package 2").with_attributes(read_only),
        dir("only"),
        file(r"only\in.txt", b"in only").with_attributes(read_only),
        dir(r"only\sub"),
        dir("merged"),
        file(r"merged\pkg.txt", b"in merged").with_attributes(read_only),
    ]
}

/// The structure of a rename or link class: `flags` (or the replace flag of the plain classes),
/// the directory the name is relative to, and the name. A NUL follows the name, as in Rust's
/// `fs::rename`: kernelbase reads the name of `FILE_RENAME_INFO` up to it.
fn information(flags: u32, root: HANDLE, name: &str) -> (Vec<u64>, u32) {
    let units = wide_z(name);
    let length = u32::try_from((units.len() - 1) * 2).unwrap();
    let mut bytes: Vec<u8> = u64::from(flags)
        .to_le_bytes()
        .into_iter()
        .chain((root as u64).to_le_bytes())
        .chain(length.to_le_bytes())
        .chain(units.iter().flat_map(|unit| unit.to_le_bytes()))
        .collect();
    let size = bytes.len();
    assert_eq!(size, NAME_OFFSET + units.len() * 2);
    bytes.resize(size.next_multiple_of(8), 0);
    let words = bytes
        .as_chunks()
        .0
        .iter()
        .map(|&word| u64::from_le_bytes(word))
        .collect();
    (words, u32::try_from(size).unwrap())
}

/// Opens `path` for renaming, as Rust's `fs::rename` does after `MoveFileExW` fails.
fn open_for_rename(path: &str) -> HANDLE {
    open(
        path,
        access::DELETE | access::SYNCHRONIZE | access::FILE_READ_ATTRIBUTES,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
    )
}

fn by_handle(source: &str, class: i32, flags: u32, name: &str) -> String {
    let handle = open_for_rename(source);
    let (information, size) = information(flags, ptr::null_mut(), name);
    // SAFETY: the structure is the class's, readable for its size.
    let ok = unsafe {
        SetFileInformationByHandle(handle, class, information.as_ptr().cast::<c_void>(), size)
    };
    let answer = win32(ok);
    close(handle);
    answer
}

fn native(source: &str, class: i32, flags: u32, root: HANDLE, name: &str) -> String {
    let handle = open_for_rename(source);
    let (information, size) = information(flags, root, name);
    let mut block = IO_STATUS_BLOCK::default();
    // SAFETY: the structure is the class's, readable for its size, and the block is writable.
    let result = unsafe {
        NtSetInformationFile(
            handle,
            &raw mut block,
            information.as_ptr().cast(),
            size,
            class,
        )
    };
    close(handle);
    status(result)
}

fn content(path: &str) -> String {
    fs::read(path).map_or_else(
        |error| format!("error {}", error.raw_os_error().unwrap_or_default()),
        |data| String::from_utf8_lossy(&data).into_owned(),
    )
}

fn os_answer(result: io::Result<()>) -> String {
    result.map_or_else(
        |error| format!("error {}", error.raw_os_error().unwrap_or_default()),
        |()| "ok".to_owned(),
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "the renames build on each other, as the listing at the end checks"
)]
fn renames_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    let path = |name: &str| at(root, name);
    let mut count = 0;
    let mut source = |kind: &str| {
        count += 1;
        let name = path(&format!("{kind}{count}.txt"));
        fs::write(&name, format!("source {count}")).unwrap();
        name
    };
    let mut answer = |label: &str, call: String, source: &str, target: &str| {
        answers.push((
            label.to_owned(),
            format!(
                "{call}; source {}; target {}",
                content(source),
                content(&path(target))
            ),
        ));
    };

    for (label, class, flags, target) in [
        (
            "FileRenameInfo onto a packaged file",
            FileRenameInfo,
            0,
            "ro.txt",
        ),
        (
            "FileRenameInfo replacing a packaged file",
            FileRenameInfo,
            1,
            "ro.txt",
        ),
        (
            "FileRenameInfoEx replacing a packaged file",
            FileRenameInfoEx,
            REPLACE_IF_EXISTS | POSIX_SEMANTICS,
            "ro.txt",
        ),
        (
            "FileRenameInfo onto a packaged directory",
            FileRenameInfo,
            0,
            "only",
        ),
        (
            "FileRenameInfo replacing a packaged directory",
            FileRenameInfo,
            1,
            "only",
        ),
        (
            "FileRenameInfo onto a packaged file in a merged directory",
            FileRenameInfo,
            0,
            r"merged\pkg.txt",
        ),
        (
            "FileRenameInfo into a merged directory",
            FileRenameInfo,
            0,
            r"merged\new.txt",
        ),
        (
            "FileRenameInfo into a missing directory",
            FileRenameInfo,
            0,
            r"only\none\new.txt",
        ),
        (
            "FileRenameInfo into a package directory",
            FileRenameInfo,
            0,
            r"only\new.txt",
        ),
        (
            "FileRenameInfoEx into a nested package directory",
            FileRenameInfoEx,
            REPLACE_IF_EXISTS | POSIX_SEMANTICS,
            r"only\sub\new.txt",
        ),
    ] {
        let source = source("win32-");
        let call = by_handle(&source, class, flags, &path(target));
        answer(label, call, &source, target);
    }

    for (label, class, flags, target) in [
        (
            "FileRenameInformation onto a packaged file",
            FileRenameInformation,
            0,
            "ro2.txt",
        ),
        (
            "FileRenameInformation replacing a packaged file",
            FileRenameInformation,
            1,
            "ro2.txt",
        ),
        (
            "FileRenameInformationEx replacing a packaged file",
            FileRenameInformationEx,
            REPLACE_IF_EXISTS | POSIX_SEMANTICS,
            "ro2.txt",
        ),
        (
            "FileLinkInformation onto a packaged file",
            FileLinkInformation,
            0,
            "ro2.txt",
        ),
        (
            "FileLinkInformation replacing a packaged file",
            FileLinkInformation,
            1,
            "ro2.txt",
        ),
        (
            "FileLinkInformationEx replacing a packaged file",
            FileLinkInformationEx,
            REPLACE_IF_EXISTS | POSIX_SEMANTICS,
            "ro2.txt",
        ),
        (
            "FileLinkInformation into a package directory",
            FileLinkInformation,
            0,
            r"only\link.txt",
        ),
        (
            "FileRenameInformationEx into a package directory",
            FileRenameInformationEx,
            0,
            r"only\native.txt",
        ),
    ] {
        let source = source("native-");
        let name = format!(r"\??\{}", path(target));
        let call = native(&source, class, flags, ptr::null_mut(), &name);
        answer(label, call, &source, target);
    }

    // A name without a directory renames within the source's directory.
    let source_file = source("simple-");
    let call = native(
        &source_file,
        FileRenameInformation,
        0,
        ptr::null_mut(),
        "ro.txt",
    );
    answer(
        "FileRenameInformation by a simple name onto a packaged file",
        call,
        &source_file,
        "ro.txt",
    );
    let source_file = source("simple-");
    let call = native(
        &source_file,
        FileRenameInformation,
        0,
        ptr::null_mut(),
        "simple-renamed.txt",
    );
    answer(
        "FileRenameInformation by a simple name",
        call,
        &source_file,
        "simple-renamed.txt",
    );

    let only = nt_directory(Path::new(&path("only")));
    let merged = nt_directory(Path::new(&path("merged")));
    for (label, class, flags, root, name, target) in [
        (
            "relative to a package directory onto a packaged file",
            FileRenameInformation,
            0,
            only,
            "in.txt",
            r"only\in.txt",
        ),
        (
            "relative to a package directory replacing a packaged file",
            FileRenameInformation,
            1,
            only,
            "in.txt",
            r"only\in.txt",
        ),
        (
            "relative to a package directory",
            FileRenameInformation,
            0,
            only,
            "relative.txt",
            r"only\relative.txt",
        ),
        (
            "relative to a package directory, nested",
            FileRenameInformationEx,
            0,
            only,
            r"sub\relative.txt",
            r"only\sub\relative.txt",
        ),
        (
            "link relative to a package directory",
            FileLinkInformation,
            0,
            only,
            "relative-link.txt",
            r"only\relative-link.txt",
        ),
        (
            "relative to a merged directory onto a packaged file",
            FileRenameInformationEx,
            REPLACE_IF_EXISTS,
            merged,
            "pkg.txt",
            r"merged\pkg.txt",
        ),
        (
            "relative to a merged directory",
            FileRenameInformation,
            0,
            merged,
            "relative.txt",
            r"merged\relative.txt",
        ),
    ] {
        let source = source("relative-");
        let call = native(&source, class, flags, root, name);
        answer(label, call, &source, target);
    }
    close(only);
    close(merged);

    let moved = path("moved-dir");
    fs::create_dir(&moved).unwrap();
    fs::write(format!(r"{moved}\inside.txt"), b"inside").unwrap();
    let call = by_handle(&moved, FileRenameInfo, 0, &path(r"only\sub\moved-dir"));
    answer(
        "FileRenameInfo of a directory into a package directory",
        call,
        &format!(r"{moved}\inside.txt"),
        r"only\sub\moved-dir\inside.txt",
    );

    // What applications call: Rust falls back to `FileRenameInfoEx` when `MoveFileExW` is
    // denied, .NET's `File.Move(overwrite: true)` calls `MoveFileExW` alone.
    let source_file = source("rust-");
    let call = os_answer(fs::rename(&source_file, path("ro.txt")));
    answer(
        "fs::rename onto a packaged file",
        call,
        &source_file,
        "ro.txt",
    );
    let source_file = source("dotnet-");
    // SAFETY: both paths are NUL-terminated.
    let call = win32(unsafe {
        MoveFileExW(
            wide_z(&source_file).as_ptr(),
            wide_z(&path("ro.txt")).as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED,
        )
    });
    answer(
        "MoveFileExW onto a packaged file, as File.Move does",
        call,
        &source_file,
        "ro.txt",
    );
    let source_file = source("rust-");
    let call = os_answer(fs::rename(&source_file, path(r"only\sub\rust.txt")));
    answer(
        "fs::rename into a package directory",
        call,
        &source_file,
        r"only\sub\rust.txt",
    );
    answers
}

pub(crate) fn like_disk() {
    let twins = Twins::new(&items());
    fs::create_dir(twins.packaged.join("merged")).unwrap();
    twins.compare(renames_on);
    let listing = on_disk(&twins.packaged);
    for shadowed in ["ro.txt", "ro2.txt", r"only\in.txt", r"merged\pkg.txt"] {
        assert!(
            !listing.iter().any(|name| name == shadowed),
            "{shadowed} reached the disk: {listing:?}"
        );
    }
}

/// A flag that replaces read-only files on disk still never replaces a packaged one, whose
/// contents cannot change.
pub(crate) fn ignore_read_only() {
    let twins = Twins::new(&items());
    let root = &twins.packaged;
    twins.hooked(|| {
        let source = at(root, "source.txt");
        fs::write(&source, b"source").unwrap();
        let target = at(root, "ro.txt");
        let flags = REPLACE_IF_EXISTS | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE;
        assert_eq!(
            by_handle(&source, FileRenameInfoEx, flags, &target),
            "error 5"
        );
        assert_eq!(
            native(
                &source,
                FileLinkInformationEx,
                flags,
                ptr::null_mut(),
                &format!(r"\??\{target}")
            ),
            "status 0xC0000022"
        );
        assert_eq!(content(&source), "source");
        assert_eq!(content(&target), "package");
    });
    assert!(!twins.packaged.join("ro.txt").exists(), "{}", text(root));
}
