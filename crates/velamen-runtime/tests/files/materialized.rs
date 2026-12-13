//! A package directory that a request made a directory on disk answers as the deployed directory
//! does from then on: handles opened before list and open what the disk adds and report its
//! attributes and times, its times are the real directory's for path queries, handles and its
//! parent's listing alike, and a DOS device name in it opens the device, whichever function opens
//! it.

use std::fs;
use std::path::Path;
use std::ptr;

use velamen_path::MAX_COMPONENT_UNITS;
use velamen_testkit::package::{CREATION_TIME, Item, LAST_WRITE_TIME, dir, file};
use velamen_testkit::{last_error, wide_z};
use velamen_vfs::{access, flags, options};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_BASIC_INFORMATION, FILE_OPEN, FileNamesInformation,
};
use windows_sys::Win32::Foundation::{
    HANDLE, INVALID_HANDLE_VALUE, OBJ_CASE_INSENSITIVE, STATUS_NO_MORE_FILES, STATUS_NO_SUCH_FILE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, CreateFile2, CreateFile2FromAppW,
    CreateFileFromAppW, CreateFileW, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
    FILE_BASIC_INFO, FileBasicInfo, FindClose, FindFirstFileW, GetFileAttributesExW,
    GetFileAttributesW, GetFileExInfoStandard, GetFileInformationByHandle,
    GetFileInformationByHandleEx, OPEN_EXISTING, SetFileInformationByHandle,
    WIN32_FILE_ATTRIBUTE_DATA, WIN32_FIND_DATAW,
};

use crate::common::{from_filetime, size_u32, text};
use crate::twins::{
    ALL, Answers, LIST, NtQueryAttributesFile, SYNC, Twins, at, close, create_new, handle,
    list_records, nt_create, on_disk, open, read, status, win32, with_name,
};

/// Each directory exists only in the package until a case creates a name in it. Each function
/// that opens a DOS device name has directories of its own.
fn items() -> Vec<Item> {
    vec![
        dir("c"),
        file(r"c\file.txt", b"in c"),
        dir(r"c\sub"),
        file(r"c\sub\leaf.txt", b"leaf"),
        dir("t"),
        file(r"t\in.txt", b"in t"),
        dir("m"),
        dir("n"),
        dir(r"n\deep"),
        dir("n2"),
        dir(r"n2\deep"),
        dir("napp"),
        dir(r"napp\deep"),
        dir("napp2"),
        dir(r"napp2\deep"),
        dir("o"),
        file(r"o\in.txt", b"in o"),
    ]
}

fn list(directory: HANDLE) -> String {
    let mut names = Vec::new();
    // `FILE_NAMES_INFORMATION` keeps the name's length at 8 and the name at 12.
    let code = list_records(directory, FileNamesInformation, 8, 12, |records| {
        names.extend(records.into_iter().map(|(_, name)| name));
    });
    if code == STATUS_NO_MORE_FILES || code == STATUS_NO_SUCH_FILE {
        names.join(" ")
    } else {
        status(code)
    }
}

fn times(path: &str) -> [(&'static str, (u32, u64)); 4] {
    let wide = wide_z(path);
    let mut data = WIN32_FILE_ATTRIBUTE_DATA::default();
    // SAFETY: the path is NUL-terminated and the data is the level's structure.
    let ok = unsafe {
        GetFileAttributesExW(wide.as_ptr(), GetFileExInfoStandard, (&raw mut data).cast())
    };
    assert_ne!(ok, 0, "{path}: {}", last_error());
    let by_path = (data.dwFileAttributes, from_filetime(data.ftLastWriteTime));
    let mut basic = FILE_BASIC_INFORMATION::default();
    // SAFETY: the attributes are valid for the call and the structure is writable.
    let code = with_name(
        ptr::null_mut(),
        Some(&format!(r"\??\{path}")),
        OBJ_CASE_INSENSITIVE,
        |attributes| unsafe { NtQueryAttributesFile(attributes, &raw mut basic) },
    );
    assert!(code >= 0, "{code:#x}");
    let native = (basic.FileAttributes, basic.LastWriteTime.cast_unsigned());
    let directory = open(path, access::GENERIC_READ, flags::BACKUP_SEMANTICS);
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open and the structure writable.
    let ok = unsafe { GetFileInformationByHandle(directory, &raw mut information) };
    assert_ne!(ok, 0);
    close(directory);
    let by_handle = (
        information.dwFileAttributes,
        from_filetime(information.ftLastWriteTime),
    );
    let mut found = WIN32_FIND_DATAW::default();
    // SAFETY: the path is NUL-terminated and the data writable.
    let search = unsafe { FindFirstFileW(wide.as_ptr(), &raw mut found) };
    assert_ne!(search, INVALID_HANDLE_VALUE, "{}", last_error());
    // SAFETY: the search is open.
    unsafe { FindClose(search) };
    let listed = (found.dwFileAttributes, from_filetime(found.ftLastWriteTime));
    [
        ("path", by_path),
        ("native path", native),
        ("parent's listing", listed),
        ("handle", by_handle),
    ]
}

fn consistent(path: &str) -> String {
    let [others @ .., (_, by_handle)] = times(path);
    let mut answer: Vec<String> = others
        .iter()
        .map(|(kind, reported)| format!("{kind} like the handle: {}", *reported == by_handle))
        .collect();
    answer.push(format!("package time: {}", by_handle.1 == LAST_WRITE_TIME));
    answer.join(", ")
}

fn materialized_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    let mut answer = |label: &str, value: String| answers.push((label.to_owned(), value));
    let path = |name: &str| at(root, name);

    // A handle opened while the directory existed only in the package.
    let (old, _) = nt_create(
        ptr::null_mut(),
        Some(&format!(r"\??\{}", path("c"))),
        LIST,
        FILE_OPEN,
        SYNC | options::DIRECTORY_FILE,
    )
    .unwrap();
    answer("listing before", list(old));
    answer("create in it", create_new(&path(r"c\new.txt")));
    answer("listing restarted", list(old));
    answer(
        "create in a subdirectory",
        create_new(&path(r"c\sub\deep.txt")),
    );
    let listing = match nt_create(
        old,
        Some("sub"),
        LIST,
        FILE_OPEN,
        SYNC | options::DIRECTORY_FILE,
    ) {
        Ok((sub, _)) => {
            let listing = list(sub);
            close(sub);
            listing
        }
        Err(code) => status(code),
    };
    answer("subdirectory listing", listing);
    let data = match nt_create(
        old,
        Some(r"sub\deep.txt"),
        access::GENERIC_READ | access::SYNCHRONIZE,
        FILE_OPEN,
        SYNC,
    ) {
        Ok((file, _)) => {
            let data = read(file, 16);
            close(file);
            data
        }
        Err(code) => status(code),
    };
    answer("relative open in the subdirectory", data);
    close(old);

    answer("before a change", consistent(&path("t")));
    answer("create a child", create_new(&path(r"t\child.txt")));
    answer("after a change", consistent(&path("t")));
    answer("a directory already on disk", consistent(&path("m")));

    for (function, directory, open) in DEVICE_OPENS {
        for name in [r"NUL", r"deep\nul.", r"none\NUL"] {
            let name = format!(r"{directory}\{name}");
            answer(
                &format!("{function} {name}"),
                handle(open(wide_z(&path(&name)).as_ptr())),
            );
        }
    }
    answers
}

/// Opens a NUL-terminated path.
type Open = fn(*const u16) -> HANDLE;

const DEVICE_OPENS: [(&str, &str, Open); 4] = [
    ("CreateFileW", "n", |name| {
        // SAFETY: the caller passes a NUL-terminated path; the rest are plain values.
        unsafe {
            CreateFileW(
                name,
                access::GENERIC_WRITE,
                ALL,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        }
    }),
    ("CreateFile2", "n2", |name| {
        // SAFETY: as above; the extended parameters are optional.
        unsafe { CreateFile2(name, access::GENERIC_WRITE, ALL, OPEN_EXISTING, ptr::null()) }
    }),
    ("CreateFileFromAppW", "napp", |name| {
        // SAFETY: as above.
        unsafe {
            CreateFileFromAppW(
                name,
                access::GENERIC_WRITE,
                ALL,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        }
    }),
    ("CreateFile2FromAppW", "napp2", |name| {
        // SAFETY: as above.
        unsafe { CreateFile2FromAppW(name, access::GENERIC_WRITE, ALL, OPEN_EXISTING, ptr::null()) }
    }),
];

fn reported(directory: HANDLE, path: &str) -> [(&'static str, (u32, u64, u64)); 3] {
    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open and the structure writable.
    let ok = unsafe { GetFileInformationByHandle(directory, &raw mut information) };
    assert_ne!(ok, 0, "{}", last_error());
    let mut basic = FILE_BASIC_INFO::default();
    // SAFETY: the handle is open, and the structure is the class's and writable.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            directory,
            FileBasicInfo,
            (&raw mut basic).cast(),
            size_u32::<FILE_BASIC_INFO>(),
        )
    };
    assert_ne!(ok, 0, "{}", last_error());
    let mut data = WIN32_FILE_ATTRIBUTE_DATA::default();
    // SAFETY: the path is NUL-terminated and the data is the level's structure.
    let ok = unsafe {
        GetFileAttributesExW(
            wide_z(path).as_ptr(),
            GetFileExInfoStandard,
            (&raw mut data).cast(),
        )
    };
    assert_ne!(ok, 0, "{path}: {}", last_error());
    [
        (
            "GetFileInformationByHandle",
            (
                information.dwFileAttributes,
                from_filetime(information.ftCreationTime),
                from_filetime(information.ftLastWriteTime),
            ),
        ),
        (
            "FileBasicInfo",
            (
                basic.FileAttributes,
                basic.CreationTime.cast_unsigned(),
                basic.LastWriteTime.cast_unsigned(),
            ),
        ),
        (
            "the path",
            (
                data.dwFileAttributes,
                from_filetime(data.ftCreationTime),
                from_filetime(data.ftLastWriteTime),
            ),
        ),
    ]
}

fn change(path: &str, creation: u64, write: u64) {
    let directory = open(
        path,
        access::FILE_WRITE_ATTRIBUTES | access::SYNCHRONIZE,
        flags::BACKUP_SEMANTICS,
    );
    let basic = FILE_BASIC_INFO {
        CreationTime: creation.cast_signed(),
        LastWriteTime: write.cast_signed(),
        FileAttributes: FILE_ATTRIBUTE_HIDDEN,
        ..FILE_BASIC_INFO::default()
    };
    // SAFETY: the handle is open, and the structure is the class's and readable.
    let ok = unsafe {
        SetFileInformationByHandle(
            directory,
            FileBasicInfo,
            (&raw const basic).cast(),
            size_u32::<FILE_BASIC_INFO>(),
        )
    };
    assert_ne!(ok, 0, "{}", last_error());
    close(directory);
}

/// A handle opened while `o` existed only in the package, after a request made it a directory on
/// disk and after another process changed that directory.
fn old_handle_on(root: &Path, hooked: &dyn Fn(&mut dyn FnMut())) -> Answers {
    let mut answers = Answers::new();
    let path = at(root, "o");
    let mut old = INVALID_HANDLE_VALUE;
    hooked(&mut || {
        old = open(
            &path,
            access::FILE_READ_ATTRIBUTES | access::SYNCHRONIZE,
            flags::BACKUP_SEMANTICS,
        );
        answers.push((
            "create a child".to_owned(),
            create_new(&at(root, r"o\child.txt")),
        ));
        let [by_handle @ .., (_, by_path)] = reported(old, &path);
        for (query, answer) in by_handle {
            answers.push((
                format!("{query} after a child, like the path"),
                format!(
                    "{}, package time: {}",
                    answer == by_path,
                    answer.2 == LAST_WRITE_TIME
                ),
            ));
        }
    });
    change(&path, CREATION_TIME + 1, LAST_WRITE_TIME + 1);
    hooked(&mut || {
        for (query, answer) in reported(old, &path) {
            answers.push((format!("{query} after a change"), format!("{answer:x?}")));
        }
        close(old);
    });
    answers
}

pub(crate) fn old_handles_like_disk() {
    Twins::new(&items()).compare_in_steps(old_handle_on);
}

pub(crate) fn longest_name_like_disk() {
    let name: &'static str = "l".repeat(MAX_COMPONENT_UNITS).leak();
    let inside: &'static str = format!(r"{name}\in.txt").leak();
    let twins = Twins::new(&[dir(name), file(inside, b"in")]);
    twins.compare(|root| {
        let path = |child: &str| format!(r"\\?\{}\{name}\{child}", text(root));
        vec![
            ("create in it".to_owned(), create_new(&path("new.txt"))),
            (
                "create a directory in it".to_owned(),
                win32(
                    // SAFETY: the path is NUL-terminated and the attributes null.
                    unsafe { CreateDirectoryW(wide_z(&path("sub")).as_ptr(), ptr::null()) },
                ),
            ),
        ]
    });
    assert_eq!(
        on_disk(&twins.packaged),
        [
            format!(r"{name}\"),
            format!(r"{name}\new.txt"),
            format!(r"{name}\sub\"),
            "product.exe".to_owned(),
        ]
    );
}

/// A package directory that becomes one on disk has the package's attributes, not those NTFS
/// gives a new directory from its parent's (`FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`).
pub(crate) fn attributes_like_disk() {
    let items = [
        dir("p").with_attributes(FILE_ATTRIBUTE_NOT_CONTENT_INDEXED),
        dir(r"p\plain").with_attributes(0),
        dir(r"p\archive"),
        dir(r"p\hidden")
            .with_attributes(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED),
    ];
    Twins::new(&items).compare(|root| {
        let mut answers = Answers::new();
        for directory in [r"p\plain", r"p\archive", r"p\hidden"] {
            answers.push((
                format!("create in {directory}"),
                create_new(&at(root, &format!(r"{directory}\new.txt"))),
            ));
        }
        for directory in ["p", r"p\plain", r"p\archive", r"p\hidden"] {
            // SAFETY: the path is NUL-terminated.
            let attributes = unsafe { GetFileAttributesW(wide_z(&at(root, directory)).as_ptr()) };
            answers.push((
                format!("{directory} attributes"),
                format!("{attributes:#x}"),
            ));
        }
        answers
    });
}

pub(crate) fn like_disk() {
    let twins = Twins::new(&items());
    fs::create_dir(twins.packaged.join("m")).unwrap();
    // The deployed directory changes too, so that neither reports the package's time.
    let changed = twins.disk.join(r"m\changed.txt");
    fs::write(&changed, b"").unwrap();
    fs::remove_file(changed).unwrap();
    twins.compare(materialized_on);
    assert_eq!(
        on_disk(&twins.packaged),
        [
            r"c\",
            r"c\new.txt",
            r"c\sub\",
            r"c\sub\deep.txt",
            r"m\",
            r"n2\",
            r"n2\deep\",
            r"n\",
            r"n\deep\",
            r"napp2\",
            r"napp2\deep\",
            r"napp\",
            r"napp\deep\",
            "product.exe",
            r"t\",
            r"t\child.txt",
        ]
    );
}
