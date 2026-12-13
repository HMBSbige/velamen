//! Names a package directory lacks answer as in the deployment on disk: a missing last component
//! is `ERROR_FILE_NOT_FOUND`/`STATUS_OBJECT_NAME_NOT_FOUND` and an earlier one
//! `ERROR_PATH_NOT_FOUND`/`STATUS_OBJECT_PATH_NOT_FOUND`, which .NET reports as
//! `FileNotFoundException` and `DirectoryNotFoundException`; a request that creates a new name
//! there succeeds, and the process current directory may be one. The package directory then
//! exists on disk too, created with the package entry's attributes and times and the security its
//! parent passes on, and nothing else is created.

use std::env;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::process::Command;
use std::ptr;
use std::sync::Barrier;
use std::thread;

use velamen_testkit::package::{CREATION_TIME, Item, dir, file};
use velamen_testkit::{last_error, wide_z};
use velamen_vfs::{access, flags, options};
use windows_sys::Wdk::Storage::FileSystem::{FILE_CREATE, FILE_OPEN};
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, GetFileSecurityW};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_ALWAYS, CREATE_NEW, CopyFileW, CreateDirectoryW, CreateFileW, CreateHardLinkW,
    DeleteFileW, FILE_ATTRIBUTE_NORMAL, GetFileAttributesExW, GetFileExInfoStandard,
    GetShortPathNameW, MoveFileExW, OPEN_ALWAYS, OPEN_EXISTING, RemoveDirectoryW,
    SetFileAttributesW, TRUNCATE_EXISTING, WIN32_FILE_ATTRIBUTE_DATA, WriteFile,
};

use crate::common::text;
use crate::twins::{
    ALL, Answers, READ_ATTRIBUTES, SYNC, Twins, at, attributes, close, create, create_new,
    current_directory, find, nt_create, nt_open, nt_query, on_disk, os_answer,
    set_current_directory, win32,
};

/// `a`, `b`, `c` and `d` exist only in the package, unless a case creates them on disk.
fn items() -> Vec<Item> {
    vec![
        file("f.txt", b"file data"),
        dir("a"),
        file(r"a\file.txt", b"in a"),
        dir(r"a\sub"),
        file(r"a\sub\leaf.txt", b"leaf"),
        dir("b"),
        dir(r"b\sub"),
        dir("c"),
        file(r"c\file.txt", b"in c"),
        dir(r"c\sub"),
        file(r"c\sub\leaf.txt", b"leaf in c"),
        dir("d"),
    ]
}

fn create_with(path: &str, disposition: u32, data: &[u8]) -> String {
    // SAFETY: the path is NUL-terminated; the other arguments are plain values.
    let file = unsafe {
        CreateFileW(
            wide_z(path).as_ptr(),
            access::GENERIC_WRITE,
            ALL,
            ptr::null(),
            disposition,
            0,
            ptr::null_mut(),
        )
    };
    if file == INVALID_HANDLE_VALUE {
        return format!("error {}", last_error());
    }
    let left = last_error();
    let mut written = 0;
    // SAFETY: the data is readable and the count writable.
    let ok = unsafe {
        WriteFile(
            file,
            data.as_ptr(),
            u32::try_from(data.len()).unwrap(),
            &raw mut written,
            ptr::null_mut(),
        )
    };
    assert_ne!(ok, 0, "{}", last_error());
    close(file);
    format!("ok, last error {left}")
}

fn attributes_ex(path: &str) -> String {
    let mut data = WIN32_FILE_ATTRIBUTE_DATA::default();
    // SAFETY: the path is NUL-terminated and the data is the level's structure.
    win32(unsafe {
        GetFileAttributesExW(
            wide_z(path).as_ptr(),
            GetFileExInfoStandard,
            (&raw mut data).cast(),
        )
    })
}

fn create_directory(path: &str) -> String {
    // SAFETY: the path is NUL-terminated.
    win32(unsafe { CreateDirectoryW(wide_z(path).as_ptr(), ptr::null()) })
}

fn short_path(path: &str) -> String {
    let mut buffer = [0u16; 512];
    // SAFETY: the path is NUL-terminated and the buffer holds 512 units.
    let length = unsafe { GetShortPathNameW(wide_z(path).as_ptr(), buffer.as_mut_ptr(), 512) };
    if length == 0 {
        format!("error {}", last_error())
    } else {
        "ok".to_owned()
    }
}

const MISSING: [&str; 15] = [
    r"a\none",
    r"a\none\x",
    r"a\none\",
    r"a\none.",
    r"a\none:s",
    r"a\none::$DATA\x",
    r"a\none:s\x",
    r"a\none::$INDEX_ALLOCATION\x",
    r"a\none:x:$INDEX_ALLOCATION",
    r"a\z*",
    r"a\z?\x",
    r"a\sub\none",
    r"a\sub\none\x\y",
    r"a\file.txt\x",
    r"a\..\a\none",
];

#[expect(
    clippy::too_many_lines,
    reason = "one list of every API that answers a missing name"
)]
fn errors_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    let mut answer = |label: String, value: String| answers.push((label, value));
    let elsewhere = at(root, "elsewhere.txt");
    let original = env::current_dir().unwrap();
    for name in MISSING {
        let path = at(root, name);
        let wide = wide_z(&path);
        answer(
            format!("CreateFileW {name}"),
            create(&path, access::GENERIC_READ, OPEN_EXISTING, 0),
        );
        answer(
            format!("CreateFileW backup {name}"),
            create(&path, 0, OPEN_EXISTING, flags::BACKUP_SEMANTICS),
        );
        answer(
            format!("CreateFileW truncate {name}"),
            create(&path, access::GENERIC_WRITE, TRUNCATE_EXISTING, 0),
        );
        answer(format!("GetFileAttributesW {name}"), attributes(&path));
        answer(format!("GetFileAttributesExW {name}"), attributes_ex(&path));
        let native = format!(r"\??\{path}");
        answer(
            format!("NtQueryAttributesFile {name}"),
            nt_query(ptr::null_mut(), Some(&native)),
        );
        answer(
            format!("NtOpenFile {name}"),
            nt_open(
                ptr::null_mut(),
                Some(&native),
                READ_ATTRIBUTES,
                FILE_OPEN,
                SYNC,
            ),
        );
        // SAFETY: the path is NUL-terminated.
        answer(
            format!("DeleteFileW {name}"),
            win32(unsafe { DeleteFileW(wide.as_ptr()) }),
        );
        // SAFETY: as above.
        answer(
            format!("RemoveDirectoryW {name}"),
            win32(unsafe { RemoveDirectoryW(wide.as_ptr()) }),
        );
        // SAFETY: as above.
        answer(
            format!("SetFileAttributesW {name}"),
            win32(unsafe { SetFileAttributesW(wide.as_ptr(), FILE_ATTRIBUTE_NORMAL) }),
        );
        // SAFETY: both paths are NUL-terminated.
        answer(
            format!("MoveFileExW {name}"),
            win32(unsafe { MoveFileExW(wide.as_ptr(), wide_z(&elsewhere).as_ptr(), 0) }),
        );
        // SAFETY: as above.
        answer(
            format!("CopyFileW {name}"),
            win32(unsafe { CopyFileW(wide.as_ptr(), wide_z(&elsewhere).as_ptr(), 1) }),
        );
        answer(format!("GetShortPathNameW {name}"), short_path(&path));
        answer(
            format!("File::open {name}"),
            os_answer(fs::File::open(&path)),
        );
        answer(format!("metadata {name}"), os_answer(fs::metadata(&path)));
        answer(
            format!("SetCurrentDirectoryW {name}"),
            set_current_directory(&path),
        );
        env::set_current_dir(&original).unwrap();
        // Requests that create their name fail where more than the last component is missing or
        // the name is invalid.
        if matches!(
            name,
            r"a\none\x"
                | r"a\none::$DATA\x"
                | r"a\none:s\x"
                | r"a\none::$INDEX_ALLOCATION\x"
                | r"a\z*"
                | r"a\z?\x"
                | r"a\sub\none\x\y"
                | r"a\file.txt\x"
        ) {
            answer(format!("CreateFileW create {name}"), create_new(&path));
            answer(format!("CreateDirectoryW {name}"), create_directory(&path));
            answer(
                format!("NtCreateFile create {name}"),
                nt_open(
                    ptr::null_mut(),
                    Some(&native),
                    access::GENERIC_WRITE | access::SYNCHRONIZE,
                    FILE_CREATE,
                    SYNC | options::NON_DIRECTORY_FILE,
                ),
            );
        }
        answer(
            format!(r"CreateDirectoryW {name}\new"),
            create_directory(&format!(r"{path}\new")),
        );
    }
    for pattern in [
        r"a\none",
        r"a\none\*",
        r"a\none\x\*",
        r"a\z*\*",
        r"a\nomatch*",
        r"a\none\",
        r"a\sub\none\*",
        r"a\none:s\*",
        r"a\file.txt\*",
    ] {
        answer(
            format!("FindFirstFileW {pattern}"),
            find(&at(root, pattern)),
        );
    }
    let (directory, _) = nt_create(
        ptr::null_mut(),
        Some(&format!(r"\??\{}", at(root, "a"))),
        access::FILE_READ_DATA | access::SYNCHRONIZE,
        FILE_OPEN,
        SYNC | options::DIRECTORY_FILE,
    )
    .unwrap();
    for name in [
        "none",
        r"none\x",
        "z*",
        ".",
        r"sub\none",
        r"sub\none\x",
        "none:s",
    ] {
        answer(
            format!("NtOpenFile relative {name}"),
            nt_open(directory, Some(name), READ_ATTRIBUTES, FILE_OPEN, SYNC),
        );
        answer(
            format!("NtQueryAttributesFile relative {name}"),
            nt_query(directory, Some(name)),
        );
    }
    close(directory);
    answers
}

pub(crate) fn errors() {
    let twins = Twins::new(&items());
    twins.compare(errors_on);
    assert_eq!(on_disk(&twins.packaged), ["product.exe"]);
}

#[expect(
    clippy::too_many_lines,
    reason = "the creations build on each other, as the listings at the end check"
)]
fn creation_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    let mut answer = |label: &str, value: String| answers.push((label.to_owned(), value));
    let path = |name: &str| at(root, name);
    let source = |name: &str| {
        let source = format!("{}-{name}", text(root));
        fs::write(&source, name).unwrap();
        source
    };
    answer(
        "CreateFileW CREATE_NEW",
        create_with(&path(r"b\new.txt"), CREATE_NEW, b"new"),
    );
    answer(
        "CreateFileW CREATE_NEW again",
        create_with(&path(r"b\new.txt"), CREATE_NEW, b"again"),
    );
    answer(
        "CreateFileW OPEN_ALWAYS",
        create_with(&path(r"b\always.txt"), OPEN_ALWAYS, b"always"),
    );
    answer(
        "CreateFileW OPEN_ALWAYS again",
        create_with(&path(r"b\always.txt"), OPEN_ALWAYS, b"ALWAYS"),
    );
    answer("CreateDirectoryW", create_directory(&path(r"b\newdir")));
    answer(
        "CreateDirectoryW again",
        create_directory(&path(r"b\newdir")),
    );
    answer(
        "CreateDirectoryW in a missing directory",
        create_directory(&path(r"b\none\newdir")),
    );
    answer("CreateFileW invalid name", create_new(&path(r"b\z*")));
    answer(
        "CreateDirectoryW over a package directory",
        create_directory(&path(r"b\sub")),
    );
    answer(
        "CreateFileW over a package directory",
        create_new(&path(r"b\sub")),
    );
    answer(
        "CreateFileW CREATE_ALWAYS in a nested package directory",
        create_with(&path(r"b\sub\deep.txt"), CREATE_ALWAYS, b"deep"),
    );
    answer(
        "NtCreateFile FILE_CREATE",
        nt_open(
            ptr::null_mut(),
            Some(&format!(r"\??\{}", path(r"b\native.txt"))),
            access::GENERIC_WRITE | access::SYNCHRONIZE,
            FILE_CREATE,
            SYNC | options::NON_DIRECTORY_FILE,
        ),
    );
    // Through a handle of the directory opened before it existed on disk.
    let (directory, _) = nt_create(
        ptr::null_mut(),
        Some(&format!(r"\??\{}", path("c"))),
        access::FILE_READ_DATA | access::SYNCHRONIZE,
        FILE_OPEN,
        SYNC | options::DIRECTORY_FILE,
    )
    .unwrap();
    let write = access::GENERIC_WRITE | access::SYNCHRONIZE;
    for (label, name, disposition) in [
        ("relative open of a new name", "relative.txt", FILE_OPEN),
        ("relative create", "relative.txt", FILE_CREATE),
        ("relative create again", "relative.txt", FILE_CREATE),
        ("relative open", "relative.txt", FILE_OPEN),
        ("relative open of a package file", "file.txt", FILE_OPEN),
        (
            "relative create in a subdirectory",
            r"sub\deeper.txt",
            FILE_CREATE,
        ),
        (
            "relative create in a missing directory",
            r"none\x.txt",
            FILE_CREATE,
        ),
    ] {
        let desired = if disposition == FILE_OPEN {
            access::GENERIC_READ | access::SYNCHRONIZE
        } else {
            write
        };
        answer(
            label,
            nt_open(directory, Some(name), desired, disposition, SYNC),
        );
    }
    answer("relative query", nt_query(directory, Some("relative.txt")));
    answer(
        "relative query in a subdirectory",
        nt_query(directory, Some(r"sub\deeper.txt")),
    );
    close(directory);
    // SAFETY: both paths are NUL-terminated.
    answer(
        "CopyFileW of a deployed file",
        win32(unsafe {
            CopyFileW(
                wide_z(&path("f.txt")).as_ptr(),
                wide_z(&path(r"b\copy.txt")).as_ptr(),
                1,
            )
        }),
    );
    let copied = source("copied.txt");
    // SAFETY: both paths are NUL-terminated.
    answer(
        "CopyFileW",
        win32(unsafe {
            CopyFileW(
                wide_z(&copied).as_ptr(),
                wide_z(&path(r"b\copy2.txt")).as_ptr(),
                1,
            )
        }),
    );
    let moved = source("moved.txt");
    // SAFETY: both paths are NUL-terminated.
    answer(
        "MoveFileExW",
        win32(unsafe {
            MoveFileExW(
                wide_z(&moved).as_ptr(),
                wide_z(&path(r"b\moved.txt")).as_ptr(),
                0,
            )
        }),
    );
    let linked = source("linked.txt");
    // SAFETY: both paths are NUL-terminated.
    answer(
        "CreateHardLinkW",
        win32(unsafe {
            CreateHardLinkW(
                wide_z(&path(r"b\link.txt")).as_ptr(),
                wide_z(&linked).as_ptr(),
                ptr::null(),
            )
        }),
    );
    answer(
        "create_dir_all",
        os_answer(fs::create_dir_all(path(r"b\x\y"))),
    );
    answer(
        "fs::write",
        os_answer(fs::write(path(r"b\x\y\z.txt"), b"z")),
    );
    answer(
        "fs::write directly",
        os_answer(fs::write(path(r"d\std.txt"), b"std")),
    );
    for listed in [r"b\*", r"b\sub\*", r"c\*", r"c\sub\*", r"d\*"] {
        answer(&format!("FindFirstFileW {listed}"), find(&path(listed)));
    }
    for name in [
        r"b\new.txt",
        r"b\always.txt",
        r"b\sub\deep.txt",
        r"b\copy.txt",
        r"b\copy2.txt",
        r"b\moved.txt",
        r"b\link.txt",
        r"c\sub\deeper.txt",
        r"d\std.txt",
    ] {
        answer(
            &format!("read {name}"),
            fs::read(path(name)).map_or_else(
                |error| format!("error {error}"),
                |data| String::from_utf8(data).unwrap(),
            ),
        );
    }
    answers
}

fn access_control(path: &Path) -> Vec<u8> {
    let mut buffer = vec![0u8; 4096];
    let mut needed = 0;
    // SAFETY: the path is NUL-terminated and the buffer holds its length.
    let ok = unsafe {
        GetFileSecurityW(
            wide_z(text(path)).as_ptr(),
            DACL_SECURITY_INFORMATION,
            buffer.as_mut_ptr().cast(),
            4096,
            &raw mut needed,
        )
    };
    assert_ne!(ok, 0, "{}", last_error());
    buffer.truncate(needed as usize);
    buffer
}

pub(crate) fn creation() {
    let twins = Twins::new(&items());
    twins.compare(creation_on);
    assert_eq!(
        on_disk(&twins.packaged),
        [
            r"b\",
            r"b\always.txt",
            r"b\copy.txt",
            r"b\copy2.txt",
            r"b\link.txt",
            r"b\moved.txt",
            r"b\native.txt",
            r"b\new.txt",
            r"b\newdir\",
            r"b\sub\",
            r"b\sub\deep.txt",
            r"b\x\",
            r"b\x\y\",
            r"b\x\y\z.txt",
            r"c\",
            r"c\relative.txt",
            r"c\sub\",
            r"c\sub\deeper.txt",
            r"d\",
            r"d\std.txt",
            "product.exe",
        ]
    );
    for directory in ["b", r"b\sub", "c", r"c\sub", "d"] {
        let packaged = fs::metadata(twins.packaged.join(directory)).unwrap();
        let deployed = fs::metadata(twins.disk.join(directory)).unwrap();
        assert_eq!(
            packaged.file_attributes(),
            deployed.file_attributes(),
            "{directory}"
        );
        assert_eq!(packaged.creation_time(), CREATION_TIME, "{directory}");
        assert_eq!(
            access_control(&twins.packaged.join(directory)),
            access_control(&twins.disk.join(directory)),
            "{directory}"
        );
    }
}

fn racing_on(root: &Path) -> Answers {
    const THREADS: usize = 8;
    let barrier = Barrier::new(THREADS);
    let mut answers: Answers = thread::scope(|scope| {
        let workers: Vec<_> = (0..THREADS)
            .map(|index| {
                let file = at(root, &format!(r"c\sub\t{index}.txt"));
                let directory = at(root, &format!(r"b\d{index}"));
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    (create_new(&file), create_directory(&directory))
                })
            })
            .collect();
        workers
            .into_iter()
            .enumerate()
            .flat_map(|(index, worker)| {
                let (file, directory) = worker.join().unwrap();
                [
                    (format!("file {index}"), file),
                    (format!("directory {index}"), directory),
                ]
            })
            .collect()
    });
    for listed in [r"b\*", r"c\sub\*"] {
        answers.push((format!("FindFirstFileW {listed}"), find(&at(root, listed))));
    }
    answers
}

/// Threads that create names in the same package directories at once all succeed.
pub(crate) fn concurrent_creation() {
    Twins::new(&items()).compare(racing_on);
}

fn current_directory_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    let mut answer = |label: &str, value: String| answers.push((label.to_owned(), value));
    let original = env::current_dir().unwrap();
    let relative = |directory: String| match directory.strip_prefix(text(root)) {
        Some(rest) => rest.to_owned(),
        None => directory,
    };
    answer(
        "SetCurrentDirectoryW",
        set_current_directory(&at(root, "c")),
    );
    answer("GetCurrentDirectoryW", relative(current_directory()));
    answer("read", os_answer(fs::read("file.txt")));
    answer("GetFileAttributesW", attributes("sub"));
    answer("CreateFileW", create_new("relative.txt"));
    answer("FindFirstFileW", find("*"));
    let mut names: Vec<String> = fs::read_dir(".")
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    answer("read_dir", names.join(" "));
    let child = Command::new("cmd.exe")
        .args(["/d", "/c", "cd"])
        .output()
        .unwrap();
    answer(
        "a child's current directory",
        relative(String::from_utf8(child.stdout).unwrap().trim().to_owned()),
    );
    answer("into a subdirectory", set_current_directory("sub"));
    answer("GetCurrentDirectoryW there", relative(current_directory()));
    answer("read there", os_answer(fs::read("leaf.txt")));
    answer("CreateDirectoryW there", create_directory("made"));
    answer("back up", set_current_directory(".."));
    answer("GetCurrentDirectoryW back", relative(current_directory()));
    for name in [
        "f.txt",
        r"c\none",
        r"c\none\x",
        r"c\z*",
        r"f.txt\x",
        "f.txt::$DATA",
        "c:s",
        "c::$DATA",
        r"c\file.txt",
        "c::$INDEX_ALLOCATION",
    ] {
        answer(
            &format!("SetCurrentDirectoryW {name}"),
            set_current_directory(&at(root, name)),
        );
        answer(
            &format!("GetCurrentDirectoryW after {name}"),
            relative(current_directory()),
        );
        env::set_current_dir(at(root, "c")).unwrap();
    }
    env::set_current_dir(original).unwrap();
    answers
}

pub(crate) fn current_directory_in_package() {
    let twins = Twins::new(&items());
    twins.compare(current_directory_on);
    assert_eq!(
        on_disk(&twins.packaged),
        [
            r"c\",
            r"c\relative.txt",
            r"c\sub\",
            r"c\sub\made\",
            "product.exe",
        ]
    );
}
