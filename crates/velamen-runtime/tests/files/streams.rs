//! NTFS stream and attribute spellings of packaged files and directories answer as those of the
//! deployed ones: a file's directory index is not a directory, an index attribute named other than
//! `$I30` is an invalid parameter, an attribute an entry lacks is not found where NTFS lets it be
//! looked up, and the attributes NTFS never opens are denied.

use std::path::Path;
use std::{env, fs, ptr};

use velamen_testkit::package::{Item, dir, file};
use velamen_testkit::wide_z;
use velamen_vfs::{access, flags, options};
use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FILE_OPEN_IF};
use windows_sys::Win32::Storage::FileSystem::{
    CopyFileW, CreateDirectoryW, CreateFileW, CreateHardLinkW, DeleteFileW, FILE_ATTRIBUTE_NORMAL,
    MOVEFILE_REPLACE_EXISTING, MoveFileExW, OPEN_EXISTING, RemoveDirectoryW, ReplaceFileW,
    SetFileAttributesW,
};

use crate::twins::{
    ALL, Answers, READ_ATTRIBUTES, SYNC, Twins, at, attributes, handle, nt_open, nt_query, on_disk,
    set_current_directory, win32,
};

const SPELLINGS: [&str; 28] = [
    "::$DATA",
    ":s",
    ":s:$DATA",
    ":$I30",
    "::$BITMAP",
    ":$I30:$BITMAP",
    ":x:$BITMAP",
    "::$INDEX_ALLOCATION",
    ":$I30:$INDEX_ALLOCATION",
    ":x:$INDEX_ALLOCATION",
    "::$INDEX_ROOT",
    ":x:$INDEX_ROOT",
    "::$EA",
    ":x:$EA",
    "::$REPARSE_POINT",
    "::$ATTRIBUTE_LIST",
    "::$LOGGED_UTILITY_STREAM",
    "::$STANDARD_INFORMATION",
    "::$FILE_NAME",
    "::$OBJECT_ID",
    "::$SECURITY_DESCRIPTOR",
    "::$VOLUME_NAME",
    "::$VOLUME_INFORMATION",
    "::$EA_INFORMATION",
    ":",
    "::",
    ":s:",
    ":s:$BOGUS",
];

fn items() -> Vec<Item> {
    vec![
        file("f.txt", b"file data"),
        dir("d"),
        file(r"d\x.txt", b"x"),
    ]
}

fn create(path: &str, desired_access: u32, flags: u32) -> String {
    // SAFETY: the path is NUL-terminated; the other arguments are plain values.
    handle(unsafe {
        CreateFileW(
            wide_z(path).as_ptr(),
            desired_access,
            ALL,
            ptr::null(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    })
}

fn spellings_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    let original = env::current_dir().unwrap();
    let backup = flags::BACKUP_SEMANTICS;
    for target in ["f.txt", "d"] {
        for spelling in SPELLINGS {
            let name = format!("{target}{spelling}");
            let path = at(root, &name);
            let native = format!(r"\??\{path}");
            let native = Some(native.as_str());
            let mut answer = |label: &str, value: String| {
                answers.push((format!("{label} {name}"), value));
            };
            answer("CreateFileW", create(&path, 0, 0));
            answer("CreateFileW read", create(&path, access::GENERIC_READ, 0));
            answer("CreateFileW backup", create(&path, 0, backup));
            answer(
                "CreateFileW read backup",
                create(&path, access::GENERIC_READ, backup),
            );
            answer("GetFileAttributesW", attributes(&path));
            answer("NtQueryAttributesFile", nt_query(ptr::null_mut(), native));
            for (kind, create_options) in [
                ("NtOpenFile", SYNC),
                (
                    "NtOpenFile non-directory",
                    SYNC | options::NON_DIRECTORY_FILE,
                ),
                ("NtOpenFile directory", SYNC | options::DIRECTORY_FILE),
            ] {
                answer(
                    kind,
                    nt_open(
                        ptr::null_mut(),
                        native,
                        READ_ATTRIBUTES,
                        FILE_OPEN,
                        create_options,
                    ),
                );
            }
            // Opening a named stream that way creates it in the deployed file, and the package
            // refuses to.
            if !matches!(spelling, ":s" | ":s:$DATA" | ":$I30") {
                answer(
                    "NtCreateFile open-if",
                    nt_open(ptr::null_mut(), native, READ_ATTRIBUTES, FILE_OPEN_IF, SYNC),
                );
            }
            answer("SetCurrentDirectoryW", set_current_directory(&path));
            env::set_current_dir(&original).unwrap();
        }
    }
    answers
}

pub(crate) fn like_disk() {
    Twins::new(&items()).compare(spellings_on);
}

/// Modifying calls on spellings that modify nothing on disk either.
fn modifications_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    let source_path = at(root, "source.txt");
    fs::write(&source_path, b"source").unwrap();
    let source = wide_z(&source_path);
    let source = source.as_ptr();
    let new = wide_z(&at(root, "new"));
    let new = new.as_ptr();
    let mut answer = |label: &str, name: &str, ok: i32| {
        answers.push((format!("{label} {name}"), win32(ok)));
    };
    let spellings = [
        "::$BITMAP",
        "::$INDEX_ROOT",
        "::$EA",
        "::$STANDARD_INFORMATION",
        ":s",
        ":x:$INDEX_ALLOCATION",
    ];
    // The data of a file and the index of a directory are the entries themselves.
    let names = ["f.txt", "d"]
        .into_iter()
        .flat_map(|target| spellings.map(|spelling| format!("{target}{spelling}")))
        .chain(["f.txt::$INDEX_ALLOCATION".to_owned(), "d::$DATA".to_owned()]);
    for name in names {
        let path = wide_z(&at(root, &name));
        let path = path.as_ptr();
        // SAFETY: the path is NUL-terminated.
        answer("DeleteFileW", &name, unsafe { DeleteFileW(path) });
        // SAFETY: the path is NUL-terminated.
        answer("RemoveDirectoryW", &name, unsafe { RemoveDirectoryW(path) });
        // SAFETY: the path is NUL-terminated.
        let ok = unsafe { SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL) };
        answer("SetFileAttributesW", &name, ok);
        // SAFETY: the path is NUL-terminated; no security attributes.
        answer("CreateDirectoryW", &name, unsafe {
            CreateDirectoryW(path, ptr::null())
        });
        // SAFETY: the paths are NUL-terminated.
        answer("MoveFileExW from", &name, unsafe {
            MoveFileExW(path, new, 0)
        });
        for flags in [0, MOVEFILE_REPLACE_EXISTING] {
            // SAFETY: the paths are NUL-terminated.
            let ok = unsafe { MoveFileExW(source, path, flags) };
            answer(&format!("MoveFileExW {flags} to"), &name, ok);
        }
        // Copying onto a stream of the deployed file creates the stream.
        if !name.ends_with(":s") {
            for fail in [0, 1] {
                // SAFETY: the paths are NUL-terminated.
                let ok = unsafe { CopyFileW(source, path, fail) };
                answer(&format!("CopyFileW {fail} to"), &name, ok);
            }
        }
        // SAFETY: the paths are NUL-terminated; no security attributes.
        let ok = unsafe { CreateHardLinkW(path, source, ptr::null()) };
        answer("CreateHardLinkW new", &name, ok);
        // SAFETY: the paths are NUL-terminated; no security attributes.
        let ok = unsafe { CreateHardLinkW(new, path, ptr::null()) };
        answer("CreateHardLinkW existing", &name, ok);
        // SAFETY: the paths are NUL-terminated; no backup name.
        let ok = unsafe { ReplaceFileW(path, source, ptr::null(), 0, ptr::null(), ptr::null()) };
        answer("ReplaceFileW replaced", &name, ok);
        // SAFETY: the paths are NUL-terminated; no backup name.
        let ok = unsafe { ReplaceFileW(source, path, ptr::null(), 0, ptr::null(), ptr::null()) };
        answer("ReplaceFileW replacement", &name, ok);
    }
    let file = wide_z(&at(root, "f.txt"));
    // SAFETY: the path is NUL-terminated.
    answer("RemoveDirectoryW", "f.txt", unsafe {
        RemoveDirectoryW(file.as_ptr())
    });
    let directory = wide_z(&at(root, "d"));
    // SAFETY: the path is NUL-terminated.
    answer("DeleteFileW", "d", unsafe {
        DeleteFileW(directory.as_ptr())
    });
    fs::remove_file(source_path).unwrap();
    answers
}

pub(crate) fn modified_like_disk() {
    let twins = Twins::new(&items());
    twins.compare(modifications_on);
    assert_eq!(on_disk(&twins.packaged), ["product.exe"]);
    assert_eq!(on_disk(&twins.disk), [r"d\", r"d\x.txt", "f.txt"]);
    assert_eq!(fs::read(at(&twins.disk, "f.txt")).unwrap(), b"file data");
}

/// A packaged directory keeps no index allocation, so it has no `$BITMAP`, also where NTFS would
/// keep one for the deployed directory because its index outgrew its root.
pub(crate) fn package_directories_have_no_bitmap() {
    let mut items = vec![dir("big")];
    items.extend((0..180).map(|index| {
        file(
            format!(r"big\a-file-with-a-longer-name-{index:04}.txt").leak(),
            b"x",
        )
    }));
    let twins = Twins::new(&items);
    let (attributes, queried) = twins.hooked(|| {
        let path = at(&twins.packaged, "big::$BITMAP");
        (
            attributes(&path),
            nt_query(ptr::null_mut(), Some(&format!(r"\??\{path}"))),
        )
    });
    assert_eq!(attributes, "error 2");
    assert_eq!(queried, "status 0xC0000034");
}
