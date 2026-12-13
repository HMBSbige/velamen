//! The `FromApp` file functions answer for packaged files as on the deployment: `CopyFileFromAppW`
//! copies a packaged file as `CopyFileW` does, and the others reach the package through the
//! functions they call. Where the package keeps an entry read-only, each answers as the plain
//! function does.

use std::path::Path;
use std::{fs, ptr};

use velamen_testkit::package::{Item, dir, file};
use velamen_testkit::{last_error, wide_z};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, SetLastError};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CopyFileFromAppW, CopyFileW, CreateDirectoryFromAppW, CreateDirectoryW,
    CreateFile2FromAppW, CreateFileFromAppW, DeleteFileFromAppW, DeleteFileW,
    FILE_ATTRIBUTE_HIDDEN, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExFromAppW,
    GetFileAttributesExFromAppW, GetFileAttributesExW, GetFileExInfoStandard, MoveFileFromAppW,
    MoveFileW, OPEN_EXISTING, RemoveDirectoryFromAppW, RemoveDirectoryW, ReplaceFileFromAppW,
    ReplaceFileW, SetFileAttributesFromAppW, SetFileAttributesW, WIN32_FILE_ATTRIBUTE_DATA,
    WIN32_FIND_DATAW, WriteFile,
};
use windows_sys::core::BOOL;

use crate::twins::{ALL, Answers, BEFORE, Twins, at, found, handle, opened, win32};

fn items() -> Vec<Item> {
    vec![
        file("data.txt", b"packaged data"),
        file("delete.txt", b"delete"),
        file("delete-2.txt", b"delete"),
        file("move.txt", b"move"),
        file("move-2.txt", b"move"),
        file("attributes.txt", b"attributes"),
        file("attributes-2.txt", b"attributes"),
        file("replaced.txt", b"replaced"),
        file("replaced-2.txt", b"replaced"),
        dir("d"),
        file(r"d\inner.txt", b"inner"),
        dir("remove"),
        dir("remove-2"),
        dir("nested"),
        dir(r"nested\inner"),
    ]
}

fn called(call: impl FnOnce() -> BOOL) -> String {
    // SAFETY: SetLastError writes one thread-local value.
    unsafe { SetLastError(BEFORE) };
    let ok = call();
    format!("{ok} {:#x}", last_error())
}

#[derive(Clone, Copy)]
struct Calls {
    from_app: bool,
}

impl Calls {
    fn copy(self, source: &str, target: &str, fail: bool) -> String {
        let (source, target) = (wide_z(source), wide_z(target));
        let (source, target, fail) = (source.as_ptr(), target.as_ptr(), BOOL::from(fail));
        if self.from_app {
            // SAFETY: both paths are NUL-terminated.
            called(|| unsafe { CopyFileFromAppW(source, target, fail) })
        } else {
            // SAFETY: as above.
            called(|| unsafe { CopyFileW(source, target, fail) })
        }
    }

    fn delete(self, path: &str) -> String {
        let path = wide_z(path);
        if self.from_app {
            // SAFETY: the path is NUL-terminated.
            called(|| unsafe { DeleteFileFromAppW(path.as_ptr()) })
        } else {
            // SAFETY: as above.
            called(|| unsafe { DeleteFileW(path.as_ptr()) })
        }
    }

    fn rename(self, existing: &str, new: &str) -> String {
        let (existing, new) = (wide_z(existing), wide_z(new));
        if self.from_app {
            // SAFETY: both paths are NUL-terminated.
            called(|| unsafe { MoveFileFromAppW(existing.as_ptr(), new.as_ptr()) })
        } else {
            // SAFETY: as above.
            called(|| unsafe { MoveFileW(existing.as_ptr(), new.as_ptr()) })
        }
    }

    fn hide(self, path: &str) -> String {
        let path = wide_z(path);
        if self.from_app {
            // SAFETY: the path is NUL-terminated.
            called(|| unsafe { SetFileAttributesFromAppW(path.as_ptr(), FILE_ATTRIBUTE_HIDDEN) })
        } else {
            // SAFETY: as above.
            called(|| unsafe { SetFileAttributesW(path.as_ptr(), FILE_ATTRIBUTE_HIDDEN) })
        }
    }

    fn create_directory(self, path: &str) -> String {
        let path = wide_z(path);
        if self.from_app {
            // SAFETY: the path is NUL-terminated and the attributes null.
            called(|| unsafe { CreateDirectoryFromAppW(path.as_ptr(), ptr::null()) })
        } else {
            // SAFETY: as above.
            called(|| unsafe { CreateDirectoryW(path.as_ptr(), ptr::null()) })
        }
    }

    fn remove_directory(self, path: &str) -> String {
        let path = wide_z(path);
        if self.from_app {
            // SAFETY: the path is NUL-terminated.
            called(|| unsafe { RemoveDirectoryFromAppW(path.as_ptr()) })
        } else {
            // SAFETY: as above.
            called(|| unsafe { RemoveDirectoryW(path.as_ptr()) })
        }
    }

    fn replace(self, replaced: &str, replacement: &str) -> String {
        let (replaced, replacement) = (wide_z(replaced), wide_z(replacement));
        let (replaced, replacement, none) = (replaced.as_ptr(), replacement.as_ptr(), ptr::null());
        if self.from_app {
            // SAFETY: the paths are NUL-terminated and the others null.
            called(|| unsafe {
                ReplaceFileFromAppW(replaced, replacement, none, 0, ptr::null(), ptr::null())
            })
        } else {
            // SAFETY: as above.
            called(|| unsafe {
                ReplaceFileW(replaced, replacement, none, 0, ptr::null(), ptr::null())
            })
        }
    }

    /// Not through [`called`]: `FromApp` functions set the last error of a success to zero.
    fn attributes(self, path: &str) -> String {
        let path = wide_z(path);
        let mut data = WIN32_FILE_ATTRIBUTE_DATA::default();
        let (level, out) = (GetFileExInfoStandard, (&raw mut data).cast());
        let ok = if self.from_app {
            // SAFETY: the path is NUL-terminated and the data writable.
            unsafe { GetFileAttributesExFromAppW(path.as_ptr(), level, out) }
        } else {
            // SAFETY: as above.
            unsafe { GetFileAttributesExW(path.as_ptr(), level, out) }
        };
        if ok == 0 {
            return win32(ok);
        }
        format!("{:#x} {}", data.dwFileAttributes, data.nFileSizeLow)
    }
}

const FROM_APP: Calls = Calls { from_app: true };
const PLAIN: Calls = Calls { from_app: false };

fn find_from_app(pattern: &str) -> String {
    let mut data = WIN32_FIND_DATAW::default();
    // SAFETY: the pattern is NUL-terminated and the data is writable.
    let search = unsafe {
        FindFirstFileExFromAppW(
            wide_z(pattern).as_ptr(),
            FindExInfoBasic,
            (&raw mut data).cast(),
            FindExSearchNameMatch,
            ptr::null(),
            0,
        )
    };
    found(search, &mut data)
}

fn copy(root: &Path, source: &str, target: &str, fail: bool) -> String {
    let answer = FROM_APP.copy(&at(root, source), &at(root, target), fail);
    let left = fs::read(root.join(target)).map_or_else(
        |error| format!("{:?}", error.raw_os_error()),
        |data| String::from_utf8_lossy(&data).into_owned(),
    );
    format!("{answer} {left}")
}

fn copies(root: &Path) -> Vec<(&'static str, String)> {
    fs::create_dir(root.join("out")).unwrap();
    fs::write(root.join(r"out\exists.txt"), b"exists").unwrap();
    vec![
        ("copy", copy(root, "data.txt", r"out\copy.txt", true)),
        (
            "copy into a package directory",
            copy(root, "data.txt", r"d\copy.txt", true),
        ),
        (
            "copy nested",
            copy(root, r"d\inner.txt", r"out\inner.txt", false),
        ),
        (
            "copy over",
            copy(root, "data.txt", r"out\exists.txt", false),
        ),
        (
            "copy failing if it exists",
            copy(root, "move.txt", r"out\exists.txt", true),
        ),
        ("copy a directory", copy(root, "d", r"out\d.txt", false)),
        (
            "copy a missing name",
            copy(root, r"d\none.txt", r"out\none.txt", false),
        ),
    ]
}

fn others(root: &Path) -> Vec<(&'static str, String)> {
    let path = |name: &str| at(root, name);
    let data = wide_z(&path("data.txt"));
    fs::write(root.join(r"d\replacement.txt"), b"replacement").unwrap();
    fs::write(root.join(r"remove\disk.txt"), b"disk").unwrap();
    // SAFETY: the path is NUL-terminated and the parameters may be null.
    let created_2 = unsafe {
        CreateFile2FromAppW(data.as_ptr(), GENERIC_READ, ALL, OPEN_EXISTING, ptr::null())
    };
    // SAFETY: the path is NUL-terminated and the other arguments are plain values or null.
    let created = unsafe {
        CreateFileFromAppW(
            data.as_ptr(),
            GENERIC_READ,
            ALL,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    let new_file = wide_z(&path(r"d\new.txt"));
    // SAFETY: as above.
    let written = unsafe {
        CreateFile2FromAppW(new_file.as_ptr(), GENERIC_WRITE, 0, CREATE_NEW, ptr::null())
    };
    let mut count = 0;
    // SAFETY: the data is readable and the count writable.
    let write = called(|| unsafe {
        WriteFile(written, b"new".as_ptr(), 3, &raw mut count, ptr::null_mut())
    });
    vec![
        ("create 2", opened(created_2)),
        ("create", opened(created)),
        // Packaged files are read-only; their directories are as deployed.
        ("attributes", FROM_APP.attributes(&path("d"))),
        ("find", find_from_app(&path(r"d\*"))),
        ("write a new file", write),
        ("close it", handle(written)),
        (
            "remove a directory that is not empty",
            FROM_APP.remove_directory(&path("d")),
        ),
        (
            "remove a directory with only a disk entry",
            FROM_APP.remove_directory(&path("remove")),
        ),
        (
            "create a directory",
            FROM_APP.create_directory(&path(r"d\new")),
        ),
        ("remove it", FROM_APP.remove_directory(&path(r"d\new"))),
        (
            "move",
            FROM_APP.rename(&path(r"d\new.txt"), &path(r"d\moved.txt")),
        ),
        ("hide", FROM_APP.hide(&path(r"d\moved.txt"))),
        (
            "replace",
            FROM_APP.replace(&path(r"d\moved.txt"), &path(r"d\replacement.txt")),
        ),
        ("delete", FROM_APP.delete(&path(r"d\moved.txt"))),
        ("left", find_from_app(&path(r"d\*"))),
    ]
}

pub(crate) fn like_disk() {
    Twins::new(&items()).compare(|root| {
        copies(root)
            .into_iter()
            .chain(others(root))
            .map(|(label, answer)| (label.to_owned(), answer))
            .collect::<Answers>()
    });
}

pub(crate) fn package_entries_like_plain() {
    let twins = Twins::new(&items());
    let root = &twins.packaged;
    let path = |name: &str| at(root, name);
    fs::create_dir(root.join("out")).unwrap();
    let stand_in = path(r"out\stand-in.txt");
    fs::write(&stand_in, b"stand-in").unwrap();
    let [from_app, plain] = twins.hooked(|| {
        [FROM_APP, PLAIN].map(|calls| {
            let twin = |name: &str| {
                let (stem, extension) = name.split_once('.').unwrap_or((name, ""));
                let suffix = if calls.from_app { "" } else { "-2" };
                let dot = if extension.is_empty() { "" } else { "." };
                path(&format!("{stem}{suffix}{dot}{extension}"))
            };
            [
                calls.delete(&twin("delete.txt")),
                calls.rename(&twin("move.txt"), &twin(r"out\moved.txt")),
                calls.hide(&twin("attributes.txt")),
                calls.remove_directory(&twin("remove")),
                calls.remove_directory(&path("d")),
                calls.remove_directory(&path("nested")),
                calls.create_directory(&path("d")),
                calls.replace(&twin("replaced.txt"), &stand_in),
                calls.copy(&stand_in, &path("data.txt"), false),
                calls.attributes(&path("data.txt")),
            ]
        })
    });
    assert_eq!(from_app, plain);
    assert!(!root.join("data.txt").exists(), "nothing reached the disk");
}
