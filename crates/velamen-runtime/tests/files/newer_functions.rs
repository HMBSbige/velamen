//! The file functions Windows 11 24H2 added (`CreateFile3`, `CreateDirectory2`, `RemoveDirectory2`
//! and `DeleteFile2`) answer for package entries as the functions before them do. `windows-sys`
//! does not declare them, and an older Windows lacks them: there the case has nothing to compare.

use std::ptr;

use velamen_testkit::package::{Item, dir, file};
use velamen_testkit::{ascii_z, wide_z};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, HANDLE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, DeleteFileW, OPEN_EXISTING, RemoveDirectoryW,
    WriteFile,
};
use windows_sys::core::BOOL;

use crate::common::{export, module};
use crate::twins::{ALL, LIST, Twins, at, handle, opened, win32};

struct Newer {
    /// The last argument is a `CREATEFILE3_EXTENDED_PARAMETERS`.
    create_file_3: unsafe extern "system" fn(*const u16, u32, u32, u32, *const u8) -> HANDLE,
    create_directory_2_w:
        unsafe extern "system" fn(*const u16, u32, u32, u32, *const SECURITY_ATTRIBUTES) -> HANDLE,
    create_directory_2_a:
        unsafe extern "system" fn(*const u8, u32, u32, u32, *const SECURITY_ATTRIBUTES) -> HANDLE,
    remove_directory_2_w: unsafe extern "system" fn(*const u16, u32) -> BOOL,
    remove_directory_2_a: unsafe extern "system" fn(*const u8, u32) -> BOOL,
    delete_file_2_w: unsafe extern "system" fn(*const u16, u32) -> BOOL,
    delete_file_2_a: unsafe extern "system" fn(*const u8, u32) -> BOOL,
}

impl Newer {
    fn resolve() -> Option<Self> {
        let kernel32 = module("kernel32.dll");
        Some(Self {
            // SAFETY: each field's type is the signature of its export.
            create_file_3: unsafe { export(kernel32, c"CreateFile3") }?,
            // SAFETY: as above.
            create_directory_2_w: unsafe { export(kernel32, c"CreateDirectory2W") }?,
            // SAFETY: as above.
            create_directory_2_a: unsafe { export(kernel32, c"CreateDirectory2A") }?,
            // SAFETY: as above.
            remove_directory_2_w: unsafe { export(kernel32, c"RemoveDirectory2W") }?,
            // SAFETY: as above.
            remove_directory_2_a: unsafe { export(kernel32, c"RemoveDirectory2A") }?,
            // SAFETY: as above.
            delete_file_2_w: unsafe { export(kernel32, c"DeleteFile2W") }?,
            // SAFETY: as above.
            delete_file_2_a: unsafe { export(kernel32, c"DeleteFile2A") }?,
        })
    }
}

#[derive(Clone, Copy)]
enum Calls<'a> {
    Plain,
    Wide(&'a Newer),
    Ansi(&'a Newer),
}

impl Calls<'_> {
    /// The entries a variant uses up have a name of their own for each.
    fn suffix(self) -> &'static str {
        match self {
            Self::Plain => "",
            Self::Wide(_) => "-w",
            Self::Ansi(_) => "-a",
        }
    }

    fn open(self, path: &str, access: u32, disposition: u32) -> HANDLE {
        let path = wide_z(path);
        let path = path.as_ptr();
        match self {
            // SAFETY: the path is NUL-terminated; the rest are plain values or null.
            Self::Plain => unsafe {
                CreateFileW(
                    path,
                    access,
                    ALL,
                    ptr::null(),
                    disposition,
                    0,
                    ptr::null_mut(),
                )
            },
            // SAFETY: as above; the extended parameters are optional.
            Self::Wide(newer) | Self::Ansi(newer) => unsafe {
                (newer.create_file_3)(path, access, ALL, disposition, ptr::null())
            },
        }
    }

    fn delete(self, path: &str) -> String {
        let (wide, ansi) = (wide_z(path), ascii_z(path));
        win32(match self {
            // SAFETY: the path is NUL-terminated.
            Self::Plain => unsafe { DeleteFileW(wide.as_ptr()) },
            // SAFETY: as above.
            Self::Wide(newer) => unsafe { (newer.delete_file_2_w)(wide.as_ptr(), 0) },
            // SAFETY: as above.
            Self::Ansi(newer) => unsafe { (newer.delete_file_2_a)(ansi.as_ptr(), 0) },
        })
    }

    fn create_directory(self, path: &str) -> String {
        let (wide, ansi) = (wide_z(path), ascii_z(path));
        let created = match self {
            // SAFETY: the path is NUL-terminated and the attributes null.
            Self::Plain => return win32(unsafe { CreateDirectoryW(wide.as_ptr(), ptr::null()) }),
            // SAFETY: as above.
            Self::Wide(newer) => unsafe {
                (newer.create_directory_2_w)(wide.as_ptr(), LIST, ALL, 0, ptr::null())
            },
            // SAFETY: as above.
            Self::Ansi(newer) => unsafe {
                (newer.create_directory_2_a)(ansi.as_ptr(), LIST, ALL, 0, ptr::null())
            },
        };
        if created.is_null() {
            return win32(0);
        }
        handle(created)
    }

    fn remove_directory(self, path: &str) -> String {
        let (wide, ansi) = (wide_z(path), ascii_z(path));
        win32(match self {
            // SAFETY: the path is NUL-terminated.
            Self::Plain => unsafe { RemoveDirectoryW(wide.as_ptr()) },
            // SAFETY: as above.
            Self::Wide(newer) => unsafe { (newer.remove_directory_2_w)(wide.as_ptr(), 0) },
            // SAFETY: as above.
            Self::Ansi(newer) => unsafe { (newer.remove_directory_2_a)(ansi.as_ptr(), 0) },
        })
    }
}

fn items() -> Vec<Item> {
    vec![
        file("data.txt", b"packaged data"),
        dir("d"),
        file(r"d\inner.txt", b"inner"),
        file("delete.txt", b"delete"),
        file("delete-w.txt", b"delete"),
        file("delete-a.txt", b"delete"),
        dir("remove"),
        dir("remove-w"),
        dir("remove-a"),
        dir("n"),
        dir(r"n\deep"),
        dir("n-w"),
        dir(r"n-w\deep"),
        dir("n-a"),
        dir(r"n-a\deep"),
    ]
}

fn answers(calls: Calls<'_>, path: &dyn Fn(&str) -> String) -> Vec<(&'static str, String)> {
    let own = |stem: &str, extension: &str| path(&format!("{stem}{}{extension}", calls.suffix()));
    let read_only = |name: &str| opened(calls.open(&path(name), GENERIC_READ, OPEN_EXISTING));
    let new = calls.open(&path(r"d\new.txt"), GENERIC_WRITE, CREATE_NEW);
    let mut count = 0;
    // SAFETY: the data is readable and the count writable.
    let written = unsafe { WriteFile(new, b"new".as_ptr(), 3, &raw mut count, ptr::null_mut()) };
    let device = |name: &str| {
        let name = format!(r"n{}\{name}", calls.suffix());
        handle(calls.open(&path(&name), GENERIC_WRITE, OPEN_EXISTING))
    };
    vec![
        ("open", read_only("data.txt")),
        ("open nested", read_only(r"d\inner.txt")),
        ("open a missing name", read_only(r"d\none.txt")),
        (
            "open to write",
            opened(calls.open(&path("data.txt"), GENERIC_WRITE, OPEN_EXISTING)),
        ),
        ("write a new file", win32(written)),
        ("close it", handle(new)),
        ("delete it", calls.delete(&path(r"d\new.txt"))),
        ("delete", calls.delete(&own("delete", ".txt"))),
        ("delete a missing name", calls.delete(&path(r"d\none.txt"))),
        ("delete a directory", calls.delete(&path("d"))),
        (
            "create a directory",
            calls.create_directory(&path(r"d\new")),
        ),
        (
            "create one the package has",
            calls.create_directory(&path("d")),
        ),
        ("remove it", calls.remove_directory(&path(r"d\new"))),
        ("remove", calls.remove_directory(&own("remove", ""))),
        (
            "remove a directory that is not empty",
            calls.remove_directory(&path("d")),
        ),
        ("remove a file", calls.remove_directory(&path("data.txt"))),
        ("device", device("NUL")),
        ("device, nested", device(r"deep\nul.")),
        ("device, missing directory", device(r"none\NUL")),
    ]
}

pub(crate) fn package_entries_like_plain() {
    let twins = Twins::new(&items());
    let root = &twins.packaged;
    let path = |name: &str| at(root, name);
    // An application gets the functions' addresses with the hooks in place.
    let Some([plain, wide, ansi]) = twins.hooked(|| {
        let newer = Newer::resolve()?;
        Some(
            [Calls::Plain, Calls::Wide(&newer), Calls::Ansi(&newer)]
                .map(|calls| answers(calls, &path)),
        )
    }) else {
        return;
    };
    assert_eq!(wide, plain);
    assert_eq!(ansi, plain);
    assert!(!root.join("data.txt").exists(), "nothing reached the disk");
}
