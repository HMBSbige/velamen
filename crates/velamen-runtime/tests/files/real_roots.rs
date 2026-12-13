//! Native names relative to real directory handles the runtime did not open answer as in the
//! deployment on disk: handles the process opened before the hooks, the current directory's
//! handle that ntdll makes relative names against, handles of directories outside the product,
//! from which a relative open enters it, as .NET's recursive enumeration does, and handles of
//! directories opened by the 8.3 names Windows made for them.

use std::env;
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;

use velamen_testkit::package::{Item, dir, file};
use velamen_testkit::{last_error, wide_z};
use velamen_vfs::{access, options};
use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FileFullDirectoryInformation};
use windows_sys::Win32::Foundation::{
    HANDLE, STATUS_NO_MORE_FILES, STATUS_NO_SUCH_FILE, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATEFILE2_EXTENDED_PARAMETERS, CreateFile2, FILE_ATTRIBUTE_DIRECTORY,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, GetShortPathNameW, OPEN_EXISTING,
};
use windows_sys::Win32::System::WindowsProgramming::RtlFreeUnicodeString;
use windows_sys::core::NTSTATUS;

use crate::common::{size_u32, text, u32_at};
use crate::twins::{
    ALL, Answers, LIST, SYNC, Twins, close, list_records, nt_create, nt_directory, nt_query, open,
    opened, read, status,
};

/// `RTL_RELATIVE_NAME_U`.
#[repr(C)]
struct RelativeName {
    name: UNICODE_STRING,
    containing_directory: HANDLE,
    current_directory: *mut c_void,
}

#[link(name = "ntdll.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn RtlDosPathNameToRelativeNtPathName_U_WithStatus(
        dos_name: *const u16,
        nt_name: *mut UNICODE_STRING,
        file_part: *mut *mut u16,
        relative: *mut RelativeName,
    ) -> NTSTATUS;
    fn RtlReleaseRelativeName(relative: *mut RelativeName);
}

/// `data` and `longer-name` are directories on disk too, each holding `disk.txt`; `only` exists
/// only in the package.
fn items() -> Vec<Item> {
    vec![
        file("top.txt", b"top"),
        dir("data"),
        file(r"data\x.txt", b"x data"),
        dir(r"data\deep"),
        file(r"data\deep\leaf.txt", b"leaf"),
        dir("only"),
        file(r"only\o.txt", b"o"),
        dir(r"only\inner"),
        file(r"only\inner\i.txt", b"i"),
        dir(LONG),
        file(r"longer-name\x.txt", b"long x"),
        dir(r"longer-name\deep"),
        file(r"longer-name\deep\leaf.txt", b"long leaf"),
    ]
}

/// A directory name Windows makes an 8.3 name for, on volumes that make them.
const LONG: &str = "longer-name";

const READ: u32 = access::GENERIC_READ | access::SYNCHRONIZE;
/// How .NET opens a subdirectory relative to its parent's handle while it enumerates.
const SUBDIRECTORY: u32 = SYNC | options::DIRECTORY_FILE | options::OPEN_FOR_BACKUP_INTENT;

fn relative_read(root: HANDLE, name: &str) -> String {
    match nt_create(root, Some(name), READ, FILE_OPEN, SYNC) {
        Ok((handle, _)) => {
            let data = read(handle, 64);
            close(handle);
            data
        }
        Err(code) => status(code),
    }
}

/// The names one directory handle lists, through `NtQueryDirectoryFile` as .NET calls it, with
/// each subdirectory opened relative to it and listed in turn.
fn walk(directory: HANDLE, prefix: &str, found: &mut Vec<String>) {
    // `FILE_FULL_DIR_INFORMATION` keeps the attributes at 56, the name's length at 60 and the
    // name at 68.
    let code = list_records(directory, FileFullDirectoryInformation, 60, 68, |records| {
        for (fixed, name) in records {
            let attributes = u32_at(&fixed, 56);
            if name != "." && name != ".." {
                let path = if prefix.is_empty() {
                    name.clone()
                } else {
                    format!(r"{prefix}\{name}")
                };
                if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
                    found.push(path);
                } else {
                    found.push(format!(r"{path}\"));
                    match nt_create(directory, Some(&name), LIST, FILE_OPEN, SUBDIRECTORY) {
                        Ok((child, _)) => {
                            walk(child, &path, found);
                            close(child);
                        }
                        Err(code) => found.push(format!("{path}: {}", status(code))),
                    }
                }
            }
        }
    });
    assert!(
        code == STATUS_NO_MORE_FILES || code == STATUS_NO_SUCH_FILE,
        "{prefix}: {code:#x}"
    );
}

pub(crate) fn current_relative(path: &str) -> String {
    let mut nt_name = UNICODE_STRING::default();
    let mut relative = RelativeName {
        name: UNICODE_STRING::default(),
        containing_directory: ptr::null_mut(),
        current_directory: ptr::null_mut(),
    };
    // SAFETY: the path is NUL-terminated and the outputs are writable.
    let code = unsafe {
        RtlDosPathNameToRelativeNtPathName_U_WithStatus(
            wide_z(path).as_ptr(),
            &raw mut nt_name,
            ptr::null_mut(),
            &raw mut relative,
        )
    };
    assert!(code >= 0, "{code:#x}");
    let answer = if relative.containing_directory.is_null() {
        "not relative".to_owned()
    } else {
        // SAFETY: the relative name holds `Length` bytes.
        let units = unsafe {
            std::slice::from_raw_parts(relative.name.Buffer, usize::from(relative.name.Length) / 2)
        };
        relative_read(
            relative.containing_directory,
            &String::from_utf16(units).unwrap(),
        )
    };
    // SAFETY: the call releases what the conversion returned.
    unsafe { RtlReleaseRelativeName(&raw mut relative) };
    // SAFETY: as above.
    unsafe { RtlFreeUnicodeString(&raw mut nt_name) };
    answer
}

fn create_file_2(path: &str) -> String {
    let parameters = CREATEFILE2_EXTENDED_PARAMETERS {
        dwSize: size_u32::<CREATEFILE2_EXTENDED_PARAMETERS>(),
        ..Default::default()
    };
    // SAFETY: the path is NUL-terminated and the parameters are readable.
    opened(unsafe {
        CreateFile2(
            wide_z(path).as_ptr(),
            access::GENERIC_READ,
            ALL,
            OPEN_EXISTING,
            &raw const parameters,
        )
    })
}

pub(crate) fn short_name(path: &Path) -> Option<String> {
    let mut buffer = vec![0u16; 1024];
    // SAFETY: the path is NUL-terminated and the buffer holds 1024 units.
    let length =
        unsafe { GetShortPathNameW(wide_z(text(path)).as_ptr(), buffer.as_mut_ptr(), 1024) };
    assert_ne!(length, 0, "{}", last_error());
    buffer.truncate(length as usize);
    let short = String::from_utf16(&buffer).unwrap();
    let (_, name) = short.rsplit_once('\\').unwrap();
    (name != path.file_name().unwrap()).then(|| name.to_owned())
}

fn by_short_name(root: &Path, short: Option<&str>) -> Answers {
    let mut answers = Answers::new();
    let Some(short) = short else {
        eprintln!("skipped: the volume of {} creates no 8.3 names", text(root));
        return answers;
    };
    let merged = nt_directory(&root.join(short));
    for name in ["x.txt", r"deep\leaf.txt", "disk.txt", "none.txt"] {
        answers.push((
            format!("relative to a directory opened by its 8.3 name, {name}"),
            relative_read(merged, name),
        ));
        answers.push((
            format!("query relative to a directory opened by its 8.3 name, {name}"),
            nt_query(merged, Some(name)),
        ));
    }
    close(merged);
    answers
}

/// Handles the process opened before the hooks.
struct Prepared {
    root: HANDLE,
    data: HANDLE,
    parent: HANDLE,
    original: PathBuf,
    short: Option<String>,
}

fn prepare(root: &Path) -> Prepared {
    let original = env::current_dir().unwrap();
    env::set_current_dir(root).unwrap();
    Prepared {
        root: nt_directory(root),
        data: nt_directory(&root.join("data")),
        parent: nt_directory(root.parent().unwrap()),
        original,
        short: short_name(&root.join(LONG)),
    }
}

fn real_roots_on(root: &Path, prepared: &Prepared) -> Answers {
    let mut answers = Answers::new();
    let mut answer = |label: &str, value: String| answers.push((label.to_owned(), value));
    let own = root.file_name().unwrap().to_str().unwrap();
    for name in [
        "top.txt",
        r"data\x.txt",
        r"data\disk.txt",
        r"only\o.txt",
        r"only\none.txt",
    ] {
        answer(
            &format!("relative to the root opened earlier, {name}"),
            relative_read(prepared.root, name),
        );
        answer(
            &format!("query relative to the root opened earlier, {name}"),
            nt_query(prepared.root, Some(name)),
        );
    }
    for name in [r"deep\leaf.txt", "x.txt", "disk.txt", "none.txt"] {
        answer(
            &format!("relative to a directory opened earlier, {name}"),
            relative_read(prepared.data, name),
        );
    }
    for name in [
        format!(r"{own}\top.txt"),
        format!(r"{own}\data\deep\leaf.txt"),
        format!(r"{own}\only\inner\i.txt"),
        format!(r"{own}\only\none.txt"),
    ] {
        answer(
            &format!(
                r"relative to the parent, ...\{}",
                name.split_once('\\').unwrap().1
            ),
            relative_read(prepared.parent, &name),
        );
    }
    let mut listed = Vec::new();
    match nt_create(prepared.root, Some("only"), LIST, FILE_OPEN, SUBDIRECTORY) {
        Ok((only, _)) => {
            walk(only, "", &mut listed);
            close(only);
        }
        Err(code) => listed.push(status(code)),
    }
    answer(
        "listing of a directory opened relative to the root",
        listed.join(" "),
    );

    // The current directory, set before the hooks, as ntdll and CreateFile2 use its handle.
    answer(
        "current directory, relative name",
        current_relative(r"data\x.txt"),
    );
    answer(
        "current directory, full name",
        current_relative(&format!(r"{}\only\o.txt", text(root))),
    );
    answer(
        "CreateFile2, relative name",
        create_file_2(r"data\deep\leaf.txt"),
    );
    answer(
        "CreateFile2, full name",
        create_file_2(&format!(r"{}\only\inner\i.txt", text(root))),
    );
    env::set_current_dir(&prepared.original).unwrap();

    // .NET enumerates recursively from a directory outside the product.
    let parent = open(
        text(root.parent().unwrap()),
        FILE_LIST_DIRECTORY,
        FILE_FLAG_BACKUP_SEMANTICS,
    );
    let mut found = Vec::new();
    walk(parent, "", &mut found);
    close(parent);
    let own_prefix = format!(r"{own}\");
    let mut found: Vec<&str> = found
        .iter()
        .filter_map(|path| path.strip_prefix(&own_prefix))
        .filter(|path| *path != "product.exe")
        .collect();
    found.sort_unstable();
    answer("recursive enumeration from outside", found.join(" "));

    for handle in [prepared.root, prepared.data, prepared.parent] {
        close(handle);
    }
    answers
}

pub(crate) fn like_disk() {
    let twins = Twins::new(&items());
    for root in [&twins.disk, &twins.packaged] {
        for directory in ["data", LONG] {
            fs::create_dir_all(root.join(directory)).unwrap();
            fs::write(root.join(directory).join("disk.txt"), b"on disk").unwrap();
        }
    }
    twins.compare_prepared(prepare, |root, prepared| {
        let mut answers = real_roots_on(root, &prepared);
        answers.extend(by_short_name(root, prepared.short.as_deref()));
        answers
    });
}
