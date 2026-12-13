//! Native names with an embedded NUL, which the object manager passes on and no file name may
//! hold, answer as in the deployment on disk: an invalid name where the directory it is looked
//! up in exists, a missing path where it does not, relative to real and packaged directory
//! handles and absolute, also below directories that exist only in the package.

use std::fs;
use std::path::Path;
use std::ptr;

use velamen_testkit::package::{Item, dir, file};
use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, NtOpenFile};
use windows_sys::Win32::Foundation::{HANDLE, OBJ_CASE_INSENSITIVE};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use crate::common::text;
use crate::twins::{
    ALL, Answers, READ_ATTRIBUTES, SYNC, Twins, close, nt_directory, nt_open, nt_query, status,
    with_name,
};

fn items() -> Vec<Item> {
    vec![
        file("f.txt", b"file"),
        dir("sub"),
        file(r"sub\inner.txt", b"inner"),
        dir(r"sub\deeper"),
    ]
}

const NAMES: [&str; 12] = [
    "a\0b",
    "\0",
    "f.txt\0",
    "sub\0",
    "a\0\\b",
    r"sub\a\0",
    "sub\\a\0\\c",
    r"sub\deeper\x\0",
    r"missing\b\0",
    r"f.txt\b\0",
    r"sub\inner.txt\b\0",
    r"sub\missing\b\0",
];

fn nt_open_file(root: HANDLE, name: &str) -> String {
    let mut block = IO_STATUS_BLOCK::default();
    let mut handle = ptr::null_mut();
    // SAFETY: the attributes are valid for the call, and the handle and block are writable.
    let code = with_name(
        root,
        Some(name),
        OBJ_CASE_INSENSITIVE,
        |attributes| unsafe {
            NtOpenFile(
                &raw mut handle,
                READ_ATTRIBUTES,
                attributes,
                &raw mut block,
                ALL,
                SYNC,
            )
        },
    );
    if code >= 0 {
        close(handle);
    }
    status(code)
}

fn requests(answers: &mut Answers, label: &str, root: HANDLE, name: &str) {
    let shown = name.replace('\0', "<NUL>");
    answers.push((
        format!("NtCreateFile {label} {shown}"),
        nt_open(root, Some(name), READ_ATTRIBUTES, FILE_OPEN, SYNC),
    ));
    answers.push((
        format!("NtOpenFile {label} {shown}"),
        nt_open_file(root, name),
    ));
    answers.push((
        format!("NtQueryAttributesFile {label} {shown}"),
        nt_query(root, Some(name)),
    ));
}

/// Handles opened before the hooks are: real directory handles also inside the deployment.
#[derive(Clone, Copy)]
struct Real {
    deployment: HANDLE,
    parent: HANDLE,
    disk_only: HANDLE,
}

fn open_real(root: &Path) -> Real {
    fs::create_dir(root.join("disk-only")).unwrap();
    Real {
        deployment: nt_directory(root),
        parent: nt_directory(root.parent().unwrap()),
        disk_only: nt_directory(&root.join("disk-only")),
    }
}

fn nul_names_on(root: &Path, real: Real) -> Answers {
    let mut answers = Answers::new();
    let deployment = nt_directory(root);
    let sub = nt_directory(&root.join("sub"));
    let leaf = root.file_name().unwrap().to_str().unwrap();
    for name in NAMES {
        requests(&mut answers, "relative to the deployment", deployment, name);
        requests(
            &mut answers,
            "relative to the deployment opened before",
            real.deployment,
            name,
        );
        requests(
            &mut answers,
            "relative to its parent",
            real.parent,
            &format!(r"{leaf}\{name}"),
        );
        requests(
            &mut answers,
            "absolute",
            ptr::null_mut(),
            &format!(r"\??\{}\{name}", text(root)),
        );
        if let Some(below) = name.strip_prefix(r"sub\") {
            requests(&mut answers, "relative to sub", sub, below);
        }
    }
    for name in ["a\0", "x\\b\0", "\0\\b"] {
        requests(&mut answers, "relative to disk-only", real.disk_only, name);
    }
    for handle in [
        deployment,
        sub,
        real.deployment,
        real.parent,
        real.disk_only,
    ] {
        close(handle);
    }
    answers
}

pub(crate) fn like_disk() {
    Twins::new(&items()).compare_prepared(open_real, nul_names_on);
}
