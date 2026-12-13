//! Paths that spell package directories by the 8.3 names Windows made for them on disk answer as
//! in the deployment: they name the package's entries, a packaged file over the disk file it
//! shadows included.

use std::path::Path;
use std::{env, fs, ptr};

use velamen_testkit::package::{Item, dir, file};
use velamen_testkit::wide_z;
use windows_sys::Win32::Foundation::GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::{CreateFileW, OPEN_EXISTING};

use crate::common::text;
use crate::real_roots::{current_relative, short_name};
use crate::twins::{ALL, Answers, Twins, attributes, find, nt_query, opened};

const FIRST: &str = "first-level-directory";
const SECOND: &str = r"first-level-directory\second-level-directory";

/// Both directories are directories on disk too.
fn items() -> Vec<Item> {
    vec![
        dir(FIRST),
        dir(SECOND),
        file(r"first-level-directory\second-level-directory\x.txt", b"x"),
        file(
            r"first-level-directory\second-level-directory\shadowed.txt",
            b"packaged",
        ),
    ]
}

fn create_file(path: &str) -> String {
    // SAFETY: the path is NUL-terminated and the other arguments are plain values or null.
    opened(unsafe {
        CreateFileW(
            wide_z(path).as_ptr(),
            GENERIC_READ,
            ALL,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    })
}

/// `None` where the volume makes no 8.3 names.
fn spellings(root: &Path) -> Option<Vec<(&'static str, String)>> {
    let first = short_name(&root.join(FIRST))?;
    let second = short_name(&root.join(SECOND))?;
    let long_second = SECOND.rsplit_once('\\').unwrap().1;
    Some(vec![
        ("long", SECOND.to_owned()),
        ("short first", format!(r"{first}\{long_second}")),
        ("short second", format!(r"{FIRST}\{second}")),
        ("both short", format!(r"{first}\{second}")),
    ])
}

fn spelled(root: &Path, spellings: &[(&'static str, String)]) -> Answers {
    let mut answers = Answers::new();
    for (spelling, directory) in spellings {
        let full = |name: &str| format!(r"{}\{directory}\{name}", text(root));
        for name in ["x.txt", "shadowed.txt", "none.txt"] {
            let path = full(name);
            let mut answer = |call: &str, value: String| {
                answers.push((format!("{spelling}, {name}, {call}"), value));
            };
            answer("CreateFileW", create_file(&path));
            answer("GetFileAttributesW", attributes(&path));
            answer("FindFirstFileW", find(&path));
            answer(
                "NtQueryAttributesFile",
                nt_query(ptr::null_mut(), Some(&format!(r"\??\{path}"))),
            );
            answer(
                "fs::read",
                fs::read(&path).map_or_else(
                    |error| format!("error {:?}", error.raw_os_error()),
                    |data| String::from_utf8_lossy(&data).into_owned(),
                ),
            );
            // ntdll makes a relative path a name relative to the current directory's handle.
            answer(
                "relative to the current directory",
                current_relative(&format!(r"{directory}\{name}")),
            );
        }
        answers.push((format!("{spelling}, listing"), find(&full("*"))));
        answers.push((
            format!("{spelling}, the directory itself"),
            find(&format!(r"{}\{directory}", text(root))),
        ));
    }
    answers
}

pub(crate) fn like_disk() {
    let twins = Twins::new(&items());
    fs::create_dir_all(twins.packaged.join(SECOND)).unwrap();
    fs::write(twins.packaged.join(SECOND).join("shadowed.txt"), b"D").unwrap();
    let original = env::current_dir().unwrap();
    // Set before the hooks, so that the current directory's handle is one they did not open.
    let prepare = |root: &Path| {
        env::set_current_dir(root).unwrap();
        spellings(root)
    };
    twins.compare_prepared(prepare, |root, spellings| {
        let Some(spellings) = spellings else {
            eprintln!("skipped: the volume of {} creates no 8.3 names", text(root));
            return Answers::new();
        };
        spelled(root, &spellings)
    });
    env::set_current_dir(original).unwrap();
}
