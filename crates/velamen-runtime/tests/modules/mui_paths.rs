//! `RtlGetFileMUIPath` and `GetFileMUIPath` on files of a package against the same files on
//! disk in the same run: each list of languages to its end, the languages a caller names, the
//! buffer rules, language-neutral files and others, and directories that merge the package with
//! the disk. The enumerator's value is Windows' own encoding; only whether it is set, and whether
//! a value neither issued is kept, is compared.

use std::fs;
use std::path::Path;
use std::ptr;

use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::write_package;
use velamen_testkit::{Scratch, last_error, wide_z, write};
use windows_sys::Win32::Globalization::GetFileMUIPath;
use windows_sys::core::{PCWSTR, PWSTR};

use crate::common::reset_last_error;
use crate::mui::{assert_same_transcripts, deployments, main_file, neutral, valid_satellite};
use crate::service::service;
use crate::version_info::{FALLBACK_LANGUAGE, add_item, ui_languages};

#[link(name = "ntdll.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn RtlGetFileMUIPath(
        flags: u32,
        path: PCWSTR,
        language: PWSTR,
        language_len: *mut u32,
        mui_path: PWSTR,
        mui_path_len: *mut u32,
        enumerator: *mut u64,
    ) -> i32;
}

/// What a buffer holds before a call, so one the call leaves shows.
const FILL: u16 = 0x2A;
/// Every flag Windows takes or rejects alone and in the combinations that matter.
const FLAGS: [u32; 29] = [
    0, 1, 2, 4, 8, 0xC, 0x10, 0x14, 0x18, 0x20, 0x28, 0x30, 0x40, 0x44, 0x48, 0x50, 0x60, 0x80,
    0x100, 0x108, 0x200, 0x204, 0x208, 0x218, 0x228, 0x248, 0x300, 0x308, 0x400,
];

/// One call's buffers: `None` for a null buffer, else its length in units, and the language
/// the caller names.
#[derive(Clone, Copy)]
struct Buffers<'a> {
    language: Option<(u32, &'a str)>,
    path: Option<u32>,
}

const ROOMY: Buffers<'static> = Buffers {
    language: Some((85, "")),
    path: Some(300),
};

fn text(units: &[u16]) -> String {
    let end = units
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

fn filled(len: u32, input: &str) -> Vec<u16> {
    let mut units = vec![FILL; len as usize + 4];
    let given = wide_z(input);
    units[..given.len()].copy_from_slice(&given);
    units
}

/// What one call reports, and whether it succeeded; `enumerator` carries over between calls.
fn call(
    (directory, file): (&str, &str),
    flags: u32,
    buffers: Buffers<'_>,
    enumerator: &mut u64,
    native: bool,
) -> (bool, String) {
    let path = wide_z(&format!("{directory}\\{file}"));
    let mut language = buffers
        .language
        .map_or_else(Vec::new, |(len, input)| filled(len, input));
    let mut mui_path = buffers.path.map_or_else(Vec::new, |len| filled(len, ""));
    let mut language_len = buffers.language.map_or(85, |(len, _)| len);
    let mut mui_path_len = buffers.path.unwrap_or(300);
    let language_buffer = buffers
        .language
        .map_or(ptr::null_mut(), |_| language.as_mut_ptr());
    let path_buffer = buffers
        .path
        .map_or(ptr::null_mut(), |_| mui_path.as_mut_ptr());
    reset_last_error();
    let (ok, answer) = if native {
        // SAFETY: the buffers hold the lengths given, and the path is NUL-terminated.
        let status = unsafe {
            RtlGetFileMUIPath(
                flags,
                path.as_ptr(),
                language_buffer,
                &raw mut language_len,
                path_buffer,
                &raw mut mui_path_len,
                enumerator,
            )
        };
        (
            status >= 0,
            format!("status {:#010X}", status.cast_unsigned()),
        )
    } else {
        // SAFETY: as above.
        let ok = unsafe {
            GetFileMUIPath(
                flags,
                path.as_ptr(),
                language_buffer,
                &raw mut language_len,
                path_buffer,
                &raw mut mui_path_len,
                enumerator,
            )
        };
        (ok != 0, format!("{ok}, error {}", last_error()))
    };
    let shown = |units: &[u16]| {
        if units.iter().all(|&unit| unit == FILL) {
            "untouched".to_owned()
        } else {
            format!("{:?}", text(units).replace(directory, "<dir>"))
        }
    };
    let set = if *enumerator == 0 { "0" } else { "set" };
    let line = format!(
        "{answer}, language {} ({language_len}), path {} ({mui_path_len}), enumerator {set}",
        shown(&language),
        shown(&mui_path),
    );
    (ok, line)
}

fn transcript(directory: &Path, file: &str, first: &str) -> Vec<String> {
    let target = (directory.to_str().unwrap(), file);
    let mut lines = Vec::new();
    let mut enumerate = |label: &str, flags: u32, buffers: Buffers<'_>, native: bool| {
        let mut enumerator = 0;
        for index in 0..8 {
            let (ok, line) = call(target, flags, buffers, &mut enumerator, native);
            lines.push(format!("{label} {flags:#x} #{index}: {line}"));
            if !ok {
                break;
            }
        }
    };
    for flags in FLAGS {
        enumerate("Rtl", flags, ROOMY, true);
    }
    for named in [first, "en", "en-US", "de-DE", FALLBACK_LANGUAGE, "zz"] {
        for flags in [8, 0x18, 0x28, 0x48] {
            let buffers = Buffers {
                language: Some((85, named)),
                ..ROOMY
            };
            enumerate(&format!("Rtl {named}"), flags, buffers, true);
        }
    }
    for named in ["0804", "0409", "0407", "804"] {
        for flags in [4, 0x44] {
            let buffers = Buffers {
                language: Some((85, named)),
                ..ROOMY
            };
            enumerate(&format!("Rtl {named}"), flags, buffers, true);
        }
    }
    for flags in [0, 0x48, 0x108] {
        enumerate("GetFileMUIPath", flags, ROOMY, false);
    }
    let shapes = [
        ("no language", None, Some(300)),
        ("no path", Some((85, "")), None),
        ("neither", None, None),
        ("language 0", Some((0, "")), Some(300)),
        ("language 2", Some((2, "e")), Some(300)),
        ("language 5", Some((5, "")), Some(300)),
        ("language 6", Some((6, "")), Some(300)),
        ("path 0", Some((85, "")), Some(0)),
        ("path 5", Some((85, "")), Some(5)),
    ];
    for (label, language, path) in shapes {
        for flags in [8, 0x48] {
            enumerate(label, flags, Buffers { language, path }, true);
        }
    }
    let needed = target.0.len() + "\\zh-Hans\\".len() + file.len() + ".mui".len();
    for len in needed - 1..=needed + 2 {
        let buffers = Buffers {
            path: Some(u32::try_from(len).unwrap()),
            ..ROOMY
        };
        enumerate(&format!("path {len}"), 8, buffers, true);
    }
    for injected in [1, 0x1234_5678] {
        for (flags, native) in [(8, true), (0x48, true), (0x18, true), (0, false)] {
            let mut enumerator = injected;
            let (_, line) = call(target, flags, ROOMY, &mut enumerator, native);
            let kept = if enumerator == injected {
                "kept"
            } else {
                "changed"
            };
            lines.push(format!(
                "{native} {flags:#x} from {injected:#x}: {line}, {kept}"
            ));
        }
    }
    lines
}

/// A directory of files and directories, each `None` for a directory.
struct Tree {
    name: &'static str,
    file: &'static str,
    entries: Vec<(String, Option<Vec<u8>>)>,
}

impl Tree {
    fn of(name: &'static str, file: &'static str) -> Self {
        Self {
            name,
            file,
            entries: Vec::new(),
        }
    }

    fn with(mut self, path: &str, bytes: Vec<u8>) -> Self {
        self.entries
            .push((format!("{}/{path}", self.name), Some(bytes)));
        self
    }

    fn with_directory(mut self, path: &str) -> Self {
        self.entries.push((format!("{}/{path}", self.name), None));
        self
    }
}

/// `languages` without the repeats: the first UI language may be any of the others.
fn distinct<'a>(languages: &[&'a str]) -> Vec<&'a str> {
    let mut distinct = Vec::new();
    for &language in languages {
        if !distinct.contains(&language) {
            distinct.push(language);
        }
    }
    distinct
}

fn trees(first: &str) -> Vec<Tree> {
    let mut trees: Vec<Tree> = deployments(first)
        .into_iter()
        .map(|deployment| Tree {
            name: deployment.name,
            file: "main.dll",
            entries: deployment
                .files
                .into_iter()
                .map(|(path, bytes)| (path, Some(bytes)))
                .collect(),
        })
        .collect();
    let mut odd = Tree::of("odd", "main.dll").with("main.dll", main_file(Some(&neutral())));
    for language in [
        "en-US", "zz-ZZ", "notalang", "x", "zh-Hans", "zh", "ja-JP", "fr-fr",
    ] {
        odd = odd.with(&format!("{language}/main.dll.mui"), valid_satellite(first));
    }
    trees.push(
        odd.with_directory("de-DE")
            .with_directory("it-IT")
            .with_directory("it-IT/main.dll.mui"),
    );
    trees.push(
        Tree::of("plain-satellites", "main.dll")
            .with("main.dll", main_file(None))
            .with(&format!("{first}/main.dll.mui"), valid_satellite(first))
            .with(&format!("{first}/main.dll"), valid_satellite(first)),
    );
    trees.push(
        Tree::of("orphan", "main.dll")
            .with(&format!("{first}/main.dll.mui"), valid_satellite(first)),
    );
    let mut data = Tree::of("data", "data.txt").with("data.txt", b"data".to_vec());
    for language in distinct(&[first, "en", "de-DE", "en-US"]) {
        data = data
            .with(&format!("{language}/data.txt"), b"localized".to_vec())
            .with(&format!("{language}/data.txt.mui"), b"localized".to_vec());
    }
    trees.push(data);
    let mut localized =
        Tree::of("localized", "main.dll").with("main.dll", main_file(Some(&neutral())));
    for language in distinct(&[first, "en", "de-DE"]) {
        localized = localized.with(&format!("{language}/main.dll"), b"localized".to_vec());
    }
    trees.push(localized);
    trees
}

pub(crate) fn like_disk() {
    let first = ui_languages().swap_remove(0);
    let trees = trees(&first);
    let disk = Scratch::new("mui-paths-disk");
    // Paths of the same length report the same lengths.
    let root = Scratch::new("mui-paths-pack");
    let mut items = Vec::new();
    for tree in &trees {
        for (path, bytes) in &tree.entries {
            let target = disk.join(path);
            match bytes {
                Some(bytes) => write(&target, bytes),
                None => fs::create_dir_all(target).unwrap(),
            }
            add_item(&mut items, path, bytes.as_deref());
        }
    }
    // A package file whose directory merges satellites on disk with those in the package, and a
    // directory only on disk.
    let merged = [
        (
            "merged/main.dll".to_owned(),
            main_file(Some(&neutral())),
            true,
        ),
        (
            format!("merged/{first}/main.dll.mui"),
            valid_satellite(&first),
            true,
        ),
        (
            "merged/en/main.dll.mui".to_owned(),
            valid_satellite("en"),
            false,
        ),
        (
            "merged/de-DE/main.dll.mui".to_owned(),
            valid_satellite("de-DE"),
            false,
        ),
        (
            "disk-only/main.dll".to_owned(),
            main_file(Some(&neutral())),
            false,
        ),
        (
            format!("disk-only/{first}/main.dll.mui"),
            valid_satellite(&first),
            false,
        ),
    ];
    for (path, bytes, packaged) in &merged {
        write(&disk.join(path), bytes);
        if *packaged {
            add_item(&mut items, path, Some(bytes));
        } else {
            write(&root.join(path), bytes);
        }
    }
    let surveyed: Vec<(&str, &str)> = trees
        .iter()
        .map(|tree| (tree.name, tree.file))
        .chain([
            ("merged", "main.dll"),
            ("disk-only", "main.dll"),
            ("missing", "main.dll"),
        ])
        .collect();
    let survey = |directory: &Path| -> Vec<Vec<String>> {
        surveyed
            .iter()
            .map(|(name, file)| {
                let mut lines = vec![(*name).to_owned()];
                lines.extend(transcript(&directory.join(name), file, &first));
                lines
            })
            .collect()
    };
    let on_disk = survey(&disk);
    // The first UI language's satellite comes first.
    let line = format!("Rtl 0x0 #0: status 0x00000000, language \"{first}\" (85)");
    assert!(
        on_disk[0].iter().any(|found| found.starts_with(&line)),
        "{:#?}",
        on_disk[0]
    );

    let package = root.path("package.bin");
    write_package(&package, &items);
    let service = service(&package, &root);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let packaged = survey(&root);
    hooks.restore().expect("restoring the hooks failed");

    assert_same_transcripts(&packaged, &on_disk);
}
