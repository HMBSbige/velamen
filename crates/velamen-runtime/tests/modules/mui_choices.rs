//! Which language of a resource a satellite (MUI) gives, in which order an enumeration lists the
//! satellites of every language, and what the enumeration flags that validate names and types
//! and keep to the installed languages' satellites list, for package modules against the same
//! files on disk in the same run. The thread's first UI language is one that is not installed,
//! which the satellites of the installed ones come before.

use std::ptr;

use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::Scratch;
use velamen_testkit::package::write_package;
use velamen_testkit::pe::AMD64;
use velamen_testkit::pe::resources::Key;
use windows_sys::Win32::Foundation::{HMODULE, TRUE};
use windows_sys::Win32::Globalization::{
    EnumUILanguagesW, MUI_LANGUAGE_NAME, SetThreadPreferredUILanguages,
};
use windows_sys::core::{BOOL, PCWSTR};

use crate::mui::{
    Deployment, assert_same_transcripts, deploy_all, language_id, lookups, main_file, neutral,
    resources, satellite_config, satellite_of, transcript, transcripts, versions,
};
use crate::mui_calls::{languages as enumerated_languages, names, neutral_languages, types};
use crate::service::service;
use crate::version_info::{Config, FALLBACK_LANGUAGE, config, dll, ui_languages};

const VERSION_FLAGS: [Option<u32>; 3] = [None, Some(1), Some(3)];

/// Languages one of which is made the thread's first UI language: the first not installed.
const OTHERS: [&str; 5] = ["ja-JP", "ko-KR", "fr-FR", "es-ES", "it-IT"];

unsafe extern "system" fn add_language(name: PCWSTR, names: isize) -> BOOL {
    // SAFETY: Windows passes a locale name, NUL-terminated within `LOCALE_NAME_MAX_LENGTH`.
    let length = (0..85).take_while(|&at| unsafe { name.wrapping_add(at).read() } != 0);
    // SAFETY: as above, the name holds `length` units.
    let units = unsafe { std::slice::from_raw_parts(name, length.count()) };
    // SAFETY: `installed` passes its list.
    let names = unsafe { &mut *(names as *mut Vec<String>) };
    names.push(String::from_utf16_lossy(units));
    TRUE
}

fn installed() -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    // SAFETY: the callback receives `names`, which outlives the call.
    let listed = unsafe {
        EnumUILanguagesW(
            Some(add_language),
            MUI_LANGUAGE_NAME,
            (&raw mut names) as isize,
        )
    };
    assert_ne!(listed, 0);
    names
}

fn prefer(language: &str) {
    let list: Vec<u16> = language.encode_utf16().chain([0, 0]).collect();
    // SAFETY: `list` is a double-NUL-terminated list of names.
    let set =
        unsafe { SetThreadPreferredUILanguages(MUI_LANGUAGE_NAME, list.as_ptr(), ptr::null_mut()) };
    assert_ne!(set, 0);
}

fn behind_german(language: &str) -> Vec<u8> {
    let mut all = resources("German before", 0x407);
    all.extend(resources(language, language_id(language)));
    satellite_of(&satellite_config(language), all)
}

/// A file without a configuration whose type and names are as long as an enumeration that
/// validates names takes them, and one longer.
fn long_names() -> Vec<u8> {
    let named = |kind: Key, name: Key| (kind, name, 0x409, b"long".to_vec());
    dll(
        AMD64,
        vec![
            named(Key::Name("T".repeat(261)), Key::Id(1)),
            named(Key::Id(10), Key::Name("A".repeat(260))),
            named(Key::Id(10), Key::Id(1)),
            named(Key::Id(11), Key::Name("B".repeat(261))),
        ],
        &[],
    )
}

fn of_types((kind, ..): &(Key, Key, u16, Vec<u8>), names: &[&str], ids: &[u16]) -> bool {
    match kind {
        Key::Name(name) => names.contains(&name.as_str()),
        Key::Id(id) => ids.contains(id),
    }
}

/// A file whose satellite holds types the file lacks: `OTHER`, which its configuration lists
/// for the file alone, and `#11`, which it lists for no file.
fn satellite_types(first: &str) -> Deployment {
    let listed = Config {
        main_names: &["MAINT", "MUI", "OTHER"],
        main_types: &[6, 10, 16],
        satellite_names: &["MUI", "SATT"],
        satellite_types: &[6, 16],
        ..neutral()
    };
    let mut main = resources("main", 0x409);
    main.retain(|resource| !of_types(resource, &["OTHER", "SATT"], &[11]));
    main.push(config(&listed, 0x409));
    let mut satellite = resources(first, language_id(first));
    satellite.retain(|resource| !of_types(resource, &["MAINT"], &[10]));
    Deployment::new("satellite-types", dll(AMD64, main, &[]))
        .with(first, satellite_of(&satellite_config(first), satellite))
}

fn deployments(first: &str, installed: &[String]) -> Vec<Deployment> {
    let mut german = resources("English in German", 0x409);
    german.extend(resources("de-DE", 0x407));
    let leaves = Deployment::new("leaves", main_file(Some(&neutral())))
        .with(first, behind_german(first))
        .with("de-DE", satellite_of(&satellite_config("de-DE"), german));
    let mut order = Deployment::new("order", main_file(Some(&neutral())));
    let mut languages: Vec<&str> = installed.iter().map(String::as_str).collect();
    languages.extend([first, "de-DE", "ko-KR", "fr-FR", FALLBACK_LANGUAGE]);
    languages.sort_unstable();
    languages.dedup();
    for language in languages {
        order = order.with_valid(language);
    }
    let lonely = Deployment::new(
        "lonely",
        main_file(Some(&Config {
            main_types: &[10, 16],
            satellite_types: &[6, 11, 16],
            ..neutral()
        })),
    );
    let both = Config {
        main_types: &[10, 16],
        ..neutral()
    };
    let both = Deployment::new("both", main_file(Some(&both))).with_valid(first);
    // Its configuration lists neither `MUI` nor `#10`, which it holds, and its satellite holds
    // types listed for none.
    let unlisted = Config {
        main_names: &["MAINT", "OTHER"],
        satellite_types: &[6, 11],
        ..neutral()
    };
    let unlisted = Deployment::new("unlisted", main_file(Some(&unlisted))).with_valid(first);
    let long = Deployment::new("long", long_names());
    vec![
        leaves,
        order,
        lonely,
        both,
        unlisted,
        satellite_types(first),
        long,
    ]
}

/// What the flags that only some levels take, validate names and types and keep to the
/// installed languages' satellites list in `languages_given`, and validated types a callback
/// stops.
fn flagged(module: HMODULE, languages_given: &[u16]) -> Vec<String> {
    let mut lines = Vec::new();
    for flags in [4, 5, 6, 7, 0xC, 0xD] {
        for &language in languages_given {
            let ex = (flags, language);
            for (kind, name) in [("#10", "#1"), ("SATT", "#1")] {
                let listed = enumerated_languages(module, kind, name, ex);
                lines.push(format!("languages {kind}/{name} {ex:x?}: {listed}"));
            }
        }
    }
    for flags in [4, 5, 8, 9, 0xA, 0xB, 0x18] {
        let ex = Some((flags, 0));
        lines.push(format!("types {flags:#x}: {}", types(module, ex, None)));
        for stop in [1, 2] {
            let stopped = types(module, ex, Some(stop));
            lines.push(format!("types {flags:#x} stopped after {stop}: {stopped}"));
        }
        for kind in ["#10", "#11", "SATT"] {
            lines.push(format!(
                "names {kind} {flags:#x}: {}",
                names(module, kind, ex)
            ));
        }
        let listed = enumerated_languages(module, "#10", "#1", (flags, 0));
        lines.push(format!("languages {flags:#x}: {listed}"));
    }
    lines
}

fn answers(module: HMODULE, first: u16) -> Vec<String> {
    let mut lines = transcript(module, first);
    lines.extend(lookups(module, first));
    lines.extend(neutral_languages(module));
    let mut languages_given = vec![0, first, 0x407, 0x409, 0x804];
    languages_given.extend(installed().iter().map(|name| language_id(name)));
    languages_given.sort_unstable();
    languages_given.dedup();
    lines.extend(flagged(module, &languages_given));
    lines
}

pub(crate) fn like_disk() {
    let installed = installed();
    let other = OTHERS
        .into_iter()
        .find(|language| {
            !installed
                .iter()
                .any(|name| name.eq_ignore_ascii_case(language))
        })
        .expect("a language that is not installed");
    prefer(other);
    let first = ui_languages().swap_remove(0);
    assert_eq!(first, other);
    let deployments = deployments(&first, &installed);
    let disk = Scratch::new("mui-choices-disk");
    let root = Scratch::new("mui-choices");
    let items = deploy_all(&disk, &deployments);

    let first_id = language_id(&first);
    let mut on_disk = transcripts(&disk, &deployments, first_id, answers);
    on_disk.push(versions(&disk, &deployments, &VERSION_FLAGS));
    // The satellite's first language serves a lookup, whatever language it asks for.
    let leaves = &on_disk[0];
    let string = format!("RT_STRING Some({first_id:x}): same size ");
    assert!(
        leaves
            .iter()
            .any(|line| line.starts_with(&string) && line.ends_with("\"German before 0\"")),
        "{leaves:#?}"
    );
    // The installed languages come first.
    let order = &on_disk[3];
    let listed = format!(
        "EnumResourceLanguagesExW #10/#1: 1, error 0, [\"#10/#1/{:#x}\"",
        language_id(&installed[0])
    );
    assert!(
        order.iter().any(|line| line.starts_with(&listed)),
        "{order:#?}"
    );
    // A validated list of types ends before the first type of either file listed for neither,
    // and a satellite's type listed for the file alone counts with the file searched.
    let satellite_types = on_disk
        .iter()
        .find(|lines| lines[0].starts_with("satellite-types "))
        .unwrap();
    for ended in [
        r##"types 0x8: 0, error 15102, ["MAINT", "MUI", "OTHER", "SATT", "#6", "#10"]"##,
        r#"types 0xa: 0, error 15102, ["MUI"]"#,
    ] {
        assert!(
            satellite_types.iter().any(|line| line == ended),
            "{satellite_types:#?}"
        );
    }

    let package = root.path("package.bin");
    write_package(&package, &items);
    let service = service(&package, &root);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let mut packaged = transcripts(&root, &deployments, first_id, answers);
    packaged.push(versions(&root, &deployments, &VERSION_FLAGS));
    hooks.restore().expect("restoring the hooks failed");

    assert_same_transcripts(&packaged, &on_disk);
}
