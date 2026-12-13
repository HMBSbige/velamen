//! Language-neutral package modules built as the Windows SDK builds them, against the same files
//! on disk in the same run. `rc.exe` with an RC config writes an application's file types (0x21
//! for the file, 0x22 for its satellites), lists a type the config makes both neutral and
//! localized for both files, and lists `MUI` among the named types. The configurations here are
//! byte for byte what `rc.exe` 10.0.26100 writes, which the case checks against its output first,
//! so the tests need no SDK. Lookups, enumerations and the version functions must find what
//! Windows finds, whichever file holds a type listed for both.

use std::iter;

use velamen_pe::resource_type;
use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::Scratch;
use velamen_testkit::package::write_package;
use velamen_testkit::pe::resources::Key;
use velamen_testkit::pe::{AMD64, I386, n32};
use windows_sys::Win32::Foundation::HMODULE;

use crate::mui::{
    Deployment, assert_same_transcripts, deploy_all, language_id, lookups, resources, transcript,
    transcripts, versions,
};
use crate::mui_calls::MESSAGE_TABLE;
use crate::service::service;
use crate::version_info::{FALLBACK_LANGUAGE, dll, ui_languages};

/// What `rc.exe` 10.0.26100 writes for `rc -q app.xml -fm sat.res main.rc`, with an `en-US`
/// `main.rc` holding a string table, an `RCDATA` and a version, and an `Application` RC config
/// that lists `#6` and `#16` as neutral and as localized: the file's configuration, then its
/// satellite's.
const RC_OUTPUT: [&str; 2] = [
    "cdfecdfed000000000000100000000002100000000000000020000004e47f38b\
     8b76ef0064f25b144c0c3464e1891f286755555c863d36bd5d46f00f00000000\
     0000000000000000000000000000000000000000880000000e00000098000000\
     0c000000a80000000e000000b8000000080000000000000000000000c0000000\
     0c000000000000004d005500490000000000000000000000060000000a000000\
     10000000000000004d0055004900000000000000000000000600000010000000\
     65006e002d0055005300000000000000",
    "cdfecdfeb000000000000100000000002200000000000000000000004e47f38b\
     8b76ef0064f25b144c0c3464e1891f286755555c863d36bd5d46f00f00000000\
     0000000000000000000000000000000000000000880000000e00000098000000\
     0800000000000000000000000000000000000000a00000000c00000000000000\
     00000000000000004d0055004900000000000000000000000600000010000000\
     65006e002d0055005300000000000000",
];

/// The `dwFileType`s of an application's language-neutral file and of its satellites, and of
/// a system's file.
const APPLICATION: u32 = 0x21;
const APPLICATION_SATELLITE: u32 = 0x22;
const SYSTEM: u32 = 0x11;
/// `dwUltimateFallbackLocation`: in a satellite.
const EXTERNAL: u32 = 2;
const CHECKSUMS: [u8; 32] = [0x5A; 32];
const VERSION_FLAGS: [Option<u32>; 5] = [None, Some(0), Some(1), Some(2), Some(3)];

/// The file keeps `MAINT` and `RT_RCDATA`, and strings, messages and its version, which its
/// satellites replace; they also hold `SATT`. `OTHER` is listed nowhere.
const MAIN_NAMES: [&str; 2] = ["MAINT", "MUI"];
const MAIN_TYPES: [u32; 4] = [6, 10, 11, 16];
const SATELLITE_NAMES: [&str; 2] = ["SATT", "MUI"];
const SATELLITE_TYPES: [u32; 3] = [6, 11, 16];

/// A resource configuration (`MUI` 1) as `rc.exe` writes it. A language-neutral file's first
/// lists name its own types and its second those of its satellites; a satellite's first lists
/// name its own types and its second nothing.
struct RcConfig<'a> {
    file_type: u32,
    fallback_location: u32,
    /// The service checksum, then the checksum.
    checksums: [u8; 32],
    lists: [(&'a [&'a str], &'a [u32]); 2],
    language: &'a str,
    fallback: &'a str,
}

impl RcConfig<'_> {
    /// The fixed fields, then each list and name that is not empty, in the order of their
    /// fields, each at the next multiple of 8. A list of names ends with three NULs, which its
    /// size counts.
    fn bytes(&self) -> Vec<u8> {
        fn put(bytes: &mut [u8], at: usize, value: u32) {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        fn text(texts: &[&str], terminator: usize) -> Vec<u8> {
            if texts.is_empty() {
                return Vec::new();
            }
            let units = texts.iter().flat_map(|text| text.encode_utf16().chain([0]));
            units
                .chain(iter::repeat_n(0, terminator))
                .flat_map(u16::to_le_bytes)
                .collect()
        }
        let ids = |ids: &[u32]| -> Vec<u8> { ids.iter().flat_map(|id| id.to_le_bytes()).collect() };
        let one = |name: &str| {
            if name.is_empty() {
                Vec::new()
            } else {
                text(&[name], 0)
            }
        };

        let mut bytes = vec![0; 0x88];
        put(&mut bytes, 0, 0xFECD_FECD);
        put(&mut bytes, 0x08, 0x1_0000);
        put(&mut bytes, 0x10, self.file_type);
        put(&mut bytes, 0x18, self.fallback_location);
        bytes[0x1C..0x3C].copy_from_slice(&self.checksums);
        let [(own_names, own_ids), (satellite_names, satellite_ids)] = self.lists;
        let parts = [
            (0x54, text(own_names, 3)),
            (0x5C, ids(own_ids)),
            (0x64, text(satellite_names, 3)),
            (0x6C, ids(satellite_ids)),
            (0x74, one(self.language)),
            (0x7C, one(self.fallback)),
        ];
        for (field, data) in parts {
            if data.is_empty() {
                continue;
            }
            let at = bytes.len();
            bytes.extend_from_slice(&data);
            bytes.resize(bytes.len().next_multiple_of(8), 0);
            put(&mut bytes, field, n32(at));
            put(&mut bytes, field + 4, n32(data.len()));
        }
        let len = n32(bytes.len());
        put(&mut bytes, 0x04, len);
        bytes
    }

    fn resource(&self, language: u16) -> (Key, Key, u16, Vec<u8>) {
        (Key::Name("MUI".into()), Key::Id(1), language, self.bytes())
    }
}

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect()
}

fn check_layout() {
    let [file, satellite] = RC_OUTPUT.map(bytes);
    let checksums = *file[0x1C..].first_chunk().unwrap();
    let written = RcConfig {
        file_type: APPLICATION,
        fallback_location: EXTERNAL,
        checksums,
        lists: [(&["MUI"], &[6, 10, 16]), (&["MUI"], &[6, 16])],
        language: "",
        fallback: "en-US",
    };
    assert_eq!(written.bytes(), file);
    let written = RcConfig {
        file_type: APPLICATION_SATELLITE,
        fallback_location: 0,
        checksums,
        lists: [(&["MUI"], &[6, 16]), (&[], &[])],
        language: "en-US",
        fallback: "",
    };
    assert_eq!(written.bytes(), satellite);
}

fn kept(
    resources: Vec<(Key, Key, u16, Vec<u8>)>,
    names: &[&str],
    ids: &[u32],
) -> Vec<(Key, Key, u16, Vec<u8>)> {
    resources
        .into_iter()
        .filter(|(kind, ..)| match kind {
            Key::Name(name) => names.contains(&name.as_str()),
            Key::Id(id) => ids.contains(&u32::from(*id)),
        })
        .collect()
}

fn main_file(file_type: u32) -> Vec<u8> {
    let config = RcConfig {
        file_type,
        fallback_location: EXTERNAL,
        checksums: CHECKSUMS,
        lists: [
            (&MAIN_NAMES, &MAIN_TYPES),
            (&SATELLITE_NAMES, &SATELLITE_TYPES),
        ],
        language: "",
        fallback: FALLBACK_LANGUAGE,
    };
    let mut all = kept(resources("main", 0x409), &MAIN_NAMES, &MAIN_TYPES);
    all.push(config.resource(0x409));
    dll(AMD64, all, &[])
}

fn satellite_with(
    language: &str,
    file_type: u32,
    checksums: [u8; 32],
    resources: Vec<(Key, Key, u16, Vec<u8>)>,
) -> Vec<u8> {
    let config = RcConfig {
        file_type,
        fallback_location: 0,
        checksums,
        lists: [(&SATELLITE_NAMES, &SATELLITE_TYPES), (&[], &[])],
        language,
        fallback: "",
    };
    let id = language_id(language);
    let mut all = kept(resources, &SATELLITE_NAMES, &SATELLITE_TYPES);
    all.push(config.resource(id));
    dll(I386, all, &[])
}

fn satellite(language: &str) -> Vec<u8> {
    let all = resources(language, language_id(language));
    satellite_with(language, APPLICATION_SATELLITE, CHECKSUMS, all)
}

fn deployments(first: &str) -> Vec<Deployment> {
    let id = language_id(first);
    // Strings and messages under other names than those looked up.
    let unnamed: Vec<_> = resources(first, id)
        .into_iter()
        .map(|(kind, name, language, data)| match kind {
            Key::Id(resource_type::STRING | MESSAGE_TABLE) => (kind, Key::Id(2), language, data),
            _ => (kind, name, language, data),
        })
        .collect();
    let versioned = kept(resources(first, id), &[], &[16]);
    let mut other_checksums = CHECKSUMS;
    other_checksums[0x1F] ^= 0xFF;
    let application = || main_file(APPLICATION);
    vec![
        Deployment::new("application", application()).with(first, satellite(first)),
        Deployment::new("missing", application()),
        Deployment::new("unnamed", application()).with(
            first,
            satellite_with(first, APPLICATION_SATELLITE, CHECKSUMS, unnamed),
        ),
        Deployment::new("version-only", application()).with(
            first,
            satellite_with(first, APPLICATION_SATELLITE, CHECKSUMS, versioned),
        ),
        Deployment::new("other-checksum", application()).with(
            first,
            satellite_with(
                first,
                APPLICATION_SATELLITE,
                other_checksums,
                resources(first, id),
            ),
        ),
        // The loader takes a satellite of any type; the version functions go on to the next.
        Deployment::new("system-typed", application())
            .with(
                first,
                satellite_with(first, SYSTEM, CHECKSUMS, resources(first, id)),
            )
            .with(FALLBACK_LANGUAGE, satellite(FALLBACK_LANGUAGE)),
        Deployment::new("system", main_file(SYSTEM)).with(first, satellite(first)),
        // The version functions take a satellite's type for the file, but no other.
        Deployment::new("satellite-typed", main_file(APPLICATION_SATELLITE))
            .with(first, satellite(first)),
        Deployment::new("foreign", main_file(0x31)).with(first, satellite(first)),
    ]
}

fn answers(module: HMODULE, first: u16) -> Vec<String> {
    let mut lines = transcript(module, first);
    lines.extend(lookups(module, first));
    lines
}

fn line<'a>(transcript: &'a [String], start: &str) -> &'a str {
    transcript
        .iter()
        .find(|line| line.starts_with(start))
        .unwrap_or_else(|| panic!("no {start}: {transcript:#?}"))
}

pub(crate) fn like_disk() {
    check_layout();
    let first = ui_languages().swap_remove(0);
    let deployments = deployments(&first);
    let disk = Scratch::new("mui-sdk-disk");
    let root = Scratch::new("mui-sdk");
    let items = deploy_all(&disk, &deployments);

    let first_id = language_id(&first);
    let mut on_disk = transcripts(&disk, &deployments, first_id, answers);
    on_disk.push(versions(&disk, &deployments, &VERSION_FLAGS));
    let strings = [
        ("application", format!("\"{first} 1\"")),
        ("missing", "\"main 1\"".to_owned()),
        ("unnamed", "\"main 1\"".to_owned()),
        ("system-typed", format!("\"{first} 1\"")),
    ];
    for (name, string) in strings {
        let transcript = on_disk
            .iter()
            .find(|lines| lines[0] == format!("{name} as data file"))
            .unwrap();
        let found = line(transcript, "LoadStringW 1: ");
        assert!(found.contains(&string), "{name}: {found}");
    }
    let localized = [
        ("application", format!("Some(\"{first} version\")")),
        ("unnamed", format!("Some(\"{first} version\")")),
        (
            "system-typed",
            format!("Some(\"{FALLBACK_LANGUAGE} version\")"),
        ),
        ("satellite-typed", format!("Some(\"{first} version\")")),
        ("foreign", "error 1813".to_owned()),
    ];
    let versions_on_disk = on_disk.last().unwrap();
    for (name, version) in localized {
        let found = line(versions_on_disk, &format!("{name} version Some(1): "));
        assert!(found.ends_with(&version), "{found}");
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
