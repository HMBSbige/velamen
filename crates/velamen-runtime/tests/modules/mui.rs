//! Resources of language-neutral package modules, whose satellites (MUI) hold some types,
//! loaded as data files, as image resources and as images, against the same files on disk in
//! the same run: lookups, message tables and enumerations. Each lookup's language and order is
//! part of what is compared: Windows remembers the satellites it probed for a module.

use std::path::Path;
use std::{ptr, slice};

use velamen_pe::resource_type;
use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{Item, write_package};
use velamen_testkit::pe::resources::Key;
use velamen_testkit::pe::{AMD64, I386};
use velamen_testkit::{Scratch, last_error, wide_z};
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::Globalization::{LOCALE_ALLOW_NEUTRAL_NAMES, LocaleNameToLCID};
use windows_sys::Win32::System::LibraryLoader::{
    FindResourceExW, FindResourceW, LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_AS_IMAGE_RESOURCE,
    LoadResource, LockResource, SizeofResource,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{LoadStringA, LoadStringW};

use crate::common::{assert_same_lines, reset_last_error};
use crate::loader::{free, load_ex};
use crate::mui_calls::{
    MESSAGE_TABLE, access, enumerations, message_table, messages, neutral_languages,
};
use crate::service::service;
use crate::version_info::{
    Config, FALLBACK_LANGUAGE, config, deploy, describe as describe_version, dll, ui_languages,
    version_block,
};

const MODES: [(&str, u32); 3] = [
    ("data file", LOAD_LIBRARY_AS_DATAFILE),
    ("image resource", LOAD_LIBRARY_AS_IMAGE_RESOURCE),
    ("image", 0),
];

pub(crate) fn language_id(name: &str) -> u16 {
    let name = wide_z(name);
    // SAFETY: `name` is NUL-terminated.
    let lcid = unsafe { LocaleNameToLCID(name.as_ptr(), LOCALE_ALLOW_NEUTRAL_NAMES) };
    u16::try_from(lcid & 0xFFFF).unwrap()
}

/// An `RT_STRING` block for IDs 0 to 15, each naming `tag` and its ID; every third is empty.
fn strings(tag: &str) -> Vec<u8> {
    let mut block = Vec::new();
    for id in 0..16 {
        let text: Vec<u16> = if id % 3 == 2 {
            Vec::new()
        } else {
            format!("{tag} {id}").encode_utf16().collect()
        };
        block.extend_from_slice(&u16::try_from(text.len()).unwrap().to_le_bytes());
        block.extend(text.iter().flat_map(|unit| unit.to_le_bytes()));
    }
    block
}

pub(crate) fn resources(tag: &str, language: u16) -> Vec<(Key, Key, u16, Vec<u8>)> {
    let named = |kind: &str| {
        (
            Key::Name(kind.into()),
            Key::Id(1),
            language,
            format!("{tag} {kind}").into_bytes(),
        )
    };
    let numbered = |kind: u16, data: Vec<u8>| (Key::Id(kind), Key::Id(1), language, data);
    vec![
        named("MAINT"),
        named("OTHER"),
        named("SATT"),
        numbered(resource_type::STRING, strings(tag)),
        numbered(resource_type::RCDATA, format!("{tag} RCDATA").into_bytes()),
        numbered(MESSAGE_TABLE, message_table(tag)),
        numbered(
            resource_type::VERSION,
            version_block(language, &format!("{tag} version"), tag, 1),
        ),
    ]
}

/// Its satellites hold the named type `SATT`, strings, `RT_RCDATA`, messages and the version.
pub(crate) fn neutral() -> Config<'static> {
    Config {
        main_names: &["MAINT"],
        main_types: &[16],
        satellite_names: &["SATT"],
        satellite_types: &[6, 10, 11, 16],
        ..Config::main()
    }
}

pub(crate) fn main_resources(config: Option<&Config<'_>>) -> Vec<(Key, Key, u16, Vec<u8>)> {
    let mut all = resources("main", 0x409);
    all.extend(config.map(|config| self::config(config, 0x409)));
    all
}

pub(crate) fn main_file(config: Option<&Config<'_>>) -> Vec<u8> {
    dll(AMD64, main_resources(config), &[])
}

fn satellite(config: &Config<'_>, language: &str) -> Vec<u8> {
    satellite_of(config, resources(language, language_id(language)))
}

pub(crate) fn satellite_of(
    config: &Config<'_>,
    mut resources: Vec<(Key, Key, u16, Vec<u8>)>,
) -> Vec<u8> {
    resources.push(self::config(config, 0x409));
    dll(I386, resources, &[])
}

/// The configuration of a satellite of a file with [`neutral`] that Windows takes for
/// `language`.
pub(crate) fn satellite_config(language: &str) -> Config<'_> {
    Config {
        satellite_names: &["SATT"],
        satellite_types: &[6, 10, 11, 16],
        ..Config::satellite(language)
    }
}

pub(crate) fn valid_satellite(language: &str) -> Vec<u8> {
    satellite(&satellite_config(language), language)
}

pub(crate) struct Deployment {
    pub(crate) name: &'static str,
    pub(crate) files: Vec<(String, Vec<u8>)>,
}

impl Deployment {
    pub(crate) fn new(name: &'static str, main: Vec<u8>) -> Self {
        Self {
            name,
            files: vec![(format!("{name}/main.dll"), main)],
        }
    }

    pub(crate) fn with(mut self, language: &str, bytes: Vec<u8>) -> Self {
        self.files
            .push((format!("{}/{language}/main.dll.mui", self.name), bytes));
        self
    }

    pub(crate) fn with_valid(self, language: &str) -> Self {
        self.with(language, valid_satellite(language))
    }
}

pub(crate) fn deployments(first: &str) -> Vec<Deployment> {
    let rejected = Config {
        version: 0x2_0000,
        ..neutral()
    };
    let version_unlisted = Config {
        main_types: &[3],
        satellite_types: &[6],
        ..neutral()
    };
    let mut wrong_checksum = Config::satellite(first);
    wrong_checksum.satellite_types = &[6, 10, 11, 16];
    wrong_checksum.checksum ^= 0xFF;
    vec![
        Deployment::new("all", main_file(Some(&neutral())))
            .with_valid(first)
            .with_valid(FALLBACK_LANGUAGE),
        Deployment::new("fallback", main_file(Some(&neutral()))).with_valid(FALLBACK_LANGUAGE),
        Deployment::new("many", main_file(Some(&neutral())))
            .with_valid(FALLBACK_LANGUAGE)
            .with_valid("de-DE")
            .with("fr-FR", b"not an image".to_vec())
            .with_valid("en")
            .with_valid(first),
        Deployment::new("none", main_file(Some(&neutral()))),
        Deployment::new("parent", main_file(Some(&neutral()))).with_valid("en"),
        Deployment::new("checksum", main_file(Some(&neutral())))
            .with(first, satellite(&wrong_checksum, first))
            .with_valid(FALLBACK_LANGUAGE),
        // Windows refuses this satellite as it refuses the one above, but an enumeration that
        // then lists nothing fails differently, whatever the first UI language is.
        Deployment::new("checksum-en-US", main_file(Some(&neutral())))
            .with("en-US", satellite(&wrong_checksum, "en-US"))
            .with_valid(FALLBACK_LANGUAGE),
        Deployment::new("rejected", main_file(Some(&rejected))).with_valid(first),
        Deployment::new("version-unlisted", main_file(Some(&version_unlisted))).with_valid(first),
        Deployment::new("plain", main_file(None)),
    ]
}

#[derive(Clone, Copy)]
enum Kind {
    Id(u16),
    Name(&'static str),
}

fn describe(module: HMODULE, kind: Kind, language: Option<u16>) -> String {
    let named = match kind {
        Kind::Id(_) => Vec::new(),
        Kind::Name(name) => wide_z(name),
    };
    let kind_pointer = match kind {
        Kind::Id(id) => ptr::without_provenance(usize::from(id)),
        Kind::Name(_) => named.as_ptr(),
    };
    let name = ptr::without_provenance(1);
    let find = || {
        reset_last_error();
        match language {
            // SAFETY: the type and name are resource IDs or NUL-terminated names.
            Some(language) => unsafe { FindResourceExW(module, kind_pointer, name, language) },
            // SAFETY: as above.
            None => unsafe { FindResourceW(module, name, kind_pointer) },
        }
    };
    let info = find();
    if info.is_null() {
        return format!("error {}", last_error());
    }
    let again = if find() == info { "same" } else { "other" };
    // SAFETY: `info` is a resource of `module`.
    let size = unsafe { SizeofResource(module, info) };
    // SAFETY: as above.
    let loaded = unsafe { LoadResource(module, info) };
    // SAFETY: `loaded` is a module resource's handle.
    let data = unsafe { LockResource(loaded) };
    if data.is_null() {
        return format!("size {size}, no data: {}", last_error());
    }
    // SAFETY: the resource's data holds `size` bytes.
    let bytes = unsafe { slice::from_raw_parts(data.cast::<u8>(), size as usize) };
    let text = if matches!(kind, Kind::Id(resource_type::STRING)) {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        String::from_utf16_lossy(&units[1..=usize::from(units[0])])
    } else if bytes.starts_with(&0xFECD_FECD_u32.to_le_bytes()) {
        "a configuration".into()
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };
    format!("{again} size {size} {text:?}")
}

fn load_strings(module: HMODULE) -> Vec<String> {
    let mut lines = Vec::new();
    for id in 0..18 {
        let mut buffer = [0u16; 64];
        reset_last_error();
        // SAFETY: `buffer` holds 64 units.
        let length = unsafe { LoadStringW(module, id, buffer.as_mut_ptr(), 64) };
        let error = last_error();
        let text = String::from_utf16_lossy(&buffer[..usize::try_from(length).unwrap()]);
        lines.push(format!("LoadStringW {id}: {length} {text:?} {error}"));
    }
    for id in [1, 2] {
        let mut pointer: *const u16 = ptr::null();
        reset_last_error();
        // SAFETY: with no length, the call stores a pointer to the string in its buffer.
        let length = unsafe { LoadStringW(module, id, (&raw mut pointer).cast(), 0) };
        let error = last_error();
        let text = if pointer.is_null() {
            "null".into()
        } else {
            // SAFETY: the pointer is to `length` units of the string.
            let units = unsafe { slice::from_raw_parts(pointer, usize::try_from(length).unwrap()) };
            String::from_utf16_lossy(units)
        };
        lines.push(format!(
            "LoadStringW {id} in place: {length} {text:?} {error}"
        ));
    }
    let mut buffer = [0u8; 64];
    reset_last_error();
    // SAFETY: `buffer` holds 64 bytes.
    let length = unsafe { LoadStringA(module, 1, buffer.as_mut_ptr(), 64) };
    let error = last_error();
    let text = String::from_utf8_lossy(&buffer[..usize::try_from(length).unwrap()]);
    lines.push(format!("LoadStringA 1: {length} {text:?} {error}"));
    lines
}

/// What one module reports, in an order that probes languages anew and again.
pub(crate) fn transcript(module: HMODULE, first: u16) -> Vec<String> {
    let languages = [
        Some(first),
        None,
        Some(0x407),
        Some(0x407),
        Some(0x4FF),
        Some(0x4FF),
        Some(0x7F),
        Some(0x7F),
        Some(0x9),
        Some(0x409),
        Some(0x501),
        Some(0x2000),
    ];
    let mut lines: Vec<String> = languages
        .into_iter()
        .map(|language| {
            let found = describe(module, Kind::Id(resource_type::STRING), language);
            format!("RT_STRING {language:x?}: {found}")
        })
        .collect();
    for kind in [resource_type::RCDATA, resource_type::VERSION] {
        let found = describe(module, Kind::Id(kind), None);
        lines.push(format!("type {kind}: {found}"));
    }
    for kind in ["MAINT", "SATT", "OTHER", "satt", "MUI"] {
        let found = describe(module, Kind::Name(kind), None);
        lines.push(format!("type {kind}: {found}"));
    }
    lines.extend(load_strings(module));
    lines
}

pub(crate) fn lookups(module: HMODULE, first: u16) -> Vec<String> {
    let fallback = language_id(FALLBACK_LANGUAGE);
    // Satellites of the fallback and outside the UI languages taken first.
    let mut lines = messages(module, &[u32::from(fallback), 0x407]);
    lines.extend(neutral_languages(module));
    lines.extend([access(module, 10, 1), access(module, 6, 1)]);
    let languages = [first, 0, 0, 0x407, 0x407, 0x409, fallback, 0x2000];
    lines.extend(messages(module, &languages.map(u32::from)));
    lines.extend(enumerations(module, &[0, first, 0x409, fallback]));
    lines
}

pub(crate) fn transcripts(
    directory: &Path,
    deployments: &[Deployment],
    first: u16,
    transcript: fn(HMODULE, u16) -> Vec<String>,
) -> Vec<Vec<String>> {
    let mut all = Vec::new();
    for deployment in deployments {
        for (mode, flags) in MODES {
            let main = directory.join(deployment.name).join("main.dll");
            let module = load_ex(&wide_z(main.to_str().unwrap()), flags);
            let mut lines = vec![format!("{} as {mode}", deployment.name)];
            lines.extend(transcript(module, first));
            free(module);
            all.push(lines);
        }
    }
    all
}

/// The deployments on disk, then in a package with the hooks installed, each module in each
/// mode answering `transcript`; `check` first checks the answers on disk.
fn compare(transcript: fn(HMODULE, u16) -> Vec<String>, check: fn(&[Vec<String>], &str)) {
    let languages = ui_languages();
    let first = languages[0].as_str();
    let mut deployments = deployments(first);
    let disk = Scratch::new("mui-resources-disk");
    let root = Scratch::new("mui-resources");
    // A package module whose satellites are only on disk, beside it in a merged directory.
    let on_disk = Deployment::new("on-disk", main_file(Some(&neutral()))).with_valid(first);
    let _ = deploy(&root, &on_disk.files[1..]);
    deployments.push(on_disk);
    let mut items = deploy_all(&disk, &deployments);
    items.retain(|item| !item.path.starts_with("on-disk\\") || item.path == "on-disk\\main.dll");

    let first_id = language_id(first);
    let on_disk = transcripts(&disk, &deployments, first_id, transcript);
    check(&on_disk, first);

    let package = root.path("package.bin");
    write_package(&package, &items);
    let service = service(&package, &root);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let packaged = transcripts(&root, &deployments, first_id, transcript);
    hooks.restore().expect("restoring the hooks failed");

    assert_same_transcripts(&packaged, &on_disk);
}

/// Writes the files of `deployments` under `disk` and returns them as package items, whose main
/// files are package modules.
pub(crate) fn deploy_all(disk: &Path, deployments: &[Deployment]) -> Vec<Item> {
    let mut items: Vec<Item> = deployments
        .iter()
        .flat_map(|deployment| deploy(disk, &deployment.files))
        .collect();
    for item in &mut items {
        item.module = item.path.ends_with("main.dll");
    }
    items
}

/// Asserts that each packaged transcript is the same as its transcript on disk, whose first
/// line names it.
pub(crate) fn assert_same_transcripts(packaged: &[Vec<String>], on_disk: &[Vec<String>]) {
    for (packaged, on_disk) in packaged.iter().zip(on_disk) {
        assert_same_lines(packaged, on_disk, &on_disk[0]);
    }
}

/// What `describe` gives for each deployment's main file with each of `flags`, after a line
/// that names the transcript.
pub(crate) fn versions(
    directory: &Path,
    deployments: &[Deployment],
    flags: &[Option<u32>],
) -> Vec<String> {
    let mut lines = vec!["versions".to_owned()];
    for deployment in deployments {
        let path = directory.join(deployment.name).join("main.dll");
        for &flags in flags {
            let found = describe_version(path.to_str().unwrap(), flags);
            lines.push(format!("{} version {flags:?}: {found}", deployment.name));
        }
    }
    lines
}

pub(crate) fn resources_like_disk() {
    compare(transcript, |on_disk, first| {
        // The first UI language's satellite serves a lookup without a language.
        let all = &on_disk[0];
        assert!(all[2].ends_with(&format!("\"{first} 0\"")), "{}", all[2]);
    });
}

pub(crate) fn lookups_like_disk() {
    compare(lookups, |on_disk, first| {
        // The first UI language's satellite holds the message without a language.
        let message = format!("FormatMessageW 1 0x0: \"{first} message 1\\r\\n\"");
        assert!(on_disk[0].contains(&message), "{:#?}", on_disk[0]);
    });
}
