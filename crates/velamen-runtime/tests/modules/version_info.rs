//! `GetFileVersionInfo*` on package files against the same files on disk in the same run: the
//! block's layout for system and crafted resources, short buffers, flags, handles, and
//! satellites (MUI) in the package and on disk. Only the system's own `VerQueryValue` reads the
//! blocks.

use std::ffi::c_void;
use std::fs;
use std::path::Path;
use std::ptr;

use velamen_pe::resource_type;
use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{Item, dir, file, write_package};
use velamen_testkit::pe::resources::{Key, Node, lay_out};
use velamen_testkit::pe::{AMD64, I386, Image, n32};
use velamen_testkit::{Scratch, ascii_z, last_error, wide_z, write};
use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Globalization::{
    GetThreadPreferredUILanguages, MUI_LANGUAGE_NAME, MUI_MERGE_SYSTEM_FALLBACK,
    MUI_MERGE_USER_FALLBACK,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_BEGIN, FILE_CURRENT, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ, GetFileVersionInfoA, GetFileVersionInfoExW, GetFileVersionInfoSizeA,
    GetFileVersionInfoSizeExW, GetFileVersionInfoSizeW, GetFileVersionInfoW, OPEN_EXISTING,
    SetFilePointerEx, VerQueryValueA, VerQueryValueW,
};
use windows_sys::Win32::System::Memory::LocalSize;
use windows_sys::core::BOOL;

use crate::common::{reset_last_error, system_directory};
use crate::loader::load;
use crate::service::service;

#[link(name = "version.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn GetFileVersionInfoByHandle(
        flags: u32,
        file: HANDLE,
        data: *mut *mut c_void,
        len: *mut u32,
    ) -> BOOL;
}

const FILL: u8 = 0xCC;
/// Room after the length a call is given, which it must leave alone.
const SLACK: usize = 16;
/// Every `FILE_VER_GET_*` combination; `None` is the form without `Ex`.
const FLAGS: [Option<u32>; 9] = [
    None,
    Some(0),
    Some(1),
    Some(2),
    Some(3),
    Some(4),
    Some(5),
    Some(7),
    Some(0x8000_0008),
];
pub(crate) const FALLBACK_LANGUAGE: &str = "qps-ploc";
const CHECKSUM: u8 = 0x40;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Call {
    result: u32,
    error: u32,
    /// The buffer with its slack, or the handle a size call writes.
    bytes: Vec<u8>,
}

fn size(path: &str, flags: Option<u32>) -> Call {
    let wide = wide_z(path);
    let mut handle = 0xFFFF_FFFF;
    reset_last_error();
    let size = match flags {
        // SAFETY: `wide` is NUL-terminated and `handle` is writable.
        None => unsafe { GetFileVersionInfoSizeW(wide.as_ptr(), &raw mut handle) },
        // SAFETY: as above.
        Some(flags) => unsafe { GetFileVersionInfoSizeExW(flags, wide.as_ptr(), &raw mut handle) },
    };
    Call {
        result: size,
        error: last_error(),
        bytes: handle.to_le_bytes().to_vec(),
    }
}

fn info(path: &str, flags: Option<u32>, len: u32) -> Call {
    let wide = wide_z(path);
    let mut bytes = vec![FILL; len as usize + SLACK];
    reset_last_error();
    let data = bytes.as_mut_ptr().cast();
    let ok = match flags {
        // SAFETY: `wide` is NUL-terminated and `bytes` holds at least `len` bytes.
        None => unsafe { GetFileVersionInfoW(wide.as_ptr(), 0, len, data) },
        // SAFETY: as above.
        Some(flags) => unsafe { GetFileVersionInfoExW(flags, wide.as_ptr(), 0, len, data) },
    };
    Call {
        result: ok.cast_unsigned(),
        error: last_error(),
        bytes,
    }
}

/// What `GetFileVersionInfoByHandle` reports for `path` opened with `access`: its block, or
/// the pointer and length it leaves; then the handle's position after the call, which is 7
/// before it, where the handle has one.
fn by_handle(path: &str, access: u32, flags: u32) -> (Call, Option<i64>) {
    let wide = wide_z(path);
    // SAFETY: `wide` is NUL-terminated.
    let file = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    assert_ne!(
        file,
        INVALID_HANDLE_VALUE,
        "opening {path}: {}",
        last_error()
    );
    // SAFETY: `file` was opened above; no position is read back here.
    let moved = unsafe { SetFilePointerEx(file, 7, ptr::null_mut(), FILE_BEGIN) } != 0;
    let mut data: *mut c_void = ptr::without_provenance_mut(0x5A5A);
    let mut len = 0xFFFF_FFFF;
    reset_last_error();
    // SAFETY: `data` and `len` are writable.
    let ok = unsafe { GetFileVersionInfoByHandle(flags, file, &raw mut data, &raw mut len) };
    let error = last_error();
    let mut position = 0;
    // SAFETY: `file` was opened above and `position` is writable.
    let position = (moved
        && unsafe { SetFilePointerEx(file, 0, &raw mut position, FILE_CURRENT) } != 0)
        .then_some(position);
    // SAFETY: `file` was opened above.
    unsafe { CloseHandle(file) };
    let bytes = if ok == 0 {
        [data as u64, u64::from(len)]
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .collect()
    } else {
        // SAFETY: a successful call returns a local allocation of the block.
        let allocated = unsafe { LocalSize(data) };
        assert_eq!(allocated, len as usize, "{path}: the block's memory");
        // SAFETY: as above, `len` bytes.
        let block = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len as usize) }.to_vec();
        // SAFETY: as above.
        unsafe { LocalFree(data) };
        block
    };
    let call = Call {
        result: ok.cast_unsigned(),
        error,
        bytes,
    };
    (call, position)
}

pub(crate) fn describe_by_handle(path: &str, access: u32, flags: u32) -> String {
    let (call, position) = by_handle(path, access, flags);
    if call.result == 0 {
        return format!("error {}, position {position:?}", call.error);
    }
    let description = string(&call.bytes, "FileDescription");
    format!(
        "size {}, {description:?}, position {position:?}",
        call.bytes.len()
    )
}

fn size_a(path: &str) -> Call {
    let ansi = ascii_z(path);
    let mut handle = 0xFFFF_FFFF;
    reset_last_error();
    // SAFETY: `ansi` is NUL-terminated and `handle` is writable.
    let size = unsafe { GetFileVersionInfoSizeA(ansi.as_ptr(), &raw mut handle) };
    Call {
        result: size,
        error: last_error(),
        bytes: handle.to_le_bytes().to_vec(),
    }
}

fn info_a(path: &str, len: u32) -> Call {
    let ansi = ascii_z(path);
    let mut bytes = vec![FILL; len as usize + SLACK];
    reset_last_error();
    // SAFETY: `ansi` is NUL-terminated and `bytes` holds at least `len` bytes.
    let ok = unsafe { GetFileVersionInfoA(ansi.as_ptr(), 0, len, bytes.as_mut_ptr().cast()) };
    Call {
        result: ok.cast_unsigned(),
        error: last_error(),
        bytes,
    }
}

/// Success, offset in the block and length, from `VerQueryValueW` and `VerQueryValueA`.
type Answers = [(bool, usize, u32); 2];

/// `VerQueryValueA` converts strings into the block.
fn query(block: &mut [u8], sub: &str) -> Answers {
    let base = block.as_ptr() as usize;
    let wide = wide_z(sub);
    let ansi = ascii_z(sub);
    let mut answers = [(false, 0, 0); 2];
    for (index, answer) in answers.iter_mut().enumerate() {
        let mut pointer: *mut c_void = ptr::null_mut();
        let mut len = 0;
        let block = block.as_ptr().cast();
        let ok = if index == 0 {
            // SAFETY: `block` holds a block `GetFileVersionInfo` wrote and `wide` is
            // NUL-terminated.
            unsafe { VerQueryValueW(block, wide.as_ptr(), &raw mut pointer, &raw mut len) }
        } else {
            // SAFETY: as above, with room for the `A` conversions; `ansi` is NUL-terminated.
            unsafe { VerQueryValueA(block, ansi.as_ptr(), &raw mut pointer, &raw mut len) }
        };
        let offset = if ok == 0 { 0 } else { pointer as usize - base };
        *answer = (ok != 0, offset, len);
    }
    answers
}

/// The `StringFileInfo` table named by `VerQueryValueW`'s answer for `\VarFileInfo\Translation`.
fn table(block: &[u8], (found, offset, len): (bool, usize, u32)) -> Option<String> {
    let code = |at: usize| u16::from_le_bytes([block[at], block[at + 1]]);
    (found && len >= 4).then(|| format!("{:04x}{:04x}", code(offset), code(offset + 2)))
}

fn queries(mut block: Vec<u8>) -> (Vec<Answers>, Vec<u8>) {
    let mut answers = vec![
        query(&mut block, "\\"),
        query(&mut block, "\\VarFileInfo\\Translation"),
    ];
    if let Some(table) = table(&block, answers[1][0]) {
        for name in ["FileDescription", "Comments", "FileVersion"] {
            answers.push(query(
                &mut block,
                &format!("\\StringFileInfo\\{table}\\{name}"),
            ));
        }
    }
    (answers, block)
}

fn string(block: &[u8], name: &str) -> Option<String> {
    let mut block = block.to_vec();
    let [translation, _] = query(&mut block, "\\VarFileInfo\\Translation");
    let table = table(&block, translation)?;
    let [(found, offset, len), _] =
        query(&mut block, &format!("\\StringFileInfo\\{table}\\{name}"));
    found.then(|| {
        let units: Vec<u16> = block[offset..offset + 2 * len as usize]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .take_while(|&unit| unit != 0)
            .collect();
        String::from_utf16_lossy(&units)
    })
}

pub(crate) fn file_version(name: &str) -> String {
    let sized = size(name, None);
    if sized.result == 0 {
        return format!("error {}", sized.error);
    }
    let mut read = info(name, None, sized.result);
    if read.result == 0 {
        return format!("error {}", read.error);
    }
    let [(found, offset, len), _] = query(&mut read.bytes, "\\");
    assert!(found && len >= 16, "{name} has no fixed information");
    let most = u32::from_le_bytes(*read.bytes[offset + 8..].first_chunk().unwrap());
    format!("{}.{}", most >> 16, most & 0xFFFF)
}

pub(crate) fn describe(name: &str, flags: Option<u32>) -> String {
    let sized = size(name, flags);
    if sized.result == 0 {
        return format!("error {}", sized.error);
    }
    let read = info(name, flags, sized.result);
    if read.result == 0 {
        return format!("size {}, error {}", sized.result, read.error);
    }
    let description = string(&read.bytes, "FileDescription");
    format!("size {}, {description:?}", sized.result)
}

/// Lengths around every boundary Windows has: its two minimums, the fixed info and the block.
fn lengths(size: u32) -> Vec<u32> {
    let mut lengths = vec![
        0, 1, 71, 72, 91, 92, 95, 96, 99, 100, 187, 188, 200, 401, 404,
    ];
    if size > 0 {
        lengths.extend([
            size / 2,
            size / 2 + 2,
            size - 5,
            size - 4,
            size - 1,
            size,
            size + 8,
        ]);
    }
    lengths.retain(|&len| len <= 0x4_0000);
    lengths
}

fn compare(disk: &Path, package: &Path, name: &str, flags: &[Option<u32>]) {
    let disk_path = disk.join(name).to_str().unwrap().to_owned();
    let package_path = package.join(name).to_str().unwrap().to_owned();
    // The parser reads only blocks of well-formed resources: Windows trusts what it finds.
    let parse = !name.contains("odd-");
    for &flags in flags {
        let full = size(&disk_path, flags);
        assert_eq!(size(&package_path, flags), full, "{name} {flags:?}: size");
        for len in lengths(full.result) {
            let expected = info(&disk_path, flags, len);
            let actual = info(&package_path, flags, len);
            assert_eq!(
                (actual.result, actual.error),
                (expected.result, expected.error),
                "{name} {flags:?}: GetFileVersionInfo result for {len} bytes"
            );
            assert!(
                actual.bytes == expected.bytes,
                "{name} {flags:?}: GetFileVersionInfo bytes for {len} bytes: disk {:02x?}, \
                 package {:02x?}",
                &expected.bytes[..expected.bytes.len().min(128)],
                &actual.bytes[..actual.bytes.len().min(128)],
            );
            if parse && expected.result != 0 {
                assert_eq!(
                    queries(actual.bytes),
                    queries(expected.bytes),
                    "{name} {flags:?}: VerQueryValue for {len} bytes"
                );
            }
        }
    }
    // For both flags Windows writes the file's `VS_FIXEDFILEINFO` past the end of a block
    // shorter than it, which corrupts the heap; the service leaves it out.
    let short = size(&disk_path, None).result < 96;
    // Not the handles' positions: Windows reads a file it cannot map through the handle, which
    // moves the position (measured), and the service does not.
    for flags in [0, 1, 2, 3, 4, 8] {
        if short && flags & 3 == 3 {
            continue;
        }
        assert_eq!(
            by_handle(&package_path, GENERIC_READ, flags).0,
            by_handle(&disk_path, GENERIC_READ, flags).0,
            "{name} {flags}: GetFileVersionInfoByHandle"
        );
    }
    assert_eq!(
        by_handle(&package_path, FILE_READ_ATTRIBUTES, 0).0,
        by_handle(&disk_path, FILE_READ_ATTRIBUTES, 0).0,
        "{name}: GetFileVersionInfoByHandle without read access"
    );
    if package.to_str().is_some_and(str::is_ascii) {
        let full = size_a(&disk_path);
        assert_eq!(
            size_a(&package_path),
            full,
            "{name}: GetFileVersionInfoSizeA"
        );
        for len in [92, full.result] {
            let expected = info_a(&disk_path, len);
            let actual = info_a(&package_path, len);
            assert_eq!(
                actual, expected,
                "{name}: GetFileVersionInfoA for {len} bytes"
            );
            if parse && expected.result != 0 {
                assert_eq!(
                    queries(actual.bytes),
                    queries(expected.bytes),
                    "{name}: A queries"
                );
            }
        }
    }
}

/// A `VS_VERSION_INFO` node: its key, value and children, each child DWORD-aligned, its
/// `wLength` ending after the last child, without padding.
fn node(key: &str, value: Value<'_>, children: &[Vec<u8>]) -> Vec<u8> {
    fn align(bytes: &mut Vec<u8>) {
        bytes.resize(bytes.len().next_multiple_of(4), 0);
    }
    let mut bytes = vec![0; 6];
    bytes.extend(key.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    align(&mut bytes);
    let (value_len, text) = match value {
        Value::None => (0, true),
        Value::Binary(data) => {
            bytes.extend_from_slice(data);
            (data.len(), false)
        }
        Value::Text(text) => {
            let units: Vec<u16> = text.encode_utf16().chain([0]).collect();
            bytes.extend(units.iter().flat_map(|unit| unit.to_le_bytes()));
            (units.len(), true)
        }
    };
    for child in children {
        align(&mut bytes);
        bytes.extend_from_slice(child);
    }
    let len = u16::try_from(bytes.len()).unwrap();
    bytes[..2].copy_from_slice(&len.to_le_bytes());
    bytes[2..4].copy_from_slice(&u16::try_from(value_len).unwrap().to_le_bytes());
    bytes[4..6].copy_from_slice(&u16::from(text).to_le_bytes());
    bytes
}

#[derive(Clone, Copy)]
enum Value<'a> {
    None,
    Binary(&'a [u8]),
    Text(&'a str),
}

fn fixed_info(file_version_ls: u32) -> Vec<u8> {
    [
        0xFEEF_04BD,
        0x0001_0000,
        0x0001_0002,
        file_version_ls,
        0x0005_0006,
        0x0007_0008,
        0x3F,
        0,
        0x0004_0004,
        2,
        0,
        0,
        0,
    ]
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect()
}

/// A block whose `StringFileInfo` comes last, so `comments` decides its length's alignment.
pub(crate) fn version_block(
    language: u16,
    description: &str,
    comments: &str,
    file_version_ls: u32,
) -> Vec<u8> {
    let table = format!("{language:04x}04b0");
    let strings = [
        node("CompanyName", Value::Text("Velamen"), &[]),
        node("FileDescription", Value::Text(description), &[]),
        node("FileVersion", Value::Text("1.2.3.4"), &[]),
        node("Comments", Value::Text(comments), &[]),
    ];
    let translation: Vec<u8> = [language, 0x04B0]
        .into_iter()
        .flat_map(u16::to_le_bytes)
        .collect();
    let var = node("Translation", Value::Binary(&translation), &[]);
    node(
        "VS_VERSION_INFO",
        Value::Binary(&fixed_info(file_version_ls)),
        &[
            node("VarFileInfo", Value::None, &[var]),
            node(
                "StringFileInfo",
                Value::None,
                &[node(&table, Value::None, &strings)],
            ),
        ],
    )
}

/// A resource-only DLL holding `resources` (type, name, language, data), then `trailer` bytes
/// after the last data in the section.
pub(crate) fn dll(
    machine: u16,
    resources: Vec<(Key, Key, u16, Vec<u8>)>,
    trailer: &[u8],
) -> Vec<u8> {
    let laid = lay_out(&resource_tree(resources), 0x1000);
    let mut section = laid.bytes.0;
    let directory_len = n32(section.len());
    section.extend_from_slice(trailer);
    let (characteristics, base) = if machine == I386 {
        (0x2102, 0x1000_0000)
    } else {
        (0x2022, 0x1_8000_0000)
    };
    Image::new(machine)
        .characteristics(characteristics)
        .base(base)
        .subsystem(2)
        .section(".rsrc", 0x1000, section)
        .dir(2, 0x1000, directory_len)
        .build()
}

pub(crate) fn resource_tree(resources: Vec<(Key, Key, u16, Vec<u8>)>) -> Node {
    let mut types: Vec<(Key, Node)> = Vec::new();
    for (kind, name, language, data) in resources {
        let leaf = (Key::Id(language), Node::Data(data));
        let same_kind = types.iter_mut().find(|(key, _)| *key == kind);
        match same_kind {
            Some((_, Node::Dir(names))) => match names.iter_mut().find(|(key, _)| *key == name) {
                Some((_, Node::Dir(languages))) => languages.push(leaf),
                _ => names.push((name, Node::Dir(vec![leaf]))),
            },
            _ => types.push((kind, Node::Dir(vec![(name, Node::Dir(vec![leaf]))]))),
        }
    }
    // The loader searches named types, then numbered ones, each in order.
    types.sort_by(|(a, _), (b, _)| a.cmp(b));
    Node::Dir(types)
}

pub(crate) fn version(language: u16, data: Vec<u8>) -> (Key, Key, u16, Vec<u8>) {
    (Key::Id(resource_type::VERSION), Key::Id(1), language, data)
}

/// Writes `files` (path, bytes) under `disk` and returns them as package items, with their
/// directories.
pub(crate) fn deploy(disk: &Path, files: &[(String, Vec<u8>)]) -> Vec<Item> {
    let mut items = Vec::new();
    for (path, bytes) in files {
        write(&disk.join(path), bytes);
        add_item(&mut items, path, Some(bytes));
    }
    items
}

/// Adds the file `path`, or the directory with no `bytes`, to `items`, after those of its
/// directories `items` lacks.
pub(crate) fn add_item(items: &mut Vec<Item>, path: &str, bytes: Option<&[u8]>) {
    let path = path.replace('/', "\\");
    let parents: Vec<&str> = path
        .match_indices('\\')
        .map(|(at, _)| &path[..at])
        .filter(|parent| {
            !items
                .iter()
                .any(|item| item.path.eq_ignore_ascii_case(parent))
        })
        .collect();
    items.extend(
        parents
            .into_iter()
            .map(|parent| dir(parent.to_owned().leak())),
    );
    let path: &'static str = path.leak();
    items.push(bytes.map_or_else(|| dir(path), |bytes| file(path, bytes)));
}

/// `version.dll` reaches its `A` entry points through its own import of the API set, so it is
/// loaded before the hooks, as a .NET host loads it.
fn load_version_dll() {
    load(&wide_z("version.dll"));
}

fn versioned(machine: u16, data: Vec<u8>) -> Vec<u8> {
    dll(machine, vec![version(0x409, data)], &[0xAB; 64])
}

/// A DLL whose version information has `description` as its `FileDescription`.
pub(crate) fn described(description: &str) -> Vec<u8> {
    versioned(AMD64, version_block(0x409, description, "x", 1))
}

/// The system's `version.dll`, crafted resources Windows takes, and ones it fails or reads as
/// it finds them (`odd-`).
fn layout_files() -> Vec<(String, Vec<u8>)> {
    let aligned = version_block(0x409, "Aligned", "abc", 0x0003_0004);
    let unaligned = version_block(0x409, "Unaligned", "ab", 0x0003_0004);
    assert_eq!(
        unaligned.len() % 4,
        2,
        "the crafted block ends between DWORDs"
    );
    let padded = |extra: usize| {
        let mut data = unaligned.clone();
        data.resize(data.len() + extra, 0xEE);
        data
    };
    let with_root = |root: u16, len: usize| {
        let mut data = version_block(0x409, "Long", &"x".repeat(len / 2), 0x0003_0004);
        data.resize(len.max(aligned.len()), 0);
        data[..2].copy_from_slice(&root.to_le_bytes());
        data
    };
    let mut bad_signature = aligned.clone();
    bad_signature[40..44].fill(0);
    let mut short_entry = aligned[..60].to_vec();
    short_entry[..2].copy_from_slice(&60u16.to_le_bytes());
    let languages = vec![
        version(0x407, version_block(0x407, "German", "x", 1)),
        version(0x409, version_block(0x409, "English", "x", 2)),
        version(0x804, version_block(0x804, "Chinese", "x", 3)),
    ];
    let rcdata = (
        Key::Id(resource_type::RCDATA),
        Key::Id(1),
        0x409,
        vec![1; 8],
    );
    let mut files = vec![
        (
            "version.dll",
            fs::read(system_directory().join("version.dll")).unwrap(),
        ),
        ("aligned.dll", versioned(AMD64, aligned.clone())),
        ("unaligned.dll", versioned(AMD64, unaligned.clone())),
        ("unaligned-2.dll", versioned(AMD64, padded(2))),
        ("unaligned-8.dll", versioned(AMD64, padded(8))),
        ("x86.dll", versioned(I386, unaligned.clone())),
        ("languages.dll", dll(AMD64, languages, &[])),
        (
            "odd-longest.dll",
            versioned(AMD64, with_root(0x8000, 0x8000)),
        ),
        (
            "odd-too-long.dll",
            versioned(AMD64, with_root(0x8002, 0x8002)),
        ),
        ("odd-signature.dll", versioned(AMD64, bad_signature)),
        ("odd-short.dll", versioned(AMD64, short_entry)),
        ("odd-empty.dll", versioned(AMD64, Vec::new())),
        ("odd-other.dll", dll(AMD64, vec![rcdata], &[])),
        ("odd-data.txt", b"not an image".to_vec()),
    ];
    for root in [0, 6, 46, 94, u16::try_from(aligned.len()).unwrap() + 8] {
        let name: &'static str = format!("odd-root-{root}.dll").leak();
        files.push((name, versioned(AMD64, with_root(root, aligned.len()))));
    }
    files
        .into_iter()
        .map(|(name, bytes)| (name.to_owned(), bytes))
        .collect()
}

pub(crate) fn layout() {
    load_version_dll();
    let disk = Scratch::new("version-layout-disk");
    let root = Scratch::new("version-layout");
    let files = layout_files();
    let items = deploy(&disk, &files);
    let package = root.path("package.bin");
    write_package(&package, &items);
    let service = service(&package, &root);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");

    for (name, _) in &files {
        compare(&disk, &root, name, &FLAGS);
    }

    hooks.restore().expect("restoring the hooks failed");
}

/// The thread's UI languages in the order the loader probes satellites.
pub(crate) fn ui_languages() -> Vec<String> {
    let flags = MUI_LANGUAGE_NAME | MUI_MERGE_SYSTEM_FALLBACK | MUI_MERGE_USER_FALLBACK;
    let (mut count, mut len) = (0, 0);
    // SAFETY: with no buffer the call writes only the count and the length it needs.
    let sized = unsafe {
        GetThreadPreferredUILanguages(flags, &raw mut count, ptr::null_mut(), &raw mut len)
    };
    assert_ne!(sized, 0);
    let mut text = vec![0u16; len as usize];
    // SAFETY: `text` holds `len` units.
    let read = unsafe {
        GetThreadPreferredUILanguages(flags, &raw mut count, text.as_mut_ptr(), &raw mut len)
    };
    assert_ne!(read, 0);
    text.split(|&unit| unit == 0)
        .take_while(|name| !name.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

/// A resource configuration (`MUI` 1): `file_type` 0x11 for a language-neutral file, 0x12 for
/// a satellite, with the types the file and its satellites hold, its language and the ultimate
/// fallback.
pub(crate) struct Config<'a> {
    pub(crate) file_type: u32,
    pub(crate) version: u32,
    pub(crate) fallback_location: u32,
    pub(crate) checksum: u8,
    pub(crate) main_names: &'a [&'a str],
    pub(crate) main_types: &'a [u32],
    pub(crate) satellite_names: &'a [&'a str],
    pub(crate) satellite_types: &'a [u32],
    pub(crate) language: &'a str,
    pub(crate) fallback: &'a str,
}

impl Config<'_> {
    pub(crate) fn main() -> Self {
        Config {
            file_type: 0x11,
            version: 0x1_0000,
            fallback_location: 2,
            checksum: CHECKSUM,
            main_names: &[],
            main_types: &[3, 16, 24],
            satellite_names: &[],
            satellite_types: &[4, 6, 16],
            language: "",
            fallback: FALLBACK_LANGUAGE,
        }
    }

    pub(crate) fn satellite(language: &str) -> Config<'_> {
        Config {
            file_type: 0x12,
            fallback_location: 0,
            main_types: &[],
            satellite_types: &[16],
            language,
            fallback: "",
            ..Config::main()
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut bytes = vec![0u8; 0x88];
        let put = |bytes: &mut Vec<u8>, at: usize, value: u32| {
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        put(&mut bytes, 0, 0xFECD_FECD);
        put(&mut bytes, 0x08, self.version);
        put(&mut bytes, 0x10, self.file_type);
        put(&mut bytes, 0x18, self.fallback_location);
        for index in 0..16u8 {
            bytes[0x1C + usize::from(index)] = 0xA0 + index;
            bytes[0x2C + usize::from(index)] = self.checksum.wrapping_add(index);
        }
        let text = |text: &str| -> Vec<u8> {
            if text.is_empty() {
                return Vec::new();
            }
            text.encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect()
        };
        let types = |types: &[u32]| -> Vec<u8> {
            types.iter().flat_map(|kind| kind.to_le_bytes()).collect()
        };
        let names = |names: &[&str]| -> Vec<u8> {
            if names.is_empty() {
                return Vec::new();
            }
            names
                .iter()
                .flat_map(|name| name.encode_utf16().chain([0]))
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect()
        };
        let parts = [
            (0x54, names(self.main_names)),
            (0x5C, types(self.main_types)),
            (0x64, names(self.satellite_names)),
            (0x6C, types(self.satellite_types)),
            (0x74, text(self.language)),
            (0x7C, text(self.fallback)),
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
}

pub(crate) fn config(config: &Config<'_>, language: u16) -> (Key, Key, u16, Vec<u8>) {
    (
        Key::Name("MUI".into()),
        Key::Id(1),
        language,
        config.bytes(),
    )
}

fn main_file(config: &Config<'_>, versioned: bool) -> Vec<u8> {
    let mut resources = vec![self::config(config, 0x409)];
    if versioned {
        resources.push(version(
            0x409,
            version_block(0x409, "Main", "neutral", 0x0003_0004),
        ));
    }
    dll(AMD64, resources, &[])
}

fn satellite(config: &Config<'_>, language: &str, versioned: bool) -> Vec<u8> {
    let mut resources = vec![self::config(config, 0x409)];
    if versioned {
        let block = version_block(
            0x409,
            &format!("Satellite {language}"),
            language,
            0x0099_0004,
        );
        resources.push(version(0x409, block));
    }
    dll(I386, resources, &[])
}

struct Deployment {
    name: &'static str,
    files: Vec<(String, Vec<u8>)>,
    /// The `FileDescription` disk must report with `FILE_VER_GET_LOCALISED`.
    localized: Option<String>,
}

impl Deployment {
    fn new(name: &'static str, main: Vec<u8>, localized: Option<String>) -> Self {
        Self {
            name,
            files: vec![(format!("{name}/main.dll"), main)],
            localized,
        }
    }

    fn with(mut self, language: &str, bytes: Vec<u8>) -> Self {
        self.files
            .push((format!("{}/{language}/main.dll.mui", self.name), bytes));
        self
    }
}

fn deployments(first: &str, second: &str) -> Vec<Deployment> {
    let valid = |language: &str| satellite(&Config::satellite(language), language, true);
    let main = || main_file(&Config::main(), true);
    let described = |language: &str| Some(format!("Satellite {language}"));

    let mut wrong_checksum = Config::satellite(first);
    wrong_checksum.checksum ^= 0xFF;
    let unlisted = Config {
        satellite_types: &[4, 6],
        ..Config::main()
    };
    let rejected = Config {
        version: 0x2_0000,
        ..Config::main()
    };
    // The file's own version resource is not for localized requests.
    let satellites_only = Config {
        main_types: &[3],
        ..Config::main()
    };
    let listed_nowhere = Config {
        main_types: &[3],
        satellite_types: &[4, 6],
        ..Config::main()
    };
    vec![
        Deployment::new("all", main(), described(first))
            .with(first, valid(first))
            .with(second, valid(second))
            .with(FALLBACK_LANGUAGE, valid(FALLBACK_LANGUAGE)),
        Deployment::new("fallback", main(), described(FALLBACK_LANGUAGE))
            .with(FALLBACK_LANGUAGE, valid(FALLBACK_LANGUAGE)),
        Deployment::new("second", main(), described(second))
            .with(first, satellite(&wrong_checksum, first, true))
            .with(second, valid(second)),
        Deployment::new("misnamed", main(), Some("Main".into())).with(
            first,
            satellite(&Config::satellite(FALLBACK_LANGUAGE), first, true),
        ),
        Deployment::new("not-image", main(), described(second))
            .with(first, b"not an image".to_vec())
            .with(second, valid(second)),
        Deployment::new("unversioned", main(), Some("Main".into()))
            .with(first, satellite(&Config::satellite(first), first, false))
            .with(second, valid(second)),
        Deployment::new("unlisted", main_file(&unlisted, true), Some("Main".into()))
            .with(first, valid(first)),
        Deployment::new("rejected", main_file(&rejected, true), None).with(first, valid(first)),
        Deployment::new("satellites-only", main_file(&satellites_only, true), None).with(
            first,
            satellite(&Config::satellite(FALLBACK_LANGUAGE), first, true),
        ),
        Deployment::new(
            "satellites-only-found",
            main_file(&satellites_only, true),
            described(second),
        )
        .with(second, valid(second)),
        Deployment::new("listed-nowhere", main_file(&listed_nowhere, true), None)
            .with(first, valid(first)),
        Deployment::new(
            "main-unversioned",
            main_file(&Config::main(), false),
            described(first),
        )
        .with(first, valid(first)),
    ]
}

pub(crate) fn mui() {
    load_version_dll();
    let languages = ui_languages();
    let first = languages[0].as_str();
    // The merged list holds the neutral parent of a specific UI language.
    let second = languages.get(1).map_or(FALLBACK_LANGUAGE, String::as_str);
    let deployments = deployments(first, second);

    let disk = Scratch::new("version-mui-disk");
    let root = Scratch::new("version-mui");
    let mut items = Vec::new();
    for deployment in &deployments {
        items.extend(deploy(&disk, &deployment.files));
    }
    // A package file whose satellites are only on disk, beside it in a merged directory.
    let valid = |language: &str| satellite(&Config::satellite(language), language, true);
    let on_disk = Deployment::new(
        "on-disk",
        main_file(&Config::main(), true),
        Some(format!("Satellite {first}")),
    )
    .with(first, valid(first))
    .with(second, valid(second));
    items.extend(deploy(&disk, &on_disk.files));
    let _ = deploy(&root, &on_disk.files[1..]);
    items.retain(|item| !item.path.starts_with("on-disk\\") || item.path == "on-disk\\main.dll");

    let package = root.path("package.bin");
    write_package(&package, &items);
    let service = service(&package, &root);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");

    for deployment in deployments.iter().chain([&on_disk]) {
        let name = format!("{}\\main.dll", deployment.name);
        let disk_path = disk.join(&name).to_str().unwrap().to_owned();
        let localized = info(&disk_path, Some(1), 4000);
        assert_eq!(
            (localized.result != 0)
                .then(|| string(&localized.bytes, "FileDescription"))
                .flatten(),
            deployment.localized,
            "{}: the deployment on disk",
            deployment.name
        );
        compare(&disk, &root, &name, &FLAGS);
        let directory = |root: &Path| root.join(deployment.name).to_str().unwrap().to_owned();
        assert_eq!(
            by_handle(&directory(&root), GENERIC_READ, 0).0,
            by_handle(&directory(&disk), GENERIC_READ, 0).0,
            "{}: GetFileVersionInfoByHandle of a directory",
            deployment.name
        );
    }

    hooks.restore().expect("restoring the hooks failed");
}
