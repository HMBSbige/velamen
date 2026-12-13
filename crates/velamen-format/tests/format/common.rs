use std::io::Cursor;

use velamen_format::{
    ENTRY_LEN, Entry, HEADER_LEN, Index, InputEntry, InputKind, Layout, Lookup, Package, attributes,
};
use velamen_path::LogicalPath;
use velamen_testkit::package::{CREATION_TIME, LAST_WRITE_TIME, noise};
use velamen_testkit::utf16;

pub(crate) fn to_usize(value: u64) -> usize {
    usize::try_from(value).unwrap()
}

pub(crate) fn path_units(units: &[u16]) -> LogicalPath {
    LogicalPath::new(units).unwrap()
}

pub(crate) fn dir(path: &str) -> (InputEntry, Vec<u8>) {
    dir_units(&utf16(path))
}

pub(crate) fn dir_units(path: &[u16]) -> (InputEntry, Vec<u8>) {
    let entry = InputEntry {
        path: path_units(path),
        kind: InputKind::Directory,
        attributes: 0,
        creation_time: 0x01DA_0000_0000_0001,
        last_write_time: 0x01DA_0000_0000_0002,
    };
    (entry, Vec::new())
}

pub(crate) fn file(path: &str, data: &[u8]) -> (InputEntry, Vec<u8>) {
    file_units(&utf16(path), data)
}

pub(crate) fn file_units(path: &[u16], data: &[u8]) -> (InputEntry, Vec<u8>) {
    let entry = InputEntry {
        path: path_units(path),
        kind: InputKind::File {
            size: data.len() as u64,
            module: false,
            dll_flag_added: false,
        },
        attributes: attributes::ARCHIVE,
        creation_time: CREATION_TIME,
        last_write_time: LAST_WRITE_TIME,
    };
    (entry, data.to_vec())
}

pub(crate) fn module(path: &str, data: &[u8]) -> (InputEntry, Vec<u8>) {
    let (mut entry, data) = file(path, data);
    entry.kind = InputKind::File {
        size: data.len() as u64,
        module: true,
        dll_flag_added: false,
    };
    (entry, data)
}

pub(crate) fn build(items: &[(InputEntry, Vec<u8>)]) -> Vec<u8> {
    let inputs: Vec<InputEntry> = items.iter().map(|(entry, _)| entry.clone()).collect();
    let layout = Layout::new(&inputs).unwrap();
    let mut out = Cursor::new(Vec::new());
    layout
        .write(&mut out, |input| Ok(Cursor::new(items[input].1.clone())))
        .unwrap();
    assert_eq!(out.position(), layout.package_len());
    let bytes = out.into_inner();
    assert_eq!(bytes.len() as u64, layout.package_len());
    bytes
}

pub(crate) fn sample() -> Vec<(InputEntry, Vec<u8>)> {
    vec![
        file("appsettings.json", br#"{"Theme":"Dark"}"#),
        dir("data"),
        file("data/主题.json", "{\"名称\":\"深色\"}".as_bytes()),
        dir("data/Sub"),
        file("data/Sub/big.bin", &noise(200_000, 7)),
        file("data/Sub/exact.bin", &noise(0x1_0000, 9)),
        dir("empty"),
        file("empty.txt", b""),
        module("libSkiaSharp.dll", &noise(3000, 11)),
        file("😀.txt", b"emoji"),
    ]
}

pub(crate) fn parse(bytes: &[u8]) -> Package<'_> {
    Package::parse(bytes).unwrap()
}

pub(crate) fn entry<'a>(index: &Index<'a>, path: &str) -> Entry<'a> {
    match index.find(&utf16(path)) {
        Lookup::Entry(entry) => entry,
        other => panic!("{path}: {other:?}"),
    }
}

// Field offsets in an entry record.
pub(crate) const NAME_OFFSET: usize = 0;
pub(crate) const NAME_LEN: usize = 4;
pub(crate) const KIND: usize = 6;
pub(crate) const FLAGS: usize = 7;
pub(crate) const PARENT: usize = 8;
pub(crate) const ATTRIBUTES: usize = 12;
pub(crate) const DATA_OFFSET: usize = 32;
pub(crate) const SIZE: usize = 40;
pub(crate) const FIRST_CHILD: usize = 48;
pub(crate) const CHILD_COUNT: usize = 52;
pub(crate) const DIGEST: usize = 56;

pub(crate) fn entry_field(id: u32, offset: usize) -> usize {
    HEADER_LEN + id as usize * ENTRY_LEN + offset
}

/// The index end the header declares, which a damaged header may put past the bytes.
pub(crate) fn declared_index_end(bytes: &[u8]) -> u64 {
    let entry_count = u64::from(read_u32(bytes, 12));
    let names_len = u64::from(read_u32(bytes, 28));
    HEADER_LEN as u64 + entry_count * ENTRY_LEN as u64 + names_len
}

/// Recomputes the index digest after an edit.
pub(crate) fn reseal(bytes: &mut [u8]) {
    let index_end = to_usize(declared_index_end(bytes));
    let digest = blake3::Hasher::new()
        .update(&bytes[..32])
        .update(&bytes[HEADER_LEN..index_end])
        .finalize();
    bytes[32..64].copy_from_slice(digest.as_bytes());
}

pub(crate) fn read_u32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(*bytes[at..].first_chunk().unwrap())
}

pub(crate) fn read_u64(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(*bytes[at..].first_chunk().unwrap())
}

pub(crate) fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

pub(crate) fn put_u64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}
