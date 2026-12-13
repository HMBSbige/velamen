use std::collections::BTreeSet;

use velamen_format::attributes;
use velamen_testkit::package::{CREATION_TIME, LAST_WRITE_TIME};
use velamen_testkit::{CurrentDirs, utf16};
use velamen_vfs::{EntryInfo, Error, Target, Verdict, access};

use crate::common::{SERIAL, decided, open, package, vfs};

fn attributes_of(path: &str) -> Verdict<EntryInfo> {
    decided(vfs().resolve(&utf16(path), &CurrentDirs::process(r"C:\"))).and_then(Target::info)
}

#[test]
fn files_report_their_own_metadata_as_read_only() {
    let Verdict::Package(info) = attributes_of(r"D:\Tools\appsettings.json") else {
        panic!()
    };
    assert_eq!(info.attributes, attributes::ARCHIVE | attributes::READONLY);
    assert_eq!(info.creation_time, CREATION_TIME);
    assert_eq!(info.last_write_time, LAST_WRITE_TIME);
    assert_eq!(info.last_access_time, LAST_WRITE_TIME);
    assert_eq!(info.change_time, LAST_WRITE_TIME);
    assert_eq!(info.size, 16);
    assert_eq!(info.allocation_size, 0x1_0000);
    assert_eq!(info.number_of_links, 1);
    assert!(!info.directory);

    let Verdict::Package(hidden) = attributes_of(r"D:\Tools\data\sub\deep.txt") else {
        panic!()
    };
    assert_eq!(hidden.attributes, attributes::HIDDEN | attributes::READONLY);
    let Verdict::Package(empty) = attributes_of(r"D:\Tools\data\empty.txt") else {
        panic!()
    };
    assert_eq!((empty.size, empty.allocation_size), (0, 0));
    assert_eq!(empty.attributes, attributes::READONLY);
}

#[test]
fn copies_take_the_stored_attributes() {
    let vfs = vfs();
    let copied = |path: &str| open(&vfs, path, access::GENERIC_READ).copy_attributes();
    assert_eq!(copied("appsettings.json"), attributes::ARCHIVE);
    assert_eq!(copied(r"data\sub\deep.txt"), attributes::HIDDEN);
    assert_eq!(copied(r"data\empty.txt"), 0);
    assert_eq!(copied(r"only\inner\leaf.txt"), attributes::ARCHIVE);
}

#[test]
fn directories_and_the_root() {
    let Verdict::Package(info) = attributes_of(r"D:\Tools\data\") else {
        panic!()
    };
    assert_eq!(info.attributes, attributes::DIRECTORY);
    assert!(info.directory);
    assert_eq!((info.size, info.number_of_links), (0, 1));
    assert_eq!(attributes_of(r"D:\Tools"), Verdict::PassThrough);
    // ERROR_DIRECTORY for a file with a trailing separator, as on NTFS.
    assert_eq!(
        attributes_of(r"D:\Tools\ten.bin\"),
        Verdict::Fail(Error::NotADirectory)
    );
    assert_eq!(attributes_of(r"D:\Tools\nothing"), Verdict::PassThrough);
}

#[test]
fn file_indexes_are_unique() {
    let package = package();
    let indexes: BTreeSet<u64> = package
        .index()
        .entries()
        .map(|entry| EntryInfo::of(&entry).file_index)
        .collect();
    assert_eq!(indexes.len(), package.index().entries().count());
}

#[test]
fn file_identifiers_name_their_entries() {
    let vfs = vfs();
    let units = |id: u64| -> Vec<u16> {
        id.to_le_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect()
    };
    for entry in vfs.index().entries() {
        let id = units(EntryInfo::of(&entry).file_index);
        let long = [id.as_slice(), &[0; 4]].concat();
        for name in [id, long] {
            match vfs.target_by_file_id(&name) {
                Some(Target::File(found) | Target::Directory(found)) => {
                    assert_eq!(found.id(), entry.id());
                }
                _ => panic!("{name:?}"),
            }
        }
    }
    let first = units(EntryInfo::of(&vfs.index().entries().next().unwrap()).file_index);
    for name in [
        units(0x0000_0000_0000_0001),
        units(0xFFFF_0000_7FFF_FFF0),
        [first.as_slice(), &[1, 0, 0, 0]].concat(),
        first[..3].to_vec(),
        Vec::new(),
    ] {
        assert!(vfs.target_by_file_id(&name).is_none(), "{name:?}");
    }
}

#[test]
fn handles_report_the_same_metadata_and_the_volume() {
    let vfs = vfs();
    assert_eq!(vfs.volume_serial(), SERIAL);
    let file = open(&vfs, r"D:\Tools\ten.bin", access::FILE_READ_ATTRIBUTES);
    let Verdict::Package(by_path) = attributes_of(r"D:\Tools\ten.bin") else {
        panic!()
    };
    assert_eq!(file.info(), by_path);
}
