use velamen_format::{Entry, Index, Lookup};
use velamen_testkit::utf16;

use crate::common::{build, dir, dir_units, file, file_units, parse, sample};

fn names(entries: impl Iterator<Item = Entry<'static>>) -> Vec<String> {
    entries.map(|entry| entry.name().to_string()).collect()
}

fn leak(bytes: Vec<u8>) -> Index<'static> {
    *parse(Box::leak(bytes.into_boxed_slice())).index()
}

fn entry_path(index: &Index<'_>, query: &[u16]) -> Option<Vec<u16>> {
    match index.find(query) {
        Lookup::Entry(entry) => Some(entry.path()),
        _ => None,
    }
}

#[test]
fn lookup_ignores_case_ordinally_and_keeps_spelling() {
    let index = leak(build(&sample()));
    for query in [
        r"DATA\主题.JSON",
        r"data\sub\BIG.bin",
        "AppSettings.Json",
        "LIBSKIASHARP.DLL",
    ] {
        assert!(entry_path(&index, &utf16(query)).is_some(), "{query}");
    }
    assert_eq!(
        entry_path(&index, &utf16(r"DATA\SUB")),
        Some(utf16(r"data\Sub"))
    );
    let Lookup::Entry(entry) = index.find(&utf16(r"data\SUB\EXACT.BIN")) else {
        panic!();
    };
    assert_eq!(entry.name().to_string(), "exact.bin");
    assert_eq!(entry.parent().unwrap().name().to_string(), "Sub");
}

#[test]
fn lookup_distinguishes_missing_root_and_file_prefixes() {
    let index = leak(build(&sample()));
    assert!(matches!(index.find(&[]), Lookup::Root(root) if root.len() == 6));
    assert!(matches!(
        index.find(&utf16(r"data\nothing")),
        Lookup::NotFound
    ));
    assert!(matches!(index.find(&utf16("nothing")), Lookup::NotFound));
    assert!(matches!(
        index.find(&utf16(r"nothing\deeper")),
        Lookup::NotFound
    ));
    match index.find(&utf16(r"appsettings.json\x")) {
        Lookup::ThroughFile(entry) => assert_eq!(entry.name().to_string(), "appsettings.json"),
        other => panic!("{other:?}"),
    }
    match index.find(&utf16(r"data\主题.json\a\b")) {
        Lookup::ThroughFile(entry) => assert_eq!(entry.path(), utf16(r"data\主题.json")),
        other => panic!("{other:?}"),
    }
    // Empty components never match a name.
    assert!(matches!(index.find(&utf16(r"data\\Sub")), Lookup::NotFound));
    assert!(matches!(index.find(&utf16("data\\")), Lookup::NotFound));
}

#[test]
fn listing_returns_direct_children_in_ignore_case_order() {
    let index = leak(build(&[
        file("b", b""),
        file("_", b""),
        file("A", b""),
        dir("C"),
        file(r"C\inner", b""),
        dir(r"C\Empty"),
        file("a1", b""),
    ]));
    // '_' (0x5F) sorts after the uppercased letters, like CompareStringOrdinal.
    assert_eq!(names(index.root().iter()), ["A", "a1", "b", "C", "_"]);
    assert_eq!(names(index.root().iter().rev()), ["_", "C", "b", "a1", "A"]);
    let Lookup::Entry(c) = index.find(&utf16("c")) else {
        panic!();
    };
    let c = c.as_directory().unwrap();
    assert_eq!(c.entry().unwrap().name().to_string(), "C");
    assert_eq!(names(c.iter()), ["Empty", "inner"]);
    assert_eq!(c.get(1).unwrap().name().to_string(), "inner");
    assert!(c.get(2).is_none());
    let empty = c.find(&utf16("EMPTY")).unwrap().as_directory().unwrap();
    assert!(empty.is_empty());
    assert_eq!(empty.iter().count(), 0);
    assert!(index.root().entry().is_none());
    assert!(index.root().find(&utf16("inner")).is_none());
}

#[test]
fn supplementary_characters_are_compared_by_code_unit_without_folding() {
    let index = leak(build(&[
        file("𐐨.txt", b"small deseret"),
        file("𐐀.txt", b"capital deseret"),
        file("😀.txt", b"emoji"),
        file("Ａ.txt", b"fullwidth"),
    ]));
    for name in ["𐐨.txt", "𐐀.txt", "😀.txt", "ａ.TXT"] {
        assert!(entry_path(&index, &utf16(name)).is_some(), "{name}");
    }
    // Code unit order: surrogates (0xD800..) sort before U+FF21.
    assert_eq!(
        names(index.root().iter()),
        ["𐐀.txt", "𐐨.txt", "😀.txt", "Ａ.txt"]
    );
}

#[test]
fn unpaired_surrogates_survive_and_stay_distinct() {
    let high = [0x61, 0xD800];
    let low = [0x61, 0xDC00];
    let nested: Vec<u16> = [&high[..], &[0x5C, 0xDFFF, 0x62]].concat();
    let index = leak(build(&[
        dir_units(&high),
        file_units(&low, b"low"),
        file_units(&nested, b"nested"),
    ]));
    assert_eq!(entry_path(&index, &[0x41, 0xD800]), Some(high.to_vec()));
    assert_eq!(entry_path(&index, &low), Some(low.to_vec()));
    assert_eq!(entry_path(&index, &nested), Some(nested.clone()));
    assert_eq!(entry_path(&index, &[0x61, 0xDBFF]), None);
    let Lookup::Entry(entry) = index.find(&nested) else {
        panic!();
    };
    assert_eq!(entry.name().to_units(), [0xDFFF, 0x62]);
}

#[test]
fn ids_are_dense_and_entries_resolve_by_id() {
    let index = leak(build(&sample()));
    let count = index.header().entry_count();
    for id in 0..count {
        let entry = index.entry(id).unwrap();
        assert_eq!(entry.id(), id);
        assert_eq!(entry_path(&index, &entry.path()), Some(entry.path()));
    }
    assert!(index.entry(count).is_none());
    assert_eq!(index.entries().count(), count as usize);
}
