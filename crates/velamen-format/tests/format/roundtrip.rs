use velamen_format::{
    BuildError, ContentError, DATA_ALIGNMENT, EntryKind, Hasher, InputEntry, InputKind, Layout,
    Lookup, attributes,
};
use velamen_testkit::package::noise;
use velamen_testkit::utf16;

use crate::common::{build, dir, entry, file, parse, sample, to_usize};

#[test]
fn round_trip_preserves_entries_and_data() {
    let items = sample();
    let bytes = build(&items);
    let package = parse(&bytes);
    assert_eq!(package.index().header().entry_count() as usize, items.len());
    for (input, data) in &items {
        let path = input.path.as_units();
        let Lookup::Entry(entry) = package.index().find(path) else {
            panic!("{}", input.path);
        };
        assert_eq!(entry.path(), path);
        assert_eq!(entry.attributes(), input.attributes);
        assert_eq!(entry.creation_time(), input.creation_time);
        assert_eq!(entry.last_write_time(), input.last_write_time);
        match input.kind {
            InputKind::File {
                size,
                module,
                dll_flag_added,
            } => {
                assert_eq!(entry.kind(), EntryKind::File);
                assert_eq!(entry.size(), size);
                assert_eq!(entry.is_module(), module);
                assert_eq!(entry.dll_flag_added(), dll_flag_added);
                assert_eq!(package.data(&entry), Some(data.as_slice()));
                assert_eq!(entry.digest(), Some(blake3::hash(data).into()));
            }
            InputKind::Directory => {
                assert_eq!(entry.kind(), EntryKind::Directory);
                assert_eq!(entry.size(), 0);
                assert!(!entry.is_module());
                assert_eq!(package.data(&entry), None);
                assert_eq!(entry.digest(), None);
            }
        }
    }
    assert_eq!(package.verify_contents(), []);
}

/// The expected values come from a port of the BLAKE3 reference implementation, independent
/// of the `blake3` crate the format uses.
#[test]
fn digests_are_blake3() {
    let hex = |digest| blake3::Hash::from_bytes(digest).to_hex();
    let bytes = build(&[file("a.txt", b"abc")]);
    let package = parse(&bytes);
    assert_eq!(
        hex(package.index().header().index_digest()).as_str(),
        "c86e7a45d2a1df9619dd5ba8000cb553dd929dd13e930971f02916981fade39b"
    );
    let digest = entry(package.index(), "a.txt").digest().unwrap();
    assert_eq!(
        hex(digest).as_str(),
        "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    );
    assert_eq!(Hasher::new().update(b"abc").finalize(), digest);
}

#[test]
fn output_is_reproducible_and_independent_of_input_order() {
    let items = sample();
    let first = build(&items);
    assert_eq!(build(&items), first);
    let mut reversed = items.clone();
    reversed.reverse();
    assert_eq!(build(&reversed), first);
    let mut rotated = items;
    rotated.rotate_left(3);
    assert_eq!(build(&rotated), first);
}

#[test]
fn file_data_is_aligned_padded_and_disjoint() {
    let bytes = build(&sample());
    let package = parse(&bytes);
    let header = package.index().header();
    assert_eq!(header.data_start() % DATA_ALIGNMENT, 0);
    assert!(header.data_start() >= header.index_end());
    assert!(
        bytes[to_usize(header.index_end())..to_usize(header.data_start())]
            .iter()
            .all(|&b| b == 0)
    );
    assert_eq!(header.package_len() % DATA_ALIGNMENT, 0);
    let mut previous_end = header.data_start();
    for entry in package.index().entries() {
        let Some(range) = entry.data_range() else {
            continue;
        };
        if range.is_empty() {
            assert_eq!(range, 0..0);
            continue;
        }
        assert_eq!(range.start % DATA_ALIGNMENT, 0, "{}", entry.name());
        assert!(range.start >= previous_end);
        let slot_end = range.end.next_multiple_of(DATA_ALIGNMENT);
        assert!(
            bytes[to_usize(range.end)..to_usize(slot_end)]
                .iter()
                .all(|&b| b == 0)
        );
        assert_eq!(package.data(&entry).unwrap().len() as u64, entry.size());
        previous_end = slot_end;
    }
    assert_eq!(previous_end, header.package_len());
}

#[test]
fn trailing_bytes_after_the_package_are_ignored() {
    let mut bytes = build(&sample());
    let len = bytes.len();
    bytes.extend_from_slice(&[0xAA; 1000]);
    let package = parse(&bytes);
    assert_eq!(package.bytes().len(), len);
    assert_eq!(package.verify_contents(), []);
}

#[test]
fn empty_package_round_trips() {
    let bytes = build(&[]);
    assert_eq!(bytes.len() as u64, DATA_ALIGNMENT);
    let package = parse(&bytes);
    assert!(package.index().root().is_empty());
    assert!(matches!(
        package.index().find(&utf16("a")),
        Lookup::NotFound
    ));
    assert_eq!(package.verify_contents(), []);
}

#[test]
fn metadata_fields_round_trip_at_extremes() {
    let (mut input, data) = file("a.bin", b"x");
    input.attributes = attributes::ALLOWED;
    input.creation_time = u64::MAX;
    input.last_write_time = 0;
    let bytes = build(&[(input, data)]);
    let package = parse(&bytes);
    let entry = entry(package.index(), "A.BIN");
    assert_eq!(entry.attributes(), attributes::ALLOWED);
    assert_eq!(entry.creation_time(), u64::MAX);
    assert_eq!(entry.last_write_time(), 0);
}

#[test]
fn verify_contents_reports_changed_data_and_padding() {
    let bytes = build(&sample());
    let package = parse(&bytes);
    let big = entry(package.index(), r"data\Sub\big.bin");
    let range = big.data_range().unwrap();
    let id = big.id();

    let mut flipped = bytes.clone();
    flipped[to_usize(range.start) + 12_345] ^= 1;
    assert_eq!(
        parse(&flipped).verify_contents(),
        [ContentError::DigestMismatch { id }]
    );

    let mut padded = bytes.clone();
    padded[to_usize(range.end)] = 1;
    assert_eq!(
        parse(&padded).verify_contents(),
        [ContentError::NonZeroPadding { offset: range.end }]
    );

    let mut gap = bytes;
    let index_end = parse(&gap).index().header().index_end();
    gap[to_usize(index_end) + 1] = 1;
    assert_eq!(
        parse(&gap).verify_contents(),
        [ContentError::NonZeroPadding {
            offset: index_end + 1
        }]
    );
}

#[test]
fn layout_rejects_conflicting_or_incomplete_trees() {
    let check = |items: Vec<(InputEntry, Vec<u8>)>| {
        let inputs: Vec<_> = items.into_iter().map(|(entry, _)| entry).collect();
        Layout::new(&inputs).map(|_| ())
    };
    assert_eq!(
        check(vec![file("Read.me", b""), file("READ.ME", b"")]),
        Err(BuildError::DuplicatePath {
            input: 1,
            existing: 0
        })
    );
    assert_eq!(
        check(vec![dir("Data"), file("dAtA", b"")]),
        Err(BuildError::FileDirectoryConflict {
            file: 1,
            directory: 0
        })
    );
    assert_eq!(
        check(vec![file("x", b""), dir("X")]),
        Err(BuildError::FileDirectoryConflict {
            file: 0,
            directory: 1
        })
    );
    assert_eq!(
        check(vec![file(r"missing\a", b"")]),
        Err(BuildError::MissingParent { input: 0 })
    );
    assert_eq!(
        check(vec![file("a", b""), file(r"A\b", b"")]),
        Err(BuildError::ParentIsFile {
            input: 1,
            parent: 0
        })
    );
    for bits in [0x10, 0x80, 0x400, 0x800] {
        let (mut entry, data) = file("a", b"");
        entry.attributes = bits;
        assert_eq!(
            check(vec![(entry, data)]),
            Err(BuildError::InvalidAttributes { input: 0 }),
            "{bits:#x}"
        );
    }
}

#[test]
fn many_files_round_trip() {
    let mut items = vec![dir("d")];
    for i in 0..300 {
        items.push(file(&format!(r"d\f{i:03}.bin"), &noise(i * 37, i as u64)));
    }
    let bytes = build(&items);
    let package = parse(&bytes);
    for (input, data) in &items[1..] {
        let Lookup::Entry(entry) = package.index().find(input.path.as_units()) else {
            panic!();
        };
        assert_eq!(package.data(&entry).unwrap(), data.as_slice());
    }
    assert_eq!(package.verify_contents(), []);
}
