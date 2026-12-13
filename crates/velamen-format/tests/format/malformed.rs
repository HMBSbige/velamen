use velamen_format::{
    ContentError, DATA_ALIGNMENT, EntryProblem, FormatError, HEADER_LEN, Index, Lookup, Package,
};
use velamen_path::LogicalNameError;
use velamen_testkit::package::noise;

use crate::common::{
    ATTRIBUTES, CHILD_COUNT, DATA_OFFSET, DIGEST, FIRST_CHILD, FLAGS, KIND, NAME_LEN, NAME_OFFSET,
    PARENT, SIZE, build, declared_index_end, dir, entry, entry_field, file, parse, put_u32,
    put_u64, read_u32, read_u64, reseal, sample, to_usize,
};

fn id_of(bytes: &[u8], path: &str) -> u32 {
    entry(parse(bytes).index(), path).id()
}

fn field(bytes: &[u8], path: &str, offset: usize) -> usize {
    entry_field(id_of(bytes, path), offset)
}

fn tampered(edit: impl FnOnce(&mut Vec<u8>)) -> Result<(), FormatError> {
    let mut bytes = build(&sample());
    edit(&mut bytes);
    reseal(&mut bytes);
    Package::parse(&bytes).map(|_| ())
}

fn entry_error(bytes: &[u8], path: &str, problem: EntryProblem) -> Result<(), FormatError> {
    Err(FormatError::Entry {
        id: id_of(bytes, path),
        problem,
    })
}

#[test]
fn truncation_is_detected_at_every_length() {
    let bytes = build(&sample());
    let header = *parse(&bytes).index().header();
    let index_end = to_usize(header.index_end());
    for len in 0..index_end {
        assert_eq!(
            Index::parse(&bytes[..len]).map(|_| ()),
            Err(FormatError::Truncated),
            "{len}"
        );
    }
    // The index alone suffices for lookups; the package needs every byte.
    assert!(Index::parse(&bytes[..index_end]).is_ok());
    for len in [index_end, to_usize(header.data_start()), bytes.len() - 1] {
        assert_eq!(
            Package::parse(&bytes[..len]).map(|_| ()),
            Err(FormatError::Truncated),
            "{len}"
        );
    }
}

#[test]
fn header_errors_are_reported_before_the_digest() {
    let bytes = build(&sample());
    let edit = |at: usize, value: &[u8]| {
        let mut copy = bytes.clone();
        copy[at..at + value.len()].copy_from_slice(value);
        Package::parse(&copy).map(|_| ())
    };
    assert_eq!(edit(0, b"VLMNPACX"), Err(FormatError::BadMagic));
    for version in [0, 2, u32::MAX] {
        assert_eq!(
            edit(8, &version.to_le_bytes()),
            Err(FormatError::UnsupportedVersion(version))
        );
    }
    assert_eq!(
        edit(16, &(1_u64 << 32).to_le_bytes()),
        Err(FormatError::TooLarge(1 << 32))
    );
    assert_eq!(
        edit(16, &u64::MAX.to_le_bytes()),
        Err(FormatError::TooLarge(u64::MAX))
    );
    assert_eq!(
        edit(16, &0_u64.to_le_bytes()),
        Err(FormatError::IndexOutOfBounds)
    );
    // An entry count whose table cannot fit in the package.
    assert_eq!(
        edit(12, &u32::MAX.to_le_bytes()),
        Err(FormatError::IndexOutOfBounds)
    );
    assert_eq!(edit(24, &11_u32.to_le_bytes()), Err(FormatError::RootCount));
    let names_len = read_u32(&bytes, 28);
    assert_eq!(
        edit(28, &(names_len + 1).to_le_bytes()),
        Err(FormatError::OddNamesLength)
    );
}

#[test]
fn any_unsealed_change_to_the_index_fails_the_digest() {
    let bytes = build(&sample());
    let index_end = to_usize(parse(&bytes).index().header().index_end());
    for at in [24, 32, 63, HEADER_LEN, HEADER_LEN + 47, index_end - 1] {
        let mut copy = bytes.clone();
        copy[at] ^= 0x01;
        assert_eq!(
            Package::parse(&copy).map(|_| ()),
            Err(FormatError::IndexDigestMismatch),
            "{at}"
        );
    }
}

#[test]
fn data_ranges_must_be_the_canonical_slots() {
    let bytes = build(&sample());
    let big = field(&bytes, r"data\Sub\big.bin", 0);
    let exact = field(&bytes, r"data\Sub\exact.bin", 0);
    let empty = field(&bytes, "empty.txt", 0);
    let big_offset = read_u64(&bytes, big + DATA_OFFSET);
    let expect =
        |path, result| assert_eq!(result, entry_error(&bytes, path, EntryProblem::DataRange));

    expect(
        r"data\Sub\big.bin",
        tampered(|b| put_u64(b, big + DATA_OFFSET, u64::MAX - 5)),
    );
    expect(
        r"data\Sub\big.bin",
        tampered(|b| put_u64(b, big + SIZE, u64::MAX)),
    );
    expect(
        r"data\Sub\big.bin",
        tampered(|b| put_u64(b, big + DATA_OFFSET, big_offset + 4096)),
    );
    // Overlap: the next file claims the previous file's slot.
    expect(
        r"data\Sub\exact.bin",
        tampered(|b| put_u64(b, exact + DATA_OFFSET, big_offset)),
    );
    // Growing a file into the next slot shifts every later slot.
    expect(
        r"data\Sub\exact.bin",
        tampered(|b| put_u64(b, big + SIZE, 4 * DATA_ALIGNMENT + 1)),
    );
    // The last slot cannot run past the package.
    expect(
        r"data\Sub\exact.bin",
        tampered(|b| put_u64(b, exact + SIZE, DATA_ALIGNMENT + 1)),
    );
    expect(
        "empty.txt",
        tampered(|b| put_u64(b, empty + DATA_OFFSET, big_offset)),
    );
}

#[test]
fn growing_a_file_within_its_slot_is_caught_by_content_verification() {
    let mut bytes = build(&sample());
    let big = field(&bytes, r"data\Sub\big.bin", 0);
    let id = id_of(&bytes, r"data\Sub\big.bin");
    put_u64(&mut bytes, big + SIZE, 200_001);
    reseal(&mut bytes);
    let package = parse(&bytes);
    assert_eq!(
        package.verify_contents(),
        [ContentError::DigestMismatch { id }]
    );
}

#[test]
fn names_must_be_valid_and_canonically_placed() {
    let bytes = build(&sample());
    let first = entry_field(0, 0);
    let names_start = to_usize(parse(&bytes).index().header().index_end())
        - to_usize(u64::from(read_u32(&bytes, 28)));
    let expect =
        |problem, result| assert_eq!(result, entry_error(&bytes, "appsettings.json", problem));

    expect(
        EntryProblem::NameSpan,
        tampered(|b| put_u32(b, first + NAME_OFFSET, 1)),
    );
    expect(
        EntryProblem::NameSpan,
        tampered(|b| {
            b[first + NAME_LEN..first + NAME_LEN + 2].copy_from_slice(&5000_u16.to_le_bytes());
        }),
    );
    expect(
        EntryProblem::InvalidName(LogicalNameError::EmptyComponent),
        tampered(|b| {
            b[first + NAME_LEN..first + NAME_LEN + 2].copy_from_slice(&0_u16.to_le_bytes());
        }),
    );
    expect(
        EntryProblem::InvalidName(LogicalNameError::AlternateDataStream),
        tampered(|b| b[names_start + 2] = b':'),
    );
    expect(
        EntryProblem::InvalidName(LogicalNameError::InvalidCharacter(0x5C)),
        tampered(|b| b[names_start + 2] = b'\\'),
    );
    expect(
        EntryProblem::InvalidName(LogicalNameError::TrailingDotOrSpace),
        tampered(|b| b[names_start + 30] = b' '),
    );
}

#[test]
fn over_long_components_and_paths_are_rejected() {
    // Two 200-unit names; claiming 256 units for the first reads into the second.
    let mut bytes = build(&[file(&"a".repeat(200), b""), file(&"b".repeat(200), b"")]);
    bytes[entry_field(0, NAME_LEN)..][..2].copy_from_slice(&256_u16.to_le_bytes());
    reseal(&mut bytes);
    assert_eq!(
        Package::parse(&bytes).map(|_| ()),
        Err(FormatError::Entry {
            id: 0,
            problem: EntryProblem::InvalidName(LogicalNameError::ComponentTooLong)
        })
    );

    // A chain whose deepest path has the maximum length, then one unit more.
    let segment = "d".repeat(255);
    let mut items = Vec::new();
    let mut path = String::new();
    for _ in 0..127 {
        if !path.is_empty() {
            path.push('\\');
        }
        path.push_str(&segment);
        items.push(dir(&path));
    }
    items.push(file(&format!(r"{path}\{}", "f".repeat(254)), b""));
    let mut bytes = build(&items);
    assert!(Package::parse(&bytes).is_ok());
    let header = *parse(&bytes).index().header();
    let last = header.entry_count() - 1;
    let index_end = to_usize(header.index_end());
    // Lengthen the last name (the last in the name table) into the zero padding.
    bytes[index_end] = b'f';
    bytes[entry_field(last, NAME_LEN)..][..2].copy_from_slice(&255_u16.to_le_bytes());
    let names_len = read_u32(&bytes, 28);
    put_u32(&mut bytes, 28, names_len + 2);
    reseal(&mut bytes);
    assert_eq!(
        Package::parse(&bytes).map(|_| ()),
        Err(FormatError::Entry {
            id: last,
            problem: EntryProblem::PathTooLong
        })
    );
}

#[test]
fn kinds_flags_attributes_and_unused_fields_are_checked() {
    let bytes = build(&sample());
    let file_at = field(&bytes, "appsettings.json", 0);
    let dir_at = field(&bytes, "data", 0);
    let file_error = |problem| entry_error(&bytes, "appsettings.json", problem);
    let dir_error = |problem| entry_error(&bytes, "data", problem);

    for kind in [0, 3, 0xFF] {
        assert_eq!(
            tampered(|b| b[file_at + KIND] = kind),
            file_error(EntryProblem::UnknownKind(kind))
        );
    }
    assert_eq!(
        tampered(|b| b[file_at + FLAGS] = 0x4),
        file_error(EntryProblem::InvalidFlags(0x4))
    );
    assert_eq!(
        tampered(|b| b[dir_at + FLAGS] = 0x1),
        dir_error(EntryProblem::InvalidFlags(0x1))
    );
    for bits in [0x10, 0x80, 0x400] {
        assert_eq!(
            tampered(|b| put_u32(b, file_at + ATTRIBUTES, bits)),
            file_error(EntryProblem::InvalidAttributes(bits))
        );
    }
    assert_eq!(
        tampered(|b| put_u32(b, file_at + CHILD_COUNT, 1)),
        file_error(EntryProblem::NonZeroField)
    );
    assert_eq!(
        tampered(|b| put_u64(b, dir_at + SIZE, 1)),
        dir_error(EntryProblem::NonZeroField)
    );
    assert_eq!(
        tampered(|b| b[dir_at + DIGEST] = 1),
        dir_error(EntryProblem::NonZeroField)
    );
}

#[test]
fn the_tree_must_be_breadth_first_with_consistent_parents() {
    let bytes = build(&sample());
    let data = field(&bytes, "data", 0);
    let sub = field(&bytes, r"data\Sub", 0);
    let empty = field(&bytes, "empty", 0);
    let theme = field(&bytes, r"data\主题.json", 0);
    let data_id = id_of(&bytes, "data");

    assert_eq!(
        tampered(|b| put_u32(b, entry_field(0, PARENT), data_id)),
        entry_error(&bytes, "appsettings.json", EntryProblem::Parent)
    );
    // A parent that is a file, a later entry, or itself.
    for parent in [
        0,
        id_of(&bytes, r"data\Sub\big.bin"),
        id_of(&bytes, r"data\主题.json"),
    ] {
        assert_eq!(
            tampered(|b| put_u32(b, theme + PARENT, parent)),
            entry_error(&bytes, r"data\主题.json", EntryProblem::Parent),
            "{parent}"
        );
    }
    // A directory whose range does not contain the child.
    assert_eq!(
        tampered(|b| put_u32(b, theme + PARENT, id_of(&bytes, "empty"))),
        entry_error(&bytes, r"data\主题.json", EntryProblem::Parent)
    );
    assert_eq!(
        tampered(|b| {
            let first = read_u32(b, data + FIRST_CHILD);
            put_u32(b, data + FIRST_CHILD, first + 1);
        }),
        entry_error(&bytes, "data", EntryProblem::ChildRange)
    );
    assert_eq!(
        tampered(|b| put_u32(b, data + CHILD_COUNT, 100)),
        entry_error(&bytes, "data", EntryProblem::ChildRange)
    );
    // An empty directory stealing a child shifts the next directory's range.
    assert_eq!(
        tampered(|b| put_u32(b, empty + CHILD_COUNT, 1)),
        entry_error(&bytes, r"data\Sub", EntryProblem::ChildRange)
    );
    assert_eq!(
        tampered(|b| put_u32(b, sub + CHILD_COUNT, 1)),
        entry_error(&bytes, r"data\Sub\exact.bin", EntryProblem::Parent)
    );
    // Fewer root children shifts where the first directory's children must start.
    assert_eq!(
        tampered(|b| put_u32(b, 24, 5)),
        entry_error(&bytes, "data", EntryProblem::ChildRange)
    );
}

#[test]
fn siblings_must_be_strictly_ordered() {
    let bytes = build(&[file("a", b""), file("b", b"")]);
    let names_start = to_usize(parse(&bytes).index().header().index_end()) - 4;
    let parse_with = |first: u8, second: u8| {
        let mut copy = bytes.clone();
        copy[names_start] = first;
        copy[names_start + 2] = second;
        reseal(&mut copy);
        Package::parse(&copy).map(|_| ())
    };
    let not_sorted = Err(FormatError::Entry {
        id: 1,
        problem: EntryProblem::NotSorted,
    });
    assert_eq!(parse_with(b'b', b'a'), not_sorted);
    assert_eq!(parse_with(b'a', b'A'), not_sorted);
    assert_eq!(parse_with(b'a', b'a'), not_sorted);
    assert!(parse_with(b'A', b'b').is_ok());
}

#[test]
fn unused_names_and_length_mismatches_are_rejected() {
    assert_eq!(
        tampered(|b| {
            let names_len = read_u32(b, 28);
            put_u32(b, 28, names_len + 2);
        }),
        Err(FormatError::UnusedNames)
    );
    let bytes = build(&sample());
    let len = bytes.len() as u64;
    assert_eq!(
        tampered(|b| {
            b.resize(b.len() + to_usize(DATA_ALIGNMENT), 0);
            put_u64(b, 16, len + DATA_ALIGNMENT);
        }),
        Err(FormatError::LengthMismatch {
            declared: len + DATA_ALIGNMENT,
            expected: len
        })
    );
}

#[test]
fn single_bit_flips_never_panic() {
    let bytes = build(&[
        file("a.txt", b"alpha"),
        dir("D"),
        file(r"D\b.bin", &noise(100, 3)),
        dir(r"D\E"),
        file("z", b""),
    ]);
    let index_end = to_usize(parse(&bytes).index().header().index_end());
    let mut accepted = 0;
    for at in 0..index_end {
        for bit in 0..8 {
            let mut copy = bytes.clone();
            copy[at] ^= 1 << bit;
            assert!(Package::parse(&copy).is_err(), "{at}:{bit} unsealed");
            if declared_index_end(&copy) <= copy.len() as u64 {
                reseal(&mut copy);
            }
            if let Ok(package) = Package::parse(&copy) {
                accepted += 1;
                exercise(&package);
            }
        }
    }
    // Times, attribute bits and digests are free-form, so some flips stay valid.
    assert!(accepted > 0);
}

fn exercise(package: &Package<'_>) {
    let index = package.index();
    for entry in index.entries() {
        let path = entry.path();
        assert!(matches!(index.find(&path), Lookup::Entry(found) if found.id() == entry.id()));
        let _ = package.data(&entry);
        if let Some(directory) = entry.as_directory() {
            assert_eq!(directory.iter().count(), directory.len() as usize);
        }
    }
    let _ = package.verify_contents();
}
