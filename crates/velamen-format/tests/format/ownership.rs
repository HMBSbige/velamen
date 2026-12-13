use velamen_format::{DATA_ALIGNMENT, EntryKind, HEADER_LEN, Index};
use velamen_testkit::package::noise;

use crate::common::{build, dir, file, parse, sample};

#[test]
fn entries_of_a_lookalike_package_have_no_data_here() {
    let ours = build(&[
        file("a.txt", b"ours!"),
        dir("d"),
        file(r"d\f.bin", &noise(70_000, 1)),
    ]);
    let theirs = build(&[
        file("a.txt", b"THEIR"),
        dir("e"),
        file(r"e\f.bin", &noise(70_000, 2)),
    ]);
    let (ours, theirs) = (parse(&ours), parse(&theirs));
    for (own, foreign) in ours.index().entries().zip(theirs.index().entries()) {
        assert_eq!(own.id(), foreign.id());
        assert_eq!(own.data_range(), foreign.data_range());
        assert!(ours.index().owns(&own));
        assert!(!ours.index().owns(&foreign));
        if let (Some(own), Some(foreign)) = (own.as_directory(), foreign.as_directory()) {
            assert!(ours.index().owns_directory(&own));
            assert!(!ours.index().owns_directory(&foreign));
        }
        assert_eq!(ours.data(&foreign), None, "{}", foreign.name());
        assert_eq!(theirs.data(&own), None, "{}", own.name());
        assert_eq!(
            ours.data(&own).is_some(),
            own.kind() == EntryKind::File,
            "{}",
            own.name()
        );
    }
}

#[test]
fn a_foreign_entry_never_spans_entries_here() {
    let ours = build(&[
        file("a.bin", &noise(100, 1)),
        file("b.bin", &noise(100, 2)),
        file("c.bin", &noise(100, 3)),
    ]);
    let theirs = build(&[file(
        "big.bin",
        &noise(usize::try_from(3 * DATA_ALIGNMENT).unwrap() - 10, 4),
    )]);
    let (ours, theirs) = (parse(&ours), parse(&theirs));
    let big = theirs.index().entry(0).unwrap();
    let last = ours.index().entry(2).unwrap();
    assert!(big.data_range().unwrap().end > last.data_range().unwrap().start);
    assert_eq!(ours.data(&big), None);
}

#[test]
fn identity_is_the_storage_of_the_index() {
    let bytes = build(&sample());
    let package = parse(&bytes);
    let entry = package.index().entry(0).unwrap();
    let data = package.data(&entry).unwrap();

    let copy = package;
    assert!(copy.index().owns(&entry));
    assert_eq!(copy.data(&entry), Some(data));
    let reparsed = parse(&bytes);
    assert_eq!(reparsed.data(&entry), Some(data));
    assert_eq!(
        package.data(&reparsed.index().entry(0).unwrap()),
        Some(data)
    );

    let cloned = bytes.clone();
    let separate = parse(&cloned);
    let separate_entry = separate.index().entry(0).unwrap();
    assert_eq!(separate.data(&separate_entry), Some(data));
    assert!(!separate.index().owns(&entry));
    assert!(!separate.index().owns_directory(&package.index().root()));
    assert_eq!(separate.data(&entry), None);
    assert_eq!(package.data(&separate_entry), None);
}

#[test]
fn roots_of_empty_packages_are_told_apart() {
    let empty = build(&[]);
    let index = &empty[..HEADER_LEN];
    let adjacent = [index, index].concat();
    let (front, back) = adjacent.split_at(HEADER_LEN);
    let first = Index::parse(front).unwrap();
    let second = Index::parse(back).unwrap();
    assert_eq!(first.header().index_end(), HEADER_LEN as u64);
    assert!(first.root().is_empty() && second.root().is_empty());
    assert!(first.owns_directory(&first.root()));
    assert!(!first.owns_directory(&second.root()));
    assert!(!second.owns_directory(&first.root()));
    assert!(Index::parse(front).unwrap().owns_directory(&first.root()));
}
