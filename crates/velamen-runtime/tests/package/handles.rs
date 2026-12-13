use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::sync::Mutex;
use std::thread;

use velamen_format::DATA_ALIGNMENT;
use velamen_runtime::{Backing, PackageFile, PackageReader, ReadError, Region, open_backing};
use velamen_testkit::Scratch;
use velamen_testkit::package::{Data, Item, Product, dir, file, word_offset, words, write_product};
use velamen_vfs::{Error, FileObject, access};

use crate::common::{Flaky, INJECTED, load, load_shared, open, sample, to_usize, vfs};

fn read_file<B: Backing>(
    reader: &PackageReader<'_, B>,
    file: &FileObject<'_>,
    capacity: usize,
    overlapped_offset: Option<u64>,
) -> Result<Vec<u8>, ReadError> {
    let mut buf = vec![0; capacity];
    let read = reader.read_file(file, &mut buf, overlapped_offset)?;
    buf.truncate(read);
    Ok(buf)
}

fn product(scratch: &Scratch, name: &str, items: &[Item]) -> Product {
    write_product(&scratch.path(name), DATA_ALIGNMENT, items, 100)
}

fn load_flaky(product: &Product, chunk: usize) -> PackageFile<Flaky> {
    PackageFile::load(
        Flaky::new(open_backing(&product.path).unwrap(), chunk),
        Region::Recorded(product.descriptor),
    )
    .unwrap()
}

fn injected(result: &Result<Vec<u8>, ReadError>) -> bool {
    matches!(result, Err(ReadError::Io(error)) if error.kind() == INJECTED)
}

#[test]
fn reads_follow_the_handle_position() {
    let scratch = Scratch::new("handle-position");
    let product = product(&scratch, "product.exe", &sample());
    let package = load(&product);
    let reader = package.mount().unwrap();
    let vfs = vfs(*reader.index());
    let data = product.item(r"data\big.bin").data();
    let size = data.len();
    let file = open(&vfs, r"data\big.bin", access::GENERIC_READ);

    let mut sequential = Vec::new();
    loop {
        let chunk = read_file(&reader, &file, 70_000, None).unwrap();
        if chunk.is_empty() {
            break;
        }
        sequential.extend(chunk);
    }
    assert_eq!(sequential, data.slice(0..size));
    assert_eq!(file.position(), size);
    assert_eq!(read_file(&reader, &file, 10, None).unwrap(), []);
    assert_eq!(file.position(), size);

    assert_eq!(
        read_file(&reader, &file, 100, Some(1000)).unwrap(),
        data.slice(1000..1100)
    );
    assert_eq!(file.position(), 1100);
    assert_eq!(
        read_file(&reader, &file, 100, None).unwrap(),
        data.slice(1100..1200)
    );
    for offset in [size, size + 1] {
        assert!(matches!(
            read_file(&reader, &file, 10, Some(offset)),
            Err(ReadError::Vfs(Error::EndOfFile))
        ));
    }
    assert_eq!(file.position(), 1200);
    assert_eq!(file.set_position(i64::try_from(size - 5).unwrap()), Ok(()));
    assert_eq!(
        read_file(&reader, &file, 100, None).unwrap(),
        data.slice(size - 5..size)
    );

    let empty = open(&vfs, r"data\empty.txt", access::GENERIC_READ);
    assert_eq!(read_file(&reader, &empty, 10, None).unwrap(), []);
    assert!(matches!(
        read_file(&reader, &empty, 10, Some(0)),
        Err(ReadError::Vfs(Error::EndOfFile))
    ));
}

#[test]
fn handles_without_read_access_cannot_read() {
    let scratch = Scratch::new("handle-access");
    let product = product(&scratch, "product.exe", &sample());
    let package = load(&product);
    let reader = package.mount().unwrap();
    let vfs = vfs(*reader.index());
    let file = open(&vfs, "ten.bin", access::FILE_READ_ATTRIBUTES);
    assert!(matches!(
        read_file(&reader, &file, 10, None),
        Err(ReadError::Vfs(Error::AccessDenied))
    ));
    assert_eq!(file.position(), 0);
}

#[test]
fn separate_opens_have_their_own_positions() {
    let scratch = Scratch::new("handle-separate");
    let product = product(&scratch, "product.exe", &sample());
    let package = load(&product);
    let reader = package.mount().unwrap();
    let vfs = vfs(*reader.index());
    let data = product.item(r"data\exact.bin").data();
    let first = open(&vfs, r"data\exact.bin", access::GENERIC_READ);
    let second = open(&vfs, r"data\exact.bin", access::GENERIC_READ);
    for step in 0..4_u64 {
        let range = step * 1000..(step + 1) * 1000;
        assert_eq!(
            read_file(&reader, &first, 1000, None).unwrap(),
            data.slice(range.clone())
        );
        assert_eq!(
            read_file(&reader, &second, 1000, None).unwrap(),
            data.slice(range)
        );
    }
    assert_eq!((first.position(), second.position()), (4000, 4000));
}

#[test]
fn handles_of_another_package_are_refused() {
    let scratch = Scratch::new("handle-foreign");
    let ours = product(&scratch, "ours.exe", &sample());
    let theirs = product(
        &scratch,
        "theirs.exe",
        &[
            file("appsettings.json", b"{}"),
            dir("deep"),
            dir(r"deep\er"),
            dir(r"deep\er\est"),
            dir(r"deep\er\est\down"),
            dir(r"deep\er\est\down\here"),
            dir(r"deep\er\est\down\here\now"),
            dir(r"deep\er\est\down\here\now\and"),
            dir(r"deep\er\est\down\here\now\and\then"),
            dir(r"deep\er\est\down\here\now\and\then\some"),
            words(
                r"deep\er\est\down\here\now\and\then\some\far.bin",
                300_000,
                1,
            ),
        ],
    );
    let our_package = load(&ours);
    let our_reader = our_package.mount().unwrap();
    let their_package = load(&theirs);
    let their_reader = their_package.mount().unwrap();
    let their_vfs = vfs(*their_reader.index());

    let same_name = open(&their_vfs, "appsettings.json", access::GENERIC_READ);
    let far = open(
        &their_vfs,
        r"deep\er\est\down\here\now\and\then\some\far.bin",
        access::GENERIC_READ,
    );
    assert!(far.entry().id() >= our_reader.index().header().entry_count());
    for file in [&same_name, &far] {
        assert!(matches!(
            read_file(&our_reader, file, 1 << 20, None),
            Err(ReadError::ForeignEntry)
        ));
        assert!(matches!(
            read_file(&our_reader, file, 1 << 20, Some(0)),
            Err(ReadError::ForeignEntry)
        ));
        assert_eq!(file.position(), 0);
    }
    assert_eq!(
        read_file(&their_reader, &same_name, 10, None).unwrap(),
        b"{}"
    );
    let far_data = theirs
        .item(r"deep\er\est\down\here\now\and\then\some\far.bin")
        .data();
    assert_eq!(
        read_file(&their_reader, &far, to_usize(far_data.len()) + 1, None).unwrap(),
        far_data.slice(0..far_data.len())
    );
}

/// Identity is the copy of the index: a second load of the same product is another package, a
/// second mount of one load is not.
#[test]
fn handles_of_a_package_with_the_same_layout_are_refused() {
    let scratch = Scratch::new("handle-twin");
    let ours = product(
        &scratch,
        "ours.exe",
        &[
            dir("a"),
            file(r"a\f.txt", b"ours: 0123"),
            file("g.bin", b"ours"),
        ],
    );
    let other_contents = product(
        &scratch,
        "contents.exe",
        &[
            dir("a"),
            file(r"a\f.txt", b"THEIRS9876"),
            file("g.bin", b"them"),
        ],
    );
    let other_parent = product(
        &scratch,
        "parent.exe",
        &[
            dir("b"),
            file(r"b\f.txt", b"elsewhere!"),
            file("g.bin", b"else"),
        ],
    );
    let our_package = load(&ours);
    let our_reader = our_package.mount().unwrap();
    for (twin, nested) in [(&other_contents, r"a\f.txt"), (&other_parent, r"b\f.txt")] {
        let package = load(twin);
        let reader = package.mount().unwrap();
        let vfs = vfs(*reader.index());
        for path in [nested, "g.bin"] {
            let file = open(&vfs, path, access::GENERIC_READ);
            let own = our_reader.index().entry(file.entry().id()).unwrap();
            assert_eq!(own.name(), file.entry().name(), "{path}");
            assert_eq!(own.data_range(), file.entry().data_range(), "{path}");
            for overlapped_offset in [None, Some(0)] {
                let result = read_file(&our_reader, &file, 100, overlapped_offset);
                assert!(
                    matches!(result, Err(ReadError::ForeignEntry)),
                    "{path}: {result:?}"
                );
            }
            assert_eq!(file.position(), 0);
        }
    }

    let again = load(&ours);
    let again_reader = again.mount().unwrap();
    let again_vfs = vfs(*again_reader.index());
    let file = open(&again_vfs, "g.bin", access::GENERIC_READ);
    assert!(matches!(
        read_file(&our_reader, &file, 100, None),
        Err(ReadError::ForeignEntry)
    ));
    assert_eq!(read_file(&again_reader, &file, 100, None).unwrap(), b"ours");

    let remount = our_package.mount().unwrap();
    let remount_vfs = vfs(*remount.index());
    let file = open(&remount_vfs, "g.bin", access::GENERIC_READ);
    assert_eq!(read_file(&our_reader, &file, 100, None).unwrap(), b"ours");
}

#[test]
fn a_failed_read_does_not_move_the_position() {
    let scratch = Scratch::new("handle-failure");
    let product = product(&scratch, "product.exe", &sample());
    let package = load_flaky(&product, usize::MAX);
    let backing = package.backing();
    let reader = package.mount().unwrap();
    let vfs = vfs(*reader.index());
    let data = product.item(r"data\big.bin").data();
    let file = open(&vfs, r"data\big.bin", access::GENERIC_READ);

    assert_eq!(
        read_file(&reader, &file, 1000, None).unwrap(),
        data.slice(0..1000)
    );
    backing.fail_next(1);
    assert!(injected(&read_file(&reader, &file, 1000, None)));
    assert_eq!(file.position(), 1000);
    assert_eq!(
        read_file(&reader, &file, 1000, None).unwrap(),
        data.slice(1000..2000)
    );

    backing.fail_next(1);
    assert!(injected(&read_file(&reader, &file, 100, Some(5000))));
    assert_eq!(file.position(), 2000);
    assert_eq!(
        read_file(&reader, &file, 100, Some(5000)).unwrap(),
        data.slice(5000..5100)
    );
    assert_eq!(file.position(), 5100);
    assert_eq!(backing.failures(), 2);
}

#[test]
fn short_backing_reads_complete_and_a_failure_midway_does_not_move() {
    let scratch = Scratch::new("handle-short");
    let product = product(&scratch, "product.exe", &sample());
    let package = load_flaky(&product, 333);
    let backing = package.backing();
    let reader = package.mount().unwrap();
    let vfs = vfs(*reader.index());
    let data = product.item(r"data\big.bin").data();
    let file = open(&vfs, r"data\big.bin", access::GENERIC_READ);

    assert_eq!(
        read_file(&reader, &file, 1000, None).unwrap(),
        data.slice(0..1000)
    );
    // The third piece of the next 1000 bytes fails.
    backing.fail_every(3);
    assert!(injected(&read_file(&reader, &file, 1000, None)));
    backing.fail_every(0);
    assert_eq!(file.position(), 1000);
    assert_eq!(
        read_file(&reader, &file, 1000, None).unwrap(),
        data.slice(1000..2000)
    );
}

#[test]
fn a_backing_that_ends_early_fails_handle_reads_without_moving() {
    let scratch = Scratch::new("handle-shrunk");
    let product = product(&scratch, "product.exe", &sample());
    let package = load_shared(&product);
    let reader = package.mount().unwrap();
    let vfs = vfs(*reader.index());
    let data = product.item(r"data\big.bin").data();
    let file = open(&vfs, r"data\big.bin", access::GENERIC_READ);
    let start = file.entry().data_range().unwrap().start;

    assert_eq!(
        read_file(&reader, &file, 50, None).unwrap(),
        data.slice(0..50)
    );
    OpenOptions::new()
        .write(true)
        .open(&product.path)
        .unwrap()
        .set_len(product.descriptor.package_offset + start + 100)
        .unwrap();
    assert!(matches!(
        read_file(&reader, &file, 1000, None),
        Err(ReadError::BackingTruncated)
    ));
    assert_eq!(file.position(), 50);
    assert_eq!(
        read_file(&reader, &file, 50, None).unwrap(),
        data.slice(50..100)
    );
    assert_eq!(file.position(), 100);
}

#[test]
fn a_shared_handle_loses_no_bytes_when_reads_fail() {
    const SIZE: u64 = 600_000;
    const SEED: u64 = 0xFA11;
    const CHUNK: usize = 4096;
    let scratch = Scratch::new("handle-shared-failures");
    let product = product(&scratch, "product.exe", &[words("shared.bin", SIZE, SEED)]);
    let package = load_flaky(&product, 1500);
    let backing = package.backing();
    let reader = package.mount().unwrap();
    let vfs = vfs(*reader.index());
    let file = open(&vfs, "shared.bin", access::GENERIC_READ);
    let data = Data::Words {
        len: SIZE,
        seed: SEED,
    };
    backing.fail_every(7);

    let starts = Mutex::new(Vec::new());
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                loop {
                    let result = read_file(&reader, &file, CHUNK, None);
                    if injected(&result) {
                        continue;
                    }
                    let chunk = result.unwrap();
                    if chunk.is_empty() {
                        break;
                    }
                    let start = word_offset(SEED, &chunk);
                    assert_eq!(chunk, data.slice(start..start + CHUNK as u64));
                    starts.lock().unwrap().push(start);
                }
            });
        }
    });
    assert!(backing.failures() > 0);
    let starts = starts.into_inner().unwrap();
    let unique: BTreeSet<u64> = starts.iter().copied().collect();
    assert_eq!(starts.len(), unique.len());
    assert!(unique.iter().copied().eq((0..SIZE).step_by(CHUNK)));
    assert_eq!(file.position(), SIZE);
}
