use std::fs::OpenOptions;
use std::thread;

use velamen_format::{ContentError, DATA_ALIGNMENT, Package};
use velamen_runtime::{PackageFile, ReadError, Region, open_backing};
use velamen_testkit::Scratch;
use velamen_testkit::package::{Data, Product, write_product};

use crate::common::{
    Counting, SENTINEL, XorShift, id_of, load, load_shared, read_at, sample, to_usize,
};

const PREFIX: u64 = 2 * DATA_ALIGNMENT;

fn product(scratch: &Scratch) -> Product {
    write_product(&scratch.path("product.exe"), PREFIX, &sample(), 5000)
}

fn files(product: &Product) -> impl Iterator<Item = (&'static str, &Data)> {
    product
        .items
        .iter()
        .filter_map(|item| Some((item.path, item.data.as_ref()?)))
}

/// Up to two slots past the file: never the next file, its padding or the filler after the
/// package.
#[test]
fn reads_return_exactly_the_requested_part_of_one_file() {
    let scratch = Scratch::new("read-exact");
    let product = product(&scratch);
    let file = load(&product);
    let reader = file.mount().unwrap();
    for (path, data) in files(&product) {
        let id = id_of(reader.index(), path);
        let size = data.len();
        let offsets = [
            0,
            1,
            size / 2,
            size.saturating_sub(1),
            size,
            size + 1,
            u64::MAX,
        ];
        let capacities = [0, 1, 7, 4096, to_usize(size) + 2 * 0x1_0000];
        for offset in offsets {
            for capacity in capacities {
                let expected = data.slice(offset..offset.saturating_add(capacity as u64));
                assert_eq!(
                    read_at(&reader, id, offset, capacity),
                    expected,
                    "{path} at {offset}, {capacity} bytes"
                );
            }
        }
    }
}

#[test]
fn empty_reads_do_not_touch_the_backing() {
    let scratch = Scratch::new("read-empty");
    let product = product(&scratch);
    let backing = Counting::new(open_backing(&product.path).unwrap());
    let file = PackageFile::load(&backing, Region::At(PREFIX)).unwrap();
    let reader = file.mount().unwrap();
    let loaded = backing.bytes();
    let empty = id_of(reader.index(), r"data\empty.txt");
    let ten = id_of(reader.index(), "ten.bin");
    for (id, offset, capacity) in [
        (empty, 0, 100),
        (empty, 5, 100),
        (ten, 10, 100),
        (ten, 11, 100),
        (ten, u64::MAX, 100),
        (ten, 0, 0),
    ] {
        assert_eq!(read_at(&reader, id, offset, capacity), []);
    }
    assert_eq!(backing.bytes(), loaded);
}

#[test]
fn only_file_entries_of_this_package_can_be_read() {
    let scratch = Scratch::new("read-ids");
    let product = product(&scratch);
    let file = PackageFile::load(open_backing(&product.path).unwrap(), Region::At(PREFIX)).unwrap();
    let reader = file.mount().unwrap();
    let count = reader.index().header().entry_count();
    for id in [id_of(reader.index(), "data"), count, u32::MAX] {
        assert!(matches!(
            reader.read_at(id, 0, &mut [0; 16]),
            Err(ReadError::NoFile(bad)) if bad == id
        ));
    }
}

#[test]
fn reads_do_not_verify_data_but_verify_does() {
    let scratch = Scratch::new("read-corrupt");
    let product = product(&scratch);
    let at = {
        let file =
            PackageFile::load(open_backing(&product.path).unwrap(), Region::At(PREFIX)).unwrap();
        let reader = file.mount().unwrap();
        let entry = reader
            .index()
            .entry(id_of(reader.index(), r"data\big.bin"))
            .unwrap();
        (entry.id(), entry.data_range().unwrap().start + 1000)
    };
    let mut bytes = product.bytes();
    bytes[to_usize(PREFIX + at.1)] ^= 0xFF;
    product.rewrite(&bytes);

    let file = load(&product);
    let reader = file.mount().unwrap();
    let expected = product.item(r"data\big.bin").data().slice(990..1010);
    let read = read_at(&reader, at.0, 990, 20);
    assert_eq!(read[..10], expected[..10]);
    assert_eq!(read[10], expected[10] ^ 0xFF);
    assert_eq!(read[11..], expected[11..]);

    let start = to_usize(PREFIX);
    let package = Package::parse(&bytes[start..start + to_usize(product.package_len())]).unwrap();
    assert_eq!(
        package.verify_contents(),
        [ContentError::DigestMismatch { id: at.0 }]
    );
}

#[test]
fn a_backing_truncated_after_loading_fails_reads_without_panicking() {
    let scratch = Scratch::new("read-shrunk");
    let product = product(&scratch);
    let file = load_shared(&product);
    let reader = file.mount().unwrap();
    let big = id_of(reader.index(), r"data\big.bin");
    let ten = id_of(reader.index(), "ten.bin");
    let data_start = reader.index().header().data_start();
    let big_start = reader
        .index()
        .entry(big)
        .unwrap()
        .data_range()
        .unwrap()
        .start;

    let writer = OpenOptions::new().write(true).open(&product.path).unwrap();
    writer.set_len(PREFIX + big_start + 100).unwrap();
    let mut buf = [SENTINEL; 1000];
    assert!(matches!(
        reader.read_at(big, 50, &mut buf),
        Err(ReadError::BackingTruncated)
    ));
    assert_eq!(
        read_at(&reader, big, 0, 100),
        product.item(r"data\big.bin").data().slice(0..100)
    );
    assert_eq!(read_at(&reader, big, 0, 0), []);
    writer.set_len(PREFIX + data_start).unwrap();
    assert!(matches!(
        reader.read_at(ten, 0, &mut buf),
        Err(ReadError::BackingTruncated)
    ));
}

#[test]
fn many_threads_read_through_one_backing() {
    const THREADS: u64 = 8;
    const READS: u64 = 1500;
    let scratch = Scratch::new("read-threads");
    let product = product(&scratch);
    let file = load(&product);
    let reader = file.mount().unwrap();
    let targets: Vec<_> = files(&product)
        .map(|(path, data)| (id_of(reader.index(), path), data))
        .collect();
    thread::scope(|scope| {
        for seed in 1..=THREADS {
            let (reader, targets) = (&reader, &targets);
            scope.spawn(move || {
                let mut random = XorShift(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
                for _ in 0..READS {
                    let (id, data) = targets[to_usize(random.below(targets.len() as u64))];
                    let offset = random.below(data.len() + 100);
                    let capacity = to_usize(random.below(70_000));
                    let expected = data.slice(offset..offset + capacity as u64);
                    assert_eq!(read_at(reader, id, offset, capacity), expected);
                }
            });
        }
    });
}
