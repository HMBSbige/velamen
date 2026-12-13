use std::fs::File;

use velamen_format::{
    DATA_ALIGNMENT, Descriptor, DescriptorError, FormatError, HEADER_LEN, MAX_FILE_LEN,
    PlacementError,
};
use velamen_runtime::{LoadError, PackageFile, Region, open_backing};
use velamen_testkit::Scratch;
use velamen_testkit::package::{Data, Product, write_product};

use crate::common::{Counting, id_of, sample, to_usize};

const PREFIX: u64 = 3 * DATA_ALIGNMENT;
const TRAILER: u64 = 3000;

fn product(scratch: &Scratch) -> Product {
    write_product(&scratch.path("product.exe"), PREFIX, &sample(), TRAILER)
}

fn load(product: &Product, region: Region) -> Result<PackageFile<File>, LoadError> {
    PackageFile::load(open_backing(&product.path).unwrap(), region)
}

#[test]
fn a_package_loads_alone_or_inside_a_product() {
    let scratch = Scratch::new("load-places");
    let plain = write_product(&scratch.path("plain.vlmn"), 0, &sample(), 0);
    let file = load(&plain, Region::At(0)).unwrap();
    let reader = file.mount().unwrap();
    assert_eq!(reader.index().header().package_len(), plain.package_len());
    assert_eq!(
        reader.index().header().package_len(),
        plain.bytes().len() as u64
    );

    let product = product(&scratch);
    for region in [Region::At(PREFIX), Region::Recorded(product.descriptor)] {
        let file = load(&product, region).unwrap();
        assert_eq!(file.offset(), PREFIX);
        let reader = file.mount().unwrap();
        assert_eq!(
            reader.index().header().index_digest(),
            product.descriptor.index_digest
        );
        assert_eq!(reader.index().entries().count(), sample().len());
    }
}

#[test]
fn loading_and_lookups_read_only_the_header_and_index() {
    let scratch = Scratch::new("load-reads");
    let product = product(&scratch);
    let file = PackageFile::load(
        Counting::new(open_backing(&product.path).unwrap()),
        Region::Recorded(product.descriptor),
    )
    .unwrap();
    let reader = file.mount().unwrap();
    let index_end = reader.index().header().index_end();
    assert_eq!(file.backing().bytes(), index_end);
    assert!(file.backing().largest_request() <= index_end);

    for item in &product.items {
        let entry = reader
            .index()
            .entry(id_of(reader.index(), item.path))
            .unwrap();
        assert_eq!(entry.size(), item.data.as_ref().map_or(0, Data::len));
        assert!(entry.last_write_time() > 0);
    }
    assert_eq!(file.backing().bytes(), index_end);
}

#[test]
fn the_region_must_hold_the_recorded_package() {
    let scratch = Scratch::new("load-region");
    let product = product(&scratch);
    let file_len = product.bytes().len() as u64;
    let fails = |region| load(&product, region).unwrap_err();

    assert!(matches!(
        fails(Region::At(0)),
        LoadError::Format(FormatError::BadMagic)
    ));
    assert!(matches!(
        fails(Region::At(PREFIX + DATA_ALIGNMENT)),
        LoadError::Format(FormatError::BadMagic)
    ));
    assert!(matches!(
        fails(Region::At(PREFIX + 0x1000)),
        LoadError::Placement(PlacementError::Misaligned { offset }) if offset == PREFIX + 0x1000
    ));
    assert!(matches!(
        fails(Region::At(MAX_FILE_LEN)),
        LoadError::Placement(PlacementError::TooLarge)
    ));
    assert!(matches!(
        fails(Region::At(u64::MAX - (DATA_ALIGNMENT - 1))),
        LoadError::Placement(PlacementError::TooLarge)
    ));
    assert!(matches!(
        fails(Region::At(file_len.next_multiple_of(DATA_ALIGNMENT))),
        LoadError::Format(FormatError::Truncated)
    ));

    let recorded = product.descriptor;
    // A truncated recorded region must not borrow header bytes from the next region.
    let backing = Counting::new(open_backing(&product.path).unwrap());
    let short = Descriptor {
        package_len: HEADER_LEN as u64 - 1,
        ..recorded
    };
    assert!(matches!(
        PackageFile::load(&backing, Region::Recorded(short)),
        Err(LoadError::Format(FormatError::Truncated))
    ));
    assert_eq!(backing.bytes(), 0);

    for descriptor in [
        Descriptor {
            index_digest: [0; 32],
            ..recorded
        },
        Descriptor {
            package_len: recorded.package_len - DATA_ALIGNMENT,
            ..recorded
        },
    ] {
        assert!(matches!(
            fails(Region::Recorded(descriptor)),
            LoadError::Descriptor(DescriptorError::PackageMismatch)
        ));
    }
    let elsewhere = Descriptor {
        package_offset: 0,
        ..recorded
    };
    assert!(matches!(
        fails(Region::Recorded(elsewhere)),
        LoadError::Format(FormatError::BadMagic)
    ));
}

#[test]
fn a_backing_shorter_than_the_package_fails_to_load() {
    let scratch = Scratch::new("load-truncated");
    let product = product(&scratch);
    let bytes = product.bytes();
    let reader_index_end = {
        let file = load(&product, Region::At(PREFIX)).unwrap();
        file.mount().unwrap().index().header().index_end()
    };
    let package_end = PREFIX + product.package_len();
    for cut in [
        PREFIX + 10,
        PREFIX + HEADER_LEN as u64 + 5,
        PREFIX + reader_index_end - 1,
        PREFIX + reader_index_end,
        package_end - 1,
    ] {
        product.rewrite(&bytes[..to_usize(cut)]);
        for region in [Region::At(PREFIX), Region::Recorded(product.descriptor)] {
            assert!(
                matches!(
                    load(&product, region),
                    Err(LoadError::Format(FormatError::Truncated))
                ),
                "cut at {cut}"
            );
        }
    }
    // Without the certificate table that followed it, the package is whole.
    product.rewrite(&bytes[..to_usize(package_end)]);
    load(&product, Region::Recorded(product.descriptor))
        .unwrap()
        .mount()
        .unwrap();
}

#[test]
fn a_header_claiming_a_huge_index_is_not_read() {
    let scratch = Scratch::new("load-huge");
    let product = product(&scratch);
    let mut bytes = product.bytes();
    let header = to_usize(PREFIX);
    // 16 Mi entries (a 1.4 GiB index) in a 3.75 GiB package: consistent, but larger than the
    // backing.
    bytes[header + 12..header + 16].copy_from_slice(&0x0100_0000_u32.to_le_bytes());
    bytes[header + 16..header + 24].copy_from_slice(&0xF000_0000_u64.to_le_bytes());
    product.rewrite(&bytes);

    let backing = Counting::new(open_backing(&product.path).unwrap());
    let error = PackageFile::load(&backing, Region::At(PREFIX)).unwrap_err();
    assert!(matches!(error, LoadError::Format(FormatError::Truncated)));
    assert_eq!(backing.bytes(), HEADER_LEN as u64);
}

#[test]
fn a_damaged_index_fails_to_mount() {
    let scratch = Scratch::new("load-damaged");
    let product = product(&scratch);
    let original = product.bytes();
    let index_end = {
        let file = load(&product, Region::At(PREFIX)).unwrap();
        file.mount().unwrap().index().header().index_end()
    };
    // A byte of the recorded digest, of an entry record, and of the name table.
    for at in [40, HEADER_LEN as u64 + 33, index_end - 1] {
        let mut bytes = original.clone();
        bytes[to_usize(PREFIX + at)] ^= 0x01;
        product.rewrite(&bytes);
        let file = load(&product, Region::At(PREFIX)).unwrap();
        assert!(
            matches!(
                file.mount(),
                Err(LoadError::Format(FormatError::IndexDigestMismatch))
            ),
            "byte {at}"
        );
    }
}
