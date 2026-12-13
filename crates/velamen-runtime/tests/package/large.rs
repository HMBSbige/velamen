use velamen_format::Lookup;
use velamen_runtime::{PackageFile, Region, open_backing};
use velamen_testkit::package::{Data, file, words, write_product};
use velamen_testkit::{Scratch, utf16};
use velamen_vfs::access;

use crate::common::{Counting, open, to_usize, vfs};

const SIZE: u64 = 256 << 20;
const SEED: u64 = 0x256;
const TAIL: u64 = 4096;

#[test]
fn the_tail_of_a_256_mib_file_costs_4_kib_of_reads() {
    let scratch = Scratch::new("large-tail");
    let product = write_product(
        &scratch.path("product.exe"),
        0,
        &[
            file("before.txt", b"before"),
            words("large.bin", SIZE, SEED),
            file("zz.txt", b"after"),
        ],
        0,
    );
    let data = Data::Words {
        len: SIZE,
        seed: SEED,
    };
    let expected = data.slice(SIZE - TAIL..SIZE);

    let package = PackageFile::load(
        Counting::new(open_backing(&product.path).unwrap()),
        Region::Recorded(product.descriptor),
    )
    .unwrap();
    let backing = package.backing();
    let reader = package.mount().unwrap();
    let index_end = reader.index().header().index_end();
    let Lookup::Entry(entry) = reader.index().find(&utf16("LARGE.BIN")) else {
        panic!("large.bin is missing");
    };
    assert_eq!(entry.size(), SIZE);
    let vfs = vfs(*reader.index());
    let handle = open(&vfs, "large.bin", access::GENERIC_READ);
    assert_eq!(handle.info().size, SIZE);
    assert_eq!(backing.bytes(), index_end);

    let mut tail = vec![0; to_usize(TAIL)];
    assert_eq!(
        reader.read_at(entry.id(), SIZE - TAIL, &mut tail).unwrap(),
        to_usize(TAIL)
    );
    assert_eq!(tail, expected);
    assert_eq!(backing.bytes(), index_end + TAIL);

    let mut buf = vec![0; 1 << 20];
    assert_eq!(
        handle.set_position(i64::try_from(SIZE - TAIL).unwrap()),
        Ok(())
    );
    assert_eq!(
        reader.read_file(&handle, &mut buf, None).unwrap(),
        to_usize(TAIL)
    );
    assert_eq!(buf[..to_usize(TAIL)], expected);
    assert_eq!(backing.bytes(), index_end + 2 * TAIL);
    assert!(backing.largest_request() <= index_end.max(TAIL));
}
