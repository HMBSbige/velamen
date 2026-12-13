use std::fs::{self, File, OpenOptions};

use velamen_format::DATA_ALIGNMENT;
use velamen_runtime::open_backing;
use velamen_testkit::Scratch;
use velamen_testkit::package::{file, write_product};

use crate::common::{id_of, load, read_at, sample, sharing_violation};

#[test]
fn an_open_backing_keeps_writers_out() {
    let scratch = Scratch::new("backing-writers");
    let product = write_product(&scratch.path("product.exe"), 0, &sample(), 0);
    let backing = open_backing(&product.path).unwrap();
    assert!(sharing_violation(
        OpenOptions::new().write(true).open(&product.path)
    ));
    assert!(sharing_violation(
        OpenOptions::new().append(true).open(&product.path)
    ));
    File::open(&product.path).unwrap();
    open_backing(&product.path).unwrap();
    drop(backing);
    OpenOptions::new().write(true).open(&product.path).unwrap();
}

#[test]
fn no_backing_opens_while_a_writer_exists() {
    let scratch = Scratch::new("backing-writer-first");
    let product = write_product(&scratch.path("product.exe"), 0, &sample(), 0);
    let writer = OpenOptions::new().write(true).open(&product.path).unwrap();
    assert!(sharing_violation(open_backing(&product.path)));
    drop(writer);
    open_backing(&product.path).unwrap();
}

#[test]
fn renaming_or_replacing_the_file_does_not_change_what_is_read() {
    let scratch = Scratch::new("backing-rename");
    let path = scratch.path("product.exe");
    let product = write_product(&path, DATA_ALIGNMENT, &sample(), 0);
    let package = load(&product);
    let reader = package.mount().unwrap();
    let id = id_of(reader.index(), "ten.bin");

    let moved = scratch.path("old.exe");
    fs::rename(&path, &moved).unwrap();
    write_product(&path, DATA_ALIGNMENT, &[file("ten.bin", b"replaced!!")], 0);
    assert_eq!(read_at(&reader, id, 0, 100), (1..=10).collect::<Vec<u8>>());
    fs::remove_file(&moved).unwrap();
    assert_eq!(read_at(&reader, id, 0, 100), (1..=10).collect::<Vec<u8>>());
}
