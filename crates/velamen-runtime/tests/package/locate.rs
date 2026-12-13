use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::Path;

use velamen_format::{DATA_ALIGNMENT, Descriptor, DescriptorError, FormatError, HEADER_LEN};
use velamen_product::ProductError;
use velamen_runtime::{Backing, LoadError, PackageFile, open_backing};
use velamen_testkit::Scratch;
use velamen_testkit::package::{Item, Product, write_product};
use velamen_testkit::pe::{AMD64, Image, OPTIONAL_HEADER, Section, n32};

use crate::common::{
    Counting, Flaky, INJECTED, id_of, read_at, sample, sharing_violation, to_usize,
};

/// The first 64 KiB boundary after the image.
const PACKAGE_OFFSET: u64 = DATA_ALIGNMENT;
const SECURITY_DIRECTORY: usize = OPTIONAL_HEADER + 112 + 4 * 8;
const SECTION_TABLE: usize = OPTIONAL_HEADER + 240;
/// The header of the added section, the second.
const ADDED_SECTION: usize = SECTION_TABLE + 40;
/// The raw data of the added section, which starts with the descriptor.
const DESCRIPTOR: usize = 0x600;
/// What locating reads: the DOS header, the NT signature and file header, the optional
/// header, two section headers, and the descriptor.
const LOCATE_READS: u64 = 64 + 24 + 240 + 2 * 40 + 80;

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

fn u32_bytes(value: usize) -> [u8; 4] {
    u32::try_from(value).unwrap().to_le_bytes()
}

fn image(descriptor: &Descriptor) -> Vec<u8> {
    let mut code = vec![0; 0x50];
    code[..0x10].fill(0xC3);
    let mut image = Image::new(AMD64)
        .entry_point(0x1000)
        .with_section(
            Section::new(".text", 0x1000, code)
                .raw(0x400, 0x200)
                .characteristics(0x6000_0020),
        )
        .with_section(
            Section::new(".vlmn", 0x2000, descriptor.encode().to_vec()).raw(n32(DESCRIPTOR), 0x200),
        )
        .build();
    image.resize(to_usize(PACKAGE_OFFSET), 0);
    image
}

/// A certificate table of one `WIN_CERTIFICATE` with a stand-in for a signature.
const CERTIFICATE: [u8; 24] = *b"\x18\0\0\0\x00\x02\x02\0PKCS #7 stand-in";

fn write_exe(path: &Path, items: &[Item], signed: bool) -> Product {
    let trailer = if signed { CERTIFICATE.len() as u64 } else { 0 };
    let product = write_product(path, PACKAGE_OFFSET, items, trailer);
    let mut image = image(&product.descriptor);
    let mut file = OpenOptions::new().write(true).open(path).unwrap();
    if signed {
        let table = PACKAGE_OFFSET + product.package_len();
        put(&mut image, SECURITY_DIRECTORY, &u32_bytes(to_usize(table)));
        put(
            &mut image,
            SECURITY_DIRECTORY + 4,
            &u32_bytes(CERTIFICATE.len()),
        );
        file.seek(SeekFrom::Start(table)).unwrap();
        file.write_all(&CERTIFICATE).unwrap();
    }
    file.seek(SeekFrom::Start(0)).unwrap();
    file.write_all(&image).unwrap();
    product
}

fn locate_error(path: &Path) -> LoadError {
    PackageFile::locate(open_backing(path).unwrap()).unwrap_err()
}

#[test]
fn a_product_file_is_located_by_its_own_headers() {
    let scratch = Scratch::new("locate-found");
    for signed in [false, true] {
        let product = write_exe(&scratch.path(format!("{signed}.exe")), &sample(), signed);
        let file = PackageFile::locate(open_backing(&product.path).unwrap()).unwrap();
        assert_eq!(file.offset(), PACKAGE_OFFSET);
        assert_eq!(file.descriptor(), Some(&product.descriptor));
        let reader = file.mount().unwrap();
        assert_eq!(reader.index().entries().count(), product.items.len());
        let path = r"data\主题.json";
        let data = product.item(path).data();
        let id = id_of(reader.index(), path);
        assert_eq!(read_at(&reader, id, 0, 1000), data.slice(0..data.len()));

        let opened = PackageFile::open(&product.path).unwrap();
        assert_eq!(opened.offset(), PACKAGE_OFFSET);
        assert_eq!(opened.descriptor(), Some(&product.descriptor));
    }
}

#[test]
fn locating_reads_the_headers_the_descriptor_and_the_index_only() {
    let scratch = Scratch::new("locate-reads");
    let product = write_exe(&scratch.path("product.exe"), &sample(), true);
    let file = PackageFile::locate(Counting::new(open_backing(&product.path).unwrap())).unwrap();
    let reader = file.mount().unwrap();
    let index_end = reader.index().header().index_end();
    assert_eq!(file.backing().bytes(), LOCATE_READS + index_end);
    assert!(file.backing().largest_request() <= index_end);
    for item in &product.items {
        reader
            .index()
            .entry(id_of(reader.index(), item.path))
            .unwrap();
    }
    assert_eq!(file.backing().bytes(), LOCATE_READS + index_end);
}

#[test]
fn a_package_the_file_cannot_hold_is_neither_read_nor_allocated() {
    let scratch = Scratch::new("locate-huge");
    let product = write_exe(&scratch.path("product.exe"), &sample(), false);
    let mut bytes = product.bytes();
    // A descriptor recording a 3.75 GiB package: well-formed, but past the end of the file.
    put(&mut bytes, DESCRIPTOR + 40, &0xF000_0000_u64.to_le_bytes());
    product.rewrite(&bytes);
    let backing = Counting::new(open_backing(&product.path).unwrap());
    let error = PackageFile::locate(&backing).unwrap_err();
    assert!(
        matches!(error, LoadError::Product(ProductError::PackageOutsideFile)),
        "{error}"
    );
    assert_eq!(backing.bytes(), LOCATE_READS);
}

#[test]
fn files_that_are_not_products_are_refused() {
    let scratch = Scratch::new("locate-not-product");
    let package = write_product(&scratch.path("package.vlmn"), 0, &sample(), 0);
    let empty = scratch.path("empty.exe");
    fs::write(&empty, b"").unwrap();
    for path in [&package.path, &empty] {
        let error = locate_error(path);
        assert!(
            matches!(error, LoadError::Product(ProductError::InvalidPe(_))),
            "{}: {error}",
            path.display()
        );
    }

    let product = write_exe(&scratch.path("product.exe"), &sample(), false);
    let mut bytes = product.bytes();
    put(&mut bytes, ADDED_SECTION, b".data\0\0\0");
    product.rewrite(&bytes);
    assert!(matches!(
        locate_error(&product.path),
        LoadError::Product(ProductError::NoDescriptorSection)
    ));
}

#[test]
fn a_damaged_product_fails_with_what_is_wrong() {
    let scratch = Scratch::new("locate-damaged");
    let product = write_exe(&scratch.path("product.exe"), &sample(), false);
    let original = product.bytes();
    let package = to_usize(PACKAGE_OFFSET);
    let package_end = package + to_usize(product.package_len());
    let changed = |at: usize, value: &[u8]| {
        let mut bytes = original.clone();
        put(&mut bytes, at, value);
        product.rewrite(&bytes);
        locate_error(&product.path)
    };
    let flipped = |at: usize| changed(at, &[original[at] ^ 0x01]);

    assert!(matches!(
        flipped(DESCRIPTOR),
        LoadError::Product(ProductError::Descriptor(DescriptorError::BadMagic))
    ));
    assert!(matches!(
        changed(DESCRIPTOR + 12, &0xAA64_u16.to_le_bytes()),
        LoadError::Product(ProductError::MachineMismatch)
    ));
    assert!(matches!(
        changed(DESCRIPTOR + 32, &0_u64.to_le_bytes()),
        LoadError::Product(ProductError::PackageOverlapsImage)
    ));
    assert!(matches!(
        flipped(DESCRIPTOR + 48),
        LoadError::Descriptor(DescriptorError::PackageMismatch)
    ));
    assert!(matches!(
        changed(
            SECURITY_DIRECTORY,
            &[u32_bytes(package_end - 8), u32_bytes(8)].concat()
        ),
        LoadError::Product(ProductError::PackageOverlapsCertificates)
    ));
    assert!(matches!(
        flipped(package),
        LoadError::Format(FormatError::BadMagic)
    ));
    product.rewrite(&original[..package_end - 1]);
    assert!(matches!(
        locate_error(&product.path),
        LoadError::Product(ProductError::PackageOutsideFile)
    ));
    let mut bytes = original.clone();
    bytes[package + HEADER_LEN + 33] ^= 0x01;
    product.rewrite(&bytes);
    let file = PackageFile::open(&product.path).unwrap();
    assert!(matches!(
        file.mount(),
        Err(LoadError::Format(FormatError::IndexDigestMismatch))
    ));
}

#[derive(Debug)]
struct Claimed {
    file: File,
    size: Option<u64>,
}

impl Backing for Claimed {
    fn size(&self) -> io::Result<u64> {
        self.size
            .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read_at(offset, buf)
    }
}

#[test]
fn backing_failures_while_locating_are_io_errors() {
    let scratch = Scratch::new("locate-io");
    let product = write_exe(&scratch.path("product.exe"), &sample(), false);
    // Locating reads the DOS header, the NT headers in three steps and the descriptor;
    // loading reads the package header and the index. A failure stops at that read.
    for read in 1..=8 {
        let backing = Flaky::new(open_backing(&product.path).unwrap(), 1 << 20);
        backing.fail_every(read);
        let result = PackageFile::locate(&backing);
        if read == 8 {
            result.unwrap().mount().unwrap();
            assert_eq!(backing.failures(), 0);
        } else {
            let error = result.unwrap_err();
            assert!(
                matches!(&error, LoadError::Io(error) if error.kind() == INJECTED),
                "read {read}: {error}"
            );
            assert_eq!(backing.failures(), 1, "read {read}");
        }
    }

    let failing = Claimed {
        file: open_backing(&product.path).unwrap(),
        size: None,
    };
    assert!(matches!(
        PackageFile::locate(failing),
        Err(LoadError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied
    ));
    // A backing that ends inside the NT headers it claims to hold.
    let short = scratch.path("short.exe");
    fs::write(&short, &product.bytes()[..0x100]).unwrap();
    let longer = Claimed {
        file: open_backing(&short).unwrap(),
        size: Some(product.bytes().len() as u64),
    };
    assert!(matches!(
        PackageFile::locate(longer),
        Err(LoadError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof
    ));
}

#[test]
fn an_opened_product_keeps_writers_out() {
    let scratch = Scratch::new("locate-open");
    let product = write_exe(&scratch.path("product.exe"), &sample(), false);
    let file = PackageFile::open(&product.path).unwrap();
    assert!(sharing_violation(
        OpenOptions::new().write(true).open(&product.path)
    ));
    drop(file);
    OpenOptions::new().write(true).open(&product.path).unwrap();
    assert!(matches!(
        PackageFile::open(&scratch.path("missing.exe")),
        Err(LoadError::Io(error)) if error.kind() == io::ErrorKind::NotFound
    ));
}
