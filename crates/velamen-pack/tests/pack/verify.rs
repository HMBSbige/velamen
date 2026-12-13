use std::fs::{self, File};
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::PathBuf;

use velamen_format::{
    ContentError, DATA_ALIGNMENT, DescriptorError, EntryKind, FormatError, HEADER_LEN,
    MAX_FILE_LEN, Package,
};
use velamen_pack::{Finding, ProductError, locate, verify, verify_reader};
use velamen_path::LogicalPath;
use velamen_pe::{ErrorKind, HeaderOffsets, PeFile, Structure};
use velamen_testkit::pe::Pe;
use velamen_testkit::{Scratch, utf16};

use crate::common::{PIECE, Recorder, len, manifest, pack, pattern, read};

/// An overlay standing in for a .NET single-file bundle: section data `verify` must skip.
const OVERLAY_LEN: usize = 4 << 20;
/// A file spanning many read pieces, with a partial last one.
const BIG_LEN: usize = (8 << 20) + 12_345;
/// Three GiB: how far tests move the NT headers into a file that is never created.
const FAR: u32 = 0xC000_0000;

/// Only `segments` are at hand: reading anywhere else fails the test, and a file of
/// gigabytes costs only its segments.
struct Sparse {
    len: u64,
    position: u64,
    segments: Vec<(u64, Vec<u8>)>,
}

impl Sparse {
    fn new(len: u64, segments: Vec<(u64, Vec<u8>)>) -> Self {
        Self {
            len,
            position: 0,
            segments,
        }
    }
}

impl Read for Sparse {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.position >= self.len {
            return Ok(0);
        }
        let position = self.position;
        let (start, bytes) = self
            .segments
            .iter()
            .find(|(start, bytes)| (*start..start + bytes.len() as u64).contains(&position))
            .unwrap_or_else(|| panic!("read at {position:#x}, which verify does not need"));
        let from = usize::try_from(position - start).unwrap();
        let n = buf.len().min(bytes.len() - from);
        buf[..n].copy_from_slice(&bytes[from..from + n]);
        self.position += n as u64;
        Ok(n)
    }
}

impl Seek for Sparse {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.position = match pos {
            SeekFrom::Start(offset) => offset,
            SeekFrom::End(delta) => self.len.checked_add_signed(delta).unwrap(),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta).unwrap(),
        };
        Ok(self.position)
    }
}

fn header_reads(offsets: &HeaderOffsets) -> [Range<u64>; 4] {
    let [nt, optional, table, end] = [
        offsets.nt_headers,
        offsets.optional_header,
        offsets.section_table,
        offsets.section_table_end,
    ]
    .map(|offset| offset as u64);
    [0..64, nt..optional, optional..table, table..end]
}

fn add_u32(bytes: &mut [u8], at: usize, delta: u32) {
    let value = u32::from_le_bytes(*bytes[at..].first_chunk().unwrap());
    if value != 0 {
        bytes[at..at + 4].copy_from_slice(&(value + delta).to_le_bytes());
    }
}

fn put_u16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

/// The DOS and NT headers once the NT headers and everything after them move `delta` bytes
/// out, as sparse segments without the DOS stub.
fn moved_headers(bytes: &[u8], delta: u32) -> Vec<(u64, Vec<u8>)> {
    let pe = PeFile::parse(bytes).unwrap();
    let offsets = *pe.header_offsets();
    let nt_start = offsets.nt_headers;
    let mut dos = bytes[..64].to_vec();
    add_u32(&mut dos, 0x3C, delta);
    let mut nt = bytes[nt_start..offsets.section_table_end].to_vec();
    let optional = offsets.optional_header - nt_start;
    // AddressOfEntryPoint, BaseOfCode, SizeOfImage and SizeOfHeaders.
    for field in [16, 20, 56, 60] {
        add_u32(&mut nt, optional + field, delta);
    }
    // Every data directory: RVAs, and the certificate table's file offset.
    for at in (offsets.data_directories..offsets.section_table).step_by(8) {
        add_u32(&mut nt, at - nt_start, delta);
    }
    for i in 0..pe.sections().count() {
        let at = offsets.section_table - nt_start + i * 40;
        add_u32(&mut nt, at + 12, delta);
        add_u32(&mut nt, at + 20, delta);
    }
    vec![(0, dos), (nt_start as u64 + u64::from(delta), nt)]
}

/// As [`moved_headers`], with only the descriptor and the package added.
fn moved_product(bytes: &[u8], delta: u32) -> Sparse {
    let located = locate(bytes).unwrap();
    let mut segments = moved_headers(bytes, delta);
    let record = usize::try_from(located.section.raw_range().unwrap().start).unwrap();
    let mut descriptor = bytes[record..record + 80].to_vec();
    // original_entry_point and runtime_rva, then package_offset.
    add_u32(&mut descriptor, 16, delta);
    add_u32(&mut descriptor, 20, delta);
    let package_offset = located.descriptor.package_offset + u64::from(delta);
    descriptor[32..40].copy_from_slice(&package_offset.to_le_bytes());
    segments.push((record as u64 + u64::from(delta), descriptor));
    segments.push((package_offset, located.package.to_vec()));
    Sparse::new(bytes.len() as u64 + u64::from(delta), segments)
}

/// A layout-only product whose entry carries an overlay of [`OVERLAY_LEN`] bytes, and whose
/// package holds `lib.dll`, `data\`, `data\big.bin`, `data\empty.bin` and `data\中文.txt`.
fn product(name: &str) -> (Scratch, PathBuf) {
    let scratch = Scratch::new(name);
    let entry = Pe::exe().overlay(&pattern(OVERLAY_LEN, 3)).build();
    scratch.write("app/app.exe", &entry);
    scratch.write("app/lib.dll", &Pe::dll().exports(&["f"]).build());
    scratch.write("app/data/big.bin", &pattern(BIG_LEN, 5));
    scratch.write("app/data/empty.bin", b"");
    scratch.write("app/data/中文.txt", "数据".as_bytes());
    manifest(&scratch, "app.exe", &["."]);
    pack(&scratch).unwrap();
    let path = scratch.path("dist/app.exe");
    (scratch, path)
}

/// The package-relative data range of a file.
fn data_range(package: &Package<'_>, path: &str) -> Range<usize> {
    let entry = package
        .index()
        .entries()
        .find(|e| String::from_utf16_lossy(&e.path()) == path)
        .unwrap();
    assert_eq!(entry.kind(), EntryKind::File);
    let range = entry.data_range().unwrap();
    usize::try_from(range.start).unwrap()..usize::try_from(range.end).unwrap()
}

fn assert_product_reads(
    reads: &[Range<u64>],
    headers: &[Range<u64>],
    record: &Range<u64>,
    package: &Range<u64>,
    index_len: u64,
) {
    let (head, rest) = reads.split_at(headers.len());
    assert_eq!(head, headers);
    let header = package.start..package.start + HEADER_LEN as u64;
    let index = header.end..package.start + index_len;
    assert_eq!(rest[..3], [record.clone(), header, index.clone()]);
    let pieces = &rest[3..];
    assert_eq!(pieces[0].start, index.end);
    assert!(pieces.array_windows().all(|[a, b]| a.end == b.start));
    assert_eq!(pieces.last().unwrap().end, package.end);
    assert!(pieces.iter().all(|piece| len(piece) <= PIECE as u64));
}

#[test]
fn reads_only_headers_descriptor_and_package_in_bounded_pieces() {
    let (_scratch, path) = product("verify-reads");
    let bytes = read(&path);
    let located = locate(&bytes).unwrap();
    let descriptor = located.descriptor;
    let package = descriptor.package_offset..descriptor.package_offset + descriptor.package_len;
    let record = located.section.raw_range().unwrap().start;
    let record = record..record + 80;
    let index_len = Package::parse(located.package)
        .unwrap()
        .index()
        .header()
        .index_end();
    let headers = header_reads(located.pe.header_offsets());
    let headers_len: u64 = headers.iter().map(len).sum();

    let mut file = Recorder::new(File::open(&path).unwrap());
    let report = verify_reader(&mut file, bytes.len() as u64).unwrap();
    assert!(report.ok, "{:?}", report.findings);
    assert_eq!(
        (report.entries, report.files, report.package_len),
        (5, 4, descriptor.package_len)
    );
    assert_product_reads(&file.reads, &headers, &record, &package, index_len);
    // Every package byte once, the headers and the descriptor: nothing of the DOS stub, the
    // section data or the overlay, and no buffer larger than a piece.
    assert_eq!(file.bytes_read(), headers_len + 80 + descriptor.package_len);
    assert!(file.bytes_read() < (bytes.len() - OVERLAY_LEN) as u64);
    assert!(file.largest <= PIECE, "{}", file.largest);
    assert_eq!(verify(&path).unwrap(), report);
}

#[test]
fn nt_headers_far_into_a_product_leave_the_dos_stub_unread() {
    let (_scratch, path) = product("verify-far-headers");
    let bytes = read(&path);
    let located = locate(&bytes).unwrap();
    let expected = verify(&path).unwrap();
    assert!(expected.ok, "{:?}", expected.findings);

    let mut file = Recorder::new(moved_product(&bytes, FAR));
    let len = file.inner.len;
    let report = verify_reader(&mut file, len).unwrap();
    assert_eq!(report, expected);

    let far = u64::from(FAR);
    let mut headers = header_reads(located.pe.header_offsets());
    for range in &mut headers[1..] {
        *range = range.start + far..range.end + far;
    }
    let descriptor = located.descriptor;
    let package =
        descriptor.package_offset + far..descriptor.package_offset + far + descriptor.package_len;
    let record = located.section.raw_range().unwrap().start + far;
    let index_len = Package::parse(located.package)
        .unwrap()
        .index()
        .header()
        .index_end();
    assert_product_reads(
        &file.reads,
        &headers,
        &(record..record + 80),
        &package,
        index_len,
    );
}

#[test]
fn invalid_headers_end_the_reads_however_long_the_file() {
    let exe = Pe::exe().build();
    let offsets = *PeFile::parse(&exe).unwrap().header_offsets();
    let (nt, optional, table) = (
        offsets.nt_headers,
        offsets.optional_header,
        offsets.section_table,
    );
    let headers = header_reads(&offsets);
    // Just below the 4 GiB limit, but only the given segments are at hand.
    let huge = MAX_FILE_LEN - 1;
    let check = |file: Sparse, expected: &dyn Fn(&ProductError) -> bool, reads: &[Range<u64>]| {
        let len = file.len;
        let mut file = Recorder::new(file);
        let report = verify_reader(&mut file, len).unwrap();
        match report.findings.as_slice() {
            [Finding::Product(error)] => assert!(expected(error), "{error}"),
            findings => panic!("{findings:?}"),
        }
        assert_eq!(file.reads, reads);
    };
    let malformed = |structure: Structure, kind: ErrorKind| {
        move |error: &ProductError| {
            matches!(error, ProductError::InvalidPe(error)
                if error.structure() == structure && error.kind() == kind)
        }
    };

    // An unknown optional header claiming the most sections: the table is not read.
    let mut bad = exe.clone();
    put_u16(&mut bad, offsets.file_header + 2, 0xFFFF);
    put_u16(&mut bad, optional, 0x1234);
    check(
        Sparse::new(
            huge,
            vec![
                (0, bad[..64].to_vec()),
                (nt as u64, bad[nt..table].to_vec()),
            ],
        ),
        &malformed(
            Structure::OptionalHeader,
            ErrorKind::UnsupportedOptionalHeader(0x1234),
        ),
        &headers[..3],
    );

    // NT headers past the end of the file: nothing after the DOS header is read.
    let mut far = exe.clone();
    far[0x3C..0x40].copy_from_slice(&0x9000_0000_u32.to_le_bytes());
    check(
        Sparse::new(0x8000_0000, vec![(0, far[..64].to_vec())]),
        &malformed(Structure::NtSignature, ErrorKind::Truncated),
        &headers[..1],
    );

    // Valid headers far into the file, of an image that is no product: no section data,
    // overlay or descriptor is read.
    let mut moved = headers;
    for range in &mut moved[1..] {
        *range = range.start + u64::from(FAR)..range.end + u64::from(FAR);
    }
    check(
        Sparse::new(exe.len() as u64 + u64::from(FAR), moved_headers(&exe, FAR)),
        &|error| *error == ProductError::NoDescriptorSection,
        &moved,
    );
}

#[test]
fn reports_every_finding_of_a_damaged_product() {
    let (_scratch, path) = product("verify-findings");
    let mut bytes = read(&path);
    let located = locate(&bytes).unwrap();
    let record = usize::try_from(located.section.raw_range().unwrap().start).unwrap();
    let start = usize::try_from(located.descriptor.package_offset).unwrap();
    let package = Package::parse(located.package).unwrap();
    let big = data_range(&package, r"data\big.bin");
    let small = data_range(&package, r"data\中文.txt");
    assert!(big.end < small.start);

    // The descriptor records another index digest, a byte of big.bin changed, and the
    // padding after 中文.txt is not zero.
    bytes[record + 48] ^= 1;
    bytes[start + big.start + BIG_LEN / 2] ^= 1;
    bytes[start + small.end + 3] = 7;
    fs::write(&path, &bytes).unwrap();

    let report = verify(&path).unwrap();
    assert!(!report.ok);
    assert_eq!(
        report.findings,
        [
            Finding::Package(DescriptorError::PackageMismatch),
            Finding::Digest {
                path: LogicalPath::new(&utf16(r"data\big.bin")).unwrap(),
            },
            Finding::Content(ContentError::NonZeroPadding {
                offset: small.end as u64 + 3,
            }),
        ]
    );
    // The index is sound, so the counts are reported.
    assert_eq!((report.entries, report.files), (5, 4));
}

#[test]
fn rejects_products_at_the_size_limit_before_reading() {
    for len in [MAX_FILE_LEN, u64::MAX] {
        let mut source = Recorder::new(Cursor::new(Vec::new()));
        let report = verify_reader(&mut source, len).unwrap();
        assert_eq!(report.findings, [Finding::Product(ProductError::TooLarge)]);
        assert_eq!((report.entries, report.package_len), (0, 0));
        assert!(source.reads.is_empty() && source.seeks == 0);
    }
}

#[test]
fn truncated_products_are_findings_and_files_that_shrink_are_errors() {
    let (_scratch, path) = product("verify-truncated");
    let bytes = read(&path);
    let located = locate(&bytes).unwrap();
    let start = usize::try_from(located.descriptor.package_offset).unwrap();
    let headers_len: u64 = header_reads(located.pe.header_offsets())
        .iter()
        .map(len)
        .sum();

    // Cut inside the package: the descriptor places it past the end, and nothing of it is
    // read.
    fs::write(&path, &bytes[..start + 100]).unwrap();
    let mut file = Recorder::new(File::open(&path).unwrap());
    let report = verify_reader(&mut file, start as u64 + 100).unwrap();
    assert_eq!(
        report.findings,
        [Finding::Product(ProductError::PackageOutsideFile)]
    );
    assert_eq!(
        (report.entries, report.files, report.package_len),
        (0, 0, 0)
    );
    assert_eq!(file.bytes_read(), headers_len + 80);

    // A package header whose index runs past the package the descriptor records: only the
    // header is read, not the index it claims.
    let available = located.descriptor.package_len;
    let mut overlong = bytes.clone();
    let entry_count = u32::try_from(available / 88 + 1).unwrap();
    overlong[start + 12..start + 16].copy_from_slice(&entry_count.to_le_bytes());
    let package_len = MAX_FILE_LEN - DATA_ALIGNMENT;
    overlong[start + 16..start + 24].copy_from_slice(&package_len.to_le_bytes());
    let mut source = Recorder::new(Cursor::new(overlong));
    let report = verify_reader(&mut source, bytes.len() as u64).unwrap();
    assert_eq!(report.findings, [Finding::Index(FormatError::Truncated)]);
    assert_eq!(source.bytes_read(), headers_len + 80 + HEADER_LEN as u64);

    // A file shorter than its opened length changed while it was read, wherever it ends.
    let record = usize::try_from(located.section.raw_range().unwrap().start).unwrap();
    for end in [100, record + 40, start + 100, bytes.len() - 1] {
        let error = verify_reader(Cursor::new(&bytes[..end]), bytes.len() as u64).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof, "{end:#x}");
    }
}
