use std::collections::TryReserveError;
use std::ops::Range;

use velamen_pe::{
    ErrorKind, FileHeader, HeaderOffsets, LayoutError, OptionalHeader, PeError, PeFile, PeHeaders,
    SectionHeader, Structure,
};
use velamen_testkit::pe::{AMD64, I386, Image, NT_HEADERS, n32};

use crate::headers::signed;

const DOS_HEADER: Range<u64> = 0..PeHeaders::DOS_HEADER_LEN as u64;
/// The most a reader reads for the NT headers: the signature, the file header, the largest
/// optional header and the largest section table.
const MAX_NT_LEN: u64 = 24 + 0xFFFF + 0xFFFF * 40;

/// A file of `len` bytes of which only `segments` are at hand; reading anything else fails
/// the test.
struct Sparse {
    len: u64,
    segments: Vec<(u64, Vec<u8>)>,
}

impl Sparse {
    fn whole(data: &[u8]) -> Self {
        Self {
            len: data.len() as u64,
            segments: vec![(0, data.to_vec())],
        }
    }

    fn read(&self, range: &Range<u64>) -> &[u8] {
        assert!(
            range.start < range.end && range.end <= self.len,
            "read {range:x?} of a file of {:#x} bytes",
            self.len
        );
        let (start, bytes) = self
            .segments
            .iter()
            .find(|(start, bytes)| *start <= range.start && range.end <= start + bytes.len() as u64)
            .unwrap_or_else(|| panic!("read {range:x?}, which the headers do not need"));
        &bytes[usize::try_from(range.start - start).unwrap()..]
            [..usize::try_from(range.end - range.start).unwrap()]
    }
}

struct Pieces {
    dos: Vec<u8>,
    nt: Vec<u8>,
    reads: Vec<Range<u64>>,
}

impl Pieces {
    /// Reads the headers as [`PeHeaders::read_from`] does, keeping the DOS header, the NT
    /// headers and the ranges read.
    fn read(file: &Sparse) -> Self {
        let (mut dos, mut nt, mut reads) = (Vec::new(), Vec::new(), Vec::new());
        let read = PeHeaders::read_from(file.len, &mut nt, |offset, buf| {
            let range = offset..offset + buf.len() as u64;
            buf.copy_from_slice(file.read(&range));
            if reads.is_empty() {
                dos = buf.to_vec();
            }
            reads.push(range);
            Ok::<_, TryReserveError>(())
        });
        assert!(read.is_ok());
        Self { dos, nt, reads }
    }

    fn parse(&self, file_len: u64) -> Result<PeHeaders<'_>, PeError> {
        PeHeaders::parse(&self.dos, &self.nt, file_len)
    }

    fn bytes_read(&self) -> u64 {
        self.reads.iter().map(|r| r.end - r.start).sum()
    }
}

fn summary(
    headers: &PeHeaders<'_>,
) -> (
    HeaderOffsets,
    FileHeader,
    OptionalHeader,
    Vec<SectionHeader>,
    u64,
) {
    (
        *headers.header_offsets(),
        *headers.file_header(),
        *headers.optional_header(),
        headers.sections().collect(),
        headers.file_len(),
    )
}

fn error(result: Result<PeHeaders<'_>, PeError>) -> (Structure, ErrorKind) {
    let error = result.unwrap_err();
    (error.structure(), error.kind())
}

fn put_u16(data: &mut [u8], at: usize, value: u16) {
    data[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn add_u32(data: &mut [u8], at: usize, delta: u32) {
    let field = data[at..].first_chunk_mut().unwrap();
    *field = (u32::from_le_bytes(*field) + delta).to_le_bytes();
}

#[test]
fn reads_the_dos_header_and_then_each_part_the_headers_before_it_give() {
    let (data, end) = signed();
    let whole = PeFile::parse(&data).unwrap();
    let offsets = *whole.header_offsets();
    let pieces = Pieces::read(&Sparse::whole(&data));
    let [nt, optional, table, table_end] = [
        offsets.nt_headers,
        offsets.optional_header,
        offsets.section_table,
        offsets.section_table_end,
    ]
    .map(|offset| offset as u64);
    assert_eq!(
        pieces.reads,
        [DOS_HEADER, nt..optional, optional..table, table..table_end]
    );

    let len = data.len() as u64;
    let headers = pieces.parse(len).unwrap();
    assert_eq!(summary(&headers), summary(&whole));
    assert_eq!(headers.validate_layout(), Ok(()));
    assert_eq!(headers.end_of_image_data(), end);
    assert_eq!(headers.overlay(), Some(end..data.len()));
    let certificates = end as u64 + 8..end as u64 + 35;
    assert_eq!(headers.certificate_range(), Ok(Some(certificates.clone())));
    assert_eq!(whole.certificate_range(), Ok(Some(certificates)));

    // The length, not the bytes at hand, decides what lies in the file.
    let short = pieces.parse(end as u64 - 1).unwrap();
    assert_eq!(short.file_len(), end as u64 - 1);
    assert_eq!(
        short.validate_layout(),
        Err(LayoutError::RawDataPastEndOfFile(1))
    );
    assert_eq!(short.end_of_image_data(), end - 1);
    assert_eq!(short.overlay(), None);
    assert_eq!(
        short.certificate_range().unwrap_err().kind(),
        ErrorKind::Truncated
    );
}

#[test]
fn bytes_past_the_file_length_are_not_part_of_the_file() {
    let data = Image::new(AMD64)
        .section(".text", 0x1000, vec![1; 4])
        .build();
    let end = PeFile::parse(&data)
        .unwrap()
        .header_offsets()
        .section_table_end;
    // Every byte is at hand, but the file is shorter.
    let nt = &data[NT_HEADERS..];
    for (len, expected) in [
        (end - 1, (Structure::SectionTable, ErrorKind::Truncated)),
        (
            NT_HEADERS + 23,
            (Structure::FileHeader, ErrorKind::Truncated),
        ),
        (
            NT_HEADERS + 3,
            (Structure::NtSignature, ErrorKind::Truncated),
        ),
        (63, (Structure::DosHeader, ErrorKind::Truncated)),
    ] {
        let result = PeHeaders::parse(&data, nt, len as u64);
        assert_eq!(
            result.as_ref().err(),
            PeFile::parse(&data[..len]).err().as_ref()
        );
        assert_eq!(error(result), expected, "{len:#x} bytes");
    }
    let headers = PeHeaders::parse(&data, nt, end as u64).unwrap();
    assert_eq!(headers.file_len(), end as u64);
    assert_eq!(
        headers.validate_layout(),
        Err(LayoutError::HeadersPastEndOfFile)
    );
}

/// `data` with its NT headers and everything after its headers `delta` bytes further out,
/// as a file of which only the DOS header, the NT headers and the bytes after the headers
/// are at hand: the DOS stub in between cannot be read.
fn moved_out(data: &[u8], delta: u32) -> Sparse {
    let pe = PeFile::parse(data).unwrap();
    let offsets = *pe.header_offsets();
    let headers_end = pe.optional_header().size_of_headers as usize;
    let mut dos = data[..64].to_vec();
    add_u32(&mut dos, 0x3C, delta);
    let mut nt = data[offsets.nt_headers..offsets.section_table_end].to_vec();
    let optional = offsets.optional_header - offsets.nt_headers;
    add_u32(&mut nt, optional + 56, delta); // SizeOfImage
    add_u32(&mut nt, optional + 60, delta); // SizeOfHeaders
    for (i, section) in pe.sections().enumerate() {
        let at = offsets.section_table - offsets.nt_headers + i * 40;
        add_u32(&mut nt, at + 12, delta);
        if section.pointer_to_raw_data != 0 {
            add_u32(&mut nt, at + 20, delta);
        }
    }
    let delta = u64::from(delta);
    Sparse {
        len: data.len() as u64 + delta,
        segments: vec![
            (0, dos),
            (offsets.nt_headers as u64 + delta, nt),
            (headers_end as u64 + delta, data[headers_end..].to_vec()),
        ],
    }
}

#[test]
fn nt_headers_far_into_the_file_are_read_without_the_dos_stub() {
    let data = Image::new(AMD64)
        .section(".text", 0x1000, vec![0xCC; 0x300])
        .section(".data", 0x2000, vec![0xAB; 0x10])
        .build();
    let whole = PeFile::parse(&data).unwrap();
    let nt_len = (whole.header_offsets().section_table_end - NT_HEADERS) as u64;
    // Three GiB of DOS stub, aligned so the moved layout stays valid.
    let delta = 0xC000_0000;
    let file = moved_out(&data, delta);
    let pieces = Pieces::read(&file);
    let nt = NT_HEADERS as u64 + u64::from(delta);
    assert_eq!(pieces.reads[0], DOS_HEADER);
    assert!(pieces.reads[1..].iter().all(|r| r.start >= nt));
    assert_eq!(pieces.bytes_read(), 64 + nt_len);

    let headers = pieces.parse(file.len).unwrap();
    assert_eq!(headers.validate_layout(), Ok(()));
    assert_eq!(
        headers.header_offsets().nt_headers,
        NT_HEADERS + delta as usize
    );
    assert_eq!(
        headers.end_of_image_data(),
        whole.end_of_image_data() + delta as usize
    );
    let addresses: Vec<u32> = headers.sections().map(|s| s.virtual_address).collect();
    assert_eq!(addresses, [0x1000 + delta, 0x2000 + delta]);
}

#[test]
fn invalid_or_cut_short_headers_end_the_reads() {
    let data = Image::new(AMD64)
        .section(".text", 0x1000, vec![1; 4])
        .build();
    let fixed_end = NT_HEADERS + 24;
    let optional_end = PeFile::parse(&data).unwrap().header_offsets().section_table;
    // Far more than the headers claim; only the given segments are at hand.
    let huge = 0xE000_0000;
    let headers_only = |dos: &[u8], nt: &[u8]| Sparse {
        len: huge,
        segments: vec![(0, dos[..64].to_vec()), (NT_HEADERS as u64, nt.to_vec())],
    };
    let nt = NT_HEADERS as u64;

    // An unknown optional header claiming the most sections: the table is not read.
    let mut bad = data.clone();
    put_u16(&mut bad, NT_HEADERS + 6, 0xFFFF);
    put_u16(&mut bad, fixed_end, 0x1234);
    let pieces = Pieces::read(&headers_only(&bad, &bad[NT_HEADERS..optional_end]));
    assert_eq!(
        pieces.reads,
        [DOS_HEADER, nt..nt + 24, nt + 24..optional_end as u64]
    );
    assert_eq!(
        error(pieces.parse(huge)),
        (
            Structure::OptionalHeader,
            ErrorKind::UnsupportedOptionalHeader(0x1234)
        )
    );

    // A bad NT signature: only the signature and file header are read.
    let mut bad = data.clone();
    bad[NT_HEADERS + 1] = b'X';
    let pieces = Pieces::read(&headers_only(&bad, &bad[NT_HEADERS..fixed_end]));
    assert_eq!(pieces.reads, [DOS_HEADER, nt..nt + 24]);
    assert_eq!(
        error(pieces.parse(huge)),
        (Structure::NtSignature, ErrorKind::BadSignature)
    );

    // A bad DOS header, or NT headers past the end of the file: nothing more is read.
    let mut bad = data.clone();
    bad[1] = b'X';
    let pieces = Pieces::read(&headers_only(&bad, &[]));
    assert_eq!(pieces.reads, [DOS_HEADER]);
    assert_eq!(
        error(pieces.parse(huge)),
        (Structure::DosHeader, ErrorKind::BadSignature)
    );
    let mut far = data.clone();
    far[0x3C..0x40].copy_from_slice(&n32(0xF000_0000).to_le_bytes());
    let pieces = Pieces::read(&headers_only(&far, &[]));
    assert_eq!(pieces.reads, [DOS_HEADER]);
    assert_eq!(
        error(pieces.parse(huge)),
        (Structure::NtSignature, ErrorKind::Truncated)
    );

    // The largest optional header in a file that ends inside it: read up to the end only.
    let mut long = data;
    put_u16(&mut long, NT_HEADERS + 20, 0xFFFF);
    let len = fixed_end + 100;
    let file = Sparse::whole(&long[..len]);
    let pieces = Pieces::read(&file);
    assert_eq!(pieces.reads, [DOS_HEADER, nt..nt + 24, nt + 24..len as u64]);
    assert_eq!(
        error(pieces.parse(len as u64)),
        (Structure::OptionalHeader, ErrorKind::Truncated)
    );
}

fn same_as_whole(data: &[u8]) {
    let pieces = Pieces::read(&Sparse::whole(data));
    assert!(pieces.bytes_read() <= 64 + MAX_NT_LEN);
    let staged = pieces.parse(data.len() as u64);
    let whole = PeFile::parse(data);
    match (&staged, &whole) {
        (Ok(staged), Ok(whole)) => assert_eq!(summary(staged), summary(whole)),
        _ => assert_eq!(staged.err(), whole.err()),
    }
}

#[test]
fn reading_in_pieces_gives_what_parsing_the_whole_file_gives() {
    let images = [
        signed().0,
        Image::new(I386)
            .section(".text", 0x1000, vec![1; 4])
            .build(),
    ];
    for data in &images {
        let end = PeFile::parse(data)
            .unwrap()
            .header_offsets()
            .section_table_end;
        for len in 0..=end + 8 {
            same_as_whole(&data[..len]);
        }
        for at in 0..end {
            for value in [0, 0xFF] {
                let mut changed = data.clone();
                changed[at] = value;
                same_as_whole(&changed);
            }
        }
    }
}
