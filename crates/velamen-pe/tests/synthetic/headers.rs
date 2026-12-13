use velamen_pe::{
    DirectoryIndex, ErrorKind, LayoutError, Machine, OptionalHeaderKind, PeFile, Structure,
};
use velamen_testkit::pe::{AMD64, Blob, HEADERS_SIZE, I386, Image, NT_HEADERS, Section, n32};

fn kind(data: &[u8]) -> ErrorKind {
    PeFile::parse(data).unwrap_err().kind()
}

fn error(data: &[u8]) -> (Structure, ErrorKind) {
    let e = PeFile::parse(data).unwrap_err();
    (e.structure(), e.kind())
}

fn two_sections() -> Image {
    Image::new(AMD64)
        .section(".text", 0x1000, vec![0xCC; 0x300])
        .with_section(Section::new(".data", 0x2000, vec![0xAB; 0x10]).virtual_size(0x2000))
}

#[test]
fn parses_pe32_plus_headers() {
    let data = two_sections().build();
    let pe = PeFile::parse(&data).unwrap();
    assert_eq!(pe.file_header().machine, Machine::AMD64);
    assert_eq!(pe.file_header().number_of_sections, 2);
    let opt = pe.optional_header();
    assert_eq!(opt.kind, OptionalHeaderKind::Pe32Plus);
    assert!(pe.is_pe32_plus());
    assert_eq!(opt.image_base, 0x1_4000_0000);
    assert_eq!(opt.base_of_data, None);
    assert_eq!(opt.size_of_headers, HEADERS_SIZE);
    assert_eq!(opt.size_of_image, 0x4000);
    assert_eq!(opt.size_of_stack_reserve, 0x10_0000);
    assert_eq!(opt.size_of_heap_commit, 0x1000);
    assert_eq!(opt.number_of_rva_and_sizes, 16);
    assert!(!pe.is_dll());

    let offsets = pe.header_offsets();
    assert_eq!(offsets.nt_headers, NT_HEADERS);
    assert_eq!(offsets.file_header, NT_HEADERS + 4);
    assert_eq!(offsets.optional_header, NT_HEADERS + 24);
    assert_eq!(offsets.data_directories, NT_HEADERS + 24 + 112);
    assert_eq!(offsets.section_table, NT_HEADERS + 24 + 240);
    assert_eq!(offsets.section_table_end, offsets.section_table + 80);

    let names: Vec<_> = pe.sections().map(|s| s.name_bytes().to_vec()).collect();
    assert_eq!(names, [b".text".to_vec(), b".data".to_vec()]);
    assert_eq!(pe.validate_layout(), Ok(()));
}

#[test]
fn parses_pe32_headers() {
    let data = Image::new(I386)
        .section(".text", 0x1000, vec![1; 4])
        .build();
    let pe = PeFile::parse(&data).unwrap();
    let opt = pe.optional_header();
    assert_eq!(opt.kind, OptionalHeaderKind::Pe32);
    assert_eq!(opt.image_base, 0x40_0000);
    assert_eq!(opt.base_of_data, Some(0));
    assert_eq!(opt.size_of_stack_reserve, 0x10_0000);
    assert_eq!(opt.size_of_heap_commit, 0x1000);
    assert_eq!(pe.header_offsets().data_directories, NT_HEADERS + 24 + 96);
    assert_eq!(pe.validate_layout(), Ok(()));
}

#[test]
fn translates_addresses() {
    let image = two_sections();
    let data = image.build();
    let raw = image.raw_offsets();
    let pe = PeFile::parse(&data).unwrap();

    assert_eq!(pe.rva_to_offset(0x1000), Some(raw[0] as usize));
    assert_eq!(pe.rva_to_offset(0x12FF), Some(raw[0] as usize + 0x2FF));
    // `.text` has 0x300 bytes of data and no larger virtual size.
    assert_eq!(pe.rva_to_offset(0x1300), None);
    assert_eq!(pe.rva_to_offset(0x2005), Some(raw[1] as usize + 5));
    assert_eq!(pe.rva_to_offset(0x3C), Some(0x3C));
    assert_eq!(pe.rva_to_offset(HEADERS_SIZE), None);

    assert_eq!(pe.va_to_rva(0x1_4000_2000), Some(0x2000));
    assert_eq!(pe.va_to_rva(0x1000), None);
    assert_eq!(pe.va_to_rva(0x1_4000_0000 + (1 << 32)), None);

    assert_eq!(pe.read_rva(0x2000, 4).unwrap(), &[0xAB; 4]);
    assert_eq!(pe.read_rva_tail(0x2000).unwrap().len(), 0x200);
    let (index, section) = pe.section_for_rva(0x2FFF).unwrap();
    assert_eq!((index, section.name_bytes()), (1, &b".data"[..]));

    // Past the raw data but inside the virtual size: zero-filled, not in the file.
    let err = pe.read_rva(0x2800, 4).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::RvaNotInFile(0x2800));
    let err = pe.read_rva(0x9000, 1).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnmappedRva(0x9000));
    // A read that crosses the end of the file-backed part is truncated.
    let err = pe.read_rva(0x21FF, 2).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Truncated);
}

/// `two_sections` with an overlay holding a certificate table of two entries at
/// `end + 8..end + 35`, where `end` is the returned end of the image data.
pub(crate) fn signed() -> (Vec<u8>, usize) {
    let end = HEADERS_SIZE as usize + 0x400 + 0x200;
    let mut tail = Blob::new();
    tail.bytes(0, b"bundle--");
    // Two WIN_CERTIFICATE entries; the second lacks its final padding.
    tail.u32(8, 8 + 5)
        .u16(12, 0x200)
        .u16(14, 2)
        .bytes(16, b"hello");
    tail.u32(24, 8 + 3)
        .u16(28, 0x200)
        .u16(30, 1)
        .bytes(32, b"abc");
    let data = two_sections()
        .overlay(&tail.0)
        .dir(DirectoryIndex::Security as usize, n32(end) + 8, 27)
        .build();
    (data, end)
}

#[test]
fn reports_overlay_and_certificates() {
    let (data, end) = signed();
    let pe = PeFile::parse(&data).unwrap();

    assert_eq!(pe.end_of_image_data(), end);
    assert_eq!(pe.overlay(), Some(end..data.len()));
    let certificates = end as u64 + 8..end as u64 + 35;
    assert_eq!(pe.certificate_range(), Ok(Some(certificates)));

    let plain = two_sections().build();
    assert_eq!(PeFile::parse(&plain).unwrap().overlay(), None);
}

#[test]
fn rejects_certificate_tables_past_the_end_of_the_file() {
    let end = (HEADERS_SIZE + 0x200) as usize;
    let data = Image::new(AMD64)
        .section(".text", 0x1000, vec![0; 4])
        .overlay(&[0; 16])
        .dir(DirectoryIndex::Security as usize, n32(end), 32)
        .build();
    let pe = PeFile::parse(&data).unwrap();
    assert_eq!(
        pe.certificate_range().unwrap_err().kind(),
        ErrorKind::Truncated
    );
}

#[test]
fn directories_beyond_the_declared_count_are_absent() {
    let data = two_sections()
        .dir(1, 0x2000, 8)
        .dir(14, 0x2000, 8)
        .number_of_rva_and_sizes(2)
        .build();
    let pe = PeFile::parse(&data).unwrap();
    assert!(pe.directory(DirectoryIndex::Import).is_some());
    assert!(pe.directory(DirectoryIndex::ClrRuntime).is_none());
    assert!(pe.directory(DirectoryIndex::Export).is_none());
}

#[test]
fn rejects_bad_dos_and_nt_headers() {
    assert_eq!(kind(&[]), ErrorKind::Truncated);
    let good = two_sections().build();

    let mut data = good.clone();
    data[0] = b'Z';
    assert_eq!(
        error(&data),
        (Structure::DosHeader, ErrorKind::BadSignature)
    );

    for lfanew in [u32::MAX, u32::MAX - 3, n32(data.len())] {
        let mut data = good.clone();
        data[0x3C..0x40].copy_from_slice(&lfanew.to_le_bytes());
        assert_eq!(error(&data), (Structure::NtSignature, ErrorKind::Truncated));
    }

    let mut data = good.clone();
    data[NT_HEADERS + 2] = b'X';
    assert_eq!(
        error(&data),
        (Structure::NtSignature, ErrorKind::BadSignature)
    );

    assert_eq!(
        error(&good[..NT_HEADERS + 10]),
        (Structure::FileHeader, ErrorKind::Truncated)
    );
}

#[test]
fn rejects_bad_optional_headers() {
    let good = two_sections().build();
    let opt = NT_HEADERS + 24;

    let mut data = good.clone();
    data[opt..opt + 2].copy_from_slice(&0x107u16.to_le_bytes());
    assert_eq!(
        error(&data),
        (
            Structure::OptionalHeader,
            ErrorKind::UnsupportedOptionalHeader(0x107)
        )
    );

    // SizeOfOptionalHeader too small for the fixed fields.
    let mut data = good.clone();
    data[NT_HEADERS + 20..NT_HEADERS + 22].copy_from_slice(&100u16.to_le_bytes());
    assert_eq!(
        error(&data),
        (Structure::OptionalHeader, ErrorKind::Truncated)
    );

    // More directories declared than SizeOfOptionalHeader holds.
    let mut data = two_sections().number_of_rva_and_sizes(4).build();
    let count = opt + 108;
    data[count..count + 4].copy_from_slice(&5u32.to_le_bytes());
    assert_eq!(
        error(&data),
        (Structure::DataDirectories, ErrorKind::InvalidSize(5))
    );

    // A huge count is capped at 16, which the header holds.
    let mut data = good;
    data[count..count + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(PeFile::parse(&data).is_ok());
}

#[test]
fn rejects_section_tables_past_end_of_file() {
    let mut data = two_sections().build();
    data[NT_HEADERS + 6..NT_HEADERS + 8].copy_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(
        error(&data),
        (Structure::SectionTable, ErrorKind::Truncated)
    );
}

#[test]
fn reports_layout_violations() {
    let image = two_sections();
    let base = image.build();
    let opt = NT_HEADERS + 24;
    let table = image.section_table_offset();
    let check = |patch: &dyn Fn(&mut Vec<u8>)| {
        let mut data = base.clone();
        patch(&mut data);
        PeFile::parse(&data).unwrap().validate_layout()
    };
    let put = |data: &mut Vec<u8>, at: usize, value: u32| {
        data[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };

    assert_eq!(
        check(&|d| put(d, opt + 36, 0x300)),
        Err(LayoutError::FileAlignment(0x300))
    );
    assert_eq!(
        check(&|d| put(d, opt + 32, 0x100)),
        Err(LayoutError::SectionAlignment(0x100))
    );
    assert_eq!(
        check(&|d| put(d, opt + 60, 0x100)),
        Err(LayoutError::HeadersTooSmall)
    );
    assert_eq!(
        check(&|d| put(d, opt + 60, 0x10_0000)),
        Err(LayoutError::HeadersPastEndOfFile)
    );
    assert_eq!(
        check(&|d| put(d, table + 12, 0x200)),
        Err(LayoutError::SectionOverlapsHeaders(0))
    );
    assert_eq!(
        check(&|d| put(d, table + 40 + 12, 0x2800)),
        Err(LayoutError::SectionMisaligned(1))
    );
    assert_eq!(
        check(&|d| put(d, table + 8, 0x1800)),
        Err(LayoutError::SectionOverlap(1))
    );
    assert_eq!(
        check(&|d| {
            put(d, table + 40 + 12, 0xFFFF_F000);
            put(d, table + 40 + 8, 0x2000);
        }),
        Err(LayoutError::SectionAddressOverflow(1))
    );
    assert_eq!(
        check(&|d| put(d, table + 20, 0x410)),
        Err(LayoutError::RawDataMisaligned(0))
    );
    assert_eq!(
        check(&|d| put(d, table + 40 + 16, 0x1000)),
        Err(LayoutError::RawDataPastEndOfFile(1))
    );
    assert_eq!(
        check(&|d| put(d, opt + 56, 0x3000)),
        Err(LayoutError::ImageSizeTooSmall)
    );
    let size = PeFile::parse(&base)
        .unwrap()
        .optional_header()
        .size_of_image;
    for rva in [0, size - 1] {
        assert_eq!(check(&|d| put(d, opt + 16, rva)), Ok(()));
    }
    assert_eq!(
        check(&|d| put(d, opt + 16, size)),
        Err(LayoutError::EntryPointOutsideImage(size))
    );
}
