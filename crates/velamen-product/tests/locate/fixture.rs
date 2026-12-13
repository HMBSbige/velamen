use std::collections::TryReserveError;
use std::ops::Range;

use velamen_format::{
    DESCRIPTOR_LEN, Descriptor, DescriptorError, PlacementError, descriptor_flags,
};
use velamen_pe::{ErrorKind, LayoutError, Structure};
use velamen_product::{
    DESCRIPTOR_SECTION, ProductError, ProductHeaders, RUNTIME_CODE_OFFSET, locate_in,
};
use velamen_testkit::pe::{AMD64, Image, OPTIONAL_HEADER, Section, n32};

pub(crate) const ENTRY_POINT: usize = OPTIONAL_HEADER + 16;
pub(crate) const SECURITY_DIRECTORY: usize = OPTIONAL_HEADER + 112 + 4 * 8;
pub(crate) const SECTION_TABLE: usize = OPTIONAL_HEADER + 240;
pub(crate) const ADDED_SECTION: usize = SECTION_TABLE + 40;
pub(crate) const SECTION_TABLE_END: usize = ADDED_SECTION + 40;
pub(crate) const CODE_RAW: Range<usize> = 0x400..0x600;
/// Bytes after the entry's sections, as a .NET single-file bundle leaves them.
const OVERLAY: Range<usize> = 0x600..0x900;
pub(crate) const ADDED_RAW: Range<usize> = 0xA00..0xC00;
pub(crate) const ADDED_RVA: u32 = 0x2000;
pub(crate) const RUNTIME_RVA: u32 = ADDED_RVA + RUNTIME_CODE_OFFSET;
pub(crate) const ORIGINAL_ENTRY: u32 = 0x1000;
const RUNTIME_ENTRY: u32 = RUNTIME_RVA + 1;
/// `CODE | EXECUTE | READ`, as the packer marks a section with code.
pub(crate) const CODE_SECTION: u32 = 0x6000_0020;
/// `INITIALIZED_DATA | READ`, as the packer marks the added section without code.
pub(crate) const DATA_SECTION: u32 = 0x4000_0040;
pub(crate) const PACKAGE: Range<usize> = 0x1_0000..0x3_0000;
pub(crate) const CODE: &[u8] = b"runtime code";

/// Why a read failed: on purpose, at the read with this number, or for want of memory.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Read(u32),
    Memory,
}

impl From<TryReserveError> for Failure {
    fn from(_: TryReserveError) -> Self {
        Self::Memory
    }
}

pub(crate) fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

pub(crate) fn u32_bytes(value: usize) -> [u8; 4] {
    u32::try_from(value).unwrap().to_le_bytes()
}

pub(crate) fn range(range: &Range<usize>) -> Range<u64> {
    range.start as u64..range.end as u64
}

pub(crate) fn descriptor() -> Descriptor {
    Descriptor {
        machine: 0x8664,
        flags: descriptor_flags::RUNTIME_ENTRY,
        original_entry_point: ORIGINAL_ENTRY,
        runtime_rva: RUNTIME_RVA,
        runtime_len: u32::try_from(CODE.len()).unwrap(),
        tls_callback: 0,
        package_offset: PACKAGE.start as u64,
        package_len: PACKAGE.len() as u64,
        index_digest: [7; 32],
    }
}

fn section(name: impl AsRef<[u8]>, rva: u32, data: Vec<u8>, raw: &Range<usize>) -> Section {
    Section::new(name, rva, data)
        .virtual_size(n32(DESCRIPTOR_LEN + CODE.len()))
        .raw(n32(raw.start), n32(raw.len()))
        .characteristics(CODE_SECTION)
}

fn code() -> Section {
    let mut code = vec![0; CODE_RAW.len()];
    code[..0x10].fill(0xC3);
    section(".text", 0x1000, code, &CODE_RAW)
}

fn added(rva: u32, descriptor: &Descriptor) -> Section {
    let data = [&descriptor.encode()[..], CODE].concat();
    section(DESCRIPTOR_SECTION, rva, data, &ADDED_RAW)
}

fn image(entry_point: u32, sections: impl IntoIterator<Item = Section>) -> Vec<u8> {
    let mut bytes = sections
        .into_iter()
        .fold(
            Image::new(AMD64).entry_point(entry_point),
            Image::with_section,
        )
        .build();
    bytes[OVERLAY].fill(0xA5);
    bytes.resize(PACKAGE.start, 0);
    bytes.resize(PACKAGE.end, 0x5A);
    bytes
}

/// A product: a PE32+ x64 EXE with a code section and an overlay, the added section with
/// the descriptor and the runtime code, and the package, whose bytes locating never reads.
pub(crate) fn product() -> Vec<u8> {
    image(RUNTIME_ENTRY, [code(), added(ADDED_RVA, &descriptor())])
}

/// [`product`] with a second entry section, `.data` at RVA 0x2000 with `raw` as its raw
/// data, and the added section moved after it to RVA 0x3000.
pub(crate) fn with_data_section(raw: &Range<usize>) -> Vec<u8> {
    let moved = ADDED_RVA + 0x1000;
    let descriptor = Descriptor {
        runtime_rva: moved + RUNTIME_CODE_OFFSET,
        ..descriptor()
    };
    image(
        moved + RUNTIME_CODE_OFFSET + 1,
        [
            code(),
            section(".data", ADDED_RVA, Vec::new(), raw),
            added(moved, &descriptor),
        ],
    )
}

pub(crate) fn changed(at: usize, value: &[u8]) -> Vec<u8> {
    let mut bytes = product();
    put(&mut bytes, at, value);
    bytes
}

pub(crate) fn locate_file<'a>(
    bytes: &[u8],
    nt: &'a mut Vec<u8>,
    reads: &mut Vec<Range<u64>>,
) -> Result<ProductHeaders<'a>, ProductError> {
    let read = |offset: u64, buf: &mut [u8]| {
        let start = usize::try_from(offset).unwrap();
        buf.copy_from_slice(&bytes[start..start + buf.len()]);
        reads.push(offset..offset + buf.len() as u64);
        Ok::<_, Failure>(())
    };
    locate_in(bytes.len() as u64, nt, read).unwrap()
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Expected {
    Is(ProductError),
    Pe(Structure, ErrorKind),
}

impl Expected {
    pub(crate) fn holds(self, error: ProductError) -> bool {
        match self {
            Self::Is(expected) => error == expected,
            Self::Pe(structure, kind) => matches!(error, ProductError::InvalidPe(error)
                if error.structure() == structure && error.kind() == kind),
        }
    }
}

pub(crate) fn damages() -> Vec<(&'static str, Vec<u8>, Expected)> {
    use Expected::{Is, Pe};
    let descriptor = |field: usize, value: &[u8]| changed(ADDED_RAW.start + field, value);
    let certificates = |start: usize| {
        changed(
            SECURITY_DIRECTORY,
            &[u32_bytes(start), u32_bytes(16)].concat(),
        )
    };
    let misaligned = PACKAGE.start as u64 + 0x200;
    let invalid_descriptor = |error| Is(ProductError::Descriptor(error));
    vec![
        (
            "no MZ",
            changed(0, b"ZM"),
            Pe(Structure::DosHeader, ErrorKind::BadSignature),
        ),
        (
            "cut in the optional header",
            product()[..0x100].to_vec(),
            Pe(Structure::OptionalHeader, ErrorKind::Truncated),
        ),
        (
            "FileAlignment",
            changed(OPTIONAL_HEADER + 36, &0x300_u32.to_le_bytes()),
            Is(ProductError::InvalidLayout(LayoutError::FileAlignment(
                0x300,
            ))),
        ),
        (
            "last section renamed",
            changed(ADDED_SECTION, b".data\0\0\0"),
            Is(ProductError::NoDescriptorSection),
        ),
        (
            "added section without raw data",
            changed(ADDED_SECTION + 16, &u32_bytes(0)),
            Is(ProductError::NoDescriptorSection),
        ),
        (
            "raw data shorter than a descriptor",
            changed(ADDED_SECTION + 16, &u32_bytes(0x40)),
            invalid_descriptor(DescriptorError::Truncated),
        ),
        (
            "descriptor magic",
            descriptor(0, b"X"),
            invalid_descriptor(DescriptorError::BadMagic),
        ),
        (
            "descriptor machine",
            descriptor(12, &0xAA64_u16.to_le_bytes()),
            Is(ProductError::MachineMismatch),
        ),
        (
            "misaligned package",
            descriptor(32, &misaligned.to_le_bytes()),
            invalid_descriptor(DescriptorError::Placement(PlacementError::Misaligned {
                offset: misaligned,
            })),
        ),
        (
            "certificate table past the end",
            certificates(PACKAGE.end),
            Pe(Structure::CertificateTable, ErrorKind::Truncated),
        ),
        (
            "package past the end",
            descriptor(40, &(PACKAGE.len() as u64 + 0x1_0000).to_le_bytes()),
            Is(ProductError::PackageOutsideFile),
        ),
        (
            "package on the headers",
            descriptor(32, &0_u64.to_le_bytes()),
            Is(ProductError::PackageOverlapsImage),
        ),
        (
            "certificate table inside the package",
            certificates(PACKAGE.start + 0x100),
            Is(ProductError::PackageOverlapsCertificates),
        ),
        (
            "runtime code past the raw data",
            descriptor(24, &u32_bytes(ADDED_RAW.len())),
            invalid_descriptor(DescriptorError::RuntimeRange),
        ),
        (
            "runtime code elsewhere in memory",
            descriptor(20, &ADDED_RVA.to_le_bytes()),
            invalid_descriptor(DescriptorError::RuntimeRange),
        ),
    ]
    .into_iter()
    .chain(section_damages())
    .chain(entry_damages())
    .collect()
}

fn section_damages() -> Vec<(&'static str, Vec<u8>, Expected)> {
    use Expected::Is;
    let added_at = |start: usize| {
        let mut bytes = changed(ADDED_SECTION + 20, &u32_bytes(start));
        bytes.copy_within(
            ADDED_RAW.start..ADDED_RAW.start + DESCRIPTOR_LEN + CODE.len(),
            start,
        );
        bytes
    };
    let mut code_after = with_data_section(&(0x400..0x600));
    put(
        &mut code_after,
        SECTION_TABLE + 20,
        &u32_bytes(ADDED_RAW.end),
    );
    vec![
        (
            "added section's raw data in the headers",
            added_at(0x200),
            Is(ProductError::SectionNotAppended),
        ),
        (
            "added section's raw data on the code section's",
            added_at(CODE_RAW.start),
            Is(ProductError::SectionNotAppended),
        ),
        (
            "code section's raw data after the added section's start",
            code_after,
            Is(ProductError::SectionNotAppended),
        ),
    ]
}

fn entry_damages() -> Vec<(&'static str, Vec<u8>, Expected)> {
    use Expected::Is;
    let characteristics = |value: u32| changed(ADDED_SECTION + 36, &value.to_le_bytes());
    let original_entry = |value: u32| changed(ADDED_RAW.start + 16, &value.to_le_bytes());
    let mut layout_only_in_section = original_entry(ADDED_RVA);
    put(&mut layout_only_in_section, ADDED_RAW.start + 15, &[0]);
    put(
        &mut layout_only_in_section,
        ENTRY_POINT,
        &ADDED_RVA.to_le_bytes(),
    );
    vec![
        (
            "original entry point in the runtime code",
            original_entry(RUNTIME_ENTRY),
            Is(ProductError::OriginalEntryOutsideImage),
        ),
        (
            "original entry point past the section's extent, on its last page",
            original_entry(ADDED_RVA + 0xFFF),
            Is(ProductError::OriginalEntryOutsideImage),
        ),
        (
            "original entry point past the entire product image",
            original_entry(u32::MAX),
            Is(ProductError::OriginalEntryOutsideImage),
        ),
        (
            "layout-only product starting in its added section",
            layout_only_in_section,
            Is(ProductError::OriginalEntryOutsideImage),
        ),
        (
            "runtime code past the mapped section",
            changed(
                ADDED_SECTION + 8,
                &u32_bytes(DESCRIPTOR_LEN + CODE.len() - 1),
            ),
            Is(ProductError::Descriptor(DescriptorError::RuntimeRange)),
        ),
        (
            "runtime entry left at the original entry point",
            changed(ENTRY_POINT, &ORIGINAL_ENTRY.to_le_bytes()),
            Is(ProductError::EntryPointMismatch),
        ),
        (
            "runtime entry on the descriptor",
            changed(ENTRY_POINT, &ADDED_RVA.to_le_bytes()),
            Is(ProductError::EntryPointMismatch),
        ),
        (
            "runtime entry past the runtime code",
            changed(ENTRY_POINT, &u32_bytes(RUNTIME_RVA as usize + CODE.len())),
            Is(ProductError::EntryPointMismatch),
        ),
        (
            "layout-only product starting in the runtime code",
            changed(ADDED_RAW.start + 15, &[0]),
            Is(ProductError::EntryPointMismatch),
        ),
        (
            "runtime entry in a writable section",
            characteristics(CODE_SECTION | 0x8000_0000),
            Is(ProductError::RuntimeNotExecutable),
        ),
        (
            "runtime entry in a data section",
            characteristics(DATA_SECTION),
            Is(ProductError::RuntimeNotExecutable),
        ),
        (
            "runtime entry in an unreadable section",
            characteristics(0x2000_0020),
            Is(ProductError::RuntimeNotExecutable),
        ),
    ]
}
