use std::fmt;

/// The structure that was being read when parsing failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Structure {
    /// `IMAGE_DOS_HEADER`.
    DosHeader,
    /// The `PE\0\0` signature that starts the NT headers.
    NtSignature,
    /// `IMAGE_FILE_HEADER`.
    FileHeader,
    /// `IMAGE_OPTIONAL_HEADER32` or `IMAGE_OPTIONAL_HEADER64`.
    OptionalHeader,
    /// The data directory array at the end of the optional header.
    DataDirectories,
    /// The section table.
    SectionTable,
    /// The export directory and its tables.
    Exports,
    /// The import directory, lookup tables and hint/name entries.
    Imports,
    /// The delay-load import directory and its tables.
    DelayImports,
    /// The resource directory tree.
    Resources,
    /// The Authenticode certificate table.
    CertificateTable,
    /// The base relocation directory.
    BaseRelocations,
    /// The TLS directory and its callback array.
    TlsDirectory,
    /// The load configuration directory.
    LoadConfig,
    /// The Control Flow Guard function table referenced by the load configuration.
    GuardFunctionTable,
    /// The CHPE (hybrid) metadata referenced by the load configuration.
    ChpeMetadata,
    /// The dynamic value relocation table referenced by the load configuration.
    DynamicRelocations,
    /// `IMAGE_COR20_HEADER`.
    CliHeader,
    /// The R2R header referenced by `ManagedNativeHeader`.
    ReadyToRunHeader,
}

/// What was wrong with the structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The structure extends past the end of the bytes it must lie in.
    Truncated,
    /// A magic number or signature has the wrong value.
    BadSignature,
    /// The optional header magic is neither PE32 (`0x10B`) nor PE32+ (`0x20B`).
    UnsupportedOptionalHeader(u16),
    /// The RVA lies outside the headers and every section.
    UnmappedRva(u32),
    /// The RVA lies in the zero-filled tail of a section, which has no bytes in the file.
    RvaNotInFile(u32),
    /// The virtual address is below the image base or too far above it to be an RVA.
    InvalidVa(u64),
    /// Offset or size arithmetic overflowed.
    Overflow,
    /// A size or count field is too small or inconsistent with the structure.
    InvalidSize(u64),
    /// A field holds a value its format does not allow.
    InvalidValue(u64),
    /// A resource entry is a data entry above the language level or a directory at it.
    MisplacedResourceEntry,
    /// A string runs to the end of its data without a terminating NUL.
    UnterminatedString,
    /// The resource tree nests deeper than its three levels (type, name, language).
    TooDeep,
    /// The structure version is not one this parser understands.
    UnsupportedVersion(u32),
    /// A section index does not name an existing section.
    InvalidSectionIndex(u32),
    /// An index stored in the image points past the table it indexes.
    IndexOutOfRange(u32),
    /// An entry rewrites bytes at this RVA inside the table that lists it.
    InsideOwnTable(u32),
}

/// A parse failure: which structure was malformed and how.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeError {
    structure: Structure,
    kind: ErrorKind,
}

impl PeError {
    /// The error `kind` found in `structure`, for a reader that checks parts of an image
    /// itself.
    #[must_use]
    pub const fn new(structure: Structure, kind: ErrorKind) -> Self {
        Self { structure, kind }
    }

    /// The structure that was being read.
    #[must_use]
    pub const fn structure(&self) -> Structure {
        self.structure
    }

    /// What was wrong with it.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "malformed {:?}: ", self.structure)?;
        match self.kind {
            ErrorKind::Truncated => f.write_str("extends past the end of its data"),
            ErrorKind::BadSignature => f.write_str("bad signature"),
            ErrorKind::UnsupportedOptionalHeader(magic) => {
                write!(f, "unsupported optional header magic {magic:#06x}")
            }
            ErrorKind::UnmappedRva(rva) => write!(f, "RVA {rva:#x} is not in any section"),
            ErrorKind::RvaNotInFile(rva) => {
                write!(f, "RVA {rva:#x} is in zero-filled memory with no file data")
            }
            ErrorKind::InvalidVa(va) => write!(f, "virtual address {va:#x} is outside the image"),
            ErrorKind::Overflow => f.write_str("offset or size overflows"),
            ErrorKind::InvalidSize(size) => write!(f, "invalid size or count {size:#x}"),
            ErrorKind::InvalidValue(value) => write!(f, "invalid value {value:#x}"),
            ErrorKind::MisplacedResourceEntry => {
                f.write_str("data entry above the language level or directory at it")
            }
            ErrorKind::UnterminatedString => f.write_str("string is not NUL-terminated"),
            ErrorKind::TooDeep => f.write_str("resource tree is deeper than three levels"),
            ErrorKind::UnsupportedVersion(version) => write!(f, "unsupported version {version}"),
            ErrorKind::InvalidSectionIndex(index) => write!(f, "no section with index {index}"),
            ErrorKind::IndexOutOfRange(index) => write!(f, "index {index} is out of range"),
            ErrorKind::InsideOwnTable(rva) => {
                write!(
                    f,
                    "the entry at RVA {rva:#x} rewrites the table that lists it"
                )
            }
        }
    }
}

impl std::error::Error for PeError {}

/// Shorthand for results of this crate.
pub type Result<T> = std::result::Result<T, PeError>;
