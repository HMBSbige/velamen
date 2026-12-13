use std::{fmt, io};

use velamen_path::LogicalNameError;

/// The package header or index is malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatError {
    /// The input ends before the header, the index or the package does.
    Truncated,
    /// The input does not start with [`MAGIC`](crate::MAGIC).
    BadMagic,
    /// The header declares a version this reader does not implement.
    UnsupportedVersion(u32),
    /// The declared package length reaches [`MAX_FILE_LEN`](crate::MAX_FILE_LEN).
    TooLarge(u64),
    /// The name table length is not a whole number of UTF-16 code units.
    OddNamesLength,
    /// The index or the data start lies beyond the declared package length.
    IndexOutOfBounds,
    /// The root directory claims more children than there are entries.
    RootCount,
    /// The index does not match the digest recorded in the header.
    IndexDigestMismatch,
    /// An entry record is invalid.
    Entry {
        /// Position of the entry in the entry table.
        id: u32,
        /// What is wrong with it.
        problem: EntryProblem,
    },
    /// The name table holds units that no entry refers to.
    UnusedNames,
    /// The declared package length differs from the end of the last data slot.
    LengthMismatch {
        /// Length in the header.
        declared: u64,
        /// Length implied by the entries.
        expected: u64,
    },
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("package is truncated"),
            Self::BadMagic => f.write_str("not a Velamen package"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported package format version {version}")
            }
            Self::TooLarge(len) => write!(f, "package length {len} reaches the 4 GiB limit"),
            Self::OddNamesLength => f.write_str("name table length is odd"),
            Self::IndexOutOfBounds => f.write_str("index extends past the package"),
            Self::RootCount => f.write_str("root child count exceeds entry count"),
            Self::IndexDigestMismatch => f.write_str("index digest mismatch"),
            Self::Entry { id, problem } => write!(f, "entry {id}: {problem}"),
            Self::UnusedNames => f.write_str("name table has unreferenced units"),
            Self::LengthMismatch { declared, expected } => {
                write!(f, "package length {declared} should be {expected}")
            }
        }
    }
}

impl std::error::Error for FormatError {}

/// What is wrong with one entry record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryProblem {
    /// The name does not directly follow the previous entry's name, or runs past the table.
    NameSpan,
    /// The name is not a valid logical path component.
    InvalidName(LogicalNameError),
    /// The full logical path is too long.
    PathTooLong,
    /// The kind byte is neither file nor directory.
    UnknownKind(u8),
    /// The flags contain undefined bits, or bits not allowed for the entry kind.
    InvalidFlags(u8),
    /// The attributes contain bits outside [`attributes::ALLOWED`](crate::attributes::ALLOWED).
    InvalidAttributes(u32),
    /// The parent is not an earlier directory whose child range contains the entry.
    Parent,
    /// A directory's child range does not start right after the previous directory's.
    ChildRange,
    /// The name does not sort strictly after the previous sibling's.
    NotSorted,
    /// A file's data does not occupy the next aligned slot.
    DataRange,
    /// A field that does not apply to the entry kind is not zero.
    NonZeroField,
}

impl fmt::Display for EntryProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NameSpan => f.write_str("name is outside its slot in the name table"),
            Self::InvalidName(error) => write!(f, "invalid name: {error}"),
            Self::PathTooLong => f.write_str("path is too long"),
            Self::UnknownKind(kind) => write!(f, "unknown kind {kind}"),
            Self::InvalidFlags(flags) => write!(f, "invalid flags {flags:#04x}"),
            Self::InvalidAttributes(bits) => write!(f, "invalid attributes {bits:#010x}"),
            Self::Parent => f.write_str("invalid parent"),
            Self::ChildRange => f.write_str("invalid child range"),
            Self::NotSorted => {
                f.write_str("name is not ordered after its previous sibling (or duplicates it)")
            }
            Self::DataRange => f.write_str("data range is not the next aligned slot"),
            Self::NonZeroField => f.write_str("field not used by this kind is not zero"),
        }
    }
}

/// A content problem found by [`Package::verify_contents`](crate::Package::verify_contents)
/// or a [`ContentVerifier`](crate::ContentVerifier).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentError {
    /// A file's data does not match its recorded digest.
    DigestMismatch {
        /// The file entry.
        id: u32,
    },
    /// Padding that must be zero is not.
    NonZeroPadding {
        /// Package offset of the first non-zero padding byte.
        offset: u64,
    },
}

impl fmt::Display for ContentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DigestMismatch { id } => write!(f, "entry {id}: content digest mismatch"),
            Self::NonZeroPadding { offset } => {
                write!(f, "non-zero padding at package offset {offset:#x}")
            }
        }
    }
}

impl std::error::Error for ContentError {}

/// The bytes fed to a [`ContentVerifier`](crate::ContentVerifier) ended before the package
/// did, so its contents were not fully checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncompleteContents {
    /// Package offset of the first byte not fed.
    pub offset: u64,
    /// [`Header::package_len`](crate::Header::package_len), where the bytes should have
    /// ended.
    pub package_len: u64,
}

impl fmt::Display for IncompleteContents {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "package contents end at offset {:#x}, before the package length {:#x}",
            self.offset, self.package_len
        )
    }
}

impl std::error::Error for IncompleteContents {}

/// A package cannot be placed at the given offset of its containing file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlacementError {
    /// The offset is not a multiple of [`DATA_ALIGNMENT`](crate::DATA_ALIGNMENT).
    Misaligned {
        /// The rejected offset.
        offset: u64,
    },
    /// The package would end at or beyond [`MAX_FILE_LEN`](crate::MAX_FILE_LEN).
    TooLarge,
}

impl fmt::Display for PlacementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Misaligned { offset } => {
                write!(f, "package offset {offset:#x} is not 64 KiB aligned")
            }
            Self::TooLarge => f.write_str("package would reach the 4 GiB file limit"),
        }
    }
}

impl std::error::Error for PlacementError {}

/// The entries given to [`Layout::new`](crate::Layout::new) cannot form a package. Inputs
/// are identified by their position in the slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildError {
    /// The attributes contain bits outside [`attributes::ALLOWED`](crate::attributes::ALLOWED).
    InvalidAttributes {
        /// The offending input.
        input: usize,
    },
    /// Two inputs of the same kind have paths equal under ordinal ignore-case comparison.
    DuplicatePath {
        /// The later input.
        input: usize,
        /// The earlier input with the same path.
        existing: usize,
    },
    /// A file and a directory have paths equal under ordinal ignore-case comparison.
    FileDirectoryConflict {
        /// The file input.
        file: usize,
        /// The directory input.
        directory: usize,
    },
    /// The parent directory of an input is not among the inputs.
    MissingParent {
        /// The input whose parent is missing.
        input: usize,
    },
    /// The parent of an input is a file.
    ParentIsFile {
        /// The input placed under a file.
        input: usize,
        /// The file used as its parent.
        parent: usize,
    },
    /// The package would reach [`MAX_FILE_LEN`](crate::MAX_FILE_LEN).
    TooLarge,
}

impl fmt::Display for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAttributes { input } => write!(f, "input {input}: invalid attributes"),
            Self::DuplicatePath { input, existing } => {
                write!(f, "input {input}: same path as input {existing}")
            }
            Self::FileDirectoryConflict { file, directory } => {
                write!(
                    f,
                    "file input {file} and directory input {directory} share a path"
                )
            }
            Self::MissingParent { input } => write!(f, "input {input}: parent directory missing"),
            Self::ParentIsFile { input, parent } => {
                write!(f, "input {input}: parent input {parent} is a file")
            }
            Self::TooLarge => f.write_str("package would reach the 4 GiB limit"),
        }
    }
}

impl std::error::Error for BuildError {}

/// Writing a [`Layout`](crate::Layout) failed. The output then holds an incomplete
/// package and must be discarded.
#[derive(Debug)]
pub enum WriteError {
    /// The output position is not a valid package start.
    Placement(PlacementError),
    /// Writing or seeking the output failed.
    Output(io::Error),
    /// Opening or reading the data of an input failed.
    Source {
        /// The input whose data was being read.
        input: usize,
        /// The underlying error.
        error: io::Error,
    },
    /// An input's data ended before its declared size.
    SourceTooShort {
        /// The input.
        input: usize,
        /// The declared size.
        expected: u64,
        /// The bytes actually read.
        actual: u64,
    },
    /// An input's data continued past its declared size.
    SourceTooLong {
        /// The input.
        input: usize,
        /// The declared size.
        expected: u64,
    },
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Placement(error) => error.fmt(f),
            Self::Output(error) => write!(f, "writing package: {error}"),
            Self::Source { input, error } => write!(f, "input {input}: {error}"),
            Self::SourceTooShort {
                input,
                expected,
                actual,
            } => write!(f, "input {input}: expected {expected} bytes, read {actual}"),
            Self::SourceTooLong { input, expected } => {
                write!(f, "input {input}: more than the expected {expected} bytes")
            }
        }
    }
}

impl std::error::Error for WriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Placement(error) => Some(error),
            Self::Output(error) | Self::Source { error, .. } => Some(error),
            Self::SourceTooShort { .. } | Self::SourceTooLong { .. } => None,
        }
    }
}

impl From<PlacementError> for WriteError {
    fn from(error: PlacementError) -> Self {
        Self::Placement(error)
    }
}
