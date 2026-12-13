use std::collections::TryReserveError;
use std::{fmt, io};

use velamen_format::{DescriptorError, FormatError, PlacementError};
use velamen_product::ProductError;

#[derive(Debug)]
pub enum LoadError {
    /// The backing failed, or ended before the size it reported.
    Io(io::Error),
    /// The backing does not hold a product whose package can be located.
    Product(ProductError),
    /// No package can start at the region's offset, or it would reach 4 GiB.
    Placement(PlacementError),
    /// The header or index is malformed, or the backing ends before the package.
    Format(FormatError),
    /// The package is not the one the descriptor records.
    Descriptor(DescriptorError),
    /// The product headers or package index do not fit in memory.
    OutOfMemory,
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "reading the package failed: {error}"),
            Self::Product(error) => error.fmt(f),
            Self::Placement(error) => error.fmt(f),
            Self::Format(error) => error.fmt(f),
            Self::Descriptor(error) => error.fmt(f),
            Self::OutOfMemory => {
                f.write_str("not enough memory for the product headers or package index")
            }
        }
    }
}

impl std::error::Error for LoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Product(error) => Some(error),
            Self::Placement(error) => Some(error),
            Self::Format(error) => Some(error),
            Self::Descriptor(error) => Some(error),
            Self::OutOfMemory => None,
        }
    }
}

impl From<ProductError> for LoadError {
    fn from(error: ProductError) -> Self {
        Self::Product(error)
    }
}

impl From<TryReserveError> for LoadError {
    fn from(_: TryReserveError) -> Self {
        Self::OutOfMemory
    }
}

impl From<PlacementError> for LoadError {
    fn from(error: PlacementError) -> Self {
        Self::Placement(error)
    }
}

impl From<FormatError> for LoadError {
    fn from(error: FormatError) -> Self {
        Self::Format(error)
    }
}

impl From<DescriptorError> for LoadError {
    fn from(error: DescriptorError) -> Self {
        Self::Descriptor(error)
    }
}

/// A read from a [`PackageReader`](super::PackageReader) failed; the buffer's contents are
/// unspecified.
#[derive(Debug)]
pub enum ReadError {
    NoFile(u32),
    /// The file object, or the range it yields, does not belong to this package.
    ForeignEntry,
    /// Refused by the VFS, e.g. no read access or an offset at or past the end.
    Vfs(velamen_vfs::Error),
    Io(io::Error),
    /// The backing was truncated after loading.
    BackingTruncated,
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoFile(id) => write!(f, "the package has no file entry {id}"),
            Self::ForeignEntry => f.write_str("the file object belongs to another package"),
            Self::Vfs(error) => error.fmt(f),
            Self::Io(error) => write!(f, "reading the package failed: {error}"),
            Self::BackingTruncated => {
                f.write_str("the file holding the package was truncated after loading")
            }
        }
    }
}

impl std::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Vfs(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::NoFile(_) | Self::ForeignEntry | Self::BackingTruncated => None,
        }
    }
}

impl From<velamen_vfs::Error> for ReadError {
    fn from(error: velamen_vfs::Error) -> Self {
        Self::Vfs(error)
    }
}
