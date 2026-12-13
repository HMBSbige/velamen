use std::fmt;

use velamen_format::DescriptorError;
use velamen_pe::{LayoutError, PeError};

/// Why a file is not a readable product: the first failing [check](crate#locating).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProductError {
    /// The PE headers do not parse, or the certificate table lies outside the file.
    InvalidPe(PeError),
    /// The PE headers break a layout rule.
    InvalidLayout(LayoutError),
    /// No section named `.vlmn` is the last section, or it has no raw data in the file.
    NoDescriptorSection,
    /// The descriptor section's raw data starts before the end of the headers or of another
    /// section's raw data.
    SectionNotAppended,
    /// The descriptor is invalid, or the runtime code it records is not where the layout
    /// puts it ([`DescriptorError::RuntimeRange`]).
    Descriptor(DescriptorError),
    /// The descriptor records another machine than the PE header.
    MachineMismatch,
    /// The package lies outside the file.
    PackageOutsideFile,
    /// The package starts before the end of the headers or of some section's raw data.
    PackageOverlapsImage,
    /// The package does not end before the certificate table.
    PackageOverlapsCertificates,
    /// The recorded original entry point is at or beyond the descriptor section's start.
    OriginalEntryOutsideImage,
    /// The recorded TLS callback the runtime gives the preloader's slot back is at or beyond
    /// the descriptor section's start.
    TlsCallbackOutsideImage,
    /// `AddressOfEntryPoint` is not where the descriptor says the product starts.
    EntryPointMismatch,
    /// The product starts the runtime in the descriptor section's code, but the section is
    /// not mapped executable, readable and not writable.
    RuntimeNotExecutable,
    /// The file reaches the 4 GiB limit.
    TooLarge,
}

impl fmt::Display for ProductError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPe(error) => write!(f, "not a valid PE image: {error}"),
            Self::InvalidLayout(error) => write!(f, "not a valid PE image: {error}"),
            Self::NoDescriptorSection => {
                f.write_str("not a Velamen product: the last section is not `.vlmn`")
            }
            Self::SectionNotAppended => f.write_str(
                "the `.vlmn` section's data does not follow the PE headers and section data",
            ),
            Self::Descriptor(error) => error.fmt(f),
            Self::MachineMismatch => {
                f.write_str("the product descriptor names another machine than the PE header")
            }
            Self::PackageOutsideFile => f.write_str("the package lies outside the file"),
            Self::PackageOverlapsImage => {
                f.write_str("the package starts before the end of the PE headers or section data")
            }
            Self::PackageOverlapsCertificates => {
                f.write_str("the package does not end before the certificate table")
            }
            Self::OriginalEntryOutsideImage => f.write_str(
                "the product descriptor's original entry point does not precede the `.vlmn` section",
            ),
            Self::TlsCallbackOutsideImage => f.write_str(
                "the product descriptor's TLS callback does not precede the `.vlmn` section",
            ),
            Self::EntryPointMismatch => f.write_str(
                "the entry point is not where the product descriptor says the product starts",
            ),
            Self::RuntimeNotExecutable => {
                f.write_str("the `.vlmn` section is not executable, readable and read-only")
            }
            Self::TooLarge => f.write_str("the file reaches the 4 GiB limit"),
        }
    }
}

impl std::error::Error for ProductError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidPe(error) => Some(error),
            Self::InvalidLayout(error) => Some(error),
            Self::Descriptor(error) => Some(error),
            _ => None,
        }
    }
}
