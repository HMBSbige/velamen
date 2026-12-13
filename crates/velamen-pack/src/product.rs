//! Locating a product's parts belongs to [`velamen_product`], which the runtime shares.

use std::fmt;
use std::io::{self, Read, Seek};
use std::ops::Range;
use std::path::Path;

use velamen_format::{
    ContentError, Descriptor, DescriptorError, FormatError, HEADER_LEN, Header, IncompleteContents,
    Index, WriteError, descriptor_flags,
};
use velamen_path::LogicalPath;
use velamen_product::{
    EntryImage, Inconsistency, PlanError, ProductError, ProductHeaders, ProductPlan, RuntimeCode,
    plan_product,
};

use crate::diagnostics::{DiagnosticPath, LayoutObstacle, Problem};
use crate::runtime::RuntimeImage;
use crate::source::Source;

mod check;
#[cfg(test)]
pub(crate) mod fixture;
#[cfg(test)]
mod readback;
mod write;

pub(crate) use check::check_product;
pub(crate) use write::write_product;

#[derive(Debug)]
pub(crate) enum ProductFailure {
    Io(io::Error),
    Package(WriteError),
    Mismatch(Mismatch),
}

impl From<io::Error> for ProductFailure {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Mismatch> for ProductFailure {
    fn from(mismatch: Mismatch) -> Self {
        Self::Mismatch(mismatch)
    }
}

/// The first difference between a product read back and the entry, its plan or its inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Mismatch {
    /// The package header just written does not parse.
    Header(FormatError),
    /// The file is not as long as planned.
    Length {
        /// The file's length.
        len: u64,
        /// The planned length.
        planned: u64,
    },
    /// The headers do not locate a product.
    Product(ProductError),
    /// Parts of the product disagree.
    Inconsistent(Inconsistency),
    /// Entry bytes kept at their offsets moved or changed in this file range.
    Original(Range<u64>),
    /// Bytes the plan writes differ from it; the plan names them.
    Planned(&'static str),
    /// Padding is not zero; it starts at this file offset.
    Padding(u64),
    /// The checksum is not the file's.
    CheckSum,
    /// The package index does not parse.
    Index(FormatError),
    /// The descriptor does not record the package.
    Package(DescriptorError),
    /// The package contents were not all read.
    Incomplete(IncompleteContents),
    /// A file's data or the package's padding is wrong.
    Content(ContentError),
    /// The package does not hold one entry per input.
    EntryCount,
    /// An input is not in the package.
    MissingEntry(LogicalPath),
    /// The entry of an input differs from it in kind, size, flags, name, attributes or
    /// times.
    Entry(LogicalPath),
    /// The single-file bundle's marker moved or changed.
    BundleMarker,
    /// The bundle's header or manifest differs from the entry's.
    BundleManifest,
    /// The bytes of the bundled file at this path differ from the entry's.
    BundleEntry(String),
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(error) => {
                write!(f, "the package header just written does not parse: {error}")
            }
            Self::Length { len, planned } => write!(f, "product is {len} bytes, planned {planned}"),
            Self::Product(error) => error.fmt(f),
            Self::Inconsistent(inconsistency) => inconsistency.fmt(f),
            Self::Original(range) => write!(
                f,
                "original bytes between {:#x} and {:#x} moved or changed",
                range.start, range.end
            ),
            Self::Planned(what) => write!(f, "{what} differs from the plan"),
            Self::Padding(offset) => write!(f, "padding at {offset:#x} is not zero"),
            Self::CheckSum => f.write_str("CheckSum is wrong"),
            Self::Index(error) => error.fmt(f),
            Self::Package(error) => error.fmt(f),
            Self::Incomplete(error) => error.fmt(f),
            Self::Content(error) => error.fmt(f),
            Self::EntryCount => f.write_str("the package does not hold one entry per input"),
            Self::MissingEntry(path) => write!(f, "{path} is missing from the package"),
            Self::Entry(path) => write!(f, "{path} differs from its input"),
            Self::BundleMarker => f.write_str("the bundle marker moved or changed"),
            Self::BundleManifest => {
                f.write_str("the bundle header or manifest differs from the input")
            }
            Self::BundleEntry(path) => write!(f, "bundle entry {path} differs from the input"),
        }
    }
}

impl std::error::Error for Mismatch {}

/// `package_modules` are the package modules the entry imports statically.
pub(crate) fn plan<'a>(
    image: &EntryImage<'_>,
    path: &Path,
    runtime: &RuntimeImage<'a>,
    package_len: u64,
    package_modules: &[String],
) -> Result<ProductPlan<'a>, Problem> {
    let runtime = RuntimeCode {
        code: runtime.code(),
        entry: runtime.entry(),
        preloader: runtime.preloader(),
    };
    let modules: Vec<&str> = package_modules.iter().map(String::as_str).collect();
    plan_product(image, runtime, &modules, package_len).map_err(|error| match error {
        PlanError::Certificate(error) => Problem::InvalidPe {
            path: DiagnosticPath::Host(path.to_owned()),
            error: error.into(),
        },
        PlanError::CertificateNotAtEnd => Problem::CertificateNotAtEnd,
        PlanError::CertificateOverlapsImage => Problem::CertificateOverlapsImage {
            path: path.to_owned(),
        },
        PlanError::SectionAlignment => Problem::UnsupportedLayout(LayoutObstacle::SectionAlignment),
        PlanError::NoFreeSectionSlot => Problem::NoFreeSectionSlot,
        PlanError::ImageTooLarge => Problem::UnsupportedLayout(LayoutObstacle::ImageTooLarge),
        PlanError::Overlap => Problem::UnsupportedLayout(LayoutObstacle::Overlap),
        PlanError::TooLarge => Problem::TooLarge,
        PlanError::GuardCfg(error) => Problem::GuardCfg(error),
        PlanError::ImportRedirect(error) => Problem::ImportRedirect(error),
    })
}

/// `nt` receives the NT headers, which the result borrows.
pub(crate) fn locate_in<'a, R: Read + Seek>(
    source: &mut Source<R>,
    nt: &'a mut Vec<u8>,
) -> io::Result<Result<ProductHeaders<'a>, ProductError>> {
    let len = source.len();
    velamen_product::locate_in(len, nt, |offset, buf| source.read_at(offset, buf))
}

/// The package header and, when it fits in `package`, the index.
pub(crate) fn read_index<R: Read + Seek>(
    source: &mut Source<R>,
    package: &Range<u64>,
) -> io::Result<Vec<u8>> {
    let available = package.end - package.start;
    let header_end = package.start + available.min(HEADER_LEN as u64);
    let mut bytes = source.read(package.start..header_end)?;
    if let Ok(header) = Header::parse(&bytes)
        && header.index_end() <= available
    {
        source.append(header_end..package.start + header.index_end(), &mut bytes)?;
    }
    Ok(bytes)
}

/// Fails as [`Package::parse`](velamen_format::Package::parse) would on the whole package.
pub(crate) fn parse_index(bytes: &[u8], available: u64) -> Result<Index<'_>, FormatError> {
    let index = Index::parse(bytes)?;
    if index.header().package_len() <= available {
        Ok(index)
    } else {
        Err(FormatError::Truncated)
    }
}

#[must_use]
pub(crate) const fn starts_runtime(descriptor: &Descriptor) -> bool {
    descriptor.flags & (descriptor_flags::RUNTIME_ENTRY | descriptor_flags::TLS_ENTRY) != 0
}
