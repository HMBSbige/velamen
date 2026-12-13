use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::Path;

use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use velamen_format::{ContentError, ContentVerifier, DescriptorError, FormatError};
use velamen_path::LogicalPath;
use velamen_product::{Inconsistency, Placement, ProductError};

use crate::product::{locate_in, parse_index, read_index};
use crate::source::Source;

/// What a [`Finding`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FindingKind {
    /// The PE layout, the descriptor, or the package header or index.
    Structure,
    /// The descriptor does not record the package found where it points.
    Reference,
    /// File data or padding.
    Content,
    /// The entry import redirection's sections and metadata.
    Import,
}

impl FindingKind {
    /// The name used in the output.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Structure => "structure",
            Self::Reference => "reference",
            Self::Content => "content",
            Self::Import => "import",
        }
    }
}

/// One problem [`verify`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// The PE layout or the descriptor does not locate a product.
    Product(ProductError),
    /// Parts of the product disagree.
    Inconsistent(Inconsistency),
    /// The package header or index is invalid.
    Index(FormatError),
    /// The descriptor does not record the package found where it points.
    Package(DescriptorError),
    /// A file's data does not match its recorded digest.
    Digest {
        /// The file.
        path: LogicalPath,
    },
    /// A content error that names no file: padding that is not zero.
    Content(ContentError),
}

impl Finding {
    /// What it is about.
    #[must_use]
    pub const fn kind(&self) -> FindingKind {
        match self {
            Self::Product(_)
            | Self::Index(_)
            | Self::Inconsistent(
                Inconsistency::PreloaderOutsideRuntime
                | Inconsistency::UnreadablePreloaderSlot
                | Inconsistency::TlsCallback,
            ) => FindingKind::Structure,
            Self::Inconsistent(Inconsistency::Imports(_)) => FindingKind::Import,
            Self::Package(_) => FindingKind::Reference,
            Self::Digest { .. } | Self::Content(_) => FindingKind::Content,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Product(error) => error.fmt(f),
            Self::Inconsistent(inconsistency) => inconsistency.fmt(f),
            Self::Index(error) => write!(f, "package: {error}"),
            Self::Package(error) => error.fmt(f),
            Self::Digest { path } => write!(f, "{path}: content does not match its digest"),
            Self::Content(error) => error.fmt(f),
        }
    }
}

impl Serialize for Finding {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("Finding", 2)?;
        state.serialize_field("kind", &self.kind())?;
        state.serialize_field("message", &self.to_string())?;
        state.end()
    }
}

/// What [`verify`] reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verification {
    /// Whether there are no findings.
    pub ok: bool,
    /// Number of package entries; zero when the package index cannot be read.
    pub entries: u32,
    /// Number of file entries, empty files included.
    pub files: usize,
    /// The package length the descriptor records; zero when the index cannot be read.
    pub package_len: u64,
    /// Every problem found, in product order.
    pub findings: Vec<Finding>,
}

/// Checks the product at `path` without running or loading it; problems with the product
/// are findings.
///
/// # Errors
///
/// When the file cannot be read or changes length while it is read.
pub fn verify(path: &Path) -> io::Result<Verification> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    verify_reader(&mut file, len)
}

/// [`verify`] on a product of `len` bytes read through `product`. Other section data,
/// overlays and the certificate table are not read; a product that `len` cuts short is a
/// finding.
///
/// # Errors
///
/// Read errors, including [`io::ErrorKind::UnexpectedEof`] when a read comes up short of
/// `len` and [`io::ErrorKind::OutOfMemory`] for an index too large to hold.
pub fn verify_reader<R: Read + Seek>(product: R, len: u64) -> io::Result<Verification> {
    let mut source = Source::new(product, len);
    let mut report = Verification {
        ok: false,
        entries: 0,
        files: 0,
        package_len: 0,
        findings: Vec::new(),
    };
    let mut nt = Vec::new();
    match locate_in(&mut source, &mut nt)? {
        Err(error) => report.findings.push(Finding::Product(error)),
        Ok(found) => {
            let inconsistencies =
                found.inconsistencies(|offset, buf| source.read_at(offset, buf))?;
            report
                .findings
                .extend(inconsistencies.into_iter().map(Finding::Inconsistent));
            check_package(&mut source, &found.placement, &mut report)?;
        }
    }
    report.ok = report.findings.is_empty();
    Ok(report)
}

/// Checks the package as `Package::parse` and `Package::verify_contents` would.
fn check_package<R: Read + Seek>(
    source: &mut Source<R>,
    placement: &Placement,
    report: &mut Verification,
) -> io::Result<()> {
    let package = &placement.package;
    let bytes = read_index(source, package)?;
    let index = match parse_index(&bytes, package.end - package.start) {
        Ok(index) => index,
        Err(error) => {
            report.findings.push(Finding::Index(error));
            return Ok(());
        }
    };
    let header = index.header();
    if let Err(error) = placement.descriptor.check_package(header) {
        report.findings.push(Finding::Package(error));
    }

    let mut verifier = ContentVerifier::new(index);
    let contents = package.start + header.index_end()..package.start + header.package_len();
    source.for_each_piece(contents, |piece| verifier.update(piece))?;
    // Every byte up to the package length was read above.
    let problems = verifier
        .finish()
        .map_err(|incomplete| io::Error::new(io::ErrorKind::UnexpectedEof, incomplete))?;
    report.findings.extend(problems.into_iter().map(|error| {
        let ContentError::DigestMismatch { id } = error else {
            return Finding::Content(error);
        };
        // A parsed index names every file with a valid logical path.
        index
            .entry(id)
            .and_then(|entry| LogicalPath::new(&entry.path()).ok())
            .map_or(Finding::Content(error), |path| Finding::Digest { path })
    }));
    report.entries = header.entry_count();
    report.files = index.entries().filter(|e| e.data_range().is_some()).count();
    report.package_len = placement.descriptor.package_len;
    Ok(())
}
