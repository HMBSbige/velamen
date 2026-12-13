use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use velamen_format::{BuildError, FormatError, WriteError};
use velamen_product::ProductError;

use crate::arch::Arch;
use crate::diagnostics::{Problem, Warning};
use crate::product::Mismatch;
use crate::runtime::RuntimeError;

/// Whether a failure is the input's fault or the invocation's: exit code 1 or 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCategory {
    /// The input or the package does not pass the checks.
    Input,
    /// Bad usage, a broken Velamen build or an I/O failure.
    Usage,
}

/// Why `pack` produced no product.
#[derive(Debug)]
#[non_exhaustive]
pub enum PackError {
    /// The input does not pass the checks; nothing was written.
    Rejected {
        /// Every problem found.
        problems: Vec<Problem>,
        /// Warnings found on the way.
        warnings: Vec<Warning>,
    },
    /// The product failed its check after it was written; it was discarded.
    SelfCheck(SelfCheckError),
    /// Reading or writing a file failed.
    Io {
        /// The file.
        path: PathBuf,
        /// The failure.
        error: io::Error,
    },
    /// Reading an input file failed; the message names it.
    Read(io::Error),
    /// The output would overwrite an input.
    OutputIsInput {
        /// The output path.
        path: PathBuf,
    },
    /// The output lies inside a directory that is packed, so a later run would pack it.
    OutputInsideInput {
        /// The output path.
        path: PathBuf,
        /// The packed directory.
        directory: PathBuf,
    },
    /// The output path names no regular file; whatever is there is left alone.
    InvalidOutput {
        /// The output path.
        path: PathBuf,
    },
    /// This build of Velamen carries no runtime for the architecture.
    RuntimeMissing(Arch),
    /// The runtime image is invalid.
    RuntimeInvalid(RuntimeError),
    /// The [`crate::PackMode::RuntimeFile`] image is invalid.
    RuntimeFileInvalid {
        /// The file.
        path: PathBuf,
        /// What is wrong with the image.
        error: RuntimeError,
    },
    /// The runtime image has no entry, so the product would start as the bare entry EXE.
    RuntimeWithoutEntry(Arch),
    /// The runtime image is for another architecture than the entry.
    RuntimeArchitecture {
        /// The runtime's.
        runtime: Arch,
        /// The entry's.
        entry: Arch,
    },
}

/// Why a product failed its check after it was written.
#[derive(Debug)]
#[non_exhaustive]
pub enum SelfCheckError {
    /// The package inputs do not form a package, which collection rules out.
    Layout(BuildError),
    /// Writing the package failed other than by reading an input.
    Package(WriteError),
    /// The product read back differs from the entry, the plan or the inputs.
    Mismatch(Mismatch),
}

impl fmt::Display for SelfCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Layout(error) => error.fmt(f),
            Self::Package(error) => error.fmt(f),
            Self::Mismatch(mismatch) => mismatch.fmt(f),
        }
    }
}

impl std::error::Error for SelfCheckError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Layout(error) => Some(error),
            Self::Package(error) => Some(error),
            Self::Mismatch(mismatch) => Some(mismatch),
        }
    }
}

impl PackError {
    /// The category of the failure.
    #[must_use]
    pub const fn category(&self) -> ErrorCategory {
        match self {
            Self::Rejected { .. } | Self::SelfCheck(_) => ErrorCategory::Input,
            _ => ErrorCategory::Usage,
        }
    }
}

pub(crate) fn io_at(path: &Path) -> impl FnOnce(io::Error) -> PackError + '_ {
    move |error| PackError::Io {
        path: path.to_owned(),
        error,
    }
}

impl fmt::Display for PackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { problems, .. } => {
                write!(f, "the input was rejected ({} problems)", problems.len())
            }
            Self::SelfCheck(cause) => write!(
                f,
                "the generated product failed its check and was discarded: {cause}"
            ),
            Self::Io { path, error } => write!(f, "{}: {error}", path.display()),
            Self::Read(error) => error.fmt(f),
            Self::OutputIsInput { path } => {
                write!(f, "{}: the output would overwrite an input", path.display())
            }
            Self::OutputInsideInput { path, directory } => write!(
                f,
                "{}: the output lies inside {}, which is packed",
                path.display(),
                directory.display()
            ),
            Self::InvalidOutput { path } => {
                write!(
                    f,
                    "{}: the output path names no regular file",
                    path.display()
                )
            }
            Self::RuntimeMissing(arch) => write!(
                f,
                "this build of velamen carries no {arch} runtime, so it cannot make a product that runs"
            ),
            Self::RuntimeInvalid(error) => write!(f, "embedded runtime: {error}"),
            Self::RuntimeFileInvalid { path, error } => write!(f, "{}: {error}", path.display()),
            Self::RuntimeWithoutEntry(arch) => write!(
                f,
                "the {arch} runtime image has no entry, so the product would start without the runtime"
            ),
            Self::RuntimeArchitecture { runtime, entry } => write!(
                f,
                "the runtime image is for {runtime}, but the entry is {entry}"
            ),
        }
    }
}

impl std::error::Error for PackError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { error, .. } | Self::Read(error) => Some(error),
            Self::RuntimeInvalid(error) | Self::RuntimeFileInvalid { error, .. } => Some(error),
            Self::SelfCheck(cause) => Some(cause),
            _ => None,
        }
    }
}

/// Why `inspect` cannot describe a file.
#[derive(Debug)]
#[non_exhaustive]
pub enum InspectError {
    /// The file is not a product.
    Product(ProductError),
    /// The package header or index is invalid.
    Format(FormatError),
    /// The product's machine is neither x64 nor ARM64.
    UnsupportedMachine(u16),
    /// Analyzing the package failed for a reason other than reading it.
    Analysis(io::Error),
    /// Opening or reading the file failed, or it changed length while it was read.
    Io(io::Error),
}

impl InspectError {
    /// The category of the failure.
    #[must_use]
    pub const fn category(&self) -> ErrorCategory {
        match self {
            Self::Io(_) => ErrorCategory::Usage,
            _ => ErrorCategory::Input,
        }
    }
}

impl fmt::Display for InspectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Product(error) => error.fmt(f),
            Self::Format(error) => write!(f, "package: {error}"),
            Self::UnsupportedMachine(machine) => {
                write!(f, "machine {machine:#06x} is not a product architecture")
            }
            Self::Analysis(error) => write!(f, "analyzing the package: {error}"),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for InspectError {}
