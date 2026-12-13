use std::fmt;

use velamen_pe::PeError;
use velamen_status::Win32Error;

use crate::catalog::ModuleId;
use crate::flags::LoadFlags;
use crate::link::BindError;

/// A request that selected a package module cannot be served with its flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestError {
    /// The flags combine `LOAD_WITH_ALTERED_SEARCH_PATH` with `LOAD_LIBRARY_SEARCH_*`, which
    /// the `LoadLibraryEx` documentation forbids.
    ConflictingSearchFlags(LoadFlags),
    /// The flags ask for a way of loading the package does not provide.
    Unsupported(LoadFlags),
}

impl RequestError {
    /// The error `LoadLibraryEx` reports.
    #[must_use]
    pub const fn win32(self) -> Win32Error {
        match self {
            Self::ConflictingSearchFlags(_) => Win32Error::INVALID_PARAMETER,
            Self::Unsupported(_) => Win32Error::NOT_SUPPORTED,
        }
    }
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConflictingSearchFlags(flags) => write!(
                f,
                "load flags {:#x} combine an altered search path with explicit search directories",
                flags.0
            ),
            Self::Unsupported(flags) => write!(
                f,
                "load flags {:#x} are not supported for package modules",
                flags.0
            ),
        }
    }
}

impl std::error::Error for RequestError {}

/// Why a load, reference or release of a package module failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// The image source has no bytes for the module.
    ImageUnavailable(ModuleId),
    /// The module's image is malformed.
    BadImage {
        /// The module.
        module: ModuleId,
        /// What is wrong with it.
        error: PeError,
    },
    /// An import of a module cannot be bound in the package module that provides it.
    Bind {
        /// The module whose import table names the import.
        importer: ModuleId,
        /// What is wrong.
        error: BindError,
    },
    /// The module is not loaded as an image.
    NotLoaded(ModuleId),
    /// The module is being unloaded by a transaction that has not finished.
    Unloading(ModuleId),
    /// The transaction is unknown, already finished, or of the other kind.
    UnknownTransaction,
    /// The module is not part of the transaction or not in the expected state.
    NotInTransaction(ModuleId),
}

impl LoadError {
    /// The error the corresponding Windows API reports.
    #[must_use]
    pub const fn win32(&self) -> Win32Error {
        match self {
            Self::ImageUnavailable(_) | Self::NotLoaded(_) | Self::Unloading(_) => {
                Win32Error::MOD_NOT_FOUND
            }
            Self::BadImage { .. } => Win32Error::BAD_EXE_FORMAT,
            Self::Bind { .. } => Win32Error::PROC_NOT_FOUND,
            Self::UnknownTransaction | Self::NotInTransaction(_) => Win32Error::INVALID_PARAMETER,
        }
    }
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ImageUnavailable(module) => write!(f, "no image for module {}", module.index()),
            Self::BadImage { module, error } => {
                write!(f, "module {} is malformed: {error}", module.index())
            }
            Self::Bind { importer, error } => {
                write!(f, "an import of module {}: {error}", importer.index())
            }
            Self::NotLoaded(module) => write!(f, "module {} is not loaded", module.index()),
            Self::Unloading(module) => write!(f, "module {} is being unloaded", module.index()),
            Self::UnknownTransaction => f.write_str("unknown or finished transaction"),
            Self::NotInTransaction(module) => write!(
                f,
                "module {} is not pending in the transaction",
                module.index()
            ),
        }
    }
}

impl std::error::Error for LoadError {}

/// `GetModuleHandleEx` flags that Windows rejects with `ERROR_INVALID_PARAMETER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidHandleFlags(pub u32);

impl InvalidHandleFlags {
    /// The error `GetModuleHandleEx` reports.
    #[must_use]
    pub const fn win32(self) -> Win32Error {
        Win32Error::INVALID_PARAMETER
    }
}

impl fmt::Display for InvalidHandleFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid GetModuleHandleEx flags {:#x}", self.0)
    }
}

impl std::error::Error for InvalidHandleFlags {}
