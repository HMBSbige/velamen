//! The product removes the import descriptors of package modules from the entry and points
//! their IAT slots at trampolines in `.vlmn`, which jump through 8-byte slots in `.vlmnd` that
//! the runtime fills from the package. Until then every slot holds a fail thunk that sets
//! `ERROR_PROC_NOT_FOUND` and returns zero, so a TLS callback that runs first gets an error,
//! not an access violation.

use std::fmt;

use velamen_pe::PeError;
use velamen_pe::write::TlsDirectory64;

mod redirect;
mod relocs;
mod tls;
mod verify;

pub(crate) use redirect::plan_redirect;
pub(crate) use tls::plan_tls;
pub(crate) use verify::{Failure, Image, verify_redirected_imports};
pub use verify::{RedirectedImportsError, read_redirected_imports};

pub(crate) const TLS_DIRECTORY_LEN: u32 = 40;
const _: () = assert!(TLS_DIRECTORY_LEN as usize == TlsDirectory64::SIZE);

/// Why an entry's imports cannot be redirected.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImportRedirectError {
    /// The entry is not PE32+.
    NotPe32Plus,
    /// The entry is not an AMD64 image; the trampolines are x64 code.
    NotX64,
    /// The entry has `IMAGE_FILE_RELOCS_STRIPPED`, so its patched pointers cannot be moved.
    RelocsStripped,
    /// The entry has a bound import directory, whose addresses would go stale.
    BoundImports,
    /// The optional header has no entry for the TLS directory the preloader needs.
    NoTlsDirectoryEntry,
    /// The entry has no static import directory.
    NoImportDirectory,
    /// The import descriptors, lookup tables or names are malformed.
    Imports(PeError),
    /// The import directory or descriptor table is not backed by contiguous file data.
    ImportDirectory(PeError),
    /// The import descriptor array has no terminator inside the import directory.
    MissingImportTerminator,
    /// A structure redirection reads is truncated; the string names it.
    Truncated(&'static str),
    /// A module name is not valid UTF-8.
    InvalidName,
    /// Two descriptors use the same IAT slot for different imports.
    DuplicateIatSlot(u32),
    /// The base relocation table is malformed.
    Relocations(PeError),
    /// A required DIR64 relocation conflicts with another relocation at the same RVA.
    RelocationConflict(u32),
    /// A base relocation lies at this RVA, outside the image.
    RelocationOutsideImage(u32),
    /// The TLS directory or callback array is malformed.
    Tls(PeError),
    /// A TLS callback entry is malformed.
    TlsCallbacks(PeError),
    /// The entry's first TLS callback, this VA, lies outside its image.
    TlsCallbackOutsideImage(u64),
    /// Offset or size arithmetic overflowed; the string names the calculation.
    Overflow(&'static str),
}

impl fmt::Display for ImportRedirectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPe32Plus => f.write_str(NOT_PE32_PLUS),
            Self::NotX64 => f.write_str(NOT_X64),
            Self::RelocsStripped => {
                f.write_str("the entry has IMAGE_FILE_RELOCS_STRIPPED, so it cannot be relocated")
            }
            Self::BoundImports => f.write_str(
                "the entry has a bound import directory, so its IAT cannot be redirected without stale addresses",
            ),
            Self::NoTlsDirectoryEntry => f.write_str(
                "the entry's optional header has no TLS directory entry for the TLS preloader",
            ),
            Self::NoImportDirectory => f.write_str("the entry has no static import directory"),
            Self::Imports(error) => write!(f, "{IMPORTS_MALFORMED}: {error}"),
            Self::ImportDirectory(error) => {
                write!(f, "the import directory has no file data: {error}")
            }
            Self::MissingImportTerminator => {
                f.write_str("the import descriptor array has no terminator")
            }
            Self::Truncated(what) => write!(f, "{what} is truncated"),
            Self::InvalidName => f.write_str("an import module name is not UTF-8"),
            Self::DuplicateIatSlot(rva) => {
                write!(f, "more than one import uses the IAT slot at RVA {rva:#x}")
            }
            Self::Relocations(error) => write!(f, "{RELOCATIONS_MALFORMED}: {error}"),
            Self::RelocationConflict(rva) => write!(
                f,
                "a required DIR64 relocation at RVA {rva:#x} conflicts with an existing one"
            ),
            Self::RelocationOutsideImage(rva) => {
                write!(f, "a base relocation at RVA {rva:#x} lies outside the image")
            }
            Self::Tls(error) => write!(f, "{TLS_MALFORMED}: {error}"),
            Self::TlsCallbacks(error) => write!(f, "{TLS_CALLBACKS_MALFORMED}: {error}"),
            Self::TlsCallbackOutsideImage(va) => {
                write!(f, "the first TLS callback, at {va:#x}, lies outside the image")
            }
            Self::Overflow(what) => write!(f, "{what} overflows"),
        }
    }
}

impl std::error::Error for ImportRedirectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Imports(error)
            | Self::ImportDirectory(error)
            | Self::Relocations(error)
            | Self::Tls(error)
            | Self::TlsCallbacks(error) => Some(error),
            _ => None,
        }
    }
}

const NOT_PE32_PLUS: &str = "import redirection needs a PE32+ entry";
const NOT_X64: &str = "import redirection needs an AMD64 entry";
const IMPORTS_MALFORMED: &str = "the static imports are malformed";
const RELOCATIONS_MALFORMED: &str = "the base relocation table is malformed";
const TLS_MALFORMED: &str = "the TLS directory is malformed";
const TLS_CALLBACKS_MALFORMED: &str = "the TLS callback array is malformed";

fn module_matches(module: &str, package_modules: &[&str]) -> bool {
    let name = bare_module_name(module);
    package_modules
        .iter()
        .any(|package_module| name.eq_ignore_ascii_case(bare_module_name(package_module)))
}

fn bare_module_name(name: &str) -> &str {
    name.len()
        .checked_sub(4)
        .and_then(|stem| name.split_at_checked(stem))
        .filter(|(_, suffix)| suffix.eq_ignore_ascii_case(".dll"))
        .map_or(name, |(stem, _)| stem)
}
