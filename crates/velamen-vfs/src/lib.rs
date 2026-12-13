//! The rules of Velamen's read-only file view: which requests the package owns, what they
//! yield, and the state of open package objects.
//!
//! Nothing here performs I/O or calls Windows: facts only the caller can obtain (whether a
//! directory exists on disk, its listing, the long name of an 8.3 name there) are inputs, and
//! the runtime maps [`Error`]s back with [`Error::win32`] or [`Error::nt_status`]. Package
//! handles never hold modifying access, so handle-based modifications on them are
//! [`Error::AccessDenied`].
//!
//! # Directories
//!
//! A package directory that also exists on disk is *merged*: opening it yields a real
//! handle, and enumerating it combines both listings with the package entry winning a
//! name. A directory only in the package yields an enumeration-only [`PackageDirectory`].
//! Only the runtime can tell which applies, so [`Vfs::open`] returns a
//! [`DirectoryCandidate`]. The virtual root is always a real directory.
//!
//! For the same reason a path that names nothing in a package directory resolves to a
//! [`Miss`]: Windows answers it where that directory is merged, and the package where it is
//! not, as NTFS answers in a directory without the name.
//!
//! # Concurrency
//!
//! A [`FileObject`] read or position change holds its position for its whole duration,
//! including the caller's copy of the data, and a read whose copy fails does not move it.
//! Dropping a [`FileObject`] or [`PackageDirectory`] releases its share-mode registration, so
//! the runtime drops it when the last duplicated handle closes.
//!
//! # Sources
//!
//! Where Windows behavior is reproduced, the expected values in the tests were measured on
//! Windows 11 build 26300 with NTFS.
#![forbid(unsafe_code)]

mod enumerate;
mod file;
mod find;
mod info;
mod lock;
mod modify;
mod open;
mod pattern;
mod request;
mod sharing;
mod short;
mod state;
mod status;
mod stream;
mod vfs;

pub use enumerate::{DiskEntry, Enumeration, Item, ItemName, PackageItem, View};
pub use file::{FileObject, ReadOffset, Section, map_access, protection};
pub use find::{Search, SearchDirectory};
pub use info::EntryInfo;
pub use lock::LockRange;
pub use modify::Modification;
pub use open::{DirectoryCandidate, Opened, PackageDirectory};
pub use pattern::Expression;
pub use request::{
    Disposition, OpenRequest, access, create_file_error, create_file_success, creation, flags,
    options, share,
};
pub use state::HandleState;
pub use status::Error;
pub use vfs::{Attribute, Base, LongName, Miss, Resolution, Target, Verdict, Vfs};
