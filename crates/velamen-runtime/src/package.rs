//! Reads a package from the file that holds it: the index once, file data on demand, every read
//! clamped to one entry's data (never its padding, a neighbour or anything outside the package).
//! Reads do not hash: serving the first bytes must not scan all data; `verify` checks digests.
//!
//! The index is trusted while nobody can write to the backing. [`open_backing`] ensures that for
//! a file but still allows rename and delete, because a program may rename its own running EXE;
//! it does not cover raw volume access or remote filesystems that ignore sharing. If the backing
//! changes anyway, reads stay within the entry and a shortened backing fails with
//! [`ReadError::BackingTruncated`]; nothing panics.
//!
//! Reads pass an explicit offset and never use the handle's file position, so threads may share
//! a [`PackageReader`]. A read through a VFS file object holds the object's position until its
//! copy is done, as Windows serializes I/O on a synchronous file object.
#![forbid(unsafe_code)]

mod backing;
mod error;
mod file;

pub use backing::{Backing, open_backing};
pub use error::{LoadError, ReadError};
pub use file::{PackageFile, PackageReader, Region};
