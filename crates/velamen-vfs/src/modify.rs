use velamen_format::attributes;

use crate::status::Error;
use crate::vfs::{Attribute, Target, Verdict};

/// The role a path plays in a modifying call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Modification {
    /// `DeleteFile`.
    Delete,
    /// `RemoveDirectory`.
    RemoveDirectory,
    /// The source of `MoveFile[Ex]`.
    RenameSource,
    /// The new name of `MoveFile[Ex]` or of a rename by handle.
    RenameTarget {
        /// `MOVEFILE_REPLACE_EXISTING`, or the rename's replace flag.
        replace: bool,
    },
    /// The destination of `CopyFile[Ex]` and `CopyFile2`.
    CopyTarget {
        /// Without `COPY_FILE_FAIL_IF_EXISTS`.
        replace: bool,
    },
    /// Either file of `ReplaceFile`.
    Replace,
    /// `SetFileAttributes` and other in-place metadata changes by path.
    SetAttributes,
    /// `CreateDirectory`.
    CreateDirectory,
    /// The new name of `CreateHardLink` or of a link by handle.
    LinkTarget {
        /// The link's replace flag; `CreateHardLink` never replaces.
        replace: bool,
    },
    /// The existing file of `CreateHardLink`.
    LinkSource,
}

impl Modification {
    /// Whether the modification creates the name it is given when that does not exist.
    #[must_use]
    pub fn creates(self) -> bool {
        matches!(
            self,
            Self::CreateDirectory
                | Self::LinkTarget { .. }
                | Self::RenameTarget { .. }
                | Self::CopyTarget { .. }
        )
    }

    /// Decides the modification of what its path resolved to. `Ok` means Windows performs it
    /// unchanged; the package never lets it reach a disk object it shadows.
    ///
    /// # Errors
    ///
    /// The error of `verdict`, or the error Windows reports for that modification of a
    /// read-only object, or [`Error::NotSupported`] for linking to a package file. A copy onto
    /// a package entry fails as one onto a read-only file or a directory does:
    /// [`Error::ObjectNameCollision`] when it must not replace a file, [`Error::AccessDenied`]
    /// otherwise. Removing a package directory fails as [`Self::remove_directory_error`] tells
    /// by its stored attributes and its entries.
    pub fn check(self, verdict: Verdict<Target<'_>>) -> Result<(), Error> {
        match verdict {
            Verdict::PassThrough | Verdict::Package(Target::Root(_)) => Ok(()),
            Verdict::Fail(error) => Err(error),
            Verdict::Package(Target::Attribute(_, attribute)) => {
                Err(self.attribute_error(attribute))
            }
            Verdict::Package(Target::File(_)) if self == (Self::CopyTarget { replace: false }) => {
                Err(Error::ObjectNameCollision)
            }
            Verdict::Package(Target::File(_)) if self == Self::RemoveDirectory => {
                Err(Error::NotADirectory)
            }
            Verdict::Package(Target::Directory(entry)) if self == Self::RemoveDirectory => {
                Err(Self::remove_directory_error(entry.attributes(), || {
                    entry
                        .as_directory()
                        .is_none_or(|directory| directory.is_empty())
                }))
            }
            Verdict::Package(Target::File(_) | Target::Directory(_)) => Err(match self {
                Self::CreateDirectory
                | Self::LinkTarget { replace: false }
                | Self::RenameTarget { replace: false } => Error::ObjectNameCollision,
                Self::LinkSource => Error::NotSupported,
                _ => Error::AccessDenied,
            }),
        }
    }

    /// What `RemoveDirectory` of a package directory fails with, given the attributes the
    /// directory reports and whether the merged view holds nothing in it, which is asked only
    /// when it decides. NTFS refuses a read-only directory with [`Error::AccessDenied`], empty
    /// or not, and any other with entries, hidden and system ones too, with
    /// [`Error::DirectoryNotEmpty`] (measured). An empty package directory cannot be removed
    /// either: what the package holds never changes.
    #[must_use]
    pub fn remove_directory_error(attributes: u32, empty: impl FnOnce() -> bool) -> Error {
        if attributes & attributes::READONLY != 0 || empty() {
            Error::AccessDenied
        } else {
            Error::DirectoryNotEmpty
        }
    }

    /// NTFS answers as for the open each call starts with, measured on a deployed file and
    /// directory.
    fn attribute_error(self, attribute: Attribute) -> Error {
        match (self, attribute) {
            // A new name is a file name, which no stream or attribute spelling is.
            (Self::RenameTarget { .. } | Self::LinkTarget { .. }, _) => Error::ObjectNameInvalid,
            (_, Attribute::InvalidIndex) => Error::InvalidParameter,
            // A directory open: only a file's index stands for a directory, and it exists.
            (Self::CreateDirectory, Attribute::FileIndex) => Error::ObjectNameCollision,
            (Self::CreateDirectory | Self::RemoveDirectory, _) => Error::NotADirectory,
            // Creating the stream would modify the entry.
            (Self::CopyTarget { .. }, _) => Error::AccessDenied,
            (_, Attribute::Stream) => Error::ObjectNameNotFound,
            // An open of either kind finds the index, which is not a directory.
            (Self::RenameSource | Self::SetAttributes | Self::LinkSource, Attribute::FileIndex) => {
                Error::NotADirectory
            }
            // `DeleteFile` and `ReplaceFile` open files only, and NTFS opens no other
            // attribute to modify it.
            _ => Error::AccessDenied,
        }
    }
}
