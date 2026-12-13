use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use velamen_format::{Directory, Entry};

use crate::file::FileObject;
use crate::info::EntryInfo;
use crate::request::{Disposition, OpenRequest, access, options};
use crate::sharing::{ShareGuard, ShareTable};
use crate::state::HandleState;
use crate::status::Error;
use crate::vfs::{Base, Resolution, Target, Vfs};

/// A successful open of a package target.
#[derive(Debug)]
pub enum Opened<'v> {
    /// A package file.
    File(FileObject<'v>),
    /// A package directory; see [`DirectoryCandidate`].
    Directory(DirectoryCandidate<'v>),
    /// The virtual root: the runtime opens it with Windows using the original arguments
    /// and merges this directory into enumerations of the handle.
    Root(Directory<'v>),
}

impl<'a> Vfs<'a> {
    /// Opens a target resolved by [`Vfs::resolve`]. Package entries always exist, so a
    /// successful open has `IoStatus.Information == FILE_OPENED`.
    ///
    /// # Errors
    ///
    /// The error NTFS reports for the request on a read-only object,
    /// [`Error::NotSupported`] for asynchronous I/O, and [`Error::InvalidParameter`] for a
    /// target of another index. Directories check I/O mode and share modes in
    /// [`DirectoryCandidate::package_only`].
    pub fn open<'v>(
        &'v self,
        target: Target<'a>,
        request: &OpenRequest,
    ) -> Result<Opened<'v>, Error> {
        if !self.owns(&target) {
            return Err(Error::InvalidParameter);
        }
        let granted = access::map_generic(request.access());
        let modifying = granted & access::MODIFYING != 0;
        let disposition = request.disposition();
        let check_access = || {
            if request.access() & access::ACCESS_SYSTEM_SECURITY != 0 {
                Err(Error::PrivilegeNotHeld)
            } else if modifying || request.has_option(options::DELETE_ON_CLOSE) {
                Err(Error::AccessDenied)
            } else {
                Ok(())
            }
        };
        match target {
            Target::Root(directory) => Ok(Opened::Root(directory)),
            Target::Attribute(_, attribute) => Err(attribute.open_error(request)),
            Target::File(entry) => {
                if disposition == Disposition::Create {
                    return Err(Error::ObjectNameCollision);
                }
                if request.has_option(options::DIRECTORY_FILE) {
                    return Err(Error::NotADirectory);
                }
                check_access()?;
                if request.truncates() {
                    return Err(Error::AccessDenied);
                }
                if !request.is_synchronous() {
                    return Err(Error::NotSupported);
                }
                let share = self.shares.acquire(entry.id(), granted, request.share())?;
                let locks = self.locks.register(entry.id());
                let state = HandleState::new(request.options());
                Ok(Opened::File(FileObject::new(
                    entry, granted, state, share, locks,
                )))
            }
            Target::Directory(entry) => {
                // NTFS refuses a file request first, whatever the disposition.
                if request.has_option(options::NON_DIRECTORY_FILE) {
                    return Err(Error::FileIsADirectory);
                }
                match disposition {
                    // NTFS also refuses to overwrite a directory as an existing name.
                    Disposition::Create
                    | Disposition::Supersede
                    | Disposition::Overwrite
                    | Disposition::OverwriteIf => {
                        return Err(Error::ObjectNameCollision);
                    }
                    Disposition::Open | Disposition::OpenIf => {}
                }
                // The open succeeds on disk, and the truncation fails.
                if request.truncates_after_open() {
                    return Err(Error::InvalidParameter);
                }
                check_access()?;
                let directory = entry.as_directory().ok_or(Error::NotADirectory)?;
                Ok(Opened::Directory(DirectoryCandidate {
                    entry,
                    directory,
                    granted,
                    request: *request,
                    shares: &self.shares,
                }))
            }
        }
    }

    /// Opens `name` relative to a handle with `NtCreateFile` semantics, see
    /// [`Vfs::resolve_relative`]. Opening a package file relative to itself is a new open of
    /// it, with its own access, share mode and position.
    #[must_use]
    pub fn open_relative<'v>(
        &'v self,
        base: Base<'a>,
        name: &[u16],
        request: &OpenRequest,
    ) -> Resolution<'a, Opened<'v>> {
        self.resolve_relative(base, name)
            .and_then(|target| self.open(target, request).into())
    }
}

/// A package directory that passed the common open checks. When the same path is a
/// directory on disk, the runtime opens it with Windows (adding `FILE_DIRECTORY_FILE`) and
/// calls [`Self::merged`]; otherwise it calls [`Self::package_only`]. A request may have
/// made a package directory a directory on disk since a handle of its parent was opened.
pub struct DirectoryCandidate<'v> {
    entry: Entry<'v>,
    directory: Directory<'v>,
    granted: u32,
    request: OpenRequest,
    shares: &'v ShareTable,
}

impl<'v> DirectoryCandidate<'v> {
    /// The package directory.
    #[must_use]
    pub fn directory(&self) -> Directory<'v> {
        self.directory
    }

    /// The directory entry.
    #[must_use]
    pub fn entry(&self) -> Entry<'v> {
        self.entry
    }

    /// The disk has a directory here and the runtime holds a real handle to it.
    #[must_use]
    pub fn merged(self) -> Directory<'v> {
        self.directory()
    }

    /// The directory exists only in the package: checks the remaining open conditions
    /// for an enumeration-only handle.
    ///
    /// # Errors
    ///
    /// [`Error::NotSupported`] for asynchronous I/O, [`Error::SharingViolation`] for a
    /// share-mode conflict with another open of the directory in this process.
    pub fn package_only(self) -> Result<PackageDirectory<'v>, Error> {
        if !self.request.is_synchronous() {
            return Err(Error::NotSupported);
        }
        let share = self
            .shares
            .acquire(self.entry.id(), self.granted, self.request.share())?;
        Ok(PackageDirectory {
            entry: self.entry,
            directory: self.directory,
            position: AtomicU64::new(0),
            state: HandleState::new(self.request.options()),
            _share: share,
        })
    }
}

impl fmt::Debug for DirectoryCandidate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectoryCandidate")
            .field("entry", &self.entry.id())
            .finish_non_exhaustive()
    }
}

/// An enumeration-only handle of a directory that exists only in the package.
pub struct PackageDirectory<'v> {
    entry: Entry<'v>,
    directory: Directory<'v>,
    /// The I/O manager keeps a position for any synchronous file object, a directory's too.
    position: AtomicU64,
    state: HandleState,
    _share: ShareGuard<'v>,
}

impl<'v> PackageDirectory<'v> {
    /// The directory entry.
    #[must_use]
    pub fn entry(&self) -> Entry<'v> {
        self.entry
    }

    /// The directory's metadata.
    #[must_use]
    pub fn info(&self) -> EntryInfo {
        EntryInfo::of(&self.entry)
    }

    /// The base for relative opens through this handle.
    #[must_use]
    pub fn base(&self) -> Base<'v> {
        Base::PackageOnly(self.directory)
    }

    /// The open's mode and I/O priority hint.
    #[must_use]
    pub fn state(&self) -> &HandleState {
        &self.state
    }

    /// The position `NtSetInformationFile(FilePositionInformation)` last set.
    #[must_use]
    pub fn position(&self) -> u64 {
        self.position.load(Ordering::Relaxed)
    }

    /// Sets the position as `NtSetInformationFile(FilePositionInformation)` does.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] for a negative position.
    pub fn set_position(&self, position: i64) -> Result<(), Error> {
        let position = u64::try_from(position).map_err(|_| Error::InvalidParameter)?;
        self.position.store(position, Ordering::Relaxed);
        Ok(())
    }
}

impl fmt::Debug for PackageDirectory<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackageDirectory")
            .field("entry", &self.entry.id())
            .finish_non_exhaustive()
    }
}
