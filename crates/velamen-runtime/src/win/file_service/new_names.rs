//! The new name of a rename or link by handle: `NtSetInformationFile` with a rename or link
//! class, which `SetFileInformationByHandle` reaches with the full native name it makes of a
//! Win32 path, and Rust's `fs::rename` after `MoveFileExW` is denied. The name is relative to a
//! directory handle, a full path, or a bare name in the source's directory, and is checked as
//! `MoveFileEx` and `CreateHardLink` check theirs: a packaged name is never replaced, also with
//! the flags that replace a read-only file, as what the package holds never changes, and a new
//! name in a package directory makes that a directory on disk first.

use std::mem::offset_of;

use velamen_path::full_path;
use velamen_path::units::BACKSLASH;
use velamen_status::NtStatus;
use velamen_vfs::{Base, Error, Modification};
use windows_sys::Wdk::Storage::FileSystem::FILE_RENAME_INFORMATION;
use windows_sys::Win32::Foundation::HANDLE;

use super::{DiskName, FileService, NativeBase, WindowsDirectories};
use crate::win::outcome::Outcome;

/// Where `FILE_RENAME_INFORMATION` and `FILE_LINK_INFORMATION` keep the name's length; the
/// name follows it.
pub(crate) const NAME_LENGTH: usize = offset_of!(FILE_RENAME_INFORMATION, FileNameLength);

/// A `FILE_RENAME_INFORMATION` or `FILE_LINK_INFORMATION` with `flags` (the replace flag of
/// the plain classes in the low byte) for the full native name `name`, aligned for its root
/// directory handle, which is null, and the length to pass.
pub(crate) fn rename_information(flags: u32, name: &[u16]) -> Option<(Vec<u64>, u32)> {
    let length = u32::try_from(size_of_val(name)).ok()?;
    let mut bytes: Vec<u8> = flags
        .to_le_bytes()
        .into_iter()
        // The padding before the root directory, then the root directory.
        .chain([0; NAME_LENGTH - 4])
        .chain(length.to_le_bytes())
        .chain(name.iter().flat_map(|unit| unit.to_le_bytes()))
        .collect();
    let size = u32::try_from(bytes.len()).ok()?;
    bytes.resize(bytes.len().next_multiple_of(size_of::<u64>()), 0);
    let words = bytes
        .as_chunks()
        .0
        .iter()
        .map(|word| u64::from_le_bytes(*word))
        .collect();
    Some((words, size))
}

/// The new name a rename or link by handle gives its file.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NewName<'a> {
    /// The `RootDirectory` the name is relative to, or null.
    pub(crate) root: HANDLE,
    pub(crate) name: &'a [u16],
    /// [`Modification::RenameTarget`] or [`Modification::LinkTarget`].
    pub(crate) modification: Modification,
}

impl FileService {
    /// Checks the new name `source`, a handle that is not a package object, gets. `Ok(None)`
    /// has Windows perform the call as made, `Ok(Some(name))` by this absolute native name in
    /// place of a name relative to a package directory handle.
    ///
    /// # Errors
    ///
    /// The status the call fails with.
    pub(crate) fn check_new_name(
        &self,
        source: HANDLE,
        new: NewName<'_>,
    ) -> Result<Option<DiskName>, NtStatus> {
        let NewName {
            root,
            name,
            modification,
        } = new;
        let (resolution, base) = if root.is_null() {
            // A bare name stays in the source's directory; any other relative name is
            // invalid, which Windows reports.
            let full = if name.first() == Some(&BACKSLASH) {
                full_path(name, &WindowsDirectories::new()).ok()
            } else if name.contains(&BACKSLASH) {
                None
            } else {
                self.place_real(source, name, true)
            };
            let Some(full) = full else {
                return Ok(None);
            };
            (self.vfs.resolve_full(&full), None)
        } else {
            match self.native_base(name, root) {
                NativeBase::Windows => return Ok(None),
                NativeBase::Full(full) => (self.vfs.resolve_full(&full), None),
                NativeBase::Handle(lease) => {
                    let (base, _) = lease.object().relative_base();
                    (self.vfs.resolve_relative(base, name), Some(base))
                }
            }
        };
        let verdict = self
            .decide_creating(resolution, modification.creates())
            .map_err(|error| error.nt_status())?;
        modification.check(verdict).map_err(Error::nt_status)?;
        Ok(match base {
            Some(base @ Base::PackageOnly(_)) => match self.on_disk(base, name) {
                Outcome::Done(name) => Some(name),
                Outcome::PassThrough | Outcome::Fail(_) => None,
            },
            Some(Base::Merged(_) | Base::File(_)) | None => None,
        })
    }
}
