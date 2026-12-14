//! The one hard link of a package entry, and opens by file identifier, which `FindNextFileNameW`
//! makes of a link's parent relative to the entry's own handle.
//!
//! A link names its parent by the identifier an open of the parent reports: Windows' for the
//! virtual root and for a package directory that is also a directory on disk, whose handles are
//! real, and the package's for a package-only directory. An open by an identifier relative to a
//! package or merged directory handle opens the package entry the identifier names; any other
//! identifier is Windows' to open, relative to a real directory on its volume.

use velamen_format::Name;
use velamen_status::NtStatus;
use velamen_vfs::{EntryInfo, OpenRequest, Target};
use windows_sys::Wdk::Storage::FileSystem::{FILE_INTERNAL_INFORMATION, FileInternalInformation};
use windows_sys::Win32::Foundation::HANDLE;

use super::disk::{DiskState, disk_directory};
use super::{DiskPath, FileError, FileService, Open, on_directory, query_information};
use crate::win::handle::Lease;
use crate::win::outcome::Outcome;
use crate::win::sys::files::NtQueryInformationFile;

/// Who opens an identifier relative to a handle the package knows.
#[derive(Debug)]
pub(crate) enum ById {
    /// The package opened the entry the identifier names.
    Package(HANDLE),
    /// Windows opens the identifier relative to the virtual root: the handle is the package's,
    /// which Windows cannot open relative to.
    Volume,
}

impl FileService {
    /// The parent identifier and the name of the one link of the package object `lease` holds.
    pub(crate) fn link(&self, lease: &Lease) -> Result<(u64, Name<'static>), NtStatus> {
        let entry = lease
            .object()
            .entry()
            .ok_or_else(|| FileError::Internal.nt_status())?;
        let parent = match entry.parent() {
            None => self.on_root_volume(0, file_id)??,
            Some(parent) => match disk_directory(&self.disk_path(&parent)) {
                DiskState::Absent => EntryInfo::of(&parent).file_index,
                DiskState::Directory(_) | DiskState::Error => {
                    on_directory(&self.nt_path(&parent), 0, file_id)??
                }
            },
        };
        Ok((parent, entry.name()))
    }

    /// `NtCreateFile` with `FILE_OPEN_BY_FILE_ID`: `id` is the object name, relative to `root`.
    /// A package directory that is also a directory on disk is not opened by the package's
    /// identifier: its handles are real and report the disk's.
    #[must_use]
    pub(crate) fn open_by_id(
        &self,
        id: &[u16],
        root: HANDLE,
        desired_access: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
    ) -> Outcome<ById, NtStatus> {
        if root.is_null() {
            return Outcome::PassThrough;
        }
        let Some(lease) = self.table.lookup(root) else {
            return Outcome::PassThrough;
        };
        let Some(target @ (Target::File(entry) | Target::Directory(entry))) =
            self.vfs.target_by_file_id(id)
        else {
            return if lease.object().merged().is_some() {
                Outcome::PassThrough
            } else {
                Outcome::Done(ById::Volume)
            };
        };
        let request = match OpenRequest::new(
            desired_access,
            share_access,
            create_disposition,
            create_options,
        ) {
            Ok(request) => request,
            Err(error) => return Outcome::Fail(error.nt_status()),
        };
        let opened = match self.vfs.open(target, &request) {
            Ok(opened) => opened,
            Err(error) => return Outcome::Fail(error.nt_status()),
        };
        let disk_root = self.vfs.root().directory().to_extended_length();
        let path = entry.path();
        let disk_path = DiskPath::Child {
            base: &disk_root,
            name: &path,
        };
        match self.publish(opened, &request, self.long_root_name(), disk_path) {
            Outcome::Done(Open::Handle(handle)) => Outcome::Done(ById::Package(handle)),
            Outcome::Done(Open::Merged(_)) | Outcome::PassThrough => {
                Outcome::Fail(NtStatus::NOT_SUPPORTED)
            }
            Outcome::Fail(error) => Outcome::Fail(error.nt_status()),
        }
    }
}

fn file_id(handle: HANDLE) -> Result<u64, NtStatus> {
    // SAFETY: the handle is open, and the structure is the class's.
    let information: FILE_INTERNAL_INFORMATION = unsafe {
        query_information(
            NtQueryInformationFile::call,
            handle,
            FileInternalInformation,
        )
    }?;
    Ok(information.IndexNumber.cast_unsigned())
}
