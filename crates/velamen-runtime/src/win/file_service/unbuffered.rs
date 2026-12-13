//! What the I/O manager requires of a request on an unbuffered open before it starts it: a
//! read's length and explicit offset, and a new file position, in whole sectors of the
//! volume's device, and a read's buffer at an address its alignment mask leaves zero
//! (measured on build 26300: `STATUS_INVALID_PARAMETER` otherwise, before the event is reset). A
//! package entry lives on the virtual root's volume, so that device's sector size and
//! alignment apply.

use velamen_status::NtStatus;
use velamen_vfs::options;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_ALIGNMENT_INFORMATION, FileAlignmentInformation, FileFsSizeInformation,
};
use windows_sys::Wdk::System::SystemServices::FILE_FS_SIZE_INFORMATION;

use super::{FileService, query_information};
use crate::win::handle::Lease;
use crate::win::sys::files::{NtQueryInformationFile, NtQueryVolumeInformationFile};

/// The device's sector size and buffer alignment mask, as the volume reports them.
#[derive(Debug, Clone, Copy)]
pub(super) struct Unbuffered {
    sector: u64,
    alignment: usize,
}

impl Unbuffered {
    fn in_sectors(self, value: u64) -> bool {
        value.is_multiple_of(self.sector)
    }
}

impl FileService {
    /// The I/O manager's checks of a read of `length` bytes into `buffer` on the open `lease`
    /// holds, at `offset`, or at the file position for `None`, which it does not check. It
    /// checks the request, not the bytes left before the end of the file.
    ///
    /// # Errors
    ///
    /// `STATUS_INVALID_PARAMETER` for a request the open does not allow, or the status of the
    /// volume query.
    pub(crate) fn check_unbuffered_read(
        &self,
        lease: &Lease,
        buffer: usize,
        length: u32,
        offset: Option<i64>,
    ) -> Result<(), NtStatus> {
        let Some(unbuffered) = self.unbuffered(lease)? else {
            return Ok(());
        };
        if unbuffered.in_sectors(length.into())
            && buffer & unbuffered.alignment == 0
            && offset.is_none_or(|offset| unbuffered.in_sectors(offset.cast_unsigned()))
        {
            Ok(())
        } else {
            Err(NtStatus::INVALID_PARAMETER)
        }
    }

    /// The I/O manager's check of a new file position for the open `lease` holds.
    ///
    /// # Errors
    ///
    /// As [`Self::check_unbuffered_read`].
    pub(super) fn check_unbuffered_position(
        &self,
        lease: &Lease,
        position: i64,
    ) -> Result<(), NtStatus> {
        match self.unbuffered(lease)? {
            Some(unbuffered) if !unbuffered.in_sectors(position.cast_unsigned()) => {
                Err(NtStatus::INVALID_PARAMETER)
            }
            _ => Ok(()),
        }
    }

    /// The device's requirements for an unbuffered open, `None` for any other.
    fn unbuffered(&self, lease: &Lease) -> Result<Option<Unbuffered>, NtStatus> {
        let unbuffered = lease
            .object()
            .state()
            .is_some_and(|state| state.mode() & options::NO_INTERMEDIATE_BUFFERING != 0);
        if !unbuffered {
            return Ok(None);
        }
        if let Some(known) = self.unbuffered.get() {
            return Ok(Some(*known));
        }
        let queried = self.on_root_volume(0, |root| {
            // SAFETY: the root is open, and the structure is the class's.
            let size: FILE_FS_SIZE_INFORMATION = unsafe {
                query_information(
                    NtQueryVolumeInformationFile::call,
                    root,
                    FileFsSizeInformation,
                )
            }?;
            // SAFETY: as above.
            let alignment: FILE_ALIGNMENT_INFORMATION = unsafe {
                query_information(NtQueryInformationFile::call, root, FileAlignmentInformation)
            }?;
            Ok::<_, NtStatus>(Unbuffered {
                // A device without a sector size has no length requirement.
                sector: u64::from(size.BytesPerSector).max(1),
                alignment: usize::try_from(alignment.AlignmentRequirement).unwrap_or(usize::MAX),
            })
        })??;
        Ok(Some(*self.unbuffered.get_or_init(|| queried)))
    }
}
