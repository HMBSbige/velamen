//! The names of package objects, as NTFS reports those of the deployed entries: what it reports
//! for the virtual root, a real directory, then the entry's path, which the deployment spells as
//! the package does. NTFS gives each component its case on disk, in an opened name too, which
//! differs from the normalized one only in keeping the 8.3 aliases its path used (measured on
//! build 26300). A package entry has no alias, so only the root's spelling can differ, and the
//! root is opened as the object's open spelled it.

use velamen_path::join;
use velamen_status::{NtStatus, Win32Error};
use windows_sys::Win32::Foundation::{HANDLE, STATUS_BUFFER_OVERFLOW};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use super::{FileError, FileService, on_directory, system_path};
use crate::win::handle::Lease;
use crate::win::outcome::Outcome;
use crate::win::sys::files::{GetFinalPathNameByHandleW, NtQueryInformationFile};

/// Room for the length and a name of `MAX_PATH` units, in units that keep the structure's
/// alignment.
const NAME_WORDS: usize = 1 + 130;

impl FileService {
    /// Runs `query` on the virtual root as the open of `lease` spelled it, opened with no
    /// access, which names need.
    pub(crate) fn on_spelled_root<T>(
        lease: &Lease,
        query: impl FnOnce(HANDLE) -> T,
    ) -> Result<T, NtStatus> {
        on_directory(lease.object().root(), 0, query)
    }

    /// The name of a package object below its volume, as `class` (`FileNameInformation` or
    /// `FileNormalizedNameInformation`) reports it; `root` is a handle of the root from
    /// [`Self::on_spelled_root`].
    pub(crate) fn object_name(
        lease: &Lease,
        root: HANDLE,
        class: i32,
    ) -> Result<Vec<u16>, NtStatus> {
        let root_name = query_name(root, class)?;
        Ok(below_root(lease, &root_name))
    }

    /// `GetFinalPathNameByHandleW` of a package object, which Windows answers for the root with
    /// the same flags, invalid ones included.
    pub(crate) fn final_path(&self, handle: HANDLE, flags: u32) -> Outcome<Vec<u16>, Win32Error> {
        let Some(lease) = self.package_object(handle) else {
            return Outcome::PassThrough;
        };
        let root = Self::on_spelled_root(&lease, |root| {
            system_path(|buffer, capacity| {
                // SAFETY: the root is open, and the buffer is null or holds `capacity` units.
                unsafe { GetFinalPathNameByHandleW::call(root, buffer, capacity, flags) }
            })
        });
        match root {
            Err(status) => Outcome::Fail(FileError::Status(status).win32()),
            Ok(Err(error)) => Outcome::Fail(error),
            Ok(Ok(root)) => Outcome::Done(below_root(&lease, &root)),
        }
    }
}

fn below_root(lease: &Lease, root: &[u16]) -> Vec<u16> {
    match lease.object().entry() {
        Some(entry) => join(root, &entry.path()),
        None => root.to_vec(),
    }
}

/// The name a `FILE_NAME_INFORMATION` class reports for `handle`.
pub(super) fn query_name(handle: HANDLE, class: i32) -> Result<Vec<u16>, NtStatus> {
    // The name's length in bytes, then the name.
    let mut buffer = vec![0u32; NAME_WORDS];
    loop {
        let mut block = IO_STATUS_BLOCK::default();
        // SAFETY: the handle is open, and the buffer is writable for the length passed.
        let status = unsafe {
            NtQueryInformationFile::call(
                handle,
                &raw mut block,
                buffer.as_mut_ptr().cast(),
                u32::try_from(size_of_val(buffer.as_slice())).unwrap_or(u32::MAX),
                class,
            )
        };
        let bytes = buffer.first().map_or(0, |&length| length as usize);
        if status == STATUS_BUFFER_OVERFLOW {
            let needed = 1 + bytes.div_ceil(size_of::<u32>());
            if needed <= buffer.len() {
                return Err(status.into());
            }
            buffer.resize(needed, 0);
            continue;
        }
        if status < 0 {
            return Err(status.into());
        }
        return Ok(buffer
            .iter()
            .skip(1)
            .flat_map(|word| {
                let [a, b, c, d] = word.to_le_bytes();
                [u16::from_le_bytes([a, b]), u16::from_le_bytes([c, d])]
            })
            .take(bytes / 2)
            .collect());
    }
}
