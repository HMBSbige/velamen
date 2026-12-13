use std::ffi::OsString;
use std::fs::File;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::FileExt;
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Storage::FileSystem::GetFileSizeEx;
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_READ, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile, PAGE_READONLY,
    UnmapViewOfFile,
};

use crate::package::ReadError;
use crate::resources::{ImageFile, ResourceError};
use crate::win::sys;

/// A file Windows owns, read through this image's imports of the file functions: inside the
/// scope they reach Windows even where a product patches them.
pub(crate) struct DiskFile {
    file: File,
    size: u64,
}

impl DiskFile {
    pub(crate) fn open(path: &[u16]) -> Option<Self> {
        sys::scoped(|| {
            let file = File::open(OsString::from_wide(path)).ok()?;
            let metadata = file.metadata().ok()?;
            metadata.is_file().then(|| Self {
                file,
                size: metadata.len(),
            })
        })
    }
}

impl ImageFile for DiskFile {
    fn size(&self) -> u64 {
        self.size
    }

    fn fill(&self, mut offset: u64, mut buf: &mut [u8]) -> Result<(), ResourceError> {
        while !buf.is_empty() {
            let read = sys::scoped(|| self.file.seek_read(buf, offset))
                .map_err(|error| ResourceError::Read(ReadError::Io(error)))?;
            if read == 0 {
                // The file shrank after it was opened.
                return Err(ResourceError::OutsideFile);
            }
            buf = buf.get_mut(read..).unwrap_or_default();
            offset = offset.saturating_add(read as u64);
        }
        Ok(())
    }
}

/// A file Windows owns, read through a view that a caller's handle of it maps, as
/// `GetFileVersionInfoByHandle` reads it: the file is the one the handle names, and the
/// handle's position stays where it is.
pub(crate) struct DiskView {
    view: MEMORY_MAPPED_VIEW_ADDRESS,
    len: usize,
}

impl DiskView {
    /// `None` for a handle Windows does not map for reading, such as one of a directory, one
    /// without read access or one of an empty file.
    pub(crate) fn map(handle: HANDLE) -> Option<Self> {
        sys::scoped(|| {
            let mut size = 0;
            // SAFETY: `size` is writable; Windows checks the handle.
            if unsafe { GetFileSizeEx(handle, &raw mut size) } == 0 {
                return None;
            }
            let len = usize::try_from(size).ok().filter(|&len| len > 0)?;
            // SAFETY: Windows checks the handle; the section has no name and no security.
            let section = unsafe {
                CreateFileMappingW(handle, ptr::null(), PAGE_READONLY, 0, 0, ptr::null())
            };
            if section.is_null() {
                return None;
            }
            // SAFETY: `section` is the read-only section created above, and `len` bytes of the
            // file are in it unless the file shrank, which fails the call.
            let view = unsafe { MapViewOfFile(section, FILE_MAP_READ, 0, 0, len) };
            // SAFETY: the view holds the section, whose handle is closed once.
            unsafe { CloseHandle(section) };
            (!view.Value.is_null()).then_some(Self { view, len })
        })
    }
}

impl ImageFile for DiskView {
    fn size(&self) -> u64 {
        self.len as u64
    }

    fn fill(&self, offset: u64, buf: &mut [u8]) -> Result<(), ResourceError> {
        let start = usize::try_from(offset).map_err(|_| ResourceError::OutsideFile)?;
        if start
            .checked_add(buf.len())
            .is_none_or(|end| end > self.len)
        {
            return Err(ResourceError::OutsideFile);
        }
        // SAFETY: the view is mapped for `len` bytes while `self` lives and `start + buf.len()`
        // is within them; copying takes the bytes as they are, whoever writes the file.
        unsafe {
            ptr::copy_nonoverlapping(
                self.view.Value.cast::<u8>().wrapping_add(start),
                buf.as_mut_ptr(),
                buf.len(),
            );
        }
        Ok(())
    }
}

impl Drop for DiskView {
    fn drop(&mut self) {
        // SAFETY: the view was mapped by `map` and is unmapped once.
        sys::scoped(|| unsafe { UnmapViewOfFile(self.view) });
    }
}
