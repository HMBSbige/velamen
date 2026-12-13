use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::path::Path;

use velamen_vfs::share;

/// A byte source read at explicit offsets. Its bytes must not change while a
/// [`PackageFile`](super::PackageFile) reads from it.
pub trait Backing {
    fn size(&self) -> io::Result<u64>;

    /// Short reads are allowed; zero means `offset` is at or past the end or `buf` is empty.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;
}

impl<T: Backing + ?Sized> Backing for &T {
    fn size(&self) -> io::Result<u64> {
        (**self).size()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        (**self).read_at(offset, buf)
    }
}

/// [`FileExt::seek_read`] also moves the handle's file position, and needs a synchronous
/// handle.
impl Backing for File {
    fn size(&self) -> io::Result<u64> {
        self.metadata().map(|metadata| metadata.len())
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.seek_read(buf, offset)
    }
}

/// Opens `path` read-only without write sharing, which keeps writers out on filesystems that
/// enforce sharing. Rename and delete stay possible and do not change what the handle reads.
///
/// # Errors
///
/// `ERROR_SHARING_VIOLATION` when another handle can write to the file.
pub fn open_backing(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .share_mode(share::READ | share::DELETE)
        .open(path)
}

#[derive(Debug)]
pub(super) enum Shortfall {
    Ended,
    /// The backing failed, or reported more bytes than it was asked for.
    Failed(io::Error),
}

pub(super) fn fill_at(
    backing: &(impl Backing + ?Sized),
    mut offset: u64,
    mut buf: &mut [u8],
) -> Result<(), Shortfall> {
    while !buf.is_empty() {
        match backing.read_at(offset, buf) {
            Ok(0) => return Err(Shortfall::Ended),
            Ok(read) => {
                buf = std::mem::take(&mut buf)
                    .get_mut(read..)
                    .ok_or_else(|| Shortfall::Failed(io::ErrorKind::InvalidData.into()))?;
                offset = offset.checked_add(read as u64).ok_or(Shortfall::Ended)?;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(Shortfall::Failed(error)),
        }
    }
    Ok(())
}
