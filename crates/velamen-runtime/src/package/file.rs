use std::fs::File;
use std::ops::Range;
use std::path::Path;
use std::{fmt, io};

use velamen_format::{Descriptor, FormatError, HEADER_LEN, Header, Index, check_placement};
use velamen_vfs::{FileObject, ReadOffset};

use super::backing::{Backing, Shortfall, fill_at, open_backing};
use super::error::{LoadError, ReadError};

/// Where the package lies in its backing, for [`PackageFile::load`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Region {
    /// The package at this offset: 0 for a file that holds only a package.
    At(u64),
    /// The package a product descriptor records, checked against its offset, length and index
    /// digest.
    Recorded(Descriptor),
}

impl Region {
    fn offset(&self) -> u64 {
        match self {
            Self::At(offset) => *offset,
            Self::Recorded(descriptor) => descriptor.package_offset,
        }
    }
}

/// A package in its backing; only the header and index ([`Header::index_end`] bytes) are held
/// in memory.
pub struct PackageFile<B> {
    backing: B,
    offset: u64,
    descriptor: Option<Descriptor>,
    index: Box<[u8]>,
}

impl<B: Backing> PackageFile<B> {
    /// Locates the product's package as `verify` does ([`velamen_product::locate_in`]) and
    /// [loads](Self::load) it.
    pub fn locate(backing: B) -> Result<Self, LoadError> {
        let len = backing.size().map_err(LoadError::Io)?;
        let mut nt = Vec::new();
        let located = velamen_product::locate_in(len, &mut nt, |offset, buf| {
            fill_at(&backing, offset, buf).map_err(|shortfall| match shortfall {
                // Every range lies inside the size the backing reported.
                Shortfall::Ended => LoadError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the backing ended before the size it reported",
                )),
                Shortfall::Failed(error) => LoadError::Io(error),
            })
        })?;
        let descriptor = located?.placement.descriptor;
        Self::load(backing, Region::Recorded(descriptor))
    }

    /// Reads the header and index without validating the index ([`Self::mount`] does). A
    /// backing shorter than the package fails here rather than on a later read.
    ///
    /// # Errors
    ///
    /// [`FormatError::Truncated`] also when a recorded package is too short for a header.
    pub fn load(backing: B, region: Region) -> Result<Self, LoadError> {
        let offset = region.offset();
        match region {
            Region::At(_) => check_placement(offset, 0)?,
            Region::Recorded(descriptor) => {
                check_placement(offset, descriptor.package_len)?;
                if descriptor.package_len < HEADER_LEN as u64 {
                    return Err(FormatError::Truncated.into());
                }
            }
        }
        let mut header_bytes = [0; HEADER_LEN];
        read_for_load(&backing, offset, &mut header_bytes)?;
        let header = Header::parse(&header_bytes)?;
        check_placement(offset, header.package_len())?;
        if let Region::Recorded(descriptor) = region {
            descriptor.check_package(&header)?;
        }
        // check_placement keeps offset + package_len below 4 GiB.
        let end = offset + header.package_len();
        if backing.size().map_err(LoadError::Io)? < end {
            return Err(FormatError::Truncated.into());
        }
        // The index lies inside the package, so its length is bounded by the backing's.
        let index_len = usize::try_from(header.index_end()).map_err(|_| LoadError::OutOfMemory)?;
        let mut index = Vec::new();
        index.try_reserve_exact(index_len)?;
        index.extend_from_slice(&header_bytes);
        index.resize(index_len, 0);
        let rest = index.get_mut(HEADER_LEN..).unwrap_or_default();
        read_for_load(&backing, offset + HEADER_LEN as u64, rest)?;
        let descriptor = match region {
            Region::At(_) => None,
            Region::Recorded(descriptor) => Some(descriptor),
        };
        Ok(Self {
            backing,
            offset,
            descriptor,
            index: index.into_boxed_slice(),
        })
    }

    /// Validates the index ([`Index::parse`]), which hashes it and visits every entry: mount
    /// once and keep the reader.
    pub fn mount(&self) -> Result<PackageReader<'_, B>, LoadError> {
        Ok(PackageReader {
            file: self,
            index: Index::parse(&self.index)?,
        })
    }
}

impl PackageFile<File> {
    /// [`Self::locate`] in the file at `path`, opened with [`open_backing`].
    pub fn open(path: &Path) -> Result<Self, LoadError> {
        Self::locate(open_backing(path).map_err(LoadError::Io)?)
    }
}

impl<B> PackageFile<B> {
    #[must_use]
    pub fn backing(&self) -> &B {
        &self.backing
    }

    #[must_use]
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// The descriptor that recorded the package; `None` for [`Region::At`].
    #[must_use]
    pub fn descriptor(&self) -> Option<&Descriptor> {
        self.descriptor.as_ref()
    }
}

impl<B> fmt::Debug for PackageFile<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackageFile")
            .field("offset", &self.offset)
            .field("index_len", &self.index.len())
            .finish_non_exhaustive()
    }
}

fn read_for_load(backing: &impl Backing, offset: u64, buf: &mut [u8]) -> Result<(), LoadError> {
    fill_at(backing, offset, buf).map_err(|shortfall| match shortfall {
        Shortfall::Ended => FormatError::Truncated.into(),
        Shortfall::Failed(error) => LoadError::Io(error),
    })
}

/// Reads file data of a mounted package, each read bounded by one file entry's data.
pub struct PackageReader<'a, B> {
    file: &'a PackageFile<B>,
    index: Index<'a>,
}

impl<'a, B: Backing> PackageReader<'a, B> {
    /// The validated index, e.g. for [`velamen_vfs::Vfs::new`].
    #[must_use]
    pub fn index(&self) -> &Index<'a> {
        &self.index
    }

    /// Copies file `id` from `offset` and returns `min(buf.len(), size - offset)`, zero at or
    /// past the end. Zero-byte results do not touch the backing.
    ///
    /// # Errors
    ///
    /// [`ReadError::NoFile`] when this package has no file `id` (directories included),
    /// otherwise a backing failure.
    pub fn read_at(&self, id: u32, offset: u64, buf: &mut [u8]) -> Result<usize, ReadError> {
        let data = self
            .index
            .entry(id)
            .and_then(|entry| entry.data_range())
            .ok_or(ReadError::NoFile(id))?;
        let start = data.start.saturating_add(offset).min(data.end);
        self.copy(start..data.end, buf)
    }

    /// `ReadFile` on a synchronous handle to a package file, at most `u32::MAX` bytes;
    /// [`FileObject::read_file`] decides what to read. `file` must come from a VFS over
    /// [`Self::index`] ([`Index::owns`]).
    ///
    /// The position moves only after the whole copy, so after a backing failure a retry reads
    /// the same bytes. Reads and seeks through the same file object wait while this one reads
    /// the backing; separate opens and [`Self::read_at`] do not.
    pub fn read_file(
        &self,
        file: &FileObject<'_>,
        buf: &mut [u8],
        overlapped_offset: Option<u64>,
    ) -> Result<usize, ReadError> {
        let data = self.owned_data(file)?;
        let length = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        file.read_file(length, overlapped_offset, |range| {
            self.copy_inside(&data, range, buf)
        })
    }

    /// `NtReadFile` on a synchronous handle to a package file with the byte-range lock `key`;
    /// [`FileObject::read`] applies the native rules. Otherwise as [`Self::read_file`].
    pub fn read_native(
        &self,
        file: &FileObject<'_>,
        buf: &mut [u8],
        offset: ReadOffset,
        key: u32,
    ) -> Result<usize, ReadError> {
        let data = self.owned_data(file)?;
        let length = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        file.read(length, offset, key, |range| {
            self.copy_inside(&data, range, buf)
        })
    }

    /// The data range of `file`'s entry, which this package must own.
    fn owned_data(&self, file: &FileObject<'_>) -> Result<Range<u64>, ReadError> {
        let entry = file.entry();
        if !self.index.owns(&entry) {
            return Err(ReadError::ForeignEntry);
        }
        entry.data_range().ok_or(ReadError::ForeignEntry)
    }

    /// The VFS clamps reads to the file; the copy must stay inside its `data` regardless.
    fn copy_inside(
        &self,
        data: &Range<u64>,
        range: Range<u64>,
        buf: &mut [u8],
    ) -> Result<usize, ReadError> {
        if range.start < data.start || range.end > data.end {
            return Err(ReadError::ForeignEntry);
        }
        self.copy(range, buf)
    }

    /// Callers keep `range` inside one file's data.
    fn copy(&self, range: Range<u64>, buf: &mut [u8]) -> Result<usize, ReadError> {
        let available = range.end.saturating_sub(range.start);
        let len =
            usize::try_from(available).map_or(buf.len(), |available| available.min(buf.len()));
        let Some(target) = buf.get_mut(..len).filter(|target| !target.is_empty()) else {
            return Ok(0);
        };
        // No overflow: `load`'s check_placement keeps the package below 4 GiB.
        fill_at(&self.file.backing, self.file.offset + range.start, target).map_err(
            |shortfall| match shortfall {
                Shortfall::Ended => ReadError::BackingTruncated,
                Shortfall::Failed(error) => ReadError::Io(error),
            },
        )?;
        Ok(len)
    }
}

impl<'a, B> PackageReader<'a, B> {
    pub(crate) fn package(&self) -> &'a PackageFile<B> {
        self.file
    }
}

impl<B> fmt::Debug for PackageReader<'_, B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackageReader")
            .field("file", self.file)
            .field("index", &self.index)
            .finish()
    }
}
