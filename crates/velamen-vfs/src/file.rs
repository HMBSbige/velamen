use std::fmt;
use std::ops::Range;
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};

use velamen_format::{DATA_ALIGNMENT, Entry, attributes};

use crate::info::EntryInfo;
use crate::lock::{LockOwner, LockRange};
use crate::request::{access, options};
use crate::sharing::ShareGuard;
use crate::state::HandleState;
use crate::status::Error;

/// Where a read starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOffset {
    /// At the file position, which the read advances.
    Current,
    /// At this byte offset; on a synchronous handle the file position moves to where the
    /// read ends.
    At(u64),
}

impl ReadOffset {
    /// Interprets a native `ByteOffset`, which is also what `ReadFile` passes for
    /// `OVERLAPPED.Offset` and `OffsetHigh`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] for any other negative offset.
    pub fn from_native(offset: i64) -> Result<Self, Error> {
        const FILE_USE_FILE_POINTER_POSITION: i64 = -2;
        match u64::try_from(offset) {
            Ok(offset) => Ok(Self::At(offset)),
            Err(_) if offset == FILE_USE_FILE_POINTER_POSITION => Ok(Self::Current),
            Err(_) => Err(Error::InvalidParameter),
        }
    }
}

/// The state of one open of a package file, shared by handles duplicated from it.
///
/// A read or a position change holds the file position for its whole duration, as Windows
/// serializes I/O on a synchronous file object, so concurrent reads return disjoint
/// consecutive ranges. Dropping the object releases its share-mode registration and
/// byte-range locks, as the last close of a file object does.
pub struct FileObject<'v> {
    entry: Entry<'v>,
    granted: u32,
    cursor: Mutex<Cursor>,
    state: HandleState,
    _share: ShareGuard<'v>,
    locks: LockOwner<'v>,
}

/// The file position, and whether NTFS caches the open, which it starts to at the first
/// buffered read that returns data. A read NTFS fails moves the position to where the read
/// started, except a read at the end of a cached open, which its fast I/O path fails first
/// (measured on build 26300; a lock conflict leaves that path, an unbuffered open never takes
/// it).
#[derive(Clone, Copy, Default)]
struct Cursor {
    position: u64,
    cached: bool,
}

#[derive(Clone, Copy)]
enum AtEnd {
    Fail,
    Empty,
}

impl<'v> FileObject<'v> {
    pub(crate) fn new(
        entry: Entry<'v>,
        granted: u32,
        state: HandleState,
        share: ShareGuard<'v>,
        locks: LockOwner<'v>,
    ) -> Self {
        Self {
            entry,
            granted,
            cursor: Mutex::default(),
            state,
            _share: share,
            locks,
        }
    }

    /// The package entry.
    #[must_use]
    pub fn entry(&self) -> Entry<'v> {
        self.entry
    }

    /// The entry's metadata.
    #[must_use]
    pub fn info(&self) -> EntryInfo {
        EntryInfo::of(&self.entry)
    }

    /// File size in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.entry.size()
    }

    /// The attributes the system's copy engine gives a copy of the deployed file: the stored
    /// ones, not the read-only attribute every package file reports, and without
    /// [`attributes::NOT_CONTENT_INDEXED`], which the engine leaves off a new copy.
    #[must_use]
    pub fn copy_attributes(&self) -> u32 {
        self.entry.attributes() & !attributes::NOT_CONTENT_INDEXED
    }

    /// The access the open was granted, generic rights mapped.
    #[must_use]
    pub fn granted_access(&self) -> u32 {
        self.granted
    }

    /// The open's mode and I/O priority hint.
    #[must_use]
    pub fn state(&self) -> &HandleState {
        &self.state
    }

    /// The current file position, which may lie beyond the end of the file; waits for a
    /// read or position change in progress.
    #[must_use]
    pub fn position(&self) -> u64 {
        self.hold_cursor().position
    }

    // The cursor's fields are written only once the operation is decided, each a valid value
    // alone, so a panic while the lock is held leaves a valid cursor and poisoning can be
    // ignored.
    fn hold_cursor(&self) -> MutexGuard<'_, Cursor> {
        self.cursor.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn data(&self) -> Range<u64> {
        self.entry.data_range().unwrap_or(0..0)
    }

    /// Reads up to `length` bytes with `NtReadFile` semantics and its byte-range lock `key`:
    /// passes the range of package bytes to `copy`, which must deliver all of it or fail.
    ///
    /// The position moves past the bytes read, and to the start of a read NTFS fails, but for
    /// one at the end of an open it caches; a failed copy leaves it, so a retry reads the same
    /// bytes. The position is locked until `copy` returns, so `copy` must not use this object.
    ///
    /// # Errors
    ///
    /// [`Error::AccessDenied`] without read access, [`Error::FileLockConflict`] when another
    /// open or key locked a requested byte exclusively, then [`Error::EndOfFile`] for a
    /// non-empty read at or beyond the end, all before `copy` runs; otherwise the error of
    /// `copy`.
    pub fn read<T, E: From<Error>>(
        &self,
        length: u32,
        offset: ReadOffset,
        key: u32,
        copy: impl FnOnce(Range<u64>) -> Result<T, E>,
    ) -> Result<T, E> {
        self.read_with(length, offset, key, AtEnd::Fail, copy)
    }

    /// `ReadFile` on a synchronous handle, as [`Self::read`] with key zero, except that
    /// without an `OVERLAPPED` offset a read at or beyond the end succeeds with zero bytes.
    ///
    /// # Errors
    ///
    /// As [`Self::read`], and [`ReadOffset::from_native`] for the offset.
    pub fn read_file<T, E: From<Error>>(
        &self,
        length: u32,
        overlapped_offset: Option<u64>,
        copy: impl FnOnce(Range<u64>) -> Result<T, E>,
    ) -> Result<T, E> {
        match overlapped_offset {
            None => self.read_with(length, ReadOffset::Current, 0, AtEnd::Empty, copy),
            Some(offset) => {
                let offset = ReadOffset::from_native(offset.cast_signed())?;
                self.read_with(length, offset, 0, AtEnd::Fail, copy)
            }
        }
    }

    fn read_with<T, E: From<Error>>(
        &self,
        length: u32,
        offset: ReadOffset,
        key: u32,
        at_end: AtEnd,
        copy: impl FnOnce(Range<u64>) -> Result<T, E>,
    ) -> Result<T, E> {
        if self.granted & access::FILE_READ_DATA == 0 {
            return Err(Error::AccessDenied.into());
        }
        let data = self.data();
        let nothing = data.start..data.start;
        if length == 0 {
            return copy(nothing);
        }
        let mut cursor = self.hold_cursor();
        let start = match offset {
            ReadOffset::Current => cursor.position,
            ReadOffset::At(start) => start,
        };
        // NTFS checks the requested bytes, before it clips them to the end (measured).
        if let Err(conflict) = self.locks.check_read(start, u64::from(length), key) {
            cursor.position = start;
            return Err(conflict.into());
        }
        let size = self.size();
        if start >= size {
            return match at_end {
                AtEnd::Fail => {
                    if !cursor.cached {
                        cursor.position = start;
                    }
                    Err(Error::EndOfFile.into())
                }
                AtEnd::Empty => copy(nothing),
            };
        }
        let end = start + (size - start).min(u64::from(length));
        let value = copy(data.start + start..data.start + end)?;
        cursor.position = end;
        cursor.cached |= self.state.mode() & options::NO_INTERMEDIATE_BUFFERING == 0;
        Ok(value)
    }

    /// Takes a byte-range lock as `NtLockFile` does; with `wait` (no `FailImmediately`), waits
    /// until no lock conflicts.
    ///
    /// # Errors
    ///
    /// [`Error::AccessDenied`] unless the open may read, [`Error::LockNotGranted`] on a
    /// conflict without `wait`.
    pub fn lock(
        &self,
        range: LockRange,
        key: u32,
        exclusive: bool,
        wait: bool,
    ) -> Result<(), Error> {
        self.check_lock_access()?;
        self.locks.lock(range, key, exclusive, wait)
    }

    /// Releases a byte-range lock as `NtUnlockFile` does: the range and key must be those of a
    /// lock this open holds.
    ///
    /// # Errors
    ///
    /// [`Error::AccessDenied`] unless the open may read, [`Error::RangeNotLocked`] when it
    /// holds no such lock.
    pub fn unlock(&self, range: LockRange, key: u32) -> Result<(), Error> {
        self.check_lock_access()?;
        self.locks.unlock(range, key)
    }

    /// Reading is the right that permits locking which a package open can hold; the other is
    /// writing.
    fn check_lock_access(&self) -> Result<(), Error> {
        if self.granted & access::FILE_READ_DATA == 0 {
            return Err(Error::AccessDenied);
        }
        Ok(())
    }

    /// Sets the position as `NtSetInformationFile(FilePositionInformation)` does.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] for a negative position.
    pub fn set_position(&self, position: i64) -> Result<(), Error> {
        let position = u64::try_from(position).map_err(|_| Error::InvalidParameter)?;
        self.hold_cursor().position = position;
        Ok(())
    }

    /// `CreateFileMapping` on this file; `maximum_size` zero means the file size. Only
    /// `PAGE_READONLY` and `PAGE_EXECUTE_READ` sections are supported.
    ///
    /// # Errors
    ///
    /// The error `CreateFileMapping` reports, or [`Error::NotSupported`] for what is not
    /// supported.
    pub fn create_section(&self, protect: u32, maximum_size: u64) -> Result<Section, Error> {
        use protection::{
            PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
            PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, SEC_COMMIT, SEC_RESERVE,
        };
        let page = protect & 0xFF;
        if protect & !0xFF & !(SEC_COMMIT | SEC_RESERVE) != 0 {
            return Err(Error::NotSupported);
        }
        let needed = match page {
            PAGE_READONLY => access::FILE_READ_DATA,
            PAGE_EXECUTE_READ => access::FILE_READ_DATA | access::FILE_EXECUTE,
            PAGE_READWRITE | PAGE_EXECUTE_READWRITE => return Err(Error::AccessDenied),
            PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY | PAGE_EXECUTE => {
                return Err(Error::NotSupported);
            }
            _ => return Err(Error::InvalidParameter),
        };
        if self.granted & needed != needed {
            return Err(Error::AccessDenied);
        }
        let size = self.size();
        let section_size = match maximum_size {
            0 if size == 0 => return Err(Error::MappedFileSizeZero),
            0 => size,
            requested if requested > size => return Err(Error::SectionTooBig),
            requested => requested,
        };
        let start = self.data().start;
        Ok(Section {
            data: start..start + section_size,
            executable: page == PAGE_EXECUTE_READ,
        })
    }
}

impl fmt::Debug for FileObject<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Not `position()`: formatting must not wait for, or deadlock with, a read in
        // progress.
        let position = match self.cursor.try_lock() {
            Ok(cursor) => Some(cursor.position),
            Err(TryLockError::Poisoned(poisoned)) => Some(poisoned.into_inner().position),
            Err(TryLockError::WouldBlock) => None,
        };
        f.debug_struct("FileObject")
            .field("entry", &self.entry.id())
            .field("granted", &format_args!("{:#x}", self.granted))
            .field("position", &position)
            .finish_non_exhaustive()
    }
}

/// Page protections and section flags of `CreateFileMapping`.
pub mod protection {
    /// `PAGE_NOACCESS`.
    pub const PAGE_NOACCESS: u32 = 0x1;
    /// `PAGE_READONLY`.
    pub const PAGE_READONLY: u32 = 0x2;
    /// `PAGE_READWRITE`.
    pub const PAGE_READWRITE: u32 = 0x4;
    /// `PAGE_WRITECOPY`.
    pub const PAGE_WRITECOPY: u32 = 0x8;
    /// `PAGE_EXECUTE`.
    pub const PAGE_EXECUTE: u32 = 0x10;
    /// `PAGE_EXECUTE_READ`.
    pub const PAGE_EXECUTE_READ: u32 = 0x20;
    /// `PAGE_EXECUTE_READWRITE`.
    pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
    /// `PAGE_EXECUTE_WRITECOPY`.
    pub const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
    /// `SEC_IMAGE`.
    pub const SEC_IMAGE: u32 = 0x100_0000;
    /// `SEC_RESERVE`.
    pub const SEC_RESERVE: u32 = 0x400_0000;
    /// `SEC_COMMIT`.
    pub const SEC_COMMIT: u32 = 0x800_0000;
}

/// `MapViewOfFile` access flags.
pub mod map_access {
    /// `FILE_MAP_COPY`.
    pub const COPY: u32 = 0x1;
    /// `FILE_MAP_WRITE`.
    pub const WRITE: u32 = 0x2;
    /// `FILE_MAP_READ`.
    pub const READ: u32 = 0x4;
    /// `FILE_MAP_EXECUTE`.
    pub const EXECUTE: u32 = 0x20;
    /// `FILE_MAP_ALL_ACCESS`.
    pub const ALL_ACCESS: u32 = 0xF_001F;
}

/// A read-only section over a package file. It does not keep the file open: views map
/// the product itself, so closing the file and section handles leaves them valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    data: Range<u64>,
    executable: bool,
}

impl Section {
    /// Section size in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.data.end - self.data.start
    }

    /// The package bytes the section covers.
    #[must_use]
    pub fn range(&self) -> Range<u64> {
        self.data.clone()
    }

    /// Whether the section was created with `PAGE_EXECUTE_READ`.
    #[must_use]
    pub fn is_executable(&self) -> bool {
        self.executable
    }

    /// `MapViewOfFile`: validates a view of `length` bytes (zero: to the end of the
    /// section) at `offset` and returns the package bytes it shows, which the runtime maps
    /// from the product at the package offset. `granularity` is the system allocation
    /// granularity.
    ///
    /// # Errors
    ///
    /// The error `MapViewOfFile` reports, or [`Error::NotSupported`] for what is not
    /// supported, including a granularity that does not divide [`DATA_ALIGNMENT`].
    pub fn map_view(
        &self,
        desired_access: u32,
        offset: u64,
        length: u64,
        granularity: u64,
    ) -> Result<Range<u64>, Error> {
        if desired_access & map_access::WRITE != 0 {
            return Err(Error::AccessDenied);
        }
        if desired_access & map_access::EXECUTE != 0 {
            return Err(if self.executable {
                Error::NotSupported
            } else {
                Error::AccessDenied
            });
        }
        if desired_access != map_access::READ {
            return Err(Error::NotSupported);
        }
        if granularity == 0 || !DATA_ALIGNMENT.is_multiple_of(granularity) {
            return Err(Error::NotSupported);
        }
        if !offset.is_multiple_of(granularity) {
            return Err(Error::MappedAlignment);
        }
        let size = self.size();
        if offset >= size {
            return Err(Error::InvalidViewSize);
        }
        let length = match length {
            0 => size - offset,
            length if length > size - offset => return Err(Error::InvalidViewSize),
            length => length,
        };
        let start = self.data.start + offset;
        Ok(start..start + length)
    }
}
