//! The records of the directory information classes. A record is the class's fixed part, the
//! UTF-16 name, then zero padding to the next 8-byte boundary; `NextEntryOffset`, its first
//! field, is relative to the record and zero for the last record. `IoStatusBlock.Information`
//! counts through the end of the last name, without its padding. A buffer smaller than the
//! class's structure is `STATUS_INFO_LENGTH_MISMATCH`; one that holds it but not the first
//! record gets the fixed part with as much of the name as fits, the whole buffer as
//! `Information`, and `STATUS_BUFFER_OVERFLOW` (measured with classes 2, 12 and 37 on NTFS).

use std::mem::offset_of;

use velamen_status::NtStatus;
use velamen_vfs::EntryInfo;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_BOTH_DIR_INFORMATION, FILE_DIRECTORY_INFORMATION, FILE_FULL_DIR_INFORMATION,
    FILE_ID_BOTH_DIR_INFORMATION, FILE_ID_EXTD_BOTH_DIR_INFORMATION, FILE_ID_EXTD_DIR_INFORMATION,
    FILE_ID_FULL_DIR_INFORMATION, FILE_NAMES_INFORMATION, FileBothDirectoryInformation,
    FileDirectoryInformation, FileFullDirectoryInformation, FileIdBothDirectoryInformation,
    FileIdExtdBothDirectoryInformation, FileIdExtdDirectoryInformation,
    FileIdFullDirectoryInformation, FileIdGlobalTxDirectoryInformation, FileNamesInformation,
};
use windows_sys::Win32::Foundation::STATUS_INVALID_INFO_CLASS;

// Every class shares these fields of `FILE_DIRECTORY_INFORMATION`; `FILE_NAMES_INFORMATION`
// keeps only `FileIndex` of them.
const FILE_INDEX: usize = offset_of!(FILE_DIRECTORY_INFORMATION, FileIndex);
const CREATION_TIME: usize = offset_of!(FILE_DIRECTORY_INFORMATION, CreationTime);
const LAST_ACCESS_TIME: usize = offset_of!(FILE_DIRECTORY_INFORMATION, LastAccessTime);
const LAST_WRITE_TIME: usize = offset_of!(FILE_DIRECTORY_INFORMATION, LastWriteTime);
const CHANGE_TIME: usize = offset_of!(FILE_DIRECTORY_INFORMATION, ChangeTime);
const END_OF_FILE: usize = offset_of!(FILE_DIRECTORY_INFORMATION, EndOfFile);
const ALLOCATION_SIZE: usize = offset_of!(FILE_DIRECTORY_INFORMATION, AllocationSize);
const ATTRIBUTES: usize = offset_of!(FILE_DIRECTORY_INFORMATION, FileAttributes);

/// Where a class keeps what a package entry reports. A field it does not name stays zero:
/// package entries have no extended attributes, reparse tag or short name.
#[derive(Debug)]
pub(crate) struct Layout {
    class: i32,
    /// The structure's size, the smallest buffer Windows accepts.
    size: usize,
    /// The length of the fixed part.
    name: usize,
    name_length: usize,
    /// Whether the record has the times, sizes and attributes.
    details: bool,
    /// A 64-bit `FileId`, or a 128-bit one whose high half stays zero, as on NTFS.
    file_id: Option<usize>,
}

macro_rules! layout {
    ($class:ident, $record:ident $(, $file_id:ident)?) => {
        Layout {
            class: $class,
            size: size_of::<$record>(),
            name: offset_of!($record, FileName),
            name_length: offset_of!($record, FileNameLength),
            details: true,
            file_id: layout!(@file_id $record $(, $file_id)?),
        }
    };
    (@file_id $record:ident) => {
        None
    };
    (@file_id $record:ident, $file_id:ident) => {
        Some(offset_of!($record, $file_id))
    };
}

const LAYOUTS: [Layout; 8] = [
    layout!(FileDirectoryInformation, FILE_DIRECTORY_INFORMATION),
    layout!(FileFullDirectoryInformation, FILE_FULL_DIR_INFORMATION),
    layout!(FileBothDirectoryInformation, FILE_BOTH_DIR_INFORMATION),
    Layout {
        details: false,
        ..layout!(FileNamesInformation, FILE_NAMES_INFORMATION)
    },
    layout!(
        FileIdBothDirectoryInformation,
        FILE_ID_BOTH_DIR_INFORMATION,
        FileId
    ),
    layout!(
        FileIdFullDirectoryInformation,
        FILE_ID_FULL_DIR_INFORMATION,
        FileId
    ),
    layout!(
        FileIdExtdDirectoryInformation,
        FILE_ID_EXTD_DIR_INFORMATION,
        FileId
    ),
    layout!(
        FileIdExtdBothDirectoryInformation,
        FILE_ID_EXTD_BOTH_DIR_INFORMATION,
        FileId
    ),
];

const FIXED_MAX: usize = {
    let mut max = 0;
    let mut rest: &[Layout] = &LAYOUTS;
    while let [layout, tail @ ..] = rest {
        if layout.name > max {
            max = layout.name;
        }
        rest = tail;
    }
    max
};

impl Layout {
    /// # Errors
    ///
    /// `STATUS_NOT_SUPPORTED` for a directory class NTFS answers that the package view does
    /// not produce: `FileIdGlobalTxDirectoryInformation` and the `FileId64Extd*` and
    /// `FileIdAllExtd*` classes (78 to 81); `STATUS_INVALID_INFO_CLASS` for any other class.
    pub(crate) fn of(class: i32) -> Result<&'static Self, NtStatus> {
        match LAYOUTS.iter().find(|layout| layout.class == class) {
            Some(layout) => Ok(layout),
            None if class == FileIdGlobalTxDirectoryInformation || (78..=81).contains(&class) => {
                Err(NtStatus::NOT_SUPPORTED)
            }
            None => Err(STATUS_INVALID_INFO_CLASS.into()),
        }
    }

    pub(crate) fn class(&self) -> i32 {
        self.class
    }

    /// The alignment the I/O manager needs of a query's buffer for `class` (measured): 4 for
    /// `FileNamesInformation`, 8 for the other classes, also those [`Self::of`] does not support.
    pub(crate) fn alignment(class: i32) -> usize {
        if class == FileNamesInformation { 4 } else { 8 }
    }

    pub(crate) fn size(&self) -> usize {
        self.size
    }

    /// The fixed part of a package entry's record. `FileIndex` is the low half of the file
    /// index `GetFileInformationByHandle` reports, and `FileId` all of it.
    pub(crate) fn package_record(&self, info: &EntryInfo) -> Fixed {
        let mut fixed = Fixed {
            bytes: [0; FIXED_MAX],
            len: self.name,
        };
        let file_index = u32::try_from(info.file_index & u64::from(u32::MAX)).unwrap_or(u32::MAX);
        fixed.put(FILE_INDEX, &file_index.to_le_bytes());
        if self.details {
            fixed.put(CREATION_TIME, &info.creation_time.to_le_bytes());
            fixed.put(LAST_ACCESS_TIME, &info.last_access_time.to_le_bytes());
            fixed.put(LAST_WRITE_TIME, &info.last_write_time.to_le_bytes());
            fixed.put(CHANGE_TIME, &info.change_time.to_le_bytes());
            fixed.put(END_OF_FILE, &info.size.to_le_bytes());
            fixed.put(ALLOCATION_SIZE, &info.allocation_size.to_le_bytes());
            fixed.put(ATTRIBUTES, &info.attributes.to_le_bytes());
        }
        if let Some(file_id) = self.file_id {
            fixed.put(file_id, &info.file_index.to_le_bytes());
        }
        fixed
    }

    pub(crate) fn attributes(&self, fixed: &[u8]) -> Option<u32> {
        self.details.then(|| u32_at(fixed, ATTRIBUTES)).flatten()
    }

    /// The fixed part of a record Windows wrote in this class, as UTF-16 units.
    pub(crate) fn disk_record(&self, units: &[u16]) -> Fixed {
        let mut fixed = Fixed {
            bytes: [0; FIXED_MAX],
            len: self.name,
        };
        for (slot, byte) in fixed
            .bytes
            .iter_mut()
            .zip(units.iter().flat_map(|unit| unit.to_le_bytes()))
        {
            *slot = byte;
        }
        fixed
    }

    /// Truncates the name to what `record` holds.
    fn write(&self, record: &mut [u8], fixed: &Fixed, next_entry_offset: u32, name: &[u16]) {
        let name_bytes = u32::try_from(name.len() * 2).unwrap_or(u32::MAX);
        let (head, tail) = record.split_at_mut(self.name.min(record.len()));
        for (slot, byte) in head.iter_mut().zip(fixed.bytes()) {
            *slot = *byte;
        }
        put(head, 0, &next_entry_offset.to_le_bytes());
        put(head, self.name_length, &name_bytes.to_le_bytes());
        for (slot, byte) in tail
            .iter_mut()
            .zip(name.iter().flat_map(|unit| unit.to_le_bytes()))
        {
            *slot = byte;
        }
    }
}

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    if let Some(slot) = bytes
        .get_mut(at..)
        .and_then(|rest| rest.get_mut(..value.len()))
    {
        slot.copy_from_slice(value);
    }
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    bytes
        .get(at..)?
        .first_chunk()
        .map(|chunk| u32::from_le_bytes(*chunk))
}

pub(crate) struct Fixed {
    bytes: [u8; FIXED_MAX],
    len: usize,
}

impl Fixed {
    fn put(&mut self, at: usize, value: &[u8]) {
        put(&mut self.bytes, at, value);
    }

    fn bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or(&self.bytes)
    }
}

pub(crate) struct Writer<'a> {
    buffer: &'a mut [u8],
    layout: &'static Layout,
    next: usize,
    last: Option<usize>,
    information: usize,
}

impl<'a> Writer<'a> {
    pub(crate) fn new(buffer: &'a mut [u8], layout: &'static Layout) -> Option<Self> {
        (buffer.len() >= layout.size).then_some(Self {
            buffer,
            layout,
            next: 0,
            last: None,
            information: 0,
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.last.is_none()
    }

    pub(crate) fn push(&mut self, fixed: &Fixed, name: &[u16]) -> bool {
        let start = self.next;
        let len = self.layout.name + name.len() * 2;
        let Some(record) = self
            .buffer
            .get_mut(start..)
            .and_then(|rest| rest.get_mut(..len))
        else {
            return false;
        };
        let stride = len.next_multiple_of(8);
        self.layout
            .write(record, fixed, u32::try_from(stride).unwrap_or(0), name);
        if let Some(rest) = self.buffer.get_mut(start + len..) {
            rest.iter_mut()
                .take(stride - len)
                .for_each(|byte| *byte = 0);
        }
        self.next = start + stride;
        self.last = Some(start);
        self.information = start + len;
        true
    }

    /// Writes as much of the first record as fits and returns the bytes it reports: the
    /// whole buffer.
    pub(crate) fn partial(self, fixed: &Fixed, name: &[u16]) -> usize {
        self.layout.write(self.buffer, fixed, 0, name);
        self.buffer.len()
    }

    pub(crate) fn finish(self) -> usize {
        if let Some(link) = self
            .last
            .and_then(|last| self.buffer.get_mut(last..))
            .and_then(<[u8]>::first_chunk_mut::<4>)
        {
            *link = [0; 4];
        }
        self.information
    }
}

/// One record of a buffer Windows filled.
pub(crate) struct Raw<'a> {
    pub(crate) fixed: &'a [u8],
    pub(crate) name: &'a [[u8; 2]],
}

/// The chain ends at a record whose fixed part the buffer cuts off; an inconsistent record
/// ends it with `STATUS_INVALID_PARAMETER`.
pub(crate) fn records<'a>(buffer: &'a [u8], layout: &'static Layout) -> Records<'a> {
    Records {
        rest: Some(buffer),
        layout,
    }
}

pub(crate) struct Records<'a> {
    rest: Option<&'a [u8]>,
    layout: &'static Layout,
}

impl<'a> Records<'a> {
    fn record(&mut self, bytes: &'a [u8], fixed: &'a [u8]) -> Option<Raw<'a>> {
        let name_len = u32_at(fixed, self.layout.name_length)? as usize;
        if !name_len.is_multiple_of(2) {
            return None;
        }
        let name = bytes.get(self.layout.name..)?.get(..name_len)?;
        let next = u32_at(fixed, 0)? as usize;
        if next != 0 {
            if next < self.layout.name + name_len {
                return None;
            }
            self.rest = Some(bytes.get(next..)?);
        }
        Some(Raw {
            fixed,
            name: name.as_chunks().0,
        })
    }
}

impl<'a> Iterator for Records<'a> {
    type Item = Result<Raw<'a>, NtStatus>;

    fn next(&mut self) -> Option<Self::Item> {
        let bytes = self.rest.take()?;
        let fixed = bytes.get(..self.layout.name)?;
        Some(self.record(bytes, fixed).ok_or(NtStatus::INVALID_PARAMETER))
    }
}
