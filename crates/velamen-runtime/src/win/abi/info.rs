//! The information structures native queries report for a package entry, by path or by handle.

use std::ffi::c_void;
use std::mem::offset_of;

use velamen_vfs::{EntryInfo, access};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_BASIC_INFORMATION, FILE_INFORMATION_CLASS, FILE_NETWORK_OPEN_INFORMATION,
    FILE_STAT_INFORMATION, FILE_STAT_LX_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::FILE_ID_128;

use super::out::Out;

/// `FileStatBasicInformation`, which windows-sys does not declare.
pub(crate) const FILE_STAT_BASIC_INFORMATION_CLASS: FILE_INFORMATION_CLASS = 77;

/// `FILE_STAT_BASIC_INFORMATION`, which windows-sys does not declare.
#[repr(C)]
#[derive(Default)]
pub(crate) struct FileStatBasicInformation {
    file_id: i64,
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    allocation_size: i64,
    end_of_file: i64,
    file_attributes: u32,
    reparse_tag: u32,
    number_of_links: u32,
    device_type: u32,
    device_characteristics: u32,
    reserved: u32,
    volume_serial_number: i64,
    file_id_128: FILE_ID_128,
}

/// What an open of a package entry asking for `MAXIMUM_ALLOWED` is granted, which the stat
/// classes report as the caller's effective access.
fn effective_access() -> u32 {
    access::map_generic(access::MAXIMUM_ALLOWED)
}

pub(crate) fn basic_information(info: &EntryInfo) -> FILE_BASIC_INFORMATION {
    FILE_BASIC_INFORMATION {
        CreationTime: info.creation_time.cast_signed(),
        LastAccessTime: info.last_access_time.cast_signed(),
        LastWriteTime: info.last_write_time.cast_signed(),
        ChangeTime: info.change_time.cast_signed(),
        FileAttributes: info.attributes,
    }
}

pub(crate) fn network_open_information(info: &EntryInfo) -> FILE_NETWORK_OPEN_INFORMATION {
    FILE_NETWORK_OPEN_INFORMATION {
        CreationTime: info.creation_time.cast_signed(),
        LastAccessTime: info.last_access_time.cast_signed(),
        LastWriteTime: info.last_write_time.cast_signed(),
        ChangeTime: info.change_time.cast_signed(),
        AllocationSize: info.allocation_size.cast_signed(),
        EndOfFile: info.size.cast_signed(),
        FileAttributes: info.attributes,
    }
}

pub(crate) fn stat_information(info: &EntryInfo) -> FILE_STAT_INFORMATION {
    FILE_STAT_INFORMATION {
        FileId: info.file_index.cast_signed(),
        CreationTime: info.creation_time.cast_signed(),
        LastAccessTime: info.last_access_time.cast_signed(),
        LastWriteTime: info.last_write_time.cast_signed(),
        ChangeTime: info.change_time.cast_signed(),
        AllocationSize: info.allocation_size.cast_signed(),
        EndOfFile: info.size.cast_signed(),
        FileAttributes: info.attributes,
        ReparseTag: 0,
        NumberOfLinks: info.number_of_links,
        EffectiveAccess: effective_access(),
    }
}

/// NTFS reports no WSL metadata for files that have none (measured: all zero).
pub(crate) fn stat_lx_information(info: &EntryInfo) -> FILE_STAT_LX_INFORMATION {
    let stat = stat_information(info);
    FILE_STAT_LX_INFORMATION {
        FileId: stat.FileId,
        CreationTime: stat.CreationTime,
        LastAccessTime: stat.LastAccessTime,
        LastWriteTime: stat.LastWriteTime,
        ChangeTime: stat.ChangeTime,
        AllocationSize: stat.AllocationSize,
        EndOfFile: stat.EndOfFile,
        FileAttributes: stat.FileAttributes,
        ReparseTag: stat.ReparseTag,
        NumberOfLinks: stat.NumberOfLinks,
        EffectiveAccess: stat.EffectiveAccess,
        ..FILE_STAT_LX_INFORMATION::default()
    }
}

/// The device and volume fields are the root's: the package lives on its volume.
pub(crate) fn stat_basic_information(
    info: &EntryInfo,
    root: &FileStatBasicInformation,
) -> FileStatBasicInformation {
    FileStatBasicInformation {
        file_id: info.file_index.cast_signed(),
        creation_time: info.creation_time.cast_signed(),
        last_access_time: info.last_access_time.cast_signed(),
        last_write_time: info.last_write_time.cast_signed(),
        change_time: info.change_time.cast_signed(),
        allocation_size: info.allocation_size.cast_signed(),
        end_of_file: info.size.cast_signed(),
        file_attributes: info.attributes,
        reparse_tag: 0,
        number_of_links: info.number_of_links,
        device_type: root.device_type,
        device_characteristics: root.device_characteristics,
        reserved: 0,
        volume_serial_number: root.volume_serial_number,
        file_id_128: FILE_ID_128 {
            Identifier: u128::from(info.file_index).to_le_bytes(),
        },
    }
}

/// # Safety
///
/// `information` must be valid for writes of a `T`, at any alignment.
pub(crate) unsafe fn write<T>(information: *mut c_void, value: T) {
    // SAFETY: the caller's guarantee.
    unsafe { Out::new(information.cast::<T>()) }.set(value);
}

pub(crate) fn put<T>(buffer: &mut [u8], value: T) -> Option<usize> {
    let target = buffer.get_mut(..size_of::<T>())?;
    // SAFETY: `target` holds `size_of::<T>()` writable bytes, and the write is unaligned.
    unsafe { target.as_mut_ptr().cast::<T>().write_unaligned(value) };
    Some(size_of::<T>())
}

/// [`put`] of a structure whose fields end at `end`, with the padding after them zeroed, as
/// Windows writes it: a copy of the structure leaves padding undefined.
pub(crate) fn put_padded<T>(buffer: &mut [u8], value: T, end: usize) -> Option<usize> {
    let written = put(buffer, value)?;
    buffer.get_mut(end..written)?.fill(0);
    Some(written)
}

pub(crate) const BASIC_END: usize =
    offset_of!(FILE_BASIC_INFORMATION, FileAttributes) + size_of::<u32>();
pub(crate) const NETWORK_OPEN_END: usize =
    offset_of!(FILE_NETWORK_OPEN_INFORMATION, FileAttributes) + size_of::<u32>();
