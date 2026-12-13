//! Queries, settings and controls of a package handle that Windows cannot answer for it: file
//! and volume information, extended attributes, the handle state a read-only open may change,
//! and file-system and device controls. Each answers as NTFS answers the same request on the
//! entry deployed on disk (measured on build 26300); what the package cannot know fails with
//! `STATUS_NOT_SUPPORTED` or the status NTFS gives an unsupported request. kernelbase reaches
//! these for `GetFileInformationByHandleEx` and `DeviceIoControl`, so Win32 callers get its own
//! translation of the answers.

use std::ffi::c_void;
use std::mem::offset_of;
use std::{ptr, slice};

use velamen_format::Name;
use velamen_status::NtStatus;
use velamen_vfs::{EntryInfo, HandleState, Modification, access};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_ACCESS_INFORMATION, FILE_ALIGNMENT_INFORMATION, FILE_ALL_INFORMATION, FILE_EA_INFORMATION,
    FILE_ID_INFORMATION, FILE_INTERNAL_INFORMATION, FILE_LINK_ENTRY_INFORMATION,
    FILE_LINK_REPLACE_IF_EXISTS, FILE_LINKS_INFORMATION, FILE_MODE_INFORMATION,
    FILE_POSITION_INFORMATION, FILE_RENAME_REPLACE_IF_EXISTS, FILE_STANDARD_INFORMATION,
    FILE_STANDARD_LINK_INFORMATION, FILE_STREAM_INFORMATION, FileAccessInformation,
    FileAlignmentInformation, FileIdInformation, FileLinkInformation, FileLinkInformationEx,
    FileNameInformation, FileRenameInformation, FileRenameInformationEx,
};
use windows_sys::Win32::Foundation::{
    HANDLE, STATUS_ACCESS_VIOLATION, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL,
    STATUS_DATATYPE_MISALIGNMENT, STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_INFO_CLASS,
    STATUS_INVALID_USER_BUFFER, STATUS_NO_EAS_ON_FILE, STATUS_NONEXISTENT_EA_ENTRY,
    STATUS_NOT_A_REPARSE_POINT, STATUS_OBJECT_NOT_EXTERNALLY_BACKED, STATUS_OBJECTID_NOT_FOUND,
    STATUS_OFFLOAD_READ_FILE_NOT_SUPPORTED, STATUS_OFFLOAD_READ_FLT_NOT_SUPPORTED,
};
use windows_sys::Win32::Storage::FileSystem::{
    COMPRESSION_FORMAT_NONE, FILE_ATTRIBUTE_TAG_INFO, FILE_COMPRESSION_INFO, FILE_ID_128,
};
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, PIO_APC_ROUTINE};
use windows_sys::Win32::System::Ioctl::{
    FILE_DEVICE_FILE_SYSTEM, FILE_READ_ACCESS, FILE_WRITE_ACCESS, FSCTL_DELETE_OBJECT_ID,
    FSCTL_DELETE_REPARSE_POINT, FSCTL_FILESYSTEM_GET_STATISTICS, FSCTL_GET_BOOT_AREA_INFO,
    FSCTL_GET_COMPRESSION, FSCTL_GET_EXTERNAL_BACKING, FSCTL_GET_NTFS_VOLUME_DATA,
    FSCTL_GET_OBJECT_ID, FSCTL_GET_REPARSE_POINT, FSCTL_IS_VOLUME_MOUNTED, FSCTL_OFFLOAD_READ,
    FSCTL_QUERY_ALLOCATED_RANGES, FSCTL_QUERY_PERSISTENT_VOLUME_STATE, FSCTL_SET_OBJECT_ID,
    FSCTL_SET_SPARSE,
};
use windows_sys::core::NTSTATUS;

use super::completion::{Completion, Notify};
use super::entry::entry;
use super::info::{
    BASIC_END, FILE_STAT_BASIC_INFORMATION_CLASS, FileStatBasicInformation, NETWORK_OPEN_END,
    basic_information, network_open_information, put, put_padded, stat_basic_information,
    stat_information, stat_lx_information,
};
use super::out::{self, Out};
use crate::win::file_service::{FileError, FileService, NAME_LENGTH, NewName, rename_information};
use crate::win::handle::Lease;
use crate::win::sys::Call;
use crate::win::sys::files::{
    NtDeviceIoControlFile, NtFsControlFile, NtQueryEaFile, NtQueryInformationFile,
    NtQueryVolumeInformationFile as Volume, NtSetInformationFile,
};

/// What the package answers for a class of `NtQueryInformationFile`.
#[derive(Clone, Copy)]
enum Answer {
    Basic,
    Standard,
    Internal,
    Ea,
    Access,
    /// An opened or normalized name, by the class of the same name for the root.
    Name,
    Position,
    Mode,
    All,
    Stream,
    Compression,
    NetworkOpen,
    AttributeTag,
    Priority,
    StandardLink,
    Id,
    Stat,
    StatLx,
    CaseSensitive,
    StatBasic,
    HardLink,
    /// No 8.3 name: package entries have none, as on a volume that creates none, where NTFS
    /// completes the class with `STATUS_OBJECT_NAME_NOT_FOUND` also for a name that is a valid
    /// 8.3 name (measured).
    AlternateName,
    /// A class NTFS completes with `STATUS_INVALID_PARAMETER` for any file or directory, such
    /// as those of pipes and mailslots, object IDs, quotas and reparse points (measured).
    Invalid,
    /// A bandwidth reservation, which NTFS does not support for files and refuses for
    /// directories (measured).
    Reserve,
    /// This many zero bytes, which NTFS answers for any deployed entry (measured): no completion
    /// notification modes, no desired storage class, no known folder, and class 82.
    Zeros(usize),
    /// A class whose answer is the device's: the root's, on the same volume.
    Volume,
}

/// A class `NtQueryInformationFile` accepts on build 26300 (measured): the shortest buffer the
/// I/O manager lets through (zero where it was not measured), the alignment it needs of the
/// buffer's address and the access the handle needs.
struct QueryClass {
    class: i32,
    length: u32,
    alignment: usize,
    access: u32,
    /// `None` for a fact of the system the package does not know, the processes using a file:
    /// refused with `STATUS_NOT_SUPPORTED` once the handle's access is checked, before the
    /// buffer is.
    answer: Option<Answer>,
}

const fn class(
    class: i32,
    length: u32,
    alignment: usize,
    access: u32,
    answer: Answer,
) -> QueryClass {
    QueryClass {
        class,
        length,
        alignment,
        access,
        answer: Some(answer),
    }
}

const fn unsupported(class: i32, length: u32, alignment: usize, access: u32) -> QueryClass {
    QueryClass {
        class,
        length,
        alignment,
        access,
        answer: None,
    }
}

const QUERY_CLASSES: [QueryClass; 46] = {
    use Answer::{
        Access, All, AlternateName, AttributeTag, Basic, CaseSensitive, Compression, Ea, HardLink,
        Id, Internal, Invalid, Mode, Name, NetworkOpen, Position, Priority, Reserve, Standard,
        StandardLink, Stat, StatBasic, StatLx, Stream, Volume, Zeros,
    };
    const ATTRIBUTES: u32 = access::FILE_READ_ATTRIBUTES;
    [
        class(4, 40, 8, ATTRIBUTES, Basic),
        class(5, 24, 8, 0, Standard),
        class(6, 8, 8, 0, Internal),
        class(7, 4, 4, 0, Ea),
        class(8, 4, 4, 0, Access),
        class(9, 8, 4, 0, Name),
        class(14, 8, 8, 0, Position),
        class(16, 4, 4, 0, Mode),
        class(17, 4, 4, 0, Volume),
        class(18, 104, 8, ATTRIBUTES, All),
        class(21, 8, 4, 0, AlternateName),
        class(22, 32, 8, 0, Stream),
        class(23, 8, 4, ATTRIBUTES, Invalid),
        class(24, 40, 4, ATTRIBUTES, Invalid),
        class(25, 16, 4, ATTRIBUTES, Invalid),
        class(26, 24, 8, 0, Invalid),
        class(28, 16, 8, 0, Compression),
        class(29, 72, 4, 0, Invalid),
        class(32, 56, 4, 0, Invalid),
        class(33, 16, 4, 0, Invalid),
        class(34, 56, 8, ATTRIBUTES, NetworkOpen),
        class(35, 8, 4, ATTRIBUTES, AttributeTag),
        class(41, 4, 4, ATTRIBUTES, Zeros(4)),
        class(43, 4, 8, access::FILE_READ_DATA, Priority),
        class(44, 20, 8, access::FILE_READ_DATA, Reserve),
        class(45, 12, 4, ATTRIBUTES, Invalid),
        class(46, 32, 8, 0, HardLink),
        unsupported(47, 16, 8, 0),
        class(48, 8, 4, 0, Name),
        class(49, 8, 4, 0, Invalid),
        class(51, 1, 1, ATTRIBUTES, Volume),
        class(53, 2, 2, 0, Volume),
        class(54, 12, 8, 0, StandardLink),
        class(55, 0, 8, 0, Volume),
        class(58, 8, 4, 0, Volume),
        class(59, 24, 4, 0, Id),
        class(62, 36, 8, 0, Invalid),
        class(67, 8, 8, ATTRIBUTES, Zeros(8)),
        class(68, 72, 8, ATTRIBUTES, Stat),
        class(70, 96, 8, ATTRIBUTES, StatLx),
        class(71, 4, 4, ATTRIBUTES, CaseSensitive),
        // The storage reserve a file created in the virtual root would join, as deployed files did.
        class(74, 4, 4, ATTRIBUTES, Volume),
        class(75, 4, 4, 0, Invalid),
        class(76, 4, 4, ATTRIBUTES, Zeros(4)),
        class(77, 104, 8, ATTRIBUTES, StatBasic),
        class(82, 16, 8, ATTRIBUTES, Zeros(16)),
    ]
};

/// `FILE_CASE_SENSITIVE_INFORMATION`: package names match without case, as names in NTFS
/// directories do by default.
const CASE_INSENSITIVE: u32 = 0;
/// `::$DATA` in UTF-16LE: the one data stream of a file, which NTFS lists for any file
/// (measured).
const DATA_STREAM: &[u8] = b":\0:\0$\0D\0A\0T\0A\0";

/// `buffer` holds at least the class's length.
fn answer_class(
    service: &FileService,
    lease: &Lease,
    class: i32,
    answer: Answer,
    buffer: &mut [u8],
) -> Result<Completion, NtStatus> {
    let info = || {
        service
            .object_info(lease)
            .map_err(|error| error.nt_status())
    };
    let state = || {
        lease
            .object()
            .state()
            .ok_or_else(|| FileError::Internal.nt_status())
    };
    let written = match answer {
        Answer::Basic => put_padded(buffer, basic_information(&info()?), BASIC_END),
        Answer::Standard => put_padded(buffer, standard_information(&info()?), STANDARD_END),
        Answer::Internal => put(buffer, info()?.file_index),
        Answer::Ea => put(buffer, 0u32),
        Answer::Access => put(buffer, lease.rights()),
        Answer::Position => put(buffer, FileService::position(lease)),
        Answer::Mode => put(buffer, state()?.mode()),
        Answer::Priority => put(buffer, state()?.priority()),
        Answer::Compression => put(
            buffer,
            FILE_COMPRESSION_INFO {
                CompressedFileSize: info()?.size.cast_signed(),
                ..FILE_COMPRESSION_INFO::default()
            },
        ),
        Answer::NetworkOpen => {
            put_padded(buffer, network_open_information(&info()?), NETWORK_OPEN_END)
        }
        Answer::AttributeTag => put(
            buffer,
            FILE_ATTRIBUTE_TAG_INFO {
                FileAttributes: info()?.attributes,
                ReparseTag: 0,
            },
        ),
        Answer::StandardLink => put_padded(
            buffer,
            standard_link_information(&info()?),
            STANDARD_LINK_END,
        ),
        Answer::Stat => put(buffer, stat_information(&info()?)),
        Answer::StatLx => put(buffer, stat_lx_information(&info()?)),
        Answer::CaseSensitive => put(buffer, CASE_INSENSITIVE),
        Answer::StatBasic => {
            // SAFETY: the structure is the class's.
            let root = unsafe {
                service.query_root_by_name::<FileStatBasicInformation>(
                    FILE_STAT_BASIC_INFORMATION_CLASS,
                )
            }?;
            put(buffer, stat_basic_information(&info()?, &root))
        }
        Answer::Id => {
            let root = service.on_root_volume(0, |root| {
                // SAFETY: the structure is the class's.
                unsafe { query_plain::<FILE_ID_INFORMATION>(root, FileIdInformation) }
            })??;
            put(buffer, id_information(&info()?, &root))
        }
        Answer::Name => {
            let name = FileService::on_spelled_root(lease, |root| {
                FileService::object_name(lease, root, class)
            })??;
            return Ok(put_name(buffer, 0, &name));
        }
        Answer::HardLink => {
            let (parent, name) = service.link(lease)?;
            return Ok(hard_links(parent, name, buffer));
        }
        Answer::All => return all_information(lease, &info()?, state()?, buffer),
        Answer::Stream => return Ok(streams(&info()?, buffer)),
        Answer::Zeros(length) => buffer.get_mut(..length).map(|zeros| {
            zeros.fill(0);
            length
        }),
        Answer::AlternateName => {
            return Ok(Completion::Completed(NtStatus::OBJECT_NAME_NOT_FOUND, 0));
        }
        Answer::Invalid => return Ok(Completion::Completed(NtStatus::INVALID_PARAMETER, 0)),
        Answer::Reserve => {
            let status = if lease.object().directory().is_some() {
                NtStatus::INVALID_PARAMETER
            } else {
                NtStatus::INVALID_DEVICE_REQUEST
            };
            return Ok(Completion::Completed(status, 0));
        }
        Answer::Volume => return volume_class(service, lease, class, buffer),
    };
    // The class table's lengths hold every structure.
    written
        .map(Completion::success)
        .ok_or(NtStatus::INFO_LENGTH_MISMATCH)
}

const STANDARD_END: usize = offset_of!(FILE_STANDARD_INFORMATION, Directory) + 1;

fn standard_information(info: &EntryInfo) -> FILE_STANDARD_INFORMATION {
    FILE_STANDARD_INFORMATION {
        AllocationSize: info.allocation_size.cast_signed(),
        EndOfFile: info.size.cast_signed(),
        NumberOfLinks: info.number_of_links,
        DeletePending: 0,
        Directory: u8::from(info.directory),
    }
}

const STANDARD_LINK_END: usize = offset_of!(FILE_STANDARD_LINK_INFORMATION, Directory) + 1;

fn standard_link_information(info: &EntryInfo) -> FILE_STANDARD_LINK_INFORMATION {
    FILE_STANDARD_LINK_INFORMATION {
        NumberOfAccessibleLinks: info.number_of_links,
        TotalNumberOfLinks: info.number_of_links,
        DeletePending: 0,
        Directory: u8::from(info.directory),
    }
}

/// The volume's serial number from the root's, and the identifier directory listings report.
fn id_information(info: &EntryInfo, root: &FILE_ID_INFORMATION) -> FILE_ID_INFORMATION {
    FILE_ID_INFORMATION {
        VolumeSerialNumber: root.VolumeSerialNumber,
        FileId: FILE_ID_128 {
            Identifier: u128::from(info.file_index).to_le_bytes(),
        },
    }
}

/// Writes a `FILE_NAME_INFORMATION` at `at`: the name's length, then as much of it as fits in
/// whole units. NTFS completes a request whose name does not fit with `STATUS_BUFFER_OVERFLOW`
/// and what it wrote.
fn put_name(buffer: &mut [u8], at: usize, name: &[u16]) -> Completion {
    let bytes = size_of_val(name);
    let Some((length, text)) = buffer
        .get_mut(at..)
        .and_then(|rest| rest.split_at_mut_checked(size_of::<u32>()))
    else {
        return Completion::Refused(NtStatus::INFO_LENGTH_MISMATCH);
    };
    length.copy_from_slice(&u32::try_from(bytes).unwrap_or(u32::MAX).to_le_bytes());
    let mut copied = 0;
    for (target, unit) in text.as_chunks_mut::<2>().0.iter_mut().zip(name) {
        target.copy_from_slice(&unit.to_le_bytes());
        copied += 2;
    }
    let information = at + size_of::<u32>() + copied;
    if copied < bytes {
        Completion::Completed(STATUS_BUFFER_OVERFLOW.into(), information)
    } else {
        Completion::success(information)
    }
}

/// `FILE_LINKS_INFORMATION` of the one link of a package entry. NTFS reports the size its
/// record needs, padded to eight bytes with zeros, and completes a buffer too small for it with
/// `STATUS_BUFFER_OVERFLOW` and no record (measured).
fn hard_links(parent: u64, name: Name<'_>, buffer: &mut [u8]) -> Completion {
    const ENTRY: usize = offset_of!(FILE_LINKS_INFORMATION, Entry);
    const NAME: usize = ENTRY + offset_of!(FILE_LINK_ENTRY_INFORMATION, FileName);
    let needed = (NAME + 2 * name.len()).next_multiple_of(8);
    let needed_bytes = u32::try_from(needed).unwrap_or(u32::MAX).to_le_bytes();
    let Some(target) = buffer.get_mut(..needed) else {
        // `BytesNeeded`, and no entries returned.
        if let Some(header) = buffer.get_mut(..ENTRY) {
            put_fields(header, &[&needed_bytes, &[0; 4]]);
        }
        return Completion::Completed(STATUS_BUFFER_OVERFLOW.into(), ENTRY);
    };
    let (fields, text) = target.split_at_mut(NAME);
    // The fields in their order, with the padding before `ParentFileId`.
    put_fields(
        fields,
        &[
            &needed_bytes,
            &1u32.to_le_bytes(),
            &0u32.to_le_bytes(),
            &[0; 4],
            &parent.to_le_bytes(),
            &u32::try_from(name.len()).unwrap_or(u32::MAX).to_le_bytes(),
        ],
    );
    text.fill(0);
    for (target, unit) in text.as_chunks_mut::<2>().0.iter_mut().zip(name.units()) {
        target.copy_from_slice(&unit.to_le_bytes());
    }
    Completion::success(needed)
}

fn put_fields(target: &mut [u8], fields: &[&[u8]]) {
    for (slot, &byte) in target.iter_mut().zip(fields.iter().copied().flatten()) {
        *slot = byte;
    }
}

/// `FILE_ALL_INFORMATION`: the classes it combines, with the root's alignment and the opened
/// name.
fn all_information(
    lease: &Lease,
    info: &EntryInfo,
    state: &HandleState,
    buffer: &mut [u8],
) -> Result<Completion, NtStatus> {
    let (name, alignment) = FileService::on_spelled_root(lease, |root| {
        let name = FileService::object_name(lease, root, FileNameInformation)?;
        // SAFETY: the structure is the class's.
        let alignment =
            unsafe { query_plain::<FILE_ALIGNMENT_INFORMATION>(root, FileAlignmentInformation) }?;
        Ok::<_, NtStatus>((name, alignment))
    })??;
    let all = FILE_ALL_INFORMATION {
        BasicInformation: basic_information(info),
        StandardInformation: standard_information(info),
        InternalInformation: FILE_INTERNAL_INFORMATION {
            IndexNumber: info.file_index.cast_signed(),
        },
        EaInformation: FILE_EA_INFORMATION { EaSize: 0 },
        AccessInformation: FILE_ACCESS_INFORMATION {
            AccessFlags: lease.rights(),
        },
        PositionInformation: FILE_POSITION_INFORMATION {
            CurrentByteOffset: FileService::position(lease).cast_signed(),
        },
        ModeInformation: FILE_MODE_INFORMATION { Mode: state.mode() },
        AlignmentInformation: alignment,
        ..FILE_ALL_INFORMATION::default()
    };
    // The class table's length holds the structure.
    put(buffer, all).ok_or(NtStatus::INFO_LENGTH_MISMATCH)?;
    let basic = offset_of!(FILE_ALL_INFORMATION, BasicInformation);
    let standard = offset_of!(FILE_ALL_INFORMATION, StandardInformation);
    for padding in [
        basic + BASIC_END..standard,
        standard + STANDARD_END..standard + size_of::<FILE_STANDARD_INFORMATION>(),
    ] {
        if let Some(padding) = buffer.get_mut(padding) {
            padding.fill(0);
        }
    }
    Ok(put_name(
        buffer,
        offset_of!(FILE_ALL_INFORMATION, NameInformation),
        &name,
    ))
}

/// `FILE_STREAM_INFORMATION`: a file's data stream, which NTFS completes with
/// `STATUS_BUFFER_OVERFLOW` and nothing written when it does not fit, and no stream for a
/// directory (measured).
fn streams(info: &EntryInfo, buffer: &mut [u8]) -> Completion {
    const NAME: usize = offset_of!(FILE_STREAM_INFORMATION, StreamName);
    const LENGTH: usize = NAME + DATA_STREAM.len();
    if info.directory {
        return Completion::success(0);
    }
    let Some(entry) = buffer.get_mut(..LENGTH) else {
        return Completion::Completed(STATUS_BUFFER_OVERFLOW.into(), 0);
    };
    let (fields, text) = entry.split_at_mut(NAME);
    let name_length = u32::try_from(DATA_STREAM.len()).unwrap_or(u32::MAX);
    put_fields(
        fields,
        &[
            &0u32.to_le_bytes(),
            &name_length.to_le_bytes(),
            &info.size.to_le_bytes(),
            &info.allocation_size.to_le_bytes(),
        ],
    );
    text.copy_from_slice(DATA_STREAM);
    Completion::success(LENGTH)
}

/// The root's answer to a class whose answer is the volume's, opened with the handle's rights.
fn volume_class(
    service: &FileService,
    lease: &Lease,
    class: i32,
    buffer: &mut [u8],
) -> Result<Completion, NtStatus> {
    service.on_root_volume(lease.rights(), |root| {
        Completion::delegated(|block| {
            // SAFETY: the root is open, the status block is writable, and the buffer is
            // writable for its length.
            unsafe {
                NtQueryInformationFile::call(
                    root,
                    block,
                    buffer.as_mut_ptr().cast(),
                    u32::try_from(buffer.len()).unwrap_or(u32::MAX),
                    class,
                )
            }
        })
    })
}

/// # Safety
///
/// `T` must be the structure of `class`.
unsafe fn query_plain<T: Default>(handle: HANDLE, class: i32) -> Result<T, NtStatus> {
    let mut block = IO_STATUS_BLOCK::default();
    let mut information = T::default();
    // SAFETY: the handle is open, and the caller's `T` is the structure of `class`.
    let status = unsafe {
        NtQueryInformationFile::call(
            handle,
            &raw mut block,
            (&raw mut information).cast(),
            u32::try_from(size_of::<T>()).unwrap_or(u32::MAX),
            class,
        )
    };
    if status < 0 {
        return Err(status.into());
    }
    Ok(information)
}

/// Checked in the I/O manager's order: the class and length, the handle's access, then the
/// buffer.
fn query_information(
    service: &FileService,
    lease: &Lease,
    buffer: *mut c_void,
    length: u32,
    class: i32,
) -> Completion {
    let Some(query) = QUERY_CLASSES.iter().find(|query| query.class == class) else {
        return Completion::Refused(STATUS_INVALID_INFO_CLASS.into());
    };
    if length < query.length {
        return Completion::Refused(NtStatus::INFO_LENGTH_MISMATCH);
    }
    if !buffer.addr().is_multiple_of(query.alignment) {
        return Completion::Refused(STATUS_DATATYPE_MISALIGNMENT.into());
    }
    if lease.rights() & query.access != query.access {
        return Completion::Refused(NtStatus::ACCESS_DENIED);
    }
    let Some(answer) = query.answer else {
        return Completion::Refused(NtStatus::NOT_SUPPORTED);
    };
    // SAFETY: the ABI passes null or a buffer of `length` writable bytes.
    let Some(buffer) = (unsafe { out::buffer(buffer.cast::<u8>(), length as usize) }) else {
        return Completion::Refused(STATUS_ACCESS_VIOLATION.into());
    };
    answer_class(service, lease, class, answer, buffer).unwrap_or_else(Completion::Refused)
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtQueryInformationFile` defines.
pub(crate) unsafe extern "system" fn nt_query_information_file(
    file_handle: HANDLE,
    io_status_block: *mut IO_STATUS_BLOCK,
    file_information: *mut c_void,
    length: u32,
    file_information_class: i32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtQueryInformationFile::intercepted(
            file_handle,
            io_status_block,
            file_information,
            length,
            file_information_class,
        )
    };
    entry(call, |service: &FileService, call| {
        let Some(lease) = service.package_object(file_handle) else {
            return call.pass();
        };
        // SAFETY: the ABI passes null or a writable status block.
        let block = unsafe { Out::new(io_status_block) };
        if block.is_null() {
            return call.done(STATUS_ACCESS_VIOLATION);
        }
        let completion = query_information(
            service,
            &lease,
            file_information,
            length,
            file_information_class,
        );
        Notify::NONE.finish(call, block, completion)
    })
}

/// What `NtSetInformationFile` does with a class for a package object (measured on the
/// deployed read-only entries with handles that may read, and with none).
#[derive(Clone, Copy)]
enum Change {
    Position,
    Mode,
    Priority,
    /// A hard link to the entry, which the package cannot make, once the I/O manager accepted
    /// the new name.
    Link,
    /// NTFS completes a change of case sensitivity, which only a directory open for writing
    /// attributes may make.
    CaseSensitive,
    /// A storage reservation, which NTFS does not support for files and refuses for
    /// directories.
    Reserve,
    /// Refused whatever the object, once the structure is read: a completion port or mode,
    /// which a synchronous file object cannot have, or a change a file system makes only for
    /// other objects, callers or rights.
    Refused(NtStatus),
}

/// A class `NtSetInformationFile` accepts, its shortest buffer and the alignment it needs of
/// the buffer's address (measured).
struct SetClass {
    class: i32,
    length: u32,
    alignment: usize,
    /// `None` for a change of the entry the I/O manager allows only with a right that writes or
    /// deletes, which no package handle holds: it refuses it with `STATUS_ACCESS_DENIED` before
    /// it reads the structure.
    change: Option<Change>,
}

const fn set(class: i32, length: u32, alignment: usize, change: Change) -> SetClass {
    SetClass {
        class,
        length,
        alignment,
        change: Some(change),
    }
}

const fn denied(class: i32, length: u32, alignment: usize) -> SetClass {
    SetClass {
        class,
        length,
        alignment,
        change: None,
    }
}

const SET_CLASSES: [SetClass; 32] = {
    use Change::{CaseSensitive, Link, Mode, Position, Priority, Refused, Reserve};
    const INVALID: Change = Refused(NtStatus::INVALID_PARAMETER);
    [
        denied(4, 40, 8),
        denied(10, 24, 4),
        set(11, 24, 4, Link),
        denied(13, 1, 1),
        set(14, 8, 8, Position),
        set(16, 4, 4, Mode),
        denied(19, 8, 8),
        denied(20, 8, 8),
        denied(23, 8, 4),
        denied(25, 16, 4),
        set(27, 8, 4, INVALID),
        set(29, 72, 4, INVALID),
        set(30, 16, 4, INVALID),
        denied(31, 24, 4),
        set(32, 56, 4, INVALID),
        denied(36, 16, 4),
        denied(39, 8, 8),
        denied(40, 8, 4),
        set(41, 4, 4, INVALID),
        set(42, 16, 8, Refused(NtStatus::PRIVILEGE_NOT_HELD)),
        set(43, 4, 8, Priority),
        set(44, 20, 8, Reserve),
        set(61, 16, 4, INVALID),
        denied(64, 4, 4),
        denied(65, 24, 4),
        denied(67, 8, 8),
        set(69, 16, 8, Refused(NtStatus::ACCESS_DENIED)),
        set(71, 4, 4, CaseSensitive),
        set(72, 24, 4, Link),
        set(74, 4, 4, Refused(NtStatus::ACCESS_DENIED)),
        set(75, 4, 4, INVALID),
        denied(76, 4, 4),
    ]
};

/// Checked in the I/O manager's order, as a query is: the class and length, the buffer's
/// alignment, the handle's access, then the buffer itself.
///
/// # Safety
///
/// `information` must be null or readable for `length` bytes.
unsafe fn set_information(
    service: &FileService,
    lease: &Lease,
    information: *const c_void,
    length: u32,
    class: i32,
) -> Completion {
    let Some(set) = SET_CLASSES.iter().find(|set| set.class == class) else {
        return Completion::Refused(STATUS_INVALID_INFO_CLASS.into());
    };
    if length < set.length {
        return Completion::Refused(NtStatus::INFO_LENGTH_MISMATCH);
    }
    if !information.addr().is_multiple_of(set.alignment) {
        return Completion::Refused(STATUS_DATATYPE_MISALIGNMENT.into());
    }
    let Some(change) = set.change else {
        return Completion::Refused(NtStatus::ACCESS_DENIED);
    };
    if information.is_null() {
        return Completion::Refused(STATUS_ACCESS_VIOLATION.into());
    }
    // SAFETY: the caller's guarantee, for a pointer that is not null.
    let information = unsafe { slice::from_raw_parts(information.cast::<u8>(), length as usize) };
    let directory = lease.object().directory().is_some();
    let state = || {
        lease
            .object()
            .state()
            .ok_or_else(|| FileError::Internal.nt_status())
    };
    let value = |at: usize| {
        information
            .get(at..)
            .and_then(<[u8]>::first_chunk)
            .map_or(0, |bytes| u32::from_le_bytes(*bytes))
    };
    let result = match change {
        Change::Position => {
            let position = information
                .first_chunk()
                .map_or(0, |bytes| i64::from_le_bytes(*bytes));
            service.set_position(lease, position)
        }
        Change::Mode => state().and_then(|state| {
            state
                .set_mode(value(0))
                .map_err(velamen_vfs::Error::nt_status)
        }),
        Change::Priority => state().and_then(|state| {
            state
                .set_priority(value(0))
                .map_err(velamen_vfs::Error::nt_status)
        }),
        Change::Link => {
            let name = value(NAME_LENGTH) as usize;
            let room = information.len().saturating_sub(NAME_LENGTH + 4);
            Err(if name == 0 || name > room {
                NtStatus::INVALID_PARAMETER
            } else {
                NtStatus::NOT_SUPPORTED
            })
        }
        Change::CaseSensitive => {
            let status = if directory {
                NtStatus::ACCESS_DENIED
            } else {
                NtStatus::INVALID_PARAMETER
            };
            return Completion::Completed(status, 0);
        }
        Change::Reserve => Err(if directory {
            NtStatus::INVALID_PARAMETER
        } else {
            NtStatus::NOT_SUPPORTED
        }),
        Change::Refused(status) => Err(status),
    };
    match result {
        Ok(()) => Completion::success(0),
        Err(status) => Completion::Refused(status),
    }
}

/// A rename or link by a handle that is not a package object: the new name is checked as
/// [`FileService::check_new_name`] checks it, once the I/O manager accepted the structure and,
/// for a rename, the handle's delete access, which the open of a package directory refuses.
/// Any other class passes.
///
/// # Safety
///
/// The arguments must be what the native ABI defines for `NtSetInformationFile`.
unsafe fn new_name(
    service: &FileService,
    source: HANDLE,
    io_status_block: *mut IO_STATUS_BLOCK,
    information: *const c_void,
    length: u32,
    class: i32,
    call: Call<NtSetInformationFile>,
) -> NTSTATUS {
    // The bits of the first field that ask to replace an existing name: the `ReplaceIfExists`
    // byte, or the flag of the `Ex` classes.
    const CLASSES: [(i32, u32); 4] = [
        (FileRenameInformation, 0xFF),
        (FileRenameInformationEx, FILE_RENAME_REPLACE_IF_EXISTS),
        (FileLinkInformation, 0xFF),
        (FileLinkInformationEx, FILE_LINK_REPLACE_IF_EXISTS),
    ];
    let Some(&(_, replace)) = CLASSES.iter().find(|(known, _)| *known == class) else {
        return call.pass();
    };
    let link = [FileLinkInformation, FileLinkInformationEx].contains(&class);
    // Windows refuses a short or misaligned structure, and a name that does not fit in it.
    let size = length as usize;
    if information.is_null() || size < NAME_LENGTH + 4 || !information.cast::<u64>().is_aligned() {
        return call.pass();
    }
    // SAFETY: the ABI passes `length` readable bytes.
    let bytes = unsafe { slice::from_raw_parts(information.cast::<u8>(), size) };
    let field = |at: usize| {
        bytes
            .get(at..)
            .and_then(<[u8]>::first_chunk)
            .map_or(0, |chunk| u32::from_le_bytes(*chunk))
    };
    let flags = field(0);
    let root = bytes
        .get(8..)
        .and_then(<[u8]>::first_chunk)
        .map_or(0, |chunk| usize::from_le_bytes(*chunk));
    let name_bytes = field(NAME_LENGTH) as usize;
    if !name_bytes.is_multiple_of(2) || name_bytes > size - (NAME_LENGTH + 4) {
        return call.pass();
    }
    // SAFETY: the name follows its length in the caller's buffer.
    let start = unsafe { information.byte_add(NAME_LENGTH + 4) };
    // SAFETY: the name's bytes are in the buffer, aligned for its units as the structure is.
    let name = unsafe { slice::from_raw_parts(start.cast::<u16>(), name_bytes / 2) };
    let replace = flags & replace != 0;
    // SAFETY: the ABI passes null or a writable status block.
    let block = unsafe { Out::new(io_status_block) };
    if block.is_null() {
        return call.pass();
    }
    let modification = if link {
        Modification::LinkTarget { replace }
    } else {
        if !has_delete_access(source) {
            return call.pass();
        }
        Modification::RenameTarget { replace }
    };
    let new = NewName {
        root: ptr::without_provenance_mut(root),
        name,
        modification,
    };
    match service.check_new_name(source, new) {
        Err(status) => Notify::NONE.finish(call, block, Completion::Refused(status)),
        Ok(None) => call.pass(),
        Ok(Some(name)) => {
            let Some((information, length)) = rename_information(flags, &name.into_units()) else {
                return call.pass();
            };
            // SAFETY: the structure keeps the caller's flags and names the new name in full
            // instead of relative to a package directory handle; it outlives the call.
            unsafe {
                call.pass_with(|args| {
                    args.2 = information.as_ptr().cast();
                    args.3 = length;
                })
            }
        }
    }
}

/// The I/O manager answers `FileAccessInformation` without the file object's lock (measured),
/// so another thread's request on the handle does not hold it up.
fn has_delete_access(handle: HANDLE) -> bool {
    // SAFETY: the structure is the class's.
    unsafe { query_plain::<FILE_ACCESS_INFORMATION>(handle, FileAccessInformation) }
        .is_ok_and(|granted| granted.AccessFlags & access::DELETE != 0)
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtSetInformationFile` defines.
///
/// A package handle changes only its own state: its position, mode and I/O priority hint. Any
/// change of the entry is refused as NTFS refuses it on a handle that may only read, and the
/// completion port and modes a synchronous file object cannot have are invalid parameters
/// (measured: `CreateIoCompletionPort` and `SetFileCompletionNotificationModes` fail with
/// `ERROR_INVALID_PARAMETER`).
pub(crate) unsafe extern "system" fn nt_set_information_file(
    file_handle: HANDLE,
    io_status_block: *mut IO_STATUS_BLOCK,
    file_information: *const c_void,
    length: u32,
    file_information_class: i32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtSetInformationFile::intercepted(
            file_handle,
            io_status_block,
            file_information,
            length,
            file_information_class,
        )
    };
    entry(call, |service: &FileService, call| {
        let Some(lease) = service.package_object(file_handle) else {
            // SAFETY: the ABI passes the arguments the call defines.
            return unsafe {
                new_name(
                    service,
                    file_handle,
                    io_status_block,
                    file_information,
                    length,
                    file_information_class,
                    call,
                )
            };
        };
        // SAFETY: the ABI passes null or a writable status block.
        let block = unsafe { Out::new(io_status_block) };
        if block.is_null() {
            return call.done(STATUS_ACCESS_VIOLATION);
        }
        // SAFETY: the ABI passes null or `length` readable bytes.
        let completion = unsafe {
            set_information(
                service,
                &lease,
                file_information,
                length,
                file_information_class,
            )
        };
        Notify::NONE.finish(call, block, completion)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtQueryVolumeInformationFile` defines.
pub(crate) unsafe extern "system" fn nt_query_volume_information_file(
    file_handle: HANDLE,
    io_status_block: *mut IO_STATUS_BLOCK,
    fs_information: *mut c_void,
    length: u32,
    fs_information_class: i32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        Volume::intercepted(
            file_handle,
            io_status_block,
            fs_information,
            length,
            fs_information_class,
        )
    };
    entry(call, |service: &FileService, call| {
        let Some(lease) = service.package_object(file_handle) else {
            return call.pass();
        };
        // SAFETY: the ABI passes null or a writable status block.
        let block = unsafe { Out::new(io_status_block) };
        if block.is_null() {
            return call.done(STATUS_ACCESS_VIOLATION);
        }
        let answer = service.on_root_volume(lease.rights(), |root| {
            Completion::delegated(|root_block| {
                // SAFETY: the root is open, the status block is writable, and the caller's
                // buffer is what the ABI passes, which the call checks as it checks the caller's.
                unsafe {
                    Volume::call(
                        root,
                        root_block,
                        fs_information,
                        length,
                        fs_information_class,
                    )
                }
            })
        });
        let completion = answer.unwrap_or_else(Completion::Refused);
        Notify::NONE.finish(call, block, completion)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtQueryEaFile` defines.
///
/// Package entries have no extended attributes. A list of names to query is not supported:
/// NTFS answers it with an empty value for each name.
pub(crate) unsafe extern "system" fn nt_query_ea_file(
    file_handle: HANDLE,
    io_status_block: *mut IO_STATUS_BLOCK,
    buffer: *mut c_void,
    length: u32,
    return_single_entry: u8,
    ea_list: *const c_void,
    ea_list_length: u32,
    ea_index: *const u32,
    restart_scan: u8,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtQueryEaFile::intercepted(
            file_handle,
            io_status_block,
            buffer,
            length,
            return_single_entry,
            ea_list,
            ea_list_length,
            ea_index,
            restart_scan,
        )
    };
    entry(call, |service: &FileService, call| {
        let Some(lease) = service.package_object(file_handle) else {
            return call.pass();
        };
        let status = if lease.rights() & access::FILE_READ_EA == 0 {
            NtStatus::ACCESS_DENIED
        } else if !ea_list.is_null() {
            NtStatus::NOT_SUPPORTED
        } else if !ea_index.is_null() {
            STATUS_NONEXISTENT_EA_ENTRY.into()
        } else {
            STATUS_NO_EAS_ON_FILE.into()
        };
        call.done(status.into())
    })
}

/// The access the I/O manager requires of the handle for a control code, by its `RequiredAccess`
/// bits.
fn required_access(code: u32) -> u32 {
    let mut required = 0;
    if (code >> 14) & FILE_READ_ACCESS != 0 {
        required |= access::FILE_READ_DATA;
    }
    if (code >> 14) & FILE_WRITE_ACCESS != 0 {
        required |= access::FILE_WRITE_DATA;
    }
    required
}

/// What the I/O manager checks of any control: the handle's access for the code, then the
/// event, which it resets. Filters that do not support offloads refuse an offload read in
/// between, as the volume refuses one of the root (measured).
fn begin_control(
    service: &FileService,
    lease: &Lease,
    notify: &Notify,
    code: u32,
) -> Result<(), NtStatus> {
    let required = required_access(code);
    if lease.rights() & required != required {
        return Err(NtStatus::ACCESS_DENIED);
    }
    if code == FSCTL_OFFLOAD_READ {
        let flt_not_supported = NtStatus::from(STATUS_OFFLOAD_READ_FLT_NOT_SUPPORTED);
        // Without buffers: only the filters' refusal matters.
        if let Completion::Refused(status) =
            volume_control(service, lease.rights(), code, &Buffers::NONE)
            && status == flt_not_supported
        {
            return Err(status);
        }
    }
    notify.begin(service)
}

fn fs_control(
    service: &FileService,
    lease: &Lease,
    notify: &Notify,
    code: u32,
    mut buffers: Buffers,
) -> Completion {
    if let Err(status) = begin_control(service, lease, notify, code) {
        return Completion::Refused(status);
    }
    let refused = |status: NTSTATUS| Completion::Refused(status.into());
    if code >> 16 != FILE_DEVICE_FILE_SYSTEM {
        return refused(STATUS_INVALID_DEVICE_REQUEST);
    }
    let file = lease.object().file();
    match code {
        FSCTL_GET_COMPRESSION => match buffers.output() {
            [] => refused(STATUS_INVALID_USER_BUFFER),
            [_] => Completion::Refused(NtStatus::INVALID_PARAMETER),
            [first, second, ..] => {
                [*first, *second] = COMPRESSION_FORMAT_NONE.to_le_bytes();
                Completion::success(2)
            }
        },
        FSCTL_GET_REPARSE_POINT if buffers.output().is_empty() => {
            refused(STATUS_INVALID_USER_BUFFER)
        }
        FSCTL_GET_REPARSE_POINT => refused(STATUS_NOT_A_REPARSE_POINT),
        FSCTL_GET_OBJECT_ID => refused(STATUS_OBJECTID_NOT_FOUND),
        FSCTL_GET_EXTERNAL_BACKING => refused(STATUS_OBJECT_NOT_EXTERNALLY_BACKED),
        FSCTL_QUERY_ALLOCATED_RANGES => match file {
            Some(file) => allocated_ranges(file.size(), &mut buffers),
            None => Completion::Refused(NtStatus::INVALID_PARAMETER),
        },
        FSCTL_SET_SPARSE if file.is_none() => Completion::Refused(NtStatus::INVALID_PARAMETER),
        // Changes NTFS refuses a handle without write access.
        FSCTL_SET_SPARSE
        | FSCTL_DELETE_REPARSE_POINT
        | FSCTL_SET_OBJECT_ID
        | FSCTL_DELETE_OBJECT_ID => Completion::Refused(NtStatus::ACCESS_DENIED),
        // Storage cannot offload package data.
        FSCTL_OFFLOAD_READ => refused(STATUS_OFFLOAD_READ_FILE_NOT_SUPPORTED),
        // Questions about the volume, whose answers do not depend on the file.
        FSCTL_IS_VOLUME_MOUNTED
        | FSCTL_FILESYSTEM_GET_STATISTICS
        | FSCTL_GET_NTFS_VOLUME_DATA
        | FSCTL_GET_BOOT_AREA_INFO
        | FSCTL_QUERY_PERSISTENT_VOLUME_STATE => {
            volume_control(service, lease.rights(), code, &buffers)
        }
        _ => refused(STATUS_INVALID_DEVICE_REQUEST),
    }
}

/// `NtDeviceIoControlFile` on a package object: NTFS refuses every device control of a file or
/// directory, file-system control codes included, except the offload read the I/O manager
/// sends either way.
fn device_control(
    service: &FileService,
    lease: &Lease,
    notify: &Notify,
    code: u32,
    _: Buffers,
) -> Completion {
    if let Err(status) = begin_control(service, lease, notify, code) {
        return Completion::Refused(status);
    }
    if code == FSCTL_OFFLOAD_READ {
        return Completion::Refused(STATUS_OFFLOAD_READ_FILE_NOT_SUPPORTED.into());
    }
    Completion::Refused(NtStatus::INVALID_PARAMETER)
}

/// A package file is one allocated range from its start to its end (measured on NTFS for files
/// that are not sparse).
fn allocated_ranges(size: u64, buffers: &mut Buffers) -> Completion {
    let (&[offset, length], []) = buffers.input().as_chunks() else {
        return Completion::Refused(NtStatus::INVALID_PARAMETER);
    };
    let read = |bytes| u64::try_from(i64::from_le_bytes(bytes)).ok();
    let (Some(offset), Some(length)) = (read(offset), read(length)) else {
        return Completion::Refused(NtStatus::INVALID_PARAMETER);
    };
    let Some(end) = offset.checked_add(length) else {
        return Completion::Refused(NtStatus::INVALID_PARAMETER);
    };
    let output = buffers.output();
    // NTFS checks the alignment of a buffer it was given before its length (measured).
    if !output.is_empty() && !output.as_ptr().addr().is_multiple_of(4) {
        return Completion::Refused(STATUS_INVALID_USER_BUFFER.into());
    }
    let Some(range) = output.get_mut(..16) else {
        return Completion::Refused(STATUS_BUFFER_TOO_SMALL.into());
    };
    let end = end.min(size);
    if offset >= end {
        return Completion::success(0);
    }
    let (start, length) = range.split_at_mut(8);
    start.copy_from_slice(&offset.to_le_bytes());
    length.copy_from_slice(&(end - offset).to_le_bytes());
    Completion::success(16)
}

fn volume_control(service: &FileService, rights: u32, code: u32, buffers: &Buffers) -> Completion {
    let (input, input_length) = if buffers.input.is_null() || buffers.input_length == 0 {
        (ptr::null(), 0)
    } else {
        (buffers.input.cast(), buffers.input_length)
    };
    let (output, output_length) = if buffers.output.is_null() || buffers.output_length == 0 {
        (ptr::null_mut(), 0)
    } else {
        (buffers.output.cast(), buffers.output_length)
    };
    let answer = service.on_root_volume(rights, |root| {
        Completion::delegated(|block| {
            // SAFETY: the root is open, the status block is writable, and the buffers are the
            // caller's, valid for their lengths.
            unsafe {
                NtFsControlFile::call(
                    root,
                    ptr::null_mut(),
                    None,
                    ptr::null(),
                    block,
                    code,
                    input,
                    input_length,
                    output,
                    output_length,
                )
            }
        })
    });
    answer.unwrap_or_else(Completion::Refused)
}

/// A control's buffers as the caller passed them. `DeviceIoControl` lets them overlap, so each
/// is a slice only while it is borrowed from here.
struct Buffers {
    input: *const u8,
    input_length: u32,
    output: *mut u8,
    output_length: u32,
}

impl Buffers {
    const NONE: Self = Self {
        input: ptr::null(),
        input_length: 0,
        output: ptr::null_mut(),
        output_length: 0,
    };

    /// # Safety
    ///
    /// `input` must be null or readable for `input_length` bytes, and `output` null or valid
    /// for reads and writes of `output_length` bytes, until the entry returns.
    unsafe fn new(
        input: *const c_void,
        input_length: u32,
        output: *mut c_void,
        output_length: u32,
    ) -> Self {
        Self {
            input: input.cast(),
            input_length,
            output: output.cast(),
            output_length,
        }
    }

    fn input(&self) -> &[u8] {
        if self.input.is_null() {
            return &[];
        }
        // SAFETY: `new`'s caller guarantees the bytes, and the borrow of `self` keeps the output
        // from being lent meanwhile.
        unsafe { slice::from_raw_parts(self.input, self.input_length as usize) }
    }

    fn output(&mut self) -> &mut [u8] {
        // SAFETY: as for `input`.
        unsafe { out::buffer(self.output, self.output_length as usize) }.unwrap_or_default()
    }
}

type Answerer = fn(&FileService, &Lease, &Notify, u32, Buffers) -> Completion;

struct Control {
    file_handle: HANDLE,
    event: HANDLE,
    apc_routine: PIO_APC_ROUTINE,
    apc_context: *const c_void,
    io_status_block: *mut IO_STATUS_BLOCK,
    code: u32,
    buffers: Buffers,
}

impl Control {
    /// # Safety
    ///
    /// The pointers must be what the native ABI defines for the control.
    unsafe fn answer(
        self,
        service: &FileService,
        control: Answerer,
    ) -> Option<(Notify, Out<IO_STATUS_BLOCK>, Completion)> {
        let lease = service.package_object(self.file_handle)?;
        let notify = Notify::new(self.event, self.apc_routine, self.apc_context);
        // SAFETY: the caller's guarantee.
        let block = unsafe { Out::new(self.io_status_block) };
        if block.is_null() {
            return Some((
                notify,
                block,
                Completion::Refused(STATUS_ACCESS_VIOLATION.into()),
            ));
        }
        let completion = control(service, &lease, &notify, self.code, self.buffers);
        Some((notify, block, completion))
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtFsControlFile` defines.
pub(crate) unsafe extern "system" fn nt_fs_control_file(
    file_handle: HANDLE,
    event: HANDLE,
    apc_routine: PIO_APC_ROUTINE,
    apc_context: *const c_void,
    io_status_block: *mut IO_STATUS_BLOCK,
    code: u32,
    input: *const c_void,
    input_length: u32,
    output: *mut c_void,
    output_length: u32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtFsControlFile::intercepted(
            file_handle,
            event,
            apc_routine,
            apc_context,
            io_status_block,
            code,
            input,
            input_length,
            output,
            output_length,
        )
    };
    let control = Control {
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        code,
        // SAFETY: the ABI passes null or `input_length` readable bytes, and null or
        // `output_length` writable ones.
        buffers: unsafe { Buffers::new(input, input_length, output, output_length) },
    };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes the pointers the control defines.
        match unsafe { control.answer(service, fs_control) } {
            Some((notify, block, completion)) => notify.finish(call, block, completion),
            None => call.pass(),
        }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtDeviceIoControlFile` defines.
pub(crate) unsafe extern "system" fn nt_device_io_control_file(
    file_handle: HANDLE,
    event: HANDLE,
    apc_routine: PIO_APC_ROUTINE,
    apc_context: *const c_void,
    io_status_block: *mut IO_STATUS_BLOCK,
    code: u32,
    input: *const c_void,
    input_length: u32,
    output: *mut c_void,
    output_length: u32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtDeviceIoControlFile::intercepted(
            file_handle,
            event,
            apc_routine,
            apc_context,
            io_status_block,
            code,
            input,
            input_length,
            output,
            output_length,
        )
    };
    let control = Control {
        file_handle,
        event,
        apc_routine,
        apc_context,
        io_status_block,
        code,
        // SAFETY: the ABI passes null or `input_length` readable bytes, and null or
        // `output_length` writable ones.
        buffers: unsafe { Buffers::new(input, input_length, output, output_length) },
    };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes the pointers the control defines.
        match unsafe { control.answer(service, device_control) } {
            Some((notify, block, completion)) => notify.finish(call, block, completion),
            None => call.pass(),
        }
    })
}
