//! Native queries of a path: `NtQueryAttributesFile`, `NtQueryFullAttributesFile` and
//! `NtQueryInformationByName`, which kernelbase's `PathFileExistsW`, `GetLongPathNameW` and
//! `GetFileInformationByName` reach without passing a replaced Win32 entry. A package entry
//! answers with its metadata, for the name resolved as an open resolves it.

use std::ffi::c_void;

use velamen_status::NtStatus;
use velamen_vfs::EntryInfo;
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_BASIC_INFORMATION, FILE_CASE_SENSITIVE_INFORMATION, FILE_INFORMATION_CLASS,
    FILE_NETWORK_OPEN_INFORMATION, FILE_STAT_INFORMATION, FILE_STAT_LX_INFORMATION,
    FileCaseSensitiveInformation, FileStatInformation, FileStatLxInformation,
};
use windows_sys::Win32::Foundation::STATUS_SUCCESS;
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::core::NTSTATUS;

use super::completion::{Completion, Notify};
use super::entry::entry;
use super::files::{NamedObject, nt_name, on_disk};
use super::info::{
    BASIC_END, FILE_STAT_BASIC_INFORMATION_CLASS, FileStatBasicInformation, NETWORK_OPEN_END,
    basic_information, network_open_information, put_padded, stat_basic_information,
    stat_information, stat_lx_information, write,
};
use super::out::{self, Out};
use crate::win::file_service::{Answer, FileService};
use crate::win::outcome::Outcome;
use crate::win::sys::Call;
use crate::win::sys::files::{
    NtQueryAttributesFile, NtQueryFullAttributesFile, NtQueryInformationByName,
};

impl NamedObject for NtQueryAttributesFile {
    fn object_attributes(args: &mut Self::Args) -> &mut *const OBJECT_ATTRIBUTES {
        &mut args.0
    }
}

impl NamedObject for NtQueryFullAttributesFile {
    fn object_attributes(args: &mut Self::Args) -> &mut *const OBJECT_ATTRIBUTES {
        &mut args.0
    }
}

impl NamedObject for NtQueryInformationByName {
    fn object_attributes(args: &mut Self::Args) -> &mut *const OBJECT_ATTRIBUTES {
        &mut args.0
    }
}

/// # Safety
///
/// `attributes` is null or points to a readable `OBJECT_ATTRIBUTES` whose `ObjectName` is null
/// or a readable `UNICODE_STRING` with `Length` readable bytes.
unsafe fn query(
    service: &FileService,
    attributes: *const OBJECT_ATTRIBUTES,
) -> Outcome<Answer<EntryInfo>, NtStatus> {
    // SAFETY: the caller's guarantee.
    let Some(name) = (unsafe { nt_name(attributes) }) else {
        return Outcome::PassThrough;
    };
    service.query_native(name.units, name.root)
}

/// # Safety
///
/// `attributes` as for [`query`], and `information` null or writable for a `T`.
unsafe fn attributes<F: NamedObject, T>(
    service: &FileService,
    attributes: *const OBJECT_ATTRIBUTES,
    information: *mut T,
    convert: impl FnOnce(&EntryInfo) -> T,
    end: usize,
    call: Call<F>,
) -> NTSTATUS {
    // A null or misaligned structure is the kernel's access violation or misalignment, whatever
    // the name (measured: both structures need 8-byte alignment).
    if information.is_null() || !information.addr().is_multiple_of(8) {
        return call.pass();
    }
    // SAFETY: the caller's guarantee.
    match unsafe { query(service, attributes) } {
        Outcome::PassThrough => call.pass(),
        Outcome::Done(Answer::Package(info)) => {
            // SAFETY: the caller's guarantee; nothing else accesses the structure meanwhile.
            if let Some(buffer) = unsafe { out::buffer(information.cast::<u8>(), size_of::<T>()) } {
                put_padded(buffer, convert(&info), end);
            }
            call.done(STATUS_SUCCESS)
        }
        // SAFETY: the caller's attributes are the call's.
        Outcome::Done(Answer::Disk(name)) => unsafe { on_disk(call, attributes, name) },
        Outcome::Fail(status) => call.done(status.into()),
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtQueryAttributesFile` defines.
pub(crate) unsafe extern "system" fn nt_query_attributes_file(
    object_attributes: *const OBJECT_ATTRIBUTES,
    file_information: *mut FILE_BASIC_INFORMATION,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { NtQueryAttributesFile::intercepted(object_attributes, file_information) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes the object attributes `query` requires, and null or a writable
        // structure.
        unsafe {
            attributes(
                service,
                object_attributes,
                file_information,
                basic_information,
                BASIC_END,
                call,
            )
        }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtQueryFullAttributesFile` defines.
pub(crate) unsafe extern "system" fn nt_query_full_attributes_file(
    object_attributes: *const OBJECT_ATTRIBUTES,
    file_information: *mut FILE_NETWORK_OPEN_INFORMATION,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call =
        unsafe { NtQueryFullAttributesFile::intercepted(object_attributes, file_information) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes the object attributes `query` requires, and null or a writable
        // structure.
        unsafe {
            attributes(
                service,
                object_attributes,
                file_information,
                network_open_information,
                NETWORK_OPEN_END,
                call,
            )
        }
    })
}

/// The classes `NtQueryInformationByName` accepts on build 26300 (measured).
#[derive(Clone, Copy)]
enum ByName {
    Stat,
    StatLx,
    CaseSensitive,
    StatBasic,
}

impl ByName {
    fn of(class: FILE_INFORMATION_CLASS) -> Option<Self> {
        [
            (FileStatInformation, Self::Stat),
            (FileStatLxInformation, Self::StatLx),
            (FileCaseSensitiveInformation, Self::CaseSensitive),
            (FILE_STAT_BASIC_INFORMATION_CLASS, Self::StatBasic),
        ]
        .into_iter()
        .find_map(|(known, kind)| (known == class).then_some(kind))
    }

    /// The alignment the class needs of the buffer (measured).
    fn alignment(self) -> usize {
        match self {
            Self::CaseSensitive => 4,
            Self::Stat | Self::StatLx | Self::StatBasic => 8,
        }
    }

    fn size(self) -> usize {
        match self {
            Self::Stat => size_of::<FILE_STAT_INFORMATION>(),
            Self::StatLx => size_of::<FILE_STAT_LX_INFORMATION>(),
            Self::CaseSensitive => size_of::<FILE_CASE_SENSITIVE_INFORMATION>(),
            Self::StatBasic => size_of::<FileStatBasicInformation>(),
        }
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtQueryInformationByName` defines.
pub(crate) unsafe extern "system" fn nt_query_information_by_name(
    object_attributes: *const OBJECT_ATTRIBUTES,
    io_status_block: *mut IO_STATUS_BLOCK,
    file_information: *mut c_void,
    length: u32,
    file_information_class: i32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtQueryInformationByName::intercepted(
            object_attributes,
            io_status_block,
            file_information,
            length,
            file_information_class,
        )
    };
    entry(call, |service: &FileService, call| {
        // Any other class, a shorter buffer and a misaligned one fail before the name is looked
        // up (measured: `STATUS_INVALID_INFO_CLASS` or `STATUS_INVALID_PARAMETER`,
        // `STATUS_INFO_LENGTH_MISMATCH` and `STATUS_DATATYPE_MISALIGNMENT` with the status block
        // untouched), so Windows answers them for any name, as it does null pointers.
        let Some(class) = ByName::of(file_information_class) else {
            return call.pass();
        };
        // SAFETY: the ABI passes null or a writable status block.
        let block = unsafe { Out::new(io_status_block) };
        if (length as usize) < class.size()
            || !file_information.addr().is_multiple_of(class.alignment())
            || block.is_null()
            || file_information.is_null()
        {
            return call.pass();
        }
        // SAFETY: the ABI passes the object attributes `query` requires.
        let info = match unsafe { query(service, object_attributes) } {
            Outcome::PassThrough => return call.pass(),
            Outcome::Done(Answer::Package(info)) => info,
            Outcome::Done(Answer::Disk(name)) => {
                // SAFETY: the caller's attributes are the call's.
                return unsafe { on_disk(call, object_attributes, name) };
            }
            // Windows completes a failed query by name (measured: `Information` is zero).
            Outcome::Fail(status) => {
                return Notify::NONE.finish(call, block, Completion::Completed(status, 0));
            }
        };
        match class {
            // SAFETY: the ABI passes `length` writable bytes, which hold the class's structure.
            ByName::Stat => unsafe { write(file_information, stat_information(&info)) },
            // SAFETY: as above.
            ByName::StatLx => unsafe { write(file_information, stat_lx_information(&info)) },
            // Package names match without case, as names in NTFS directories do by default.
            // SAFETY: as above.
            ByName::CaseSensitive => unsafe {
                write(
                    file_information,
                    FILE_CASE_SENSITIVE_INFORMATION { Flags: 0 },
                );
            },
            ByName::StatBasic => {
                // SAFETY: the structure is the class's.
                let root = unsafe {
                    service.query_root_by_name::<FileStatBasicInformation>(
                        FILE_STAT_BASIC_INFORMATION_CLASS,
                    )
                };
                match root {
                    // SAFETY: as for the other classes.
                    Ok(root) => unsafe {
                        write(file_information, stat_basic_information(&info, &root));
                    },
                    Err(status) => {
                        return Notify::NONE.finish(call, block, Completion::Completed(status, 0));
                    }
                }
            }
        }
        Notify::NONE.finish(call, block, Completion::success(class.size()))
    })
}
