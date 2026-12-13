//! `NtQueryDirectoryFile` and `NtQueryDirectoryFileEx` of package and merged directories. Both
//! run one query engine on the scan of the open object, so the cursor belongs to the open and
//! not to the entry, class or handle value. `NtQueryDirectoryFile`'s `RestartScan` and
//! `ReturnSingleEntry` are the `SL_RESTART_SCAN` and `SL_RETURN_SINGLE_ENTRY` flags of
//! `NtQueryDirectoryFileEx`. An event, APC or APC context is honored as on a synchronous file
//! object, except on a merged directory the application opened for asynchronous I/O: whether
//! Windows owes a completion packet depends on a port binding user mode cannot see.

use std::ffi::c_void;

use velamen_status::NtStatus;
use windows_sys::Wdk::System::SystemServices::{SL_RESTART_SCAN, SL_RETURN_SINGLE_ENTRY};
use windows_sys::Win32::Foundation::{
    HANDLE, STATUS_ACCESS_VIOLATION, STATUS_DATATYPE_MISALIGNMENT, UNICODE_STRING,
};
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, PIO_APC_ROUTINE};
use windows_sys::core::NTSTATUS;

use super::completion::{Completion, Notify};
use super::entry::entry;
use super::out::{self, Out};
use super::text::counted_units;
use crate::win::dir_info::Layout;
use crate::win::file_service::FileService;
use crate::win::outcome::Outcome;
use crate::win::query::DirectoryQuery;
use crate::win::sys::files::{NtQueryDirectoryFile, NtQueryDirectoryFileEx};
use crate::win::sys::{Call, Function};

/// # Safety
///
/// `pointer` is null or points to a readable `UNICODE_STRING` whose buffer holds
/// `Length / 2` UTF-16 units.
unsafe fn read_filter<'a>(pointer: *const UNICODE_STRING) -> Result<Option<&'a [u16]>, NtStatus> {
    // SAFETY: the caller's guarantee.
    let Some(unicode) = (unsafe { pointer.as_ref() }) else {
        return Ok(None);
    };
    if unicode.Length > unicode.MaximumLength {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    // SAFETY: the caller's guarantee.
    match unsafe { counted_units(pointer) } {
        Some([]) => Ok(None),
        Some(units) => Ok(Some(units)),
        // An odd length, or a length without a buffer.
        None => Err(NtStatus::INVALID_PARAMETER),
    }
}

struct NativeQuery {
    class: i32,
    /// `NtQueryDirectoryFileEx` `QueryFlags`.
    flags: u32,
    file_name: *const UNICODE_STRING,
    buffer: *mut c_void,
    length: u32,
    notify: Notify,
}

/// The arguments are checked in the order the I/O manager checks them (measured): the class, the
/// buffer's length and alignment, then the event, then the buffer.
///
/// # Safety
///
/// `query.buffer` is null or writable for `query.length` bytes, and `query.file_name` meets
/// [`read_filter`]'s contract.
unsafe fn answer(
    service: &FileService,
    handle: HANDLE,
    query: &NativeQuery,
) -> Outcome<Completion, NtStatus> {
    if !service.owns(handle) {
        return Outcome::PassThrough;
    }
    // The I/O manager checks the buffer also for a class NTFS answers and the package does not.
    let layout = match Layout::of(query.class) {
        Ok(layout) => Some(layout),
        Err(status) if status == NtStatus::NOT_SUPPORTED => None,
        Err(status) => return Outcome::Fail(status),
    };
    let length = query.length as usize;
    if layout.is_some_and(|layout| length < layout.size()) {
        return Outcome::Fail(NtStatus::INFO_LENGTH_MISMATCH);
    }
    if !query
        .buffer
        .addr()
        .is_multiple_of(Layout::alignment(query.class))
    {
        return Outcome::Fail(STATUS_DATATYPE_MISALIGNMENT.into());
    }
    let Some(layout) = layout else {
        return Outcome::Fail(NtStatus::NOT_SUPPORTED);
    };
    if query.notify.is_requested() && !service.is_synchronous(handle) {
        return Outcome::Fail(NtStatus::NOT_SUPPORTED);
    }
    if let Err(status) = query.notify.begin(service) {
        return Outcome::Fail(status);
    }
    // SAFETY: the caller's guarantee for the buffer.
    let Some(buffer) = (unsafe { out::buffer(query.buffer.cast::<u8>(), length) }) else {
        return Outcome::Fail(STATUS_ACCESS_VIOLATION.into());
    };
    // SAFETY: the caller's guarantee for the filter.
    let filter = match unsafe { read_filter(query.file_name) } {
        Ok(filter) => filter,
        Err(status) => return Outcome::Fail(status),
    };
    match service.query_directory(
        handle,
        &DirectoryQuery::new(layout, filter, query.flags),
        buffer,
    ) {
        Outcome::PassThrough => Outcome::PassThrough,
        Outcome::Done((status, information)) => Outcome::Done(Completion::of(status, information)),
        // `STATUS_NO_MORE_FILES` is a warning, which completes the query.
        Outcome::Fail(status) => Outcome::Done(Completion::of(status, 0)),
    }
}

fn complete<F: Function<Output = NTSTATUS>>(
    service: &FileService,
    call: Call<F>,
    handle: HANDLE,
    io_status_block: *mut IO_STATUS_BLOCK,
    query: &NativeQuery,
) -> NTSTATUS {
    // SAFETY: the ABI passes null or a writable status block.
    let block = unsafe { Out::new(io_status_block) };
    if block.is_null() {
        return call.pass();
    }
    // SAFETY: the ABI passes null or a buffer of `length` bytes, and null or a
    // `UNICODE_STRING` as its native contract defines.
    let completion = match unsafe { answer(service, handle, query) } {
        Outcome::PassThrough => return call.pass(),
        Outcome::Done(completion) => completion,
        Outcome::Fail(status) => Completion::Refused(status),
    };
    query.notify.finish(call, block, completion)
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtQueryDirectoryFile` defines.
pub unsafe extern "system" fn nt_query_directory_file(
    file_handle: HANDLE,
    event: HANDLE,
    apc_routine: PIO_APC_ROUTINE,
    apc_context: *const c_void,
    io_status_block: *mut IO_STATUS_BLOCK,
    file_information: *mut c_void,
    length: u32,
    file_information_class: i32,
    return_single_entry: u8,
    file_name: *const UNICODE_STRING,
    restart_scan: u8,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtQueryDirectoryFile::intercepted(
            file_handle,
            event,
            apc_routine,
            apc_context,
            io_status_block,
            file_information,
            length,
            file_information_class,
            return_single_entry,
            file_name,
            restart_scan,
        )
    };
    entry(call, |service: &FileService, call| {
        let mut flags = 0;
        if restart_scan != 0 {
            flags |= SL_RESTART_SCAN;
        }
        if return_single_entry != 0 {
            flags |= SL_RETURN_SINGLE_ENTRY;
        }
        let query = NativeQuery {
            class: file_information_class,
            flags,
            file_name,
            buffer: file_information,
            length,
            notify: Notify::new(event, apc_routine, apc_context),
        };
        complete(service, call, file_handle, io_status_block, &query)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtQueryDirectoryFileEx` defines.
pub unsafe extern "system" fn nt_query_directory_file_ex(
    file_handle: HANDLE,
    event: HANDLE,
    apc_routine: PIO_APC_ROUTINE,
    apc_context: *const c_void,
    io_status_block: *mut IO_STATUS_BLOCK,
    file_information: *mut c_void,
    length: u32,
    file_information_class: i32,
    query_flags: u32,
    file_name: *const UNICODE_STRING,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtQueryDirectoryFileEx::intercepted(
            file_handle,
            event,
            apc_routine,
            apc_context,
            io_status_block,
            file_information,
            length,
            file_information_class,
            query_flags,
            file_name,
        )
    };
    entry(call, |service: &FileService, call| {
        let query = NativeQuery {
            class: file_information_class,
            flags: query_flags,
            file_name,
            buffer: file_information,
            length,
            notify: Notify::new(event, apc_routine, apc_context),
        };
        complete(service, call, file_handle, io_status_block, &query)
    })
}
