//! Writes, flushes, scatter reads and gather writes of a package handle. No package handle may
//! write data or append, and every one is synchronous, which scatter and gather requests may
//! not be: the I/O manager refuses these requests through such a handle before a file system
//! sees them, so the virtual root, opened synchronously with the handle's rights, answers them
//! as NTFS answers them for the deployed entry, argument checks included (measured on build
//! 26300: the status alone, the status block and event untouched). kernelbase reaches these for
//! `WriteFile[Ex]`, `FlushFileBuffers`, `ReadFileScatter` and `WriteFileGather`, so Win32
//! callers get its own handling of the answer: the count it clears, the `OVERLAPPED` it marks
//! pending, and the last error.

use std::ffi::c_void;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, PIO_APC_ROUTINE};
use windows_sys::core::NTSTATUS;

use super::entry::entry;
use crate::win::file_service::FileService;
use crate::win::sys::files::{
    NtFlushBuffersFile, NtFlushBuffersFileEx, NtReadFileScatter, NtWriteFile, NtWriteFileGather,
};
use crate::win::sys::{Call, Function};

fn on_root<F: Function<Output = NTSTATUS>>(
    service: &FileService,
    handle: HANDLE,
    call: Call<F>,
    request: impl FnOnce(HANDLE) -> NTSTATUS,
) -> NTSTATUS {
    let Some(lease) = service.package_object(handle) else {
        return call.pass();
    };
    let status = service
        .on_root_volume(lease.rights(), request)
        .unwrap_or_else(NTSTATUS::from);
    call.done(status)
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtWriteFile` defines.
pub(crate) unsafe extern "system" fn nt_write_file(
    file_handle: HANDLE,
    event: HANDLE,
    apc_routine: PIO_APC_ROUTINE,
    apc_context: *const c_void,
    io_status_block: *mut IO_STATUS_BLOCK,
    buffer: *const c_void,
    length: u32,
    byte_offset: *const i64,
    key: *const u32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtWriteFile::intercepted(
            file_handle,
            event,
            apc_routine,
            apc_context,
            io_status_block,
            buffer,
            length,
            byte_offset,
            key,
        )
    };
    entry(call, |service: &FileService, call| {
        on_root(service, file_handle, call, |root| {
            // SAFETY: the root is open, and the other arguments are the caller's, which the call
            // checks as it checks them for the caller's handle.
            unsafe {
                NtWriteFile::call(
                    root,
                    event,
                    apc_routine,
                    apc_context,
                    io_status_block,
                    buffer,
                    length,
                    byte_offset,
                    key,
                )
            }
        })
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtReadFileScatter` defines.
pub(crate) unsafe extern "system" fn nt_read_file_scatter(
    file_handle: HANDLE,
    event: HANDLE,
    apc_routine: PIO_APC_ROUTINE,
    apc_context: *const c_void,
    io_status_block: *mut IO_STATUS_BLOCK,
    segment_array: *const c_void,
    length: u32,
    byte_offset: *const i64,
    key: *const u32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtReadFileScatter::intercepted(
            file_handle,
            event,
            apc_routine,
            apc_context,
            io_status_block,
            segment_array,
            length,
            byte_offset,
            key,
        )
    };
    entry(call, |service: &FileService, call| {
        on_root(service, file_handle, call, |root| {
            // SAFETY: as for `NtWriteFile`.
            unsafe {
                NtReadFileScatter::call(
                    root,
                    event,
                    apc_routine,
                    apc_context,
                    io_status_block,
                    segment_array,
                    length,
                    byte_offset,
                    key,
                )
            }
        })
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtWriteFileGather` defines.
pub(crate) unsafe extern "system" fn nt_write_file_gather(
    file_handle: HANDLE,
    event: HANDLE,
    apc_routine: PIO_APC_ROUTINE,
    apc_context: *const c_void,
    io_status_block: *mut IO_STATUS_BLOCK,
    segment_array: *const c_void,
    length: u32,
    byte_offset: *const i64,
    key: *const u32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtWriteFileGather::intercepted(
            file_handle,
            event,
            apc_routine,
            apc_context,
            io_status_block,
            segment_array,
            length,
            byte_offset,
            key,
        )
    };
    entry(call, |service: &FileService, call| {
        on_root(service, file_handle, call, |root| {
            // SAFETY: as for `NtWriteFile`.
            unsafe {
                NtWriteFileGather::call(
                    root,
                    event,
                    apc_routine,
                    apc_context,
                    io_status_block,
                    segment_array,
                    length,
                    byte_offset,
                    key,
                )
            }
        })
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtFlushBuffersFile` defines.
pub(crate) unsafe extern "system" fn nt_flush_buffers_file(
    file_handle: HANDLE,
    io_status_block: *mut IO_STATUS_BLOCK,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { NtFlushBuffersFile::intercepted(file_handle, io_status_block) };
    entry(call, |service: &FileService, call| {
        on_root(service, file_handle, call, |root| {
            // SAFETY: the root is open, and the status block is the caller's, which the call
            // checks as it checks it for the caller's handle.
            unsafe { NtFlushBuffersFile::call(root, io_status_block) }
        })
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtFlushBuffersFileEx` defines.
pub(crate) unsafe extern "system" fn nt_flush_buffers_file_ex(
    file_handle: HANDLE,
    flags: u32,
    parameters: *const c_void,
    parameters_size: u32,
    io_status_block: *mut IO_STATUS_BLOCK,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtFlushBuffersFileEx::intercepted(
            file_handle,
            flags,
            parameters,
            parameters_size,
            io_status_block,
        )
    };
    entry(call, |service: &FileService, call| {
        on_root(service, file_handle, call, |root| {
            // SAFETY: as for `NtFlushBuffersFile`, with the caller's flags and parameters.
            unsafe {
                NtFlushBuffersFileEx::call(
                    root,
                    flags,
                    parameters,
                    parameters_size,
                    io_status_block,
                )
            }
        })
    })
}
