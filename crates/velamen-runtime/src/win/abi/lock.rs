//! `NtLockFile` and `NtUnlockFile` of package files, which `LockFile[Ex]`, `UnlockFile[Ex]` and
//! kernel32's profile functions reach. NTFS completes a refused lock or unlock like a granted
//! one (measured: the status block holds the failure and the event is set), and queues no APC
//! for either on a synchronous handle.

use std::ffi::c_void;

use velamen_status::NtStatus;
use velamen_vfs::{Error, LockRange, access};
use windows_sys::Win32::Foundation::{HANDLE, STATUS_ACCESS_VIOLATION};
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, PIO_APC_ROUTINE};
use windows_sys::core::NTSTATUS;

use super::completion::{Completion, Notify};
use super::entry::entry;
use super::out::Out;
use crate::win::file_service::FileService;
use crate::win::handle::Lease;
use crate::win::sys::files::{NtLockFile, NtUnlockFile};

/// Locking needs read or write access to the handle, which the I/O manager checks first.
fn may_lock(lease: &Lease) -> Result<(), NtStatus> {
    if lease.rights() & (access::FILE_READ_DATA | access::FILE_WRITE_DATA) == 0 {
        return Err(NtStatus::ACCESS_DENIED);
    }
    Ok(())
}

/// # Safety
///
/// `byte_offset` and `length` are null or readable `LARGE_INTEGER`s.
unsafe fn range(byte_offset: *const i64, length: *const i64) -> Option<(u64, u64)> {
    // SAFETY: the caller's guarantee.
    let offset = unsafe { byte_offset.as_ref() }?;
    // SAFETY: as above.
    let length = unsafe { length.as_ref() }?;
    Some((offset.cast_unsigned(), length.cast_unsigned()))
}

fn completed(result: Result<(), NtStatus>) -> Completion {
    match result {
        Ok(()) => Completion::success(0),
        Err(status) => Completion::Completed(status, 0),
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtLockFile` defines.
pub(crate) unsafe extern "system" fn nt_lock_file(
    file_handle: HANDLE,
    event: HANDLE,
    apc_routine: PIO_APC_ROUTINE,
    apc_context: *const c_void,
    io_status_block: *mut IO_STATUS_BLOCK,
    byte_offset: *const i64,
    length: *const i64,
    key: u32,
    fail_immediately: u8,
    exclusive_lock: u8,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtLockFile::intercepted(
            file_handle,
            event,
            apc_routine,
            apc_context,
            io_status_block,
            byte_offset,
            length,
            key,
            fail_immediately,
            exclusive_lock,
        )
    };
    entry(call, |service: &FileService, call| {
        let Some(lease) = service.package_object(file_handle) else {
            return call.pass();
        };
        // SAFETY: the ABI passes null or a writable status block.
        let block = unsafe { Out::new(io_status_block) };
        // SAFETY: the ABI passes null or readable LARGE_INTEGERs.
        let bytes = unsafe { range(byte_offset, length) };
        let Some((offset, length)) = bytes.filter(|_| !block.is_null()) else {
            return call.done(STATUS_ACCESS_VIOLATION);
        };
        let notify = Notify::new(event, apc_routine, apc_context).without_apc();
        let completion = match may_lock(&lease).and_then(|()| notify.begin(service)) {
            Err(status) => Completion::Refused(status),
            Ok(()) => completed(
                LockRange::new(offset, length)
                    .map_err(Error::nt_status)
                    .and_then(|range| {
                        FileService::lock(
                            &lease,
                            range,
                            key,
                            exclusive_lock != 0,
                            fail_immediately == 0,
                        )
                    }),
            ),
        };
        notify.finish(call, block, completion)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtUnlockFile` defines.
pub(crate) unsafe extern "system" fn nt_unlock_file(
    file_handle: HANDLE,
    io_status_block: *mut IO_STATUS_BLOCK,
    byte_offset: *const i64,
    length: *const i64,
    key: u32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtUnlockFile::intercepted(file_handle, io_status_block, byte_offset, length, key)
    };
    entry(call, |service: &FileService, call| {
        let Some(lease) = service.package_object(file_handle) else {
            return call.pass();
        };
        // SAFETY: the ABI passes null or a writable status block.
        let block = unsafe { Out::new(io_status_block) };
        // SAFETY: the ABI passes null or readable LARGE_INTEGERs.
        let bytes = unsafe { range(byte_offset, length) };
        let Some((offset, length)) = bytes.filter(|_| !block.is_null()) else {
            return call.done(STATUS_ACCESS_VIOLATION);
        };
        let completion = match may_lock(&lease) {
            Err(status) => Completion::Refused(status),
            Ok(()) => completed(
                LockRange::new(offset, length)
                    .map_err(Error::nt_status)
                    .and_then(|range| FileService::unlock(&lease, range, key)),
            ),
        };
        Notify::NONE.finish(call, block, completion)
    })
}
