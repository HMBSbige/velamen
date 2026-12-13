//! What a native I/O request the runtime answers tells its caller. Package handles are
//! synchronous file objects, so every request completes before its call returns, by the rules
//! the I/O manager follows for one (measured on NTFS, build 26300):
//!
//! - A request refused before it runs (a bad parameter, missing access, an event handle the
//!   caller may not set) returns its status alone: the status block, the event and the APC stay
//!   untouched. Most errors a file system reports end a request the same way: a directory
//!   query without a match, an unknown control code, a file without extended attributes.
//! - A request that runs to completion writes the status block and sets the event, and a
//!   success or warning also queues the APC to the calling thread. A failed read, lock or
//!   unlock completes like this, without the APC.
//! - A synchronous file object cannot be associated with a completion port, so no packet is
//!   ever due.

use std::ffi::c_void;
use std::ptr;

use velamen_status::{NtStatus, Win32Error};
use windows_sys::Wdk::Storage::FileSystem::NtSetEvent;
use windows_sys::Win32::Foundation::{
    HANDLE, RtlNtStatusToDosError, STATUS_OBJECT_TYPE_MISMATCH, STATUS_PENDING,
};
use windows_sys::Win32::System::IO::{
    IO_STATUS_BLOCK, IO_STATUS_BLOCK_0, OVERLAPPED, PIO_APC_ROUTINE,
};
use windows_sys::core::NTSTATUS;

use super::out::Out;
use super::query::join;
use crate::win::file_service::FileService;
use crate::win::sys::{Call, Function};

#[link(name = "ntdll.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn NtClearEvent(event: HANDLE) -> NTSTATUS;
    /// Queues `routine(context, status_block, reserved)` as the I/O manager queues an I/O APC.
    fn NtQueueApcThread(
        thread: HANDLE,
        routine: PIO_APC_ROUTINE,
        context: *const c_void,
        status_block: *mut IO_STATUS_BLOCK,
        reserved: usize,
    ) -> NTSTATUS;
}

/// `NtCurrentThread()`.
const CURRENT_THREAD: HANDLE = -2_isize as HANDLE;

/// The error `KernelBase` sets for a failed native call.
pub(crate) fn win32_error(status: NtStatus) -> Win32Error {
    // SAFETY: the function only translates the value.
    Win32Error(unsafe { RtlNtStatusToDosError(status.into()) })
}

/// What a Win32 entry passes its native call from an `OVERLAPPED`, whose start is the status
/// block of that call.
pub(crate) struct Overlapped {
    pub(crate) notify: Notify,
    pub(crate) offset: u64,
}

/// Starts a Win32 request with an `OVERLAPPED` as `KernelBase` does: marks it pending and takes
/// its event and offset.
///
/// # Safety
///
/// `overlapped` is valid for reads and writes of an `OVERLAPPED`.
pub(crate) unsafe fn start_overlapped(overlapped: *mut OVERLAPPED) -> Overlapped {
    // SAFETY: the caller's guarantee; `Internal` is the first field.
    unsafe {
        overlapped
            .cast::<usize>()
            .write_unaligned(STATUS_PENDING as usize);
    }
    // SAFETY: the caller's guarantee.
    let value = unsafe { overlapped.read_unaligned() };
    // SAFETY: both variants of the union are plain data.
    let offsets = unsafe { value.Anonymous.Anonymous };
    Overlapped {
        notify: Notify::event(value.hEvent),
        offset: join(offsets.Offset, offsets.OffsetHigh),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Completion {
    /// Refused before it ran, or failed in a way that leaves the caller's state untouched.
    Refused(NtStatus),
    /// Ran to completion with this status and `IoStatusBlock.Information`.
    Completed(NtStatus, usize),
}

impl Completion {
    /// By the general rule an error is a refusal.
    pub(crate) fn of(status: NtStatus, information: usize) -> Self {
        if status.is_error() {
            Self::Refused(status)
        } else {
            Self::Completed(status, information)
        }
    }

    pub(crate) fn success(information: usize) -> Self {
        Self::Completed(NtStatus::SUCCESS, information)
    }

    /// How a request `run` makes of Windows for another object ends, to answer the same
    /// request for a package object: completed when Windows wrote the status block, which it
    /// also does for some failures.
    pub(crate) fn delegated(run: impl FnOnce(*mut IO_STATUS_BLOCK) -> NTSTATUS) -> Self {
        /// No status Windows writes.
        const UNWRITTEN: NTSTATUS = -1;
        let mut block = IO_STATUS_BLOCK {
            Anonymous: IO_STATUS_BLOCK_0 { Status: UNWRITTEN },
            Information: 0,
        };
        let status = NtStatus::from(run(&raw mut block));
        // SAFETY: both variants of the union are plain data.
        let written = unsafe { block.Anonymous.Status } != UNWRITTEN;
        if status.is_error() && !written {
            Self::Refused(status)
        } else {
            Self::Completed(status, block.Information)
        }
    }
}

/// How the caller asked to be told of completion.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Notify {
    event: HANDLE,
    apc_routine: PIO_APC_ROUTINE,
    apc_context: *const c_void,
}

impl Notify {
    pub(crate) const NONE: Self = Self::new(ptr::null_mut(), None, ptr::null());

    pub(crate) const fn new(
        event: HANDLE,
        apc_routine: PIO_APC_ROUTINE,
        apc_context: *const c_void,
    ) -> Self {
        Self {
            event,
            apc_routine,
            apc_context,
        }
    }

    pub(crate) const fn event(event: HANDLE) -> Self {
        Self::new(event, None, ptr::null())
    }

    /// For requests NTFS completes on its fast I/O path, which queues no APC (measured for
    /// `NtLockFile` on synchronous handles).
    pub(crate) const fn without_apc(self) -> Self {
        Self::new(self.event, None, self.apc_context)
    }

    pub(crate) fn is_requested(&self) -> bool {
        !self.event.is_null() || self.apc_routine.is_some() || !self.apc_context.is_null()
    }

    /// Starts a request as the I/O manager does: references the event, which resets it. A
    /// package handle names no event.
    pub(crate) fn begin(&self, service: &FileService) -> Result<(), NtStatus> {
        if self.event.is_null() {
            return Ok(());
        }
        if service.owns(self.event) {
            return Err(STATUS_OBJECT_TYPE_MISMATCH.into());
        }
        // SAFETY: the call only references the handle, which the kernel validates.
        let status = unsafe { NtClearEvent(self.event) };
        if status < 0 {
            return Err(status.into());
        }
        Ok(())
    }

    /// Ends a request: writes `block` and notifies as the module's rules require, and returns
    /// the request's status.
    pub(crate) fn deliver(&self, block: Out<IO_STATUS_BLOCK>, completion: Completion) -> NtStatus {
        let (status, information) = match completion {
            Completion::Refused(status) => return status,
            Completion::Completed(status, information) => (status, information),
        };
        block.report(status.into(), information);
        if !self.event.is_null() {
            // SAFETY: `begin` referenced the handle as an event the caller may set. A handle
            // closed since then fails the call, which the I/O manager would not notice either.
            let _ = unsafe { NtSetEvent(self.event, ptr::null_mut()) };
        }
        if !status.is_error()
            && let Some(routine) = self.apc_routine
        {
            // SAFETY: the routine, context and status block are the caller's, passed as the
            // I/O manager passes them; the caller keeps them valid until the APC runs. Queueing
            // to the current thread fails only while it terminates, when no APC would run.
            let _ = unsafe {
                NtQueueApcThread(
                    CURRENT_THREAD,
                    Some(routine),
                    self.apc_context,
                    block.as_ptr(),
                    0,
                )
            };
        }
        status
    }

    pub(crate) fn finish<F: Function<Output = NTSTATUS>>(
        &self,
        call: Call<F>,
        block: Out<IO_STATUS_BLOCK>,
        completion: Completion,
    ) -> NTSTATUS {
        let status = self.deliver(block, completion);
        call.done(status.into())
    }
}
