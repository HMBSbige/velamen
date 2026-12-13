//! `CopyFile[A/W]`, `CopyFileEx[A/W]`, `CopyFile2` and `CopyFileFromAppW`: each function's
//! parameters, progress protocol and results around the file service's copy. A successful copy
//! sets the last error to `ERROR_SUCCESS`, as Windows does.

use std::ffi::c_void;

use velamen_status::Win32Error;
use windows_sys::Win32::Foundation::{E_INVALIDARG, S_OK, TRUE};
use windows_sys::Win32::Storage::FileSystem::{
    CALLBACK_CHUNK_FINISHED, CALLBACK_STREAM_SWITCH, COPY_FILE_FAIL_IF_EXISTS,
    COPY_FILE2_V2_DONT_COPY_JUNCTIONS, COPYFILE2_CALLBACK_CHUNK_FINISHED,
    COPYFILE2_CALLBACK_CHUNK_STARTED, COPYFILE2_CALLBACK_ERROR, COPYFILE2_CALLBACK_STREAM_FINISHED,
    COPYFILE2_CALLBACK_STREAM_STARTED, COPYFILE2_EXTENDED_PARAMETERS,
    COPYFILE2_EXTENDED_PARAMETERS_V2, COPYFILE2_IO_CYCLE_SIZE_MAX, COPYFILE2_IO_CYCLE_SIZE_MIN,
    COPYFILE2_IO_RATE_MIN, COPYFILE2_MESSAGE, COPYFILE2_MESSAGE_0, COPYFILE2_MESSAGE_0_0,
    COPYFILE2_MESSAGE_0_1, COPYFILE2_MESSAGE_0_2, COPYFILE2_MESSAGE_0_3, COPYFILE2_MESSAGE_0_5,
    COPYFILE2_PROGRESS_CANCEL, COPYFILE2_PROGRESS_PAUSE, COPYFILE2_PROGRESS_QUIET,
    COPYFILE2_PROGRESS_STOP, COPYFILE2_V2_FLAGS, LPPROGRESS_ROUTINE, PCOPYFILE2_PROGRESS_ROUTINE,
    PROGRESS_CANCEL, PROGRESS_QUIET, PROGRESS_STOP,
};
use windows_sys::core::{BOOL, HRESULT};

use super::entry::entry;
use super::text::Char;
use crate::win::file_service::{
    Action, CopyFlags, CopyFunction, FileService, Phase, Progress, Report, Step,
};
use crate::win::hook::abi::set_last_error;
use crate::win::sys::files::{
    CopyFile2, CopyFileA, CopyFileExA, CopyFileExW, CopyFileFromAppW, CopyFileW,
};
use crate::win::sys::{Call, Function};

/// The version 2 flags `CopyFile2` accepts, neither of which applies to a package source; `0x2`
/// is `COPY_FILE2_V2_DISABLE_BLOCK_CLONING`, which windows-sys does not declare.
const COPY_FILE2_V2_FLAGS: COPYFILE2_V2_FLAGS = COPY_FILE2_V2_DONT_COPY_JUNCTIONS | 0x2;

/// The `LPPROGRESS_ROUTINE` protocol of `CopyFileEx`: the start of the stream and each finished
/// chunk.
struct RoutineProgress {
    routine: LPPROGRESS_ROUTINE,
    data: *const c_void,
    cancel: *const BOOL,
}

impl RoutineProgress {
    const NONE: Self = Self {
        routine: None,
        data: std::ptr::null(),
        cancel: std::ptr::null(),
    };
}

impl Progress for RoutineProgress {
    fn report(&mut self, report: &Report) -> Action {
        let reason = match report.step {
            Step::StreamStarted => CALLBACK_STREAM_SWITCH,
            Step::ChunkFinished { .. } => CALLBACK_CHUNK_FINISHED,
            _ => return Action::Continue,
        };
        let Some(routine) = self.routine else {
            return Action::Continue;
        };
        let size = i64::try_from(report.size).unwrap_or(i64::MAX);
        let transferred = i64::try_from(report.transferred).unwrap_or(i64::MAX);
        // SAFETY: the caller passed the routine for this copy, with its data.
        let answer = unsafe {
            routine(
                size,
                transferred,
                size,
                transferred,
                1,
                reason,
                report.source,
                report.destination,
                self.data,
            )
        };
        match answer {
            PROGRESS_CANCEL => Action::Cancel,
            PROGRESS_STOP => Action::Stop,
            PROGRESS_QUIET => Action::Quiet,
            // `PROGRESS_CONTINUE`, and any other value, as Windows takes it.
            _ => Action::Continue,
        }
    }

    fn canceled(&self) -> bool {
        is_set(self.cancel)
    }
}

struct MessageProgress {
    routine: PCOPYFILE2_PROGRESS_ROUTINE,
    context: *mut c_void,
    cancel: *const BOOL,
}

impl Progress for MessageProgress {
    fn report(&mut self, report: &Report) -> Action {
        let Some(routine) = self.routine else {
            return Action::Continue;
        };
        let message = message(report);
        // SAFETY: the caller passed the routine for this copy, with its context; the message
        // outlives the call.
        match unsafe { routine(&raw const message, self.context) } {
            COPYFILE2_PROGRESS_CANCEL => Action::Cancel,
            COPYFILE2_PROGRESS_STOP => Action::Stop,
            COPYFILE2_PROGRESS_QUIET => Action::Quiet,
            COPYFILE2_PROGRESS_PAUSE => Action::Pause,
            _ => Action::Continue,
        }
    }

    fn canceled(&self) -> bool {
        is_set(self.cancel)
    }
}

/// Another thread may set the caller's cancel flag.
fn is_set(flag: *const BOOL) -> bool {
    // SAFETY: the caller passed null or a flag that stays valid while the copy runs.
    !flag.is_null() && unsafe { flag.read_volatile() } != 0
}

fn message(report: &Report) -> COPYFILE2_MESSAGE {
    let (source, destination) = (report.source, report.destination);
    let (size, transferred) = (report.size, report.transferred);
    let (kind, info) = match report.step {
        Step::StreamStarted => (
            COPYFILE2_CALLBACK_STREAM_STARTED,
            COPYFILE2_MESSAGE_0 {
                StreamStarted: COPYFILE2_MESSAGE_0_2 {
                    dwStreamNumber: 1,
                    dwReserved: 0,
                    hSourceFile: source,
                    hDestinationFile: destination,
                    uliStreamSize: size,
                    uliTotalFileSize: size,
                },
            },
        ),
        Step::ChunkStarted {
            number,
            size: chunk,
        } => (
            COPYFILE2_CALLBACK_CHUNK_STARTED,
            COPYFILE2_MESSAGE_0 {
                ChunkStarted: COPYFILE2_MESSAGE_0_0 {
                    dwStreamNumber: 1,
                    dwReserved: 0,
                    hSourceFile: source,
                    hDestinationFile: destination,
                    uliChunkNumber: number,
                    uliChunkSize: chunk,
                    uliStreamSize: size,
                    uliTotalFileSize: size,
                },
            },
        ),
        Step::ChunkFinished {
            number,
            size: chunk,
        } => (
            COPYFILE2_CALLBACK_CHUNK_FINISHED,
            COPYFILE2_MESSAGE_0 {
                ChunkFinished: COPYFILE2_MESSAGE_0_1 {
                    dwStreamNumber: 1,
                    dwFlags: 0,
                    hSourceFile: source,
                    hDestinationFile: destination,
                    uliChunkNumber: number,
                    uliChunkSize: chunk,
                    uliStreamSize: size,
                    uliStreamBytesTransferred: transferred,
                    uliTotalFileSize: size,
                    uliTotalBytesTransferred: transferred,
                },
            },
        ),
        Step::StreamFinished => (
            COPYFILE2_CALLBACK_STREAM_FINISHED,
            COPYFILE2_MESSAGE_0 {
                StreamFinished: COPYFILE2_MESSAGE_0_3 {
                    dwStreamNumber: 1,
                    dwReserved: 0,
                    hSourceFile: source,
                    hDestinationFile: destination,
                    uliStreamSize: size,
                    uliStreamBytesTransferred: transferred,
                    uliTotalFileSize: size,
                    uliTotalBytesTransferred: transferred,
                },
            },
        ),
        Step::Failed {
            phase,
            error,
            chunk,
        } => (
            COPYFILE2_CALLBACK_ERROR,
            COPYFILE2_MESSAGE_0 {
                Error: COPYFILE2_MESSAGE_0_5 {
                    CopyPhase: phase as i32,
                    // No stream is open while the source is prepared.
                    dwStreamNumber: u32::from(phase != Phase::PrepareSource),
                    hrFailure: error.hresult(),
                    dwReserved: 0,
                    uliChunkNumber: chunk,
                    uliStreamSize: size,
                    uliStreamBytesTransferred: transferred,
                    uliTotalFileSize: size,
                    uliTotalBytesTransferred: transferred,
                },
            },
        ),
    };
    COPYFILE2_MESSAGE {
        Type: kind,
        dwPadding: 0,
        Info: info,
    }
}

/// # Safety
///
/// `existing` and `new` must be null or NUL-terminated paths, and `progress` must hold what the
/// caller passed for this copy.
unsafe fn copy_file<C: Char, F: Function<Output = BOOL, Error = Win32Error>>(
    service: &FileService,
    existing: *const C,
    new: *const C,
    flags: u32,
    progress: &mut RoutineProgress,
    call: Call<F>,
) -> BOOL {
    // SAFETY: the caller's guarantee.
    let source = unsafe { C::decode(existing) };
    // SAFETY: as above.
    let destination = unsafe { C::decode(new) };
    let (Some(source), Some(destination)) = (source, destination) else {
        return call.pass();
    };
    let Some(copy) = service.plan_copy(&source, &destination) else {
        return call.pass();
    };
    match CopyFlags::new(CopyFunction::CopyFileEx, flags)
        .and_then(|flags| copy.run(flags, progress))
    {
        Ok(()) => {
            set_last_error(0);
            TRUE
        }
        Err(error) => call.fail(error),
    }
}

/// # Safety
///
/// `existing` and `new` must be null or NUL-terminated paths.
unsafe fn copy_file_quietly<C: Char, F: Function<Output = BOOL, Error = Win32Error>>(
    service: &FileService,
    existing: *const C,
    new: *const C,
    fail_if_exists: BOOL,
    call: Call<F>,
) -> BOOL {
    let flags = if fail_if_exists == 0 {
        0
    } else {
        COPY_FILE_FAIL_IF_EXISTS
    };
    let mut progress = RoutineProgress::NONE;
    // SAFETY: the caller's guarantee.
    unsafe { copy_file(service, existing, new, flags, &mut progress, call) }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CopyFileW` defines.
#[must_use]
pub(crate) unsafe extern "system" fn copy_file_w(
    existing: *const u16,
    new: *const u16,
    fail: BOOL,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { CopyFileW::intercepted(existing, new, fail) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or NUL-terminated paths.
        unsafe { copy_file_quietly(service, existing, new, fail, call) }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CopyFileA` defines.
#[must_use]
pub(crate) unsafe extern "system" fn copy_file_a(
    existing: *const u8,
    new: *const u8,
    fail: BOOL,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { CopyFileA::intercepted(existing, new, fail) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or NUL-terminated paths.
        unsafe { copy_file_quietly(service, existing, new, fail, call) }
    })
}

/// `CopyFileW` that an app container may have the file broker retry when it is denied access.
/// The broker copies by path in a process of its own, which cannot read a package file, so a
/// copy the package takes part in is not retried and grants no more than the app's own access.
/// Outside an app container, Windows copies as `CopyFileW` does (measured on build 26300).
///
/// # Safety
///
/// Called through the Windows ABI with the arguments `CopyFileFromAppW` defines.
#[must_use]
pub(crate) unsafe extern "system" fn copy_file_from_app_w(
    existing: *const u16,
    new: *const u16,
    fail: BOOL,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { CopyFileFromAppW::intercepted(existing, new, fail) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or NUL-terminated paths.
        unsafe { copy_file_quietly(service, existing, new, fail, call) }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CopyFileExW` defines.
#[must_use]
pub(crate) unsafe extern "system" fn copy_file_ex_w(
    existing: *const u16,
    new: *const u16,
    routine: LPPROGRESS_ROUTINE,
    data: *const c_void,
    cancel: *mut BOOL,
    flags: u32,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { CopyFileExW::intercepted(existing, new, routine, data, cancel, flags) };
    entry(call, |service: &FileService, call| {
        let mut progress = RoutineProgress {
            routine,
            data,
            cancel,
        };
        // SAFETY: the ABI passes null or NUL-terminated paths, and the progress arguments.
        unsafe { copy_file(service, existing, new, flags, &mut progress, call) }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CopyFileExA` defines.
#[must_use]
pub(crate) unsafe extern "system" fn copy_file_ex_a(
    existing: *const u8,
    new: *const u8,
    routine: LPPROGRESS_ROUTINE,
    data: *const c_void,
    cancel: *mut BOOL,
    flags: u32,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { CopyFileExA::intercepted(existing, new, routine, data, cancel, flags) };
    entry(call, |service: &FileService, call| {
        let mut progress = RoutineProgress {
            routine,
            data,
            cancel,
        };
        // SAFETY: the ABI passes null or NUL-terminated paths, and the progress arguments.
        unsafe { copy_file(service, existing, new, flags, &mut progress, call) }
    })
}

/// Why `CopyFile2` rejects its extended parameters.
enum Invalid {
    /// A structure size of no known version: `E_INVALIDARG`, leaving the last error.
    Size,
    /// A version 2 field out of range: `ERROR_INVALID_PARAMETER`.
    Field,
}

/// # Safety
///
/// `parameters` must be null or point to extended parameters of the size they state.
unsafe fn read_parameters(
    parameters: *const COPYFILE2_EXTENDED_PARAMETERS,
) -> Result<(u32, MessageProgress), Invalid> {
    if parameters.is_null() {
        let progress = MessageProgress {
            routine: None,
            context: std::ptr::null_mut(),
            cancel: std::ptr::null(),
        };
        return Ok((0, progress));
    }
    // SAFETY: every version starts with its size.
    let size = unsafe { parameters.cast::<u32>().read_unaligned() };
    let first = if size as usize == size_of::<COPYFILE2_EXTENDED_PARAMETERS>() {
        // SAFETY: the caller's guarantee, for a structure of this size.
        unsafe { parameters.read_unaligned() }
    } else if size as usize == size_of::<COPYFILE2_EXTENDED_PARAMETERS_V2>() {
        // SAFETY: as above.
        let second = unsafe {
            parameters
                .cast::<COPYFILE2_EXTENDED_PARAMETERS_V2>()
                .read_unaligned()
        };
        // The I/O size and rate are what the caller desires; a package copy, which reads the
        // product, does not apply them.
        let io_size = second.ioDesiredSize;
        let io_rate = second.ioDesiredRate;
        if second.dwCopyFlagsV2 & !COPY_FILE2_V2_FLAGS != 0
            || (io_size != 0
                && !(COPYFILE2_IO_CYCLE_SIZE_MIN..=COPYFILE2_IO_CYCLE_SIZE_MAX).contains(&io_size))
            || (io_rate != 0 && io_rate < COPYFILE2_IO_RATE_MIN)
        {
            return Err(Invalid::Field);
        }
        COPYFILE2_EXTENDED_PARAMETERS {
            dwSize: second.dwSize,
            dwCopyFlags: second.dwCopyFlags,
            pfCancel: second.pfCancel,
            pProgressRoutine: second.pProgressRoutine,
            pvCallbackContext: second.pvCallbackContext,
        }
    } else {
        return Err(Invalid::Size);
    };
    let progress = MessageProgress {
        routine: first.pProgressRoutine,
        context: first.pvCallbackContext,
        cancel: first.pfCancel,
    };
    Ok((first.dwCopyFlags, progress))
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CopyFile2` defines.
#[must_use]
pub(crate) unsafe extern "system" fn copy_file_2(
    existing: *const u16,
    new: *const u16,
    parameters: *const COPYFILE2_EXTENDED_PARAMETERS,
) -> HRESULT {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { CopyFile2::intercepted(existing, new, parameters) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or NUL-terminated paths.
        let source = unsafe { u16::decode(existing) };
        // SAFETY: as above.
        let destination = unsafe { u16::decode(new) };
        let (Some(source), Some(destination)) = (source, destination) else {
            return call.pass();
        };
        let Some(copy) = service.plan_copy(&source, &destination) else {
            return call.pass();
        };
        // SAFETY: the ABI passes null or extended parameters of the size they state.
        let (flags, mut progress) = match unsafe { read_parameters(parameters) } {
            Ok(parameters) => parameters,
            Err(Invalid::Size) => return call.done(E_INVALIDARG),
            Err(Invalid::Field) => return call.fail(Win32Error::INVALID_PARAMETER),
        };
        let flags = match CopyFlags::new(CopyFunction::CopyFile2, flags) {
            Ok(flags) => flags,
            // Like a structure of unknown size, without a last error.
            Err(Win32Error::INVALID_PARAMETER) => return call.done(E_INVALIDARG),
            Err(error) => return call.fail(error),
        };
        match copy.run(flags, &mut progress) {
            Ok(()) => {
                set_last_error(0);
                S_OK
            }
            Err(error) => call.fail(error),
        }
    })
}
