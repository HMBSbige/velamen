//! Copies the package takes part in.
//!
//! The system's copy engine cannot read a package file: it opens the source for asynchronous
//! I/O, which package files refuse, and moves data with file system requests. A package source
//! is therefore streamed to its destination here, as the engine copies the deployed file; a
//! package destination is refused as every modification of a package entry is. Copies between
//! paths outside the package stay with Windows.
//!
//! What the engine does was measured on Windows 11 build 26300 with NTFS: the destination is
//! created with the source's attributes, takes its last write time when the data is complete,
//! and is preallocated to the full size before the first progress report. A copy the caller
//! cancels or stops deletes it, also an existing file it replaced, except for a stop answered to
//! the first report, which keeps it as it is. A paused copy is deleted too: the engine keeps
//! restart data of its own format in the destination, so resuming a package copy starts over.

use std::ptr;

use velamen_path::{FullPath, full_path};
use velamen_status::Win32Error;
use velamen_vfs::{
    Error, FileObject, Modification, OpenRequest, Target, Verdict, creation, flags as open_flags,
    share,
};
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_HANDLE, ERROR_REQUEST_ABORTED, ERROR_REQUEST_PAUSED, FILETIME, GENERIC_READ,
    GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    COPY_FILE_ALLOW_DECRYPTED_DESTINATION, COPY_FILE_COPY_SYMLINK, COPY_FILE_DIRECTORY,
    COPY_FILE_DISABLE_PRE_ALLOCATION, COPY_FILE_DONT_REQUEST_DEST_WRITE_DAC,
    COPY_FILE_ENABLE_LOW_FREE_SPACE_MODE, COPY_FILE_ENABLE_SPARSE_COPY, COPY_FILE_FAIL_IF_EXISTS,
    COPY_FILE_IGNORE_EDP_BLOCK, COPY_FILE_IGNORE_SOURCE_ENCRYPTION, COPY_FILE_NO_BUFFERING,
    COPY_FILE_NO_OFFLOAD, COPY_FILE_OPEN_AND_COPY_REPARSE_POINT, COPY_FILE_OPEN_SOURCE_FOR_WRITE,
    COPY_FILE_REQUEST_COMPRESSED_TRAFFIC, COPY_FILE_REQUEST_SECURITY_PRIVILEGES,
    COPY_FILE_RESTARTABLE, COPY_FILE_RESUME_FROM_PAUSE, COPY_FILE_SKIP_ALTERNATE_STREAMS,
    COPYFILE2_PHASE_PREPARE_DEST, COPYFILE2_PHASE_PREPARE_SOURCE, COPYFILE2_PHASE_READ_SOURCE,
    COPYFILE2_PHASE_WRITE_DESTINATION, CREATE_ALWAYS, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
    FILE_BASIC_INFO, FILE_END_OF_FILE_INFO, FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FileBasicInfo, FileEndOfFileInfo, GetFileSizeEx,
    OPEN_EXISTING, SetFileInformationByHandle, WriteFile,
};

use super::{
    DiskPath, FileError, FileService, Open, WindowsDirectories, create_file_failure, size_of_u32,
};
use crate::win::hook::abi::last_error;
use crate::win::outcome::Outcome;
use crate::win::sys::files::{CloseHandle, CreateFileW, DeleteFileW, SetFileTime};
use crate::win::sys::scoped;
use crate::win::wide::terminated;

/// The engine moves data in chunks of this size.
const CHUNK: u64 = 1 << 20;
/// `CopyFile2` reports a chunk started while this many chunks before it are still unfinished.
const CHUNKS_IN_FLIGHT: u64 = 3;

/// What `CopyFileExW` accepts; any other flag is `ERROR_INVALID_PARAMETER`.
const COPY_FILE_EX_FLAGS: u32 = COPY_FILE_FAIL_IF_EXISTS
    | COPY_FILE_RESTARTABLE
    | COPY_FILE_OPEN_SOURCE_FOR_WRITE
    | COPY_FILE_ALLOW_DECRYPTED_DESTINATION
    | COPY_FILE_DIRECTORY
    | COPY_FILE_COPY_SYMLINK
    | COPY_FILE_NO_BUFFERING
    | COPY_FILE_REQUEST_SECURITY_PRIVILEGES
    | COPY_FILE_SKIP_ALTERNATE_STREAMS
    | COPY_FILE_NO_OFFLOAD
    | COPY_FILE_OPEN_AND_COPY_REPARSE_POINT
    | COPY_FILE_IGNORE_EDP_BLOCK
    | COPY_FILE_IGNORE_SOURCE_ENCRYPTION
    | COPY_FILE_DONT_REQUEST_DEST_WRITE_DAC
    | COPY_FILE_DISABLE_PRE_ALLOCATION
    | COPY_FILE_REQUEST_COMPRESSED_TRAFFIC;
/// The documented flags of `CopyFile2`.
const COPY_FILE_2_FLAGS: u32 = COPY_FILE_EX_FLAGS
    | COPY_FILE_RESUME_FROM_PAUSE
    | COPY_FILE_ENABLE_LOW_FREE_SPACE_MODE
    | COPY_FILE_ENABLE_SPARSE_COPY;
/// The one flag `CopyFile2` rejects; it accepts every other bit, documented or not.
const COPY_FILE_2_INVALID: u32 = 0x4000_0000;

/// The function whose flags a copy takes. `CopyFile` takes those of `CopyFileEx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CopyFunction {
    CopyFileEx,
    CopyFile2,
}

/// Validated `COPY_FILE_*` flags.
///
/// Every documented flag besides `FAIL_IF_EXISTS`, `OPEN_SOURCE_FOR_WRITE` and
/// `DISABLE_PRE_ALLOCATION` changes nothing for a package file, as for a disk file with the same
/// properties: package files are neither encrypted, protected, sparse, links nor reparse points,
/// have no other streams and no security of their own to copy, and their data is read from the
/// product, not offloaded, compressed in transit or cached differently. `DIRECTORY` copies a
/// file as a file; copying a package directory itself is not supported. A stopped `RESTARTABLE`
/// copy is deleted, as the engine deletes one stopped after its first report, so a restart, and a
/// `RESUME_FROM_PAUSE` copy, start over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CopyFlags(u32);

impl CopyFlags {
    /// # Errors
    ///
    /// `ERROR_INVALID_PARAMETER` for a flag `function` rejects, and `ERROR_NOT_SUPPORTED` for one
    /// it accepts without documenting what it does.
    pub(crate) fn new(function: CopyFunction, flags: u32) -> Result<Self, Win32Error> {
        let (documented, invalid) = match function {
            CopyFunction::CopyFileEx => (COPY_FILE_EX_FLAGS, !COPY_FILE_EX_FLAGS),
            CopyFunction::CopyFile2 => (COPY_FILE_2_FLAGS, COPY_FILE_2_INVALID),
        };
        if flags & invalid != 0 {
            Err(Win32Error::INVALID_PARAMETER)
        } else if flags & !documented != 0 {
            Err(Win32Error::NOT_SUPPORTED)
        } else {
            Ok(Self(flags))
        }
    }

    fn has(self, flag: u32) -> bool {
        self.0 & flag != 0
    }

    fn source_access(self) -> u32 {
        if self.has(COPY_FILE_OPEN_SOURCE_FOR_WRITE) {
            GENERIC_READ | GENERIC_WRITE
        } else {
            GENERIC_READ
        }
    }
}

/// Where a copy failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub(crate) enum Phase {
    PrepareSource = COPYFILE2_PHASE_PREPARE_SOURCE,
    PrepareDestination = COPYFILE2_PHASE_PREPARE_DEST,
    ReadSource = COPYFILE2_PHASE_READ_SOURCE,
    WriteDestination = COPYFILE2_PHASE_WRITE_DESTINATION,
}

/// One step of a copy, in the order `CopyFile2` reports them. `CopyFileEx` reports the start of
/// the stream and every finished chunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    StreamStarted,
    /// `size` is the chunk size, or the stream size when that is smaller, also for the last
    /// chunk.
    ChunkStarted {
        number: u64,
        size: u64,
    },
    ChunkFinished {
        number: u64,
        size: u64,
    },
    StreamFinished,
    Failed {
        phase: Phase,
        error: Win32Error,
        chunk: u64,
    },
}

/// A step and the state of the copy. A failure to prepare the source has no size, and failures
/// have no handles.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Report {
    pub(crate) step: Step,
    pub(crate) size: u64,
    pub(crate) transferred: u64,
    pub(crate) source: HANDLE,
    pub(crate) destination: HANDLE,
}

/// The caller's answer to a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    Continue,
    Cancel,
    Stop,
    /// Continue without further reports.
    Quiet,
    Pause,
}

/// The caller's progress routine and cancel flag.
pub(crate) trait Progress {
    /// [`Action::Continue`] for a step the caller's function does not report.
    fn report(&mut self, report: &Report) -> Action;

    fn canceled(&self) -> bool;
}

#[derive(Debug)]
pub(crate) struct PackageCopy<'p> {
    service: &'p FileService,
    source: Source<'p>,
    destination: &'p [u16],
}

#[derive(Debug)]
enum Source<'p> {
    /// A package entry, or how the package fails the path, and the path.
    Package(Result<Target<'static>, Error>, FullPath),
    /// A path Windows opens, copied onto a package entry.
    Disk(&'p [u16]),
}

impl FileService {
    /// `None` leaves the copy to Windows: neither end is in the package.
    pub(crate) fn plan_copy<'p>(
        &'p self,
        source: &'p [u16],
        destination: &'p [u16],
    ) -> Option<PackageCopy<'p>> {
        let full = full_path(source, &WindowsDirectories::new()).ok();
        let verdict = full.as_ref().map_or(Verdict::PassThrough, |full| {
            self.decide(self.vfs.resolve_full(full))
        });
        let source = match (verdict, full) {
            // The virtual root is a real directory.
            (Verdict::PassThrough | Verdict::Package(Target::Root(_)), _) | (_, None) => {
                let target = Modification::CopyTarget { replace: true };
                self.check_modification(destination, target).err()?;
                Source::Disk(source)
            }
            (Verdict::Package(target), Some(full)) => Source::Package(Ok(target), full),
            (Verdict::Fail(error), Some(full)) => Source::Package(Err(error), full),
        };
        Some(PackageCopy {
            service: self,
            source,
            destination,
        })
    }
}

impl PackageCopy<'_> {
    /// # Errors
    ///
    /// The error the copy fails with; `ERROR_REQUEST_ABORTED` when the caller cancels or stops
    /// it and `ERROR_REQUEST_PAUSED` when it pauses it.
    pub(crate) fn run(
        self,
        flags: CopyFlags,
        progress: &mut impl Progress,
    ) -> Result<(), Win32Error> {
        // After the source opened: the check may create the destination's directory.
        let destination_error = || {
            self.service
                .check_modification(
                    self.destination,
                    Modification::CopyTarget {
                        replace: !flags.has(COPY_FILE_FAIL_IF_EXISTS),
                    },
                )
                .err()
                .map(create_file_failure)
        };
        let (source, path) = match self.source {
            Source::Disk(path) => {
                // Planned only for a destination the package refuses.
                let error = destination_error().unwrap_or(Win32Error::ACCESS_DENIED);
                return refuse(path, flags, error, progress);
            }
            Source::Package(Ok(Target::Directory(_)), _) if flags.has(COPY_FILE_DIRECTORY) => {
                return Err(Win32Error::NOT_SUPPORTED);
            }
            Source::Package(target, ref path) => (target, path),
        };
        let opened = source.map_err(FileError::Vfs).and_then(|target| {
            let request = OpenRequest::from_create_file(
                flags.source_access(),
                share::READ | share::DELETE,
                creation::OPEN_EXISTING,
                open_flags::SEQUENTIAL_SCAN,
            )?;
            match self.service.open_target(
                target,
                &request,
                &self.service.root_name,
                DiskPath::Full(path),
            ) {
                Outcome::Done(Open::Handle(handle)) => Ok(handle),
                Outcome::Fail(error) => Err(error),
                // Only directories, which fail as files before, open merged or pass through.
                Outcome::Done(Open::Merged(_)) | Outcome::PassThrough => {
                    Err(FileError::Vfs(Error::FileIsADirectory))
                }
            }
        });
        let source = match opened {
            Ok(handle) => handle,
            Err(error) => {
                let error = create_file_failure(error);
                return Err(fail(progress, Phase::PrepareSource, error, 0));
            }
        };
        let result = self.copy_from(source, flags, destination_error(), progress);
        let _ = self.service.close(source);
        result
    }

    fn copy_from(
        &self,
        source: HANDLE,
        flags: CopyFlags,
        destination_error: Option<Win32Error>,
        progress: &mut impl Progress,
    ) -> Result<(), Win32Error> {
        let Some(metadata) = self
            .service
            .table
            .lookup(source)
            .and_then(|lease| lease.object().file().map(Metadata::of))
        else {
            return Err(Win32Error(ERROR_INVALID_HANDLE));
        };
        if let Some(error) = destination_error {
            return Err(fail(
                progress,
                Phase::PrepareDestination,
                error,
                metadata.size,
            ));
        }
        let mut buffer = Vec::new();
        let capacity = usize::try_from(metadata.size.min(CHUNK)).unwrap_or(usize::MAX);
        if buffer.try_reserve_exact(capacity).is_err() {
            let error = Win32Error::NOT_ENOUGH_MEMORY;
            return Err(fail(progress, Phase::PrepareSource, error, metadata.size));
        }
        buffer.resize(capacity, 0);
        let path = terminated(self.destination);
        let disposition = if flags.has(COPY_FILE_FAIL_IF_EXISTS) {
            CREATE_NEW
        } else {
            CREATE_ALWAYS
        };
        // SAFETY: `path` is NUL-terminated and the other arguments are plain values.
        let destination = unsafe {
            CreateFileW::call(
                path.as_ptr(),
                GENERIC_WRITE,
                // As the engine shares its destination: readers and writers may stay.
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                disposition,
                metadata.attributes,
                ptr::null_mut(),
            )
        };
        if destination == INVALID_HANDLE_VALUE {
            let error = Win32Error(last_error());
            return Err(fail(
                progress,
                Phase::PrepareDestination,
                error,
                metadata.size,
            ));
        }
        let mut transfer = Transfer {
            service: self.service,
            progress,
            source,
            destination,
            size: metadata.size,
            transferred: 0,
            quiet: false,
        };
        let result = transfer
            .run(&mut buffer, !flags.has(COPY_FILE_DISABLE_PRE_ALLOCATION))
            .and_then(|()| set_last_write_time(destination, metadata.last_write_time));
        match result {
            Ok(()) => {
                // SAFETY: the copy opened the handle and closes it once.
                let _ = unsafe { CloseHandle::call(destination) };
                Ok(())
            }
            Err(interruption) => Err(transfer.end(interruption, &path)),
        }
    }
}

/// What a copy gives its destination.
struct Metadata {
    size: u64,
    attributes: u32,
    last_write_time: u64,
}

impl Metadata {
    fn of(file: &FileObject<'_>) -> Self {
        let attributes = match file.copy_attributes() {
            0 => FILE_ATTRIBUTE_NORMAL,
            attributes => attributes,
        };
        Self {
            size: file.size(),
            attributes,
            last_write_time: file.entry().last_write_time(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Interruption {
    /// The caller's answer to `step`, or its cancel flag after it.
    Halted { halt: Halt, step: Step },
    Failed {
        phase: Phase,
        error: Win32Error,
        chunk: u64,
    },
}

impl Interruption {
    /// A failure with the last error a system call left.
    fn last(phase: Phase, chunk: u64) -> Self {
        Self::Failed {
            phase,
            error: Win32Error(last_error()),
            chunk,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Halt {
    Cancel,
    Stop,
    Pause,
}

struct Transfer<'c, P> {
    service: &'c FileService,
    progress: &'c mut P,
    source: HANDLE,
    destination: HANDLE,
    size: u64,
    transferred: u64,
    quiet: bool,
}

impl<P: Progress> Transfer<'_, P> {
    fn run(&mut self, buffer: &mut [u8], preallocate: bool) -> Result<(), Interruption> {
        if preallocate && self.size != 0 {
            let information = FILE_END_OF_FILE_INFO {
                EndOfFile: i64::try_from(self.size).unwrap_or(i64::MAX),
            };
            // SAFETY: the information is the structure of its class, readable for its size.
            let set = scoped(|| unsafe {
                SetFileInformationByHandle(
                    self.destination,
                    FileEndOfFileInfo,
                    (&raw const information).cast(),
                    size_of_u32::<FILE_END_OF_FILE_INFO>(),
                )
            });
            if set == 0 {
                return Err(Interruption::last(Phase::PrepareDestination, 0));
            }
        }
        self.step(Step::StreamStarted)?;
        let chunks = self.size.div_ceil(CHUNK);
        let announced = CHUNK.min(self.size);
        let mut started = 0;
        for number in 0..chunks {
            while started < chunks && started < number + CHUNKS_IN_FLIGHT {
                self.step(Step::ChunkStarted {
                    number: started,
                    size: announced,
                })?;
                started += 1;
            }
            let length = CHUNK.min(self.size - self.transferred);
            let data = usize::try_from(length)
                .ok()
                .and_then(|length| buffer.get_mut(..length))
                .ok_or(Interruption::Failed {
                    phase: Phase::ReadSource,
                    error: Win32Error::NOT_ENOUGH_MEMORY,
                    chunk: number,
                })?;
            self.read(data, number)?;
            self.write(data, number)?;
            self.transferred += length;
            self.step(Step::ChunkFinished {
                number,
                size: length,
            })?;
        }
        self.step(Step::StreamFinished)
    }

    fn report(&mut self, step: Step) -> Action {
        if self.quiet {
            return Action::Continue;
        }
        self.progress.report(&Report {
            step,
            size: self.size,
            transferred: self.transferred,
            source: self.source,
            destination: self.destination,
        })
    }

    fn step(&mut self, step: Step) -> Result<(), Interruption> {
        let halt = match self.report(step) {
            Action::Cancel => Some(Halt::Cancel),
            Action::Stop => Some(Halt::Stop),
            Action::Pause => Some(Halt::Pause),
            Action::Quiet => {
                self.quiet = true;
                None
            }
            Action::Continue => None,
        };
        match halt.or_else(|| self.progress.canceled().then_some(Halt::Cancel)) {
            Some(halt) => Err(Interruption::Halted { halt, step }),
            None => Ok(()),
        }
    }

    fn read(&self, data: &mut [u8], chunk: u64) -> Result<(), Interruption> {
        let error = match self
            .service
            .package_object(self.source)
            .map(|lease| self.service.read_file(&lease, data, self.transferred))
        {
            Some(Ok(read)) if usize::try_from(read).ok() == Some(data.len()) => return Ok(()),
            Some(Ok(_)) => FileError::Truncated.win32(),
            Some(Err(error)) => error.win32(),
            // The progress routine closed the source.
            None => Win32Error(ERROR_INVALID_HANDLE),
        };
        Err(Interruption::Failed {
            phase: Phase::ReadSource,
            error,
            chunk,
        })
    }

    fn write(&self, mut data: &[u8], chunk: u64) -> Result<(), Interruption> {
        while !data.is_empty() {
            let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
            let mut written = 0;
            // SAFETY: `data` is readable for `length` bytes and `written` is writable.
            let ok = scoped(|| unsafe {
                WriteFile(
                    self.destination,
                    data.as_ptr(),
                    length,
                    &raw mut written,
                    ptr::null_mut(),
                )
            });
            if ok == 0 {
                return Err(Interruption::last(Phase::WriteDestination, chunk));
            }
            let written = usize::try_from(written).unwrap_or(data.len());
            data = data.get(written..).unwrap_or_default();
        }
        Ok(())
    }

    /// Reports how the copy ended, removes the destination unless a stop answered the first
    /// report, and returns the copy's error. `path` is the destination's, NUL-terminated.
    fn end(&mut self, interruption: Interruption, path: &[u16]) -> Win32Error {
        let (keep, error) = match interruption {
            Interruption::Halted { halt, step } => {
                if step != Step::StreamFinished {
                    // The caller learns how far the stream got; its answer changes nothing.
                    let _ = self.report(Step::StreamFinished);
                }
                let error = if halt == Halt::Pause {
                    ERROR_REQUEST_PAUSED
                } else {
                    ERROR_REQUEST_ABORTED
                };
                (
                    halt == Halt::Stop && step == Step::StreamStarted,
                    Win32Error(error),
                )
            }
            Interruption::Failed {
                phase,
                error,
                chunk,
            } => {
                let _ = self.report(Step::Failed {
                    phase,
                    error,
                    chunk,
                });
                (false, error)
            }
        };
        if !keep {
            // The destination is open without delete access, as the engine opens it, and may be
            // read-only: it is deleted by name once its attributes are cleared.
            let information = FILE_BASIC_INFO {
                FileAttributes: FILE_ATTRIBUTE_NORMAL,
                ..FILE_BASIC_INFO::default()
            };
            // SAFETY: the information is the structure of its class; zero times stay unchanged.
            let _ = scoped(|| unsafe {
                SetFileInformationByHandle(
                    self.destination,
                    FileBasicInfo,
                    (&raw const information).cast(),
                    size_of_u32::<FILE_BASIC_INFO>(),
                )
            });
        }
        // SAFETY: the copy opened the handle and closes it once.
        let _ = unsafe { CloseHandle::call(self.destination) };
        if !keep {
            // SAFETY: `path` is NUL-terminated.
            let _ = unsafe { DeleteFileW::call(path.as_ptr()) };
        }
        error
    }
}

fn set_last_write_time(destination: HANDLE, time: u64) -> Result<(), Interruption> {
    let time = FILETIME {
        dwLowDateTime: u32::try_from(time & u64::from(u32::MAX)).unwrap_or(u32::MAX),
        dwHighDateTime: u32::try_from(time >> 32).unwrap_or(u32::MAX),
    };
    // SAFETY: the handle is open for writing and the time is readable for the call.
    if unsafe { SetFileTime::call(destination, ptr::null(), ptr::null(), &raw const time) } == 0 {
        return Err(Interruption::last(Phase::WriteDestination, 0));
    }
    Ok(())
}

/// Reports a failure before the transfer and returns its error.
fn fail(progress: &mut impl Progress, phase: Phase, error: Win32Error, size: u64) -> Win32Error {
    let _ = progress.report(&Report {
        step: Step::Failed {
            phase,
            error,
            chunk: 0,
        },
        size,
        transferred: 0,
        source: ptr::null_mut(),
        destination: ptr::null_mut(),
    });
    error
}

/// Fails a copy of a file outside the package onto a package entry. Windows reports a source it
/// cannot open first.
fn refuse(
    path: &[u16],
    flags: CopyFlags,
    error: Win32Error,
    progress: &mut impl Progress,
) -> Result<(), Win32Error> {
    let path = terminated(path);
    // SAFETY: `path` is NUL-terminated and the other arguments are plain values.
    let source = unsafe {
        CreateFileW::call(
            path.as_ptr(),
            flags.source_access(),
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_SEQUENTIAL_SCAN,
            ptr::null_mut(),
        )
    };
    if source == INVALID_HANDLE_VALUE {
        let source_error = Win32Error(last_error());
        return Err(fail(progress, Phase::PrepareSource, source_error, 0));
    }
    let mut size = 0;
    // SAFETY: the handle is open and `size` is writable.
    let _ = scoped(|| unsafe { GetFileSizeEx(source, &raw mut size) });
    // SAFETY: the copy opened the handle and closes it once.
    let _ = unsafe { CloseHandle::call(source) };
    let size = u64::try_from(size).unwrap_or(0);
    Err(fail(progress, Phase::PrepareDestination, error, size))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_are_accepted_as_each_function_accepts_them() {
        // CopyFileExW and CopyFile2 with each single bit on build 26300.
        let ex_accepts = 0x16E4_B88F;
        let copy_2_accepts = !0x4000_0000_u32;
        for bit in 0..32 {
            let flag = 1_u32 << bit;
            for (function, accepts) in [
                (CopyFunction::CopyFileEx, ex_accepts),
                (CopyFunction::CopyFile2, copy_2_accepts),
            ] {
                let result = CopyFlags::new(function, flag);
                if accepts & flag == 0 {
                    assert_eq!(result, Err(Win32Error::INVALID_PARAMETER), "{flag:#x}");
                } else {
                    assert_ne!(result, Err(Win32Error::INVALID_PARAMETER), "{flag:#x}");
                }
            }
        }
        assert_eq!(COPY_FILE_EX_FLAGS, ex_accepts);
        // Bits CopyFile2 accepts without documenting them.
        for flag in [0x10, 0x100, 0x10_0000, 0x8000_0000] {
            assert_eq!(
                CopyFlags::new(CopyFunction::CopyFile2, flag),
                Err(Win32Error::NOT_SUPPORTED)
            );
        }
        assert!(CopyFlags::new(CopyFunction::CopyFile2, COPY_FILE_RESUME_FROM_PAUSE).is_ok());
    }
}
