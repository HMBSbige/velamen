//! Copies of packaged files answer as the same copies from the deployment on disk do: through
//! `CopyFile[A/W]`, `CopyFileEx[A/W]`, `CopyFile2`, Rust's `fs::copy` and a binding resolved at run
//! time, as .NET's `File.Copy` binds `kernel32!CopyFileExW`. The destination gets the deployed
//! file's attributes and last write time; progress reports, cancellation and errors follow the
//! system's copy engine.

use std::ffi::c_void;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

use velamen_format::attributes::{ARCHIVE, HIDDEN, NOT_CONTENT_INDEXED, READONLY};
use velamen_runtime::file_service::FileService;
use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{CREATION_TIME, Item, LAST_WRITE_TIME, dir, file};
use velamen_testkit::{Scratch, ascii_z, last_error, wide_z};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_EXISTS, ERROR_NOT_SUPPORTED, ERROR_REQUEST_PAUSED, HANDLE,
    INVALID_HANDLE_VALUE, SetLastError,
};
use windows_sys::Win32::Storage::FileSystem::{
    COPY_FILE_DIRECTORY, COPY_FILE_FAIL_IF_EXISTS, COPY_FILE2_V2_DONT_COPY_JUNCTIONS,
    COPYFILE2_CALLBACK_CHUNK_FINISHED, COPYFILE2_CALLBACK_CHUNK_STARTED, COPYFILE2_CALLBACK_ERROR,
    COPYFILE2_CALLBACK_STREAM_FINISHED, COPYFILE2_CALLBACK_STREAM_STARTED,
    COPYFILE2_EXTENDED_PARAMETERS, COPYFILE2_EXTENDED_PARAMETERS_V2, COPYFILE2_MESSAGE,
    COPYFILE2_PROGRESS_CANCEL, COPYFILE2_PROGRESS_PAUSE, COPYFILE2_PROGRESS_QUIET,
    COPYFILE2_PROGRESS_STOP, CopyFile2, CopyFileA, CopyFileExW, CopyFileW, GetFileSizeEx,
    LPPROGRESS_ROUTINE, PROGRESS_CANCEL, PROGRESS_QUIET, PROGRESS_STOP,
};
use windows_sys::core::{BOOL, HRESULT};

use crate::common::{deploy, export, load_service, module, pattern, size_u32, stamp, text};
use crate::twins::BEFORE;

/// Three chunks of the engine's 1 MiB, the last one short.
const LARGE: usize = (2 << 20) + 3;
const EXISTING_CREATION: u64 = 0x01DA_7777_8888_9999;

/// A file in each output directory, copied onto package entries.
const STAND_IN: &str = "stand-in.txt";

fn items() -> Vec<Item> {
    vec![
        file("plain.txt", b"plain data"),
        file("readonly.txt", b"read-only data").with_attributes(ARCHIVE | READONLY),
        file("hidden.txt", b"hidden data").with_attributes(ARCHIVE | HIDDEN),
        file("unindexed.txt", b"unindexed data").with_attributes(ARCHIVE | NOT_CONTENT_INDEXED),
        file("empty.txt", b""),
        file("large.bin", &pattern(LARGE)),
        dir("data"),
        file(r"data\child.txt", b"child data"),
    ]
}

fn existing(path: &Path, attributes: u32) {
    fs::write(path, b"the old destination").unwrap();
    stamp(path, EXISTING_CREATION, attributes);
}

#[derive(Debug, PartialEq, Eq)]
struct Destination {
    data: Contents,
    attributes: u32,
    /// `None` for a time of the copy itself.
    creation: Option<u64>,
    last_write: Option<u64>,
}

/// The length and FNV-1a hash of a file's data.
#[derive(Debug, PartialEq, Eq)]
struct Contents(usize, u64);

impl Contents {
    fn of(data: &[u8]) -> Self {
        let hash = data.iter().fold(0xCBF2_9CE4_8422_2325_u64, |hash, &byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01B3)
        });
        Self(data.len(), hash)
    }
}

fn known(time: u64) -> Option<u64> {
    [CREATION_TIME, LAST_WRITE_TIME, EXISTING_CREATION]
        .contains(&time)
        .then_some(time)
}

fn destination(path: &Path) -> Option<Destination> {
    let metadata = fs::metadata(path).ok()?;
    Some(Destination {
        data: Contents::of(&if metadata.is_dir() {
            Vec::new()
        } else {
            fs::read(path).unwrap()
        }),
        attributes: metadata.file_attributes(),
        creation: known(metadata.creation_time()),
        last_write: known(metadata.last_write_time()),
    })
}

#[derive(Debug, PartialEq, Eq)]
struct Copied {
    result: i64,
    error: u32,
    reports: Vec<String>,
    destination: Option<Destination>,
}

fn copy_w(source: &Path, target: &Path, fail: bool) -> Copied {
    // SAFETY: SetLastError writes one thread-local value.
    unsafe { SetLastError(BEFORE) };
    // SAFETY: both paths are NUL-terminated.
    let result = unsafe {
        CopyFileW(
            wide_z(text(source)).as_ptr(),
            wide_z(text(target)).as_ptr(),
            BOOL::from(fail),
        )
    };
    copied(result.into(), Vec::new(), target)
}

fn copied(result: i64, reports: Vec<String>, target: &Path) -> Copied {
    Copied {
        result,
        error: last_error(),
        reports,
        destination: destination(target),
    }
}

/// Answers the progress reports of one copy in turn; past its answers it continues.
struct Script<A> {
    answers: Vec<A>,
    /// Sets the cancel flag while answering this report.
    cancel_at: Option<usize>,
    cancel: BOOL,
    reports: Vec<String>,
}

impl<A: Copy + Default> Script<A> {
    fn new(answers: Vec<A>) -> Self {
        Self {
            answers,
            cancel_at: None,
            cancel: 0,
            reports: Vec::new(),
        }
    }

    fn canceling(at: usize) -> Self {
        Self {
            cancel_at: Some(at),
            ..Self::new(Vec::new())
        }
    }

    fn answer(&mut self, report: String) -> A {
        let index = self.reports.len();
        self.reports.push(report);
        if self.cancel_at == Some(index) {
            self.cancel = 1;
        }
        self.answers.get(index).copied().unwrap_or_default()
    }
}

fn valid(handle: HANDLE) -> bool {
    !handle.is_null() && handle != INVALID_HANDLE_VALUE
}

/// The size the source handle reports, which the handle's owner answers.
fn size_of_file(handle: HANDLE) -> i64 {
    let mut size = -1;
    // SAFETY: the out pointer is writable; a stale handle fails.
    unsafe { GetFileSizeEx(handle, &raw mut size) };
    size
}

unsafe extern "system" fn routine(
    total: i64,
    transferred: i64,
    stream_size: i64,
    stream_transferred: i64,
    stream: u32,
    reason: u32,
    source: HANDLE,
    target: HANDLE,
    data: *const c_void,
) -> u32 {
    // SAFETY: each copy passes its own script.
    let script = unsafe { &mut *data.cast::<Script<u32>>().cast_mut() };
    script.answer(format!(
        "reason {reason} stream {stream} total {total}/{transferred} stream {stream_size}/\
         {stream_transferred} handles {} {} source size {}",
        valid(source),
        valid(target),
        size_of_file(source),
    ))
}

fn copy_ex_with(
    copy: CopyEx,
    source: &Path,
    target: &Path,
    flags: u32,
    mut script: Script<u32>,
) -> Copied {
    // SAFETY: SetLastError writes one thread-local value.
    unsafe { SetLastError(BEFORE) };
    let cancel = &raw mut script.cancel;
    // SAFETY: the paths are NUL-terminated, the routine is given its script, and the flag
    // outlives the call.
    let result = unsafe {
        copy(
            wide_z(text(source)).as_ptr(),
            wide_z(text(target)).as_ptr(),
            Some(routine),
            (&raw mut script).cast(),
            cancel,
            flags,
        )
    };
    copied(result.into(), script.reports, target)
}

type CopyEx = unsafe extern "system" fn(
    *const u16,
    *const u16,
    LPPROGRESS_ROUTINE,
    *const c_void,
    *mut BOOL,
    u32,
) -> BOOL;

unsafe extern "system" fn messages(
    message: *const COPYFILE2_MESSAGE,
    context: *const c_void,
) -> i32 {
    // SAFETY: each copy passes its own script.
    let script = unsafe { &mut *context.cast::<Script<i32>>().cast_mut() };
    // SAFETY: the copy passes a message of the type it names.
    let message = unsafe { &*message };
    let info = &message.Info;
    let report = match message.Type {
        COPYFILE2_CALLBACK_CHUNK_STARTED => {
            // SAFETY: the message holds the member of its type.
            let m = unsafe { info.ChunkStarted };
            format!(
                "chunk started {} {}: {} of {}/{} handles {} {} source size {}",
                m.dwStreamNumber,
                m.uliChunkNumber,
                m.uliChunkSize,
                m.uliStreamSize,
                m.uliTotalFileSize,
                valid(m.hSourceFile),
                valid(m.hDestinationFile),
                size_of_file(m.hSourceFile),
            )
        }
        COPYFILE2_CALLBACK_CHUNK_FINISHED => {
            // SAFETY: the message holds the member of its type.
            let m = unsafe { info.ChunkFinished };
            format!(
                "chunk finished {} {} flags {}: {} of {}/{} total {}/{} handles {} {}",
                m.dwStreamNumber,
                m.uliChunkNumber,
                m.dwFlags,
                m.uliChunkSize,
                m.uliStreamSize,
                m.uliStreamBytesTransferred,
                m.uliTotalFileSize,
                m.uliTotalBytesTransferred,
                valid(m.hSourceFile),
                valid(m.hDestinationFile),
            )
        }
        COPYFILE2_CALLBACK_STREAM_STARTED => {
            // SAFETY: the message holds the member of its type.
            let m = unsafe { info.StreamStarted };
            format!(
                "stream started {}: {}/{} handles {} {} source size {}",
                m.dwStreamNumber,
                m.uliStreamSize,
                m.uliTotalFileSize,
                valid(m.hSourceFile),
                valid(m.hDestinationFile),
                size_of_file(m.hSourceFile),
            )
        }
        COPYFILE2_CALLBACK_STREAM_FINISHED => {
            // SAFETY: the message holds the member of its type.
            let m = unsafe { info.StreamFinished };
            format!(
                "stream finished {}: {}/{} total {}/{} handles {} {}",
                m.dwStreamNumber,
                m.uliStreamSize,
                m.uliStreamBytesTransferred,
                m.uliTotalFileSize,
                m.uliTotalBytesTransferred,
                valid(m.hSourceFile),
                valid(m.hDestinationFile),
            )
        }
        COPYFILE2_CALLBACK_ERROR => {
            // SAFETY: the message holds the member of its type.
            let m = unsafe { info.Error };
            format!(
                "error phase {} stream {} {:#x} chunk {}: {}/{} total {}/{}",
                m.CopyPhase,
                m.dwStreamNumber,
                m.hrFailure,
                m.uliChunkNumber,
                m.uliStreamSize,
                m.uliStreamBytesTransferred,
                m.uliTotalFileSize,
                m.uliTotalBytesTransferred,
            )
        }
        other => format!("message {other}"),
    };
    script.answer(report)
}

type Copy2 = unsafe extern "system" fn(
    *const u16,
    *const u16,
    *const COPYFILE2_EXTENDED_PARAMETERS,
) -> HRESULT;

fn copy_2_with(
    copy: Copy2,
    source: &Path,
    target: &Path,
    flags: u32,
    mut script: Script<i32>,
    adjust: impl FnOnce(&mut COPYFILE2_EXTENDED_PARAMETERS_V2),
) -> Copied {
    let mut parameters = COPYFILE2_EXTENDED_PARAMETERS_V2 {
        dwSize: size_u32::<COPYFILE2_EXTENDED_PARAMETERS>(),
        dwCopyFlags: flags,
        pfCancel: &raw mut script.cancel,
        pProgressRoutine: Some(messages),
        pvCallbackContext: (&raw mut script).cast(),
        ..COPYFILE2_EXTENDED_PARAMETERS_V2::default()
    };
    adjust(&mut parameters);
    // SAFETY: SetLastError writes one thread-local value.
    unsafe { SetLastError(BEFORE) };
    // SAFETY: the paths are NUL-terminated and the parameters, which hold the routine's script
    // and the flag, outlive the call.
    let result = unsafe {
        copy(
            wide_z(text(source)).as_ptr(),
            wide_z(text(target)).as_ptr(),
            (&raw const parameters).cast(),
        )
    };
    copied(result.into(), script.reports, target)
}

fn copy_2(source: &Path, target: &Path, flags: u32, script: Script<i32>) -> Copied {
    copy_2_with(CopyFile2, source, target, flags, script, |_| {})
}

struct Copies<'a> {
    root: &'a Path,
    out: &'a Path,
}

type Cases = Vec<(&'static str, Copied)>;

fn answering<A: Copy + Default>(answers: &[A]) -> Script<A> {
    Script::new(answers.to_vec())
}

impl Copies<'_> {
    fn source(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn target(&self, name: &str) -> PathBuf {
        self.out.join(name)
    }

    fn file(&self, source: &str, target: &str, fail: bool) -> Copied {
        copy_w(&self.source(source), &self.target(target), fail)
    }

    fn ex(&self, source: &str, target: &str, flags: u32, script: Script<u32>) -> Copied {
        let (source, target) = (self.source(source), self.target(target));
        copy_ex_with(CopyFileExW, &source, &target, flags, script)
    }

    fn two(&self, source: &str, target: &str, flags: u32, script: Script<i32>) -> Copied {
        copy_2(&self.source(source), &self.target(target), flags, script)
    }

    fn two_v2(&self, source: &str, target: &str, flags_v2: u32) -> Copied {
        let (source, target) = (self.source(source), self.target(target));
        copy_2_with(
            CopyFile2,
            &source,
            &target,
            0,
            answering(&[]),
            |parameters| {
                parameters.dwSize = size_u32::<COPYFILE2_EXTENDED_PARAMETERS_V2>();
                parameters.dwCopyFlagsV2 = flags_v2;
            },
        )
    }

    fn all(&self) -> Cases {
        for (name, attributes) in [
            ("exists.txt", ARCHIVE),
            ("replaced.txt", ARCHIVE | NOT_CONTENT_INDEXED),
            ("read-only.txt", ARCHIVE | READONLY),
            ("hidden-old.txt", ARCHIVE | HIDDEN),
            ("hidden-new.txt", ARCHIVE | HIDDEN),
            ("flagged.txt", ARCHIVE),
            ("exists-2.txt", ARCHIVE),
            ("replaced-2.txt", ARCHIVE),
            ("canceled-over.txt", ARCHIVE),
        ] {
            existing(&self.target(name), attributes);
        }
        fs::write(self.target(STAND_IN), b"a file beside the deployment").unwrap();
        let mut cases = self.files();
        cases.extend(self.progress());
        cases.extend(self.copy_2());
        cases.extend(self.bindings());
        cases
    }

    fn files(&self) -> Cases {
        let stand_in = self.target(STAND_IN);
        let entry = self.source("readonly.txt");
        let directory = self.source("data");
        let missing = self.target("none.txt");
        vec![
            ("plain", self.file("plain.txt", "plain.txt", true)),
            ("read-only", self.file("readonly.txt", "readonly.txt", true)),
            ("hidden", self.file("hidden.txt", "hidden.txt", true)),
            (
                "unindexed",
                self.file("unindexed.txt", "unindexed.txt", true),
            ),
            ("empty", self.file("empty.txt", "empty.txt", false)),
            ("nested", self.file(r"data\child.txt", "child.txt", false)),
            ("ansi", self.ansi("plain.txt", "ansi.txt")),
            ("exists", self.file("plain.txt", "exists.txt", true)),
            ("replaced", self.file("plain.txt", "replaced.txt", false)),
            (
                "over read-only",
                self.file("plain.txt", "read-only.txt", false),
            ),
            (
                "over hidden",
                self.file("plain.txt", "hidden-old.txt", false),
            ),
            (
                "hidden over hidden",
                self.file("hidden.txt", "hidden-new.txt", false),
            ),
            ("directory", self.file("data", "directory.txt", false)),
            ("missing", self.file("missing.txt", "missing.txt", false)),
            (
                "through a file",
                self.file(r"plain.txt\x", "through.txt", false),
            ),
            (
                "trailing separator",
                self.file(r"plain.txt\", "trailing.txt", false),
            ),
            ("onto a directory", self.file("plain.txt", "", false)),
            ("into nothing", self.file("plain.txt", r"none\x.txt", false)),
            ("onto itself", copy_w(&entry, &entry, false)),
            ("onto an entry", copy_w(&stand_in, &entry, false)),
            ("onto an entry, failing", copy_w(&stand_in, &entry, true)),
            (
                "onto a directory entry",
                copy_w(&stand_in, &directory, true),
            ),
            ("missing onto an entry", copy_w(&missing, &entry, true)),
        ]
    }

    fn ansi(&self, source: &str, target: &str) -> Copied {
        let target = self.target(target);
        // SAFETY: SetLastError writes one thread-local value.
        unsafe { SetLastError(BEFORE) };
        // SAFETY: both paths are NUL-terminated.
        let result = unsafe {
            CopyFileA(
                ascii_z(text(&self.source(source))).as_ptr(),
                ascii_z(text(&target)).as_ptr(),
                1,
            )
        };
        copied(result.into(), Vec::new(), &target)
    }

    fn progress(&self) -> Cases {
        let (large, plain) = ("large.bin", "plain.txt");
        let fail = COPY_FILE_FAIL_IF_EXISTS;
        let directory = COPY_FILE_DIRECTORY;
        vec![
            (
                "progress",
                self.ex(large, "progress.bin", 0, answering(&[])),
            ),
            (
                "nothing",
                self.ex("empty.txt", "nothing.txt", 0, answering(&[])),
            ),
            (
                "cancel",
                self.ex(large, "cancel.bin", 0, answering(&[0, PROGRESS_CANCEL])),
            ),
            (
                "cancel over",
                self.ex(large, "canceled-over.txt", 0, answering(&[PROGRESS_CANCEL])),
            ),
            (
                "stop first",
                self.ex(large, "stop-first.bin", 0, answering(&[PROGRESS_STOP])),
            ),
            (
                "stop later",
                self.ex(large, "stop-later.bin", 0, answering(&[0, PROGRESS_STOP])),
            ),
            (
                "quiet",
                self.ex(large, "quiet.bin", 0, answering(&[0, PROGRESS_QUIET])),
            ),
            (
                "cancel flag",
                self.ex(large, "flag.bin", 0, Script::canceling(1)),
            ),
            (
                "cancel flag first",
                self.ex(plain, "flag-first.txt", 0, Script::canceling(0)),
            ),
            (
                "invalid flag",
                self.ex(large, "invalid.bin", 0x10, answering(&[])),
            ),
            (
                "fail-if-exists flag",
                self.ex(large, "flagged.txt", fail, answering(&[])),
            ),
            (
                "directory flag",
                self.ex(plain, "directory-flag.txt", directory, answering(&[])),
            ),
        ]
    }

    fn copy_2(&self) -> Cases {
        let large = "large.bin";
        let fail = COPY_FILE_FAIL_IF_EXISTS;
        let (cancel, stop, quiet) = (
            COPYFILE2_PROGRESS_CANCEL,
            COPYFILE2_PROGRESS_STOP,
            COPYFILE2_PROGRESS_QUIET,
        );
        let (stand_in, entry) = (self.target(STAND_IN), self.source("readonly.txt"));
        let onto_entry = copy_2(&stand_in, &entry, 0, answering(&[]));
        let (source, target) = (self.source(large), self.target("copy-2-size.bin"));
        let unknown_size = copy_2_with(CopyFile2, &source, &target, 0, answering(&[]), |size| {
            size.dwSize = 4;
        });
        vec![
            ("copy 2", self.two(large, "copy-2.bin", 0, answering(&[]))),
            (
                "copy 2 nothing",
                self.two("empty.txt", "copy-2-nothing.txt", 0, answering(&[])),
            ),
            (
                "copy 2 exists",
                self.two(large, "exists-2.txt", fail, answering(&[])),
            ),
            (
                "copy 2 replaced",
                self.two("plain.txt", "replaced-2.txt", 0, answering(&[])),
            ),
            (
                "copy 2 directory",
                self.two("data", "copy-2-dir.txt", 0, answering(&[])),
            ),
            ("copy 2 onto an entry", onto_entry),
            (
                "copy 2 cancel",
                self.two(large, "2-cancel.bin", 0, answering(&[0, 0, 0, 0, cancel])),
            ),
            (
                "copy 2 end",
                self.two(
                    large,
                    "2-end.bin",
                    0,
                    answering(&[0, 0, 0, 0, 0, 0, 0, cancel]),
                ),
            ),
            (
                "copy 2 stop",
                self.two(large, "copy-2-stop.bin", 0, answering(&[stop])),
            ),
            (
                "copy 2 quiet",
                self.two(large, "copy-2-quiet.bin", 0, answering(&[0, quiet])),
            ),
            (
                "copy 2 flag",
                self.two(large, "copy-2-flag.bin", 0, Script::canceling(4)),
            ),
            (
                "copy 2 version 2",
                self.two_v2(large, "copy-2-v2.bin", COPY_FILE2_V2_DONT_COPY_JUNCTIONS),
            ),
            ("copy 2 unknown size", unknown_size),
            (
                "copy 2 invalid",
                self.two(large, "copy-2-invalid.bin", 0x4000_0000, answering(&[])),
            ),
            (
                "copy 2 invalid version 2",
                self.two_v2(large, "copy-2-v2-flag.bin", 4),
            ),
        ]
    }

    /// Callers that bind no import: Rust's `fs::copy` calls `CopyFileExW` with a progress routine,
    /// .NET's `File.Copy` binds `kernel32!CopyFileExW` at run time, and others bind an API set.
    fn bindings(&self) -> Cases {
        let (kernel32, api_set) = (
            module("kernel32.dll"),
            module("api-ms-win-core-file-l2-1-0.dll"),
        );
        // SAFETY: each type below is the signature of its export.
        let dynamic_ex: CopyEx = unsafe { export(kernel32, c"CopyFileExW") }.unwrap();
        // SAFETY: as above.
        let dynamic_2: Copy2 = unsafe { export(api_set, c"CopyFile2") }.unwrap();
        let (large, plain) = (self.source("large.bin"), self.source("plain.txt"));
        let std_target = self.target("std.bin");
        let std = fs::copy(&large, &std_target);
        let std = Copied {
            result: std.map_or_else(
                |error| -i64::from(error.raw_os_error().unwrap()),
                |size| i64::try_from(size).unwrap(),
            ),
            error: 0,
            reports: Vec::new(),
            destination: destination(&std_target),
        };
        let (ex_target, two_target) = (self.target("dynamic.bin"), self.target("dynamic-2.txt"));
        let ex = copy_ex_with(dynamic_ex, &large, &ex_target, 0, answering(&[]));
        let two = copy_2_with(dynamic_2, &plain, &two_target, 0, answering(&[]), |_| {});
        vec![
            ("std", std),
            ("bound CopyFileExW", ex),
            ("bound CopyFile2", two),
        ]
    }
}

struct Deployment {
    root: PathBuf,
    out: PathBuf,
}

fn twins(scratch: &Scratch) -> (Deployment, Deployment, &'static FileService) {
    let disk = Deployment {
        root: scratch.dir("disk"),
        out: scratch.dir("disk-out"),
    };
    deploy(&disk.root, &items());
    let packaged = Deployment {
        root: scratch.dir("packaged"),
        out: scratch.dir("packaged-out"),
    };
    let service = load_service(&packaged.root, &items());
    (disk, packaged, service)
}

pub(crate) fn like_disk() {
    let scratch = Scratch::new("copy");
    let (disk, packaged, service) = twins(&scratch);
    let on_disk = Copies {
        root: &disk.root,
        out: &disk.out,
    }
    .all();
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let from_package = Copies {
        root: &packaged.root,
        out: &packaged.out,
    }
    .all();
    hooks.restore().expect("restoring the hooks failed");
    assert_eq!(on_disk.len(), from_package.len());
    for ((name, disk), (_, package)) in on_disk.iter().zip(&from_package) {
        assert_eq!(package, disk, "{name}");
    }
}

/// What has no disk equivalent: the package refuses to be a copy's destination even where the
/// deployed file could be replaced, a pause leaves nothing to resume, and a directory copy and
/// undocumented flags are unsupported.
pub(crate) fn package_only() {
    let scratch = Scratch::new("copy-package");
    let (_, packaged, service) = twins(&scratch);
    let root = |name: &str| packaged.root.join(name);
    let out = |name: &str| packaged.out.join(name);
    // A disk file the package entry shadows; no copy may reach it.
    fs::write(root("plain.txt"), b"shadowed").unwrap();
    let stand_in = out(STAND_IN);
    fs::write(&stand_in, b"a file beside the deployment").unwrap();
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let replaced = copy_w(&stand_in, &root("plain.txt"), false);
    let kept = copy_w(&stand_in, &root("plain.txt"), true);
    let paused = copy_2(
        &root("large.bin"),
        &out("paused.bin"),
        0,
        answering(&[0, COPYFILE2_PROGRESS_PAUSE]),
    );
    let directory = copy_2(
        &root("data"),
        &out("data"),
        COPY_FILE_DIRECTORY,
        answering(&[]),
    );
    let undocumented = copy_2(
        &root("plain.txt"),
        &out("undocumented.txt"),
        0x10,
        answering(&[]),
    );
    hooks.restore().expect("restoring the hooks failed");

    assert_eq!((replaced.result, replaced.error), (0, ERROR_ACCESS_DENIED));
    assert_eq!((kept.result, kept.error), (0, ERROR_FILE_EXISTS));
    assert_eq!(fs::read(root("plain.txt")).unwrap(), b"shadowed");
    assert_eq!(
        (paused.result, paused.error),
        (0x8007_0BEA_u32.cast_signed().into(), ERROR_REQUEST_PAUSED)
    );
    assert_eq!(paused.reports.len(), 3, "{:#?}", paused.reports);
    assert_eq!(paused.destination, None);
    for unsupported in [directory, undocumented] {
        assert_eq!(
            (unsupported.result, unsupported.error),
            (0x8007_0032_u32.cast_signed().into(), ERROR_NOT_SUPPORTED)
        );
        assert_eq!(unsupported.destination, None);
    }
}
