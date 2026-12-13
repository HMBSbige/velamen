//! A view mapped while the bootstrap loads the inner module, which the hook does not fill, stays
//! the application's: mapping it reads nothing in it and changes neither its pages nor the
//! thread's last error, as the same call does without the hook. The inner module's `DllMain`
//! maps the views, while the hook is installed.

use std::env;
use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::ptr;
use std::sync::{Mutex, OnceLock, PoisonError};

use velamen_testkit::child::Child;
use velamen_testkit::{Scratch, last_error};
use windows_sys::Wdk::System::Memory::{NtMapViewOfSection, NtUnmapViewOfSection, ViewShare};
use windows_sys::Win32::Foundation::{
    DuplicateHandle, GENERIC_EXECUTE, GENERIC_READ, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    NTSTATUS, SetLastError,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ, PAGE_EXECUTE_WRITECOPY,
    PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, SEC_IMAGE, VirtualQuery,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, GetCurrentProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_VM_OPERATION,
};

use crate::common;

pub(crate) const UNTOUCHED: &str = "views_untouched";
pub(crate) const LAST_ERROR: &str = "views_last_error";
const INNER: &str = "VELAMEN_TEST_VIEWS_INNER";
/// The identifier of the process [`last_error_child`] maps into.
const OTHER: &str = "VELAMEN_TEST_VIEWS_OTHER";
/// The address of the function the inner module's `DllMain` calls, in decimal.
const DURING_LOAD: &str = "VELAMEN_TEST_DURING_LOAD";
/// The thread's last error before each map.
const PRESET: u32 = 0x1234;
const PAGE_SIZE: u32 = 0x1000;

const INNER_SOURCE: &str = r#"
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {
    if reason == 1
        && let Some(address) = std::env::var("VELAMEN_TEST_DURING_LOAD")
            .ok()
            .and_then(|address| address.parse::<usize>().ok())
    {
        let during_load: extern "system" fn() = unsafe { std::mem::transmute(address) };
        during_load();
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn velamen_runtime_main(_: *const u8) -> u32 {
    7
}
"#;

/// What [`during_load`] runs, and what that saw.
static OBSERVE: OnceLock<Box<dyn Fn() -> Vec<String> + Send + Sync>> = OnceLock::new();
static OBSERVED: Mutex<Vec<String>> = Mutex::new(Vec::new());

#[test]
fn views_mapped_while_the_bootstrap_loads_are_left_untouched() {
    run(UNTOUCHED, None);
}

#[test]
fn mapping_a_view_while_the_bootstrap_loads_keeps_the_last_error() {
    let other = Suspended::start();
    run(LAST_ERROR, Some(other.0.id()));
}

fn run(case: &str, other: Option<u32>) {
    let scratch = Scratch::new(case);
    let inner = build_inner(&scratch);
    let child = common::with_artifacts(Child::new(case), &scratch.dir("temp")).env(INNER, inner);
    match other {
        Some(other) => child.env(OTHER, other.to_string()),
        None => child,
    }
    .run();
}

pub(crate) fn untouched_child() {
    let data = pagefile_section();
    let limited = duplicate(current_process(), PROCESS_VM_OPERATION);
    observe_while_loading(
        move || {
            [
                ("without access", PAGE_NOACCESS, current_process()),
                ("guarded", PAGE_READONLY | PAGE_GUARD, current_process()),
                (
                    "without access through a handle with only PROCESS_VM_OPERATION",
                    PAGE_NOACCESS,
                    limited.as_raw_handle(),
                ),
                (
                    "guarded through a handle with only PROCESS_VM_OPERATION",
                    PAGE_READONLY | PAGE_GUARD,
                    limited.as_raw_handle(),
                ),
            ]
            .into_iter()
            .map(|(label, protection, process)| {
                let view = View::map(&data, process, protection);
                format!(
                    "{label}: status {:#x}, page {:x?}",
                    view.status,
                    view.page()
                )
            })
            .collect()
        },
        |line| line.contains(": status 0x0, page (1000, "),
    );
}

pub(crate) fn last_error_child() {
    let other: u32 = env::var(OTHER)
        .expect("the child has no other process")
        .parse()
        .expect("a process identifier");
    let here_limited = duplicate(current_process(), PROCESS_VM_OPERATION);
    let other_query = open(
        other,
        PROCESS_VM_OPERATION | PROCESS_QUERY_LIMITED_INFORMATION,
    );
    let other_limited = open(other, PROCESS_VM_OPERATION);
    let data = pagefile_section();
    let system = env::var_os("SystemRoot").expect("SystemRoot is set");
    let image = image_section(&Path::new(&system).join(r"System32\version.dll"));
    observe_while_loading(
        move || {
            [
                ("a data view here", &data, current_process(), PAGE_READWRITE),
                (
                    "a data view here through a handle with only PROCESS_VM_OPERATION",
                    &data,
                    here_limited.as_raw_handle(),
                    PAGE_READWRITE,
                ),
                (
                    "an image view here",
                    &image,
                    current_process(),
                    PAGE_EXECUTE_WRITECOPY,
                ),
                (
                    "a data view in another process through a handle with query access",
                    &data,
                    other_query.as_raw_handle(),
                    PAGE_READWRITE,
                ),
                (
                    "a data view in another process through a handle without query access",
                    &data,
                    other_limited.as_raw_handle(),
                    PAGE_READWRITE,
                ),
                (
                    "a data view here without access",
                    &data,
                    current_process(),
                    PAGE_NOACCESS,
                ),
            ]
            .into_iter()
            .map(|(label, section, process, protection)| {
                let view = View::map(section, process, protection);
                let observed = format!(
                    "{label}: mapped {}, last error {:#x}",
                    view.status >= 0,
                    view.last_error
                );
                eprintln!("{observed}");
                observed
            })
            .collect()
        },
        |line| line.ends_with(&format!(": mapped true, last error {PRESET:#x}")),
    );
}

/// Runs `observe` as Windows answers, where each line must be what `expected` accepts, then from
/// the inner module's `DllMain` while the bootstrap loads it, and compares.
fn observe_while_loading(
    observe: impl Fn() -> Vec<String> + Send + Sync + 'static,
    expected: impl Fn(&str) -> bool,
) {
    let (function, _) = common::child_artifacts();
    let inner = fs::read(env::var_os(INNER).expect("the child has no inner module"))
        .expect("reading the inner module failed");
    let folder = observe();
    assert!(
        !folder.is_empty() && folder.iter().all(|line| expected(line)),
        "Windows itself answered otherwise: {folder:#?}"
    );
    assert!(OBSERVE.set(Box::new(observe)).is_ok(), "observed twice");
    let during_load: extern "system" fn() = during_load;
    // SAFETY: no other thread of this child reads or writes the environment.
    unsafe { env::set_var(DURING_LOAD, (during_load as usize).to_string()) };
    let outcome = common::invoke(function, &inner, "views.dll", 0, common::main_image_base());
    assert_eq!(outcome.value, 7, "the bootstrap failed");
    let packed = OBSERVED.lock().unwrap_or_else(PoisonError::into_inner);
    assert_eq!(*packed, folder);
}

extern "system" fn during_load() {
    let observed = OBSERVE.get().map_or_default(|observe| observe());
    *OBSERVED.lock().unwrap_or_else(PoisonError::into_inner) = observed;
}

fn build_inner(scratch: &Scratch) -> PathBuf {
    let source = scratch.write("views.rs", INNER_SOURCE.as_bytes());
    let dll = scratch.path("views.dll");
    let output = Command::new(common::rustc())
        .args(["--edition", "2024", "--crate-type", "cdylib", "-C"])
        .arg("target-feature=+crt-static")
        .arg("-o")
        .arg(&dll)
        .arg(&source)
        .output()
        .expect("running rustc failed");
    assert!(
        output.status.success(),
        "rustc could not build the inner module: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    dll
}

/// A suspended copy of this test binary, the other process of [`last_error_child`]; ended when
/// dropped, also when the child that maps into it faulted.
struct Suspended(process::Child);

impl Suspended {
    fn start() -> Self {
        let child = Command::new(env::current_exe().expect("this test binary"))
            .creation_flags(CREATE_SUSPENDED)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("starting a suspended process failed");
        Self(child)
    }
}

impl Drop for Suspended {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A view mapped through the native function from a last error of [`PRESET`]; unmapped when
/// dropped.
struct View {
    process: HANDLE,
    base: *mut c_void,
    status: NTSTATUS,
    last_error: u32,
}

impl View {
    fn map(section: &OwnedHandle, process: HANDLE, protection: u32) -> Self {
        let mut base = ptr::null_mut();
        let mut size = 0;
        // SAFETY: SetLastError writes one thread-local value.
        unsafe { SetLastError(PRESET) };
        // SAFETY: the outputs are writable; Windows checks the handles and the protection.
        let status = unsafe {
            NtMapViewOfSection(
                section.as_raw_handle(),
                process,
                &raw mut base,
                0,
                0,
                ptr::null_mut(),
                &raw mut size,
                ViewShare,
                0,
                protection,
            )
        };
        // SAFETY: GetLastError reads one thread-local value.
        let last_error = unsafe { GetLastError() };
        Self {
            process,
            base,
            status,
            last_error,
        }
    }

    /// The state and protection of the first page of a view in this process.
    fn page(&self) -> (u32, u32) {
        let mut info = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: `info` is writable for the size passed.
        let written = unsafe {
            VirtualQuery(
                self.base,
                &raw mut info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        assert_ne!(written, 0, "VirtualQuery failed: {}", last_error());
        (info.State, info.Protect)
    }
}

impl Drop for View {
    fn drop(&mut self) {
        if self.status >= 0 {
            // SAFETY: the view was mapped into `process` and nothing refers to it any more.
            unsafe { NtUnmapViewOfSection(self.process, self.base) };
        }
    }
}

fn current_process() -> HANDLE {
    // SAFETY: GetCurrentProcess has no preconditions.
    unsafe { GetCurrentProcess() }
}

/// A handle to the process `id` with only `access`.
fn open(id: u32, access: u32) -> OwnedHandle {
    // SAFETY: OpenProcess only reads its arguments.
    let process = unsafe { OpenProcess(access, 0, id) };
    assert!(!process.is_null(), "OpenProcess failed: {}", last_error());
    // SAFETY: the handle is new and owned here.
    unsafe { OwnedHandle::from_raw_handle(process) }
}

/// A handle to `process` with only `access`.
fn duplicate(process: HANDLE, access: u32) -> OwnedHandle {
    let mut handle = ptr::null_mut();
    // SAFETY: `process` is a process handle of this process, and `handle` is writable.
    let duplicated = unsafe {
        DuplicateHandle(
            current_process(),
            process,
            current_process(),
            &raw mut handle,
            access,
            0,
            0,
        )
    };
    assert_ne!(duplicated, 0, "DuplicateHandle failed: {}", last_error());
    // SAFETY: the handle is new and owned here.
    unsafe { OwnedHandle::from_raw_handle(handle) }
}

/// A section of one page backed by the paging file, which allows every view protection.
fn pagefile_section() -> OwnedHandle {
    // SAFETY: no file, attributes or name are passed.
    let section = unsafe {
        CreateFileMappingW(
            INVALID_HANDLE_VALUE,
            ptr::null(),
            PAGE_READWRITE,
            0,
            PAGE_SIZE,
            ptr::null(),
        )
    };
    assert!(
        !section.is_null(),
        "CreateFileMappingW failed: {}",
        last_error()
    );
    // SAFETY: the handle is new and owned here.
    unsafe { OwnedHandle::from_raw_handle(section) }
}

/// An image section of `path`, as the loader creates one.
fn image_section(path: &Path) -> OwnedHandle {
    let file = OpenOptions::new()
        .access_mode(GENERIC_READ | GENERIC_EXECUTE)
        .open(path)
        .expect("opening the image failed");
    // SAFETY: the file handle is open for the call, and no attributes or name are passed.
    let section = unsafe {
        CreateFileMappingW(
            file.as_raw_handle(),
            ptr::null(),
            PAGE_EXECUTE_READ | SEC_IMAGE,
            0,
            0,
            ptr::null(),
        )
    };
    assert!(
        !section.is_null(),
        "CreateFileMappingW failed: {}",
        last_error()
    );
    // SAFETY: the handle is new and owned here.
    unsafe { OwnedHandle::from_raw_handle(section) }
}
