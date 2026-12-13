//! A view the hook does not fill stays the application's: mapping it reads nothing in it and
//! changes neither its pages nor the thread's last error, as the same call does without the hook.

use std::env;
use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{self, Command, Stdio};
use std::ptr;
use std::slice;

use velamen_pe::PeFile;
use velamen_runtime::load::{PlaceholderSet, install};
use velamen_testkit::child::Child;
use velamen_testkit::last_error;
use windows_sys::Wdk::System::Memory::{NtMapViewOfSection, NtUnmapViewOfSection, ViewShare};
use windows_sys::Win32::Foundation::{
    DuplicateHandle, GENERIC_EXECUTE, GENERIC_READ, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    NTSTATUS, STATUS_SUCCESS, SetLastError,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, SEC_IMAGE,
    VirtualQuery,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, GetCurrentProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_VM_OPERATION,
};

use super::common;

/// The prefix of this module's child cases.
pub(crate) const PREFIX: &str = "views_";
/// The identifier of the process [`keeps_last_error`] maps into.
const OTHER: &str = "VELAMEN_TEST_VIEWS_OTHER";
/// The thread's last error before each map.
const PRESET: u32 = 0x1234;
const PAGE_SIZE: usize = 0x1000;

/// A read of the view's page by the hook faults.
#[test]
fn a_view_without_access_is_left_untouched() {
    Child::new("views_no_access").run();
}

/// A read of the view's page by the hook raises the guard-page exception and clears the guard.
#[test]
fn a_guarded_view_keeps_its_guard() {
    Child::new("views_guard").run();
}

#[test]
fn views_through_a_handle_with_only_vm_operation_are_left_untouched() {
    for case in ["views_no_access_vm_operation", "views_guard_vm_operation"] {
        Child::new(case).run();
    }
}

#[test]
fn mapping_a_view_keeps_the_last_error() {
    let other = Suspended::start();
    Child::new("views_last_error")
        .env(OTHER, other.0.id().to_string())
        .run();
}

#[test]
fn a_placeholder_mapped_through_a_handle_with_only_vm_operation_is_filled() {
    let (_scratch, dll) = common::minimal_dll();
    let real = fs::read(&dll).expect("reading the module failed");
    let file = PeFile::parse(&real).expect("the module is a PE image");
    let header = file.optional_header();
    let headers = usize::try_from(header.size_of_headers).expect("SizeOfHeaders");
    let size = usize::try_from(header.size_of_image).expect("SizeOfImage");
    let image_base = file.header_offsets().image_base(header.kind);

    let _lock = super::load_lock();
    install().expect("installing the NtMapViewOfSection hook failed");
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let placeholder = placeholders
        .add(Path::new("minimal.dll"), &dll)
        .expect("creating the placeholder failed");
    let section = image_section(&placeholder);
    let limited = duplicate(current_process(), PROCESS_VM_OPERATION);
    // The status of the map, whether the view holds the real headers, and its pages.
    let mapped = |process| {
        let view = View::map(&section, process, PAGE_EXECUTE_WRITECOPY);
        if view.status < 0 {
            return (view.status, false, Vec::new());
        }
        // The real headers, which the fill gives the base the view has.
        let mut expected = real[..headers].to_vec();
        expected[image_base..image_base + 8].copy_from_slice(&(view.base as u64).to_le_bytes());
        (
            view.status,
            view.bytes(headers) == expected,
            view.pages(size),
        )
    };
    let pseudo = mapped(current_process());
    let through_limited = mapped(limited.as_raw_handle());
    // Before the assertions: a failed one would leave the placeholder directory behind.
    drop(section);
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
    assert!(
        pseudo.0 >= 0 && pseudo.1,
        "the placeholder mapped through the pseudo handle was not filled: {:#x}",
        pseudo.0
    );
    assert_eq!(
        through_limited, pseudo,
        "the placeholder mapped through a handle with only PROCESS_VM_OPERATION differs"
    );
}

pub(crate) fn child(case: &str) {
    match case {
        "no_access" => untouched(PAGE_NOACCESS, false),
        "guard" => untouched(PAGE_READONLY | PAGE_GUARD, false),
        "no_access_vm_operation" => untouched(PAGE_NOACCESS, true),
        "guard_vm_operation" => untouched(PAGE_READONLY | PAGE_GUARD, true),
        "last_error" => keeps_last_error(),
        other => panic!("unknown views case {other}"),
    }
}

/// Maps a view with `protection` into this process, through a handle with only
/// `PROCESS_VM_OPERATION` where `limited`: first as Windows does, then through the hook.
fn untouched(protection: u32, limited: bool) {
    let section = pagefile_section();
    let handle = limited.then(|| duplicate(current_process(), PROCESS_VM_OPERATION));
    let process = handle
        .as_ref()
        .map_or_else(current_process, AsRawHandle::as_raw_handle);
    let mapped = || {
        let view = View::map(&section, process, protection);
        (view.status, view.page(0))
    };
    let folder = mapped();
    assert_eq!(
        folder,
        (STATUS_SUCCESS, (MEM_COMMIT, protection)),
        "Windows maps the view so"
    );
    install().expect("installing the NtMapViewOfSection hook failed");
    assert_eq!(mapped(), folder, "the hook changed the map");
}

fn keeps_last_error() {
    let other: u32 = env::var(OTHER)
        .expect("the child has no other process")
        .parse()
        .expect("a process identifier");
    let here = current_process();
    let here_limited = duplicate(here, PROCESS_VM_OPERATION);
    let other_query = open(
        other,
        PROCESS_VM_OPERATION | PROCESS_QUERY_LIMITED_INFORMATION,
    );
    let other_limited = open(other, PROCESS_VM_OPERATION);
    let data = pagefile_section();
    let system = env::var_os("SystemRoot").expect("SystemRoot is set");
    let image = image_section(&Path::new(&system).join(r"System32\version.dll"));
    let cases = [
        ("a data view here", &data, here, PAGE_READWRITE),
        (
            "a data view here through a handle with only PROCESS_VM_OPERATION",
            &data,
            here_limited.as_raw_handle(),
            PAGE_READWRITE,
        ),
        ("an image view here", &image, here, PAGE_EXECUTE_WRITECOPY),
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
            here,
            PAGE_NOACCESS,
        ),
    ];
    let observe = || -> Vec<(&str, bool, u32)> {
        cases
            .iter()
            .map(|&(label, section, process, protection)| {
                let view = View::map(section, process, protection);
                eprintln!(
                    "{label}: status {:#x}, last error {:#x}",
                    view.status, view.last_error
                );
                (label, view.status >= 0, view.last_error)
            })
            .collect()
    };
    let folder = observe();
    assert!(
        folder
            .iter()
            .all(|&(_, mapped, error)| mapped && error == PRESET),
        "Windows maps {folder:?}"
    );
    install().expect("installing the NtMapViewOfSection hook failed");
    assert_eq!(observe(), folder);
}

/// A suspended copy of this test binary, the other process of [`keeps_last_error`]; ended when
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

    /// The state and protection of the page at `offset` of a view in this process.
    fn page(&self, offset: usize) -> (u32, u32) {
        let mut info = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: `info` is writable for the size passed.
        let written = unsafe {
            VirtualQuery(
                self.base.cast::<u8>().wrapping_add(offset).cast(),
                &raw mut info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        assert_ne!(written, 0, "VirtualQuery failed: {}", last_error());
        (info.State, info.Protect)
    }

    fn pages(&self, size: usize) -> Vec<(u32, u32)> {
        (0..size)
            .step_by(PAGE_SIZE)
            .map(|offset| self.page(offset))
            .collect()
    }

    /// The first `len` bytes of a view in this process, which must be readable.
    fn bytes(&self, len: usize) -> &[u8] {
        // SAFETY: the caller reads only a readable start of the view, which lives as `self`.
        unsafe { slice::from_raw_parts(self.base.cast::<u8>(), len) }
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
            u32::try_from(PAGE_SIZE).expect("a page"),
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
