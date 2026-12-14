//! The same deployment twice in one run: on disk, and packed into a product mounted in a directory
//! of its own. A case runs on the disk deployment without the hooks, then on the packaged one with
//! them, and both must answer alike. Calls are made through the imports of this test, which the
//! hooks patch as they patch an application's.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::ptr;

use velamen_runtime::file_service::FileService;
use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::Item;
use velamen_testkit::{Scratch, last_error, utf16, utf16_le_text, wide_z};
use velamen_vfs::{access, options, share};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_BASIC_INFORMATION, FILE_INFORMATION_CLASS, FILE_OPEN, FilePositionInformation,
    NtCreateFile, NtQueryDirectoryFile, NtQueryInformationFile,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, HANDLE, INVALID_HANDLE_VALUE, OBJ_CASE_INSENSITIVE, UNICODE_STRING, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateFileW, FILE_LIST_DIRECTORY, FindClose,
    FindFirstFileW, FindNextFileW, GetFileAttributesW, GetFileInformationByHandle, OPEN_EXISTING,
    ReadFile, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::Environment::{GetCurrentDirectoryW, SetCurrentDirectoryW};
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, IO_STATUS_BLOCK_0};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows_sys::core::NTSTATUS;

use crate::common::{deploy, load_service, text};

#[link(name = "ntdll.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    pub(crate) fn NtQueryAttributesFile(
        attributes: *const OBJECT_ATTRIBUTES,
        information: *mut FILE_BASIC_INFORMATION,
    ) -> NTSTATUS;
}

pub(crate) const ALL: u32 = share::READ | share::WRITE | share::DELETE;
pub(crate) const SYNC: u32 = options::SYNCHRONOUS_IO_NONALERT;
pub(crate) const READ_ATTRIBUTES: u32 = access::FILE_READ_ATTRIBUTES | access::SYNCHRONIZE;
pub(crate) const LIST: u32 = FILE_LIST_DIRECTORY | access::SYNCHRONIZE;

/// A last error set before a call, to see whether the call sets one.
pub(crate) const BEFORE: u32 = 0x1234;

/// What each call answered, under a label without the deployment's directory.
pub(crate) type Answers = Vec<(String, String)>;

pub(crate) struct Twins {
    _scratch: Scratch,
    pub(crate) disk: PathBuf,
    pub(crate) packaged: PathBuf,
    service: &'static FileService,
}

impl Twins {
    pub(crate) fn new(items: &[Item]) -> Self {
        let scratch = Scratch::new("twins");
        let disk = scratch.dir("disk");
        deploy(&disk, items);
        let packaged = scratch.dir("packaged");
        let service = load_service(&packaged, items);
        Self {
            _scratch: scratch,
            disk,
            packaged,
            service,
        }
    }

    pub(crate) fn compare(&self, case: impl Fn(&Path) -> Answers) {
        self.compare_prepared(|_| (), |root, ()| case(root));
    }

    /// [`Self::compare`] without the answers `of_the_system` names by their label and what the
    /// disk answered: those Windows gives by the system the test runs on, not by the entry.
    pub(crate) fn compare_but(
        &self,
        case: impl Fn(&Path) -> Answers,
        of_the_system: impl Fn(&str, &str) -> bool,
    ) {
        let on_disk = case(&self.disk);
        let packaged = self.hooked(|| case(&self.packaged));
        assert_eq!(on_disk.len(), packaged.len());
        let (on_disk, packaged): (Answers, Answers) = on_disk
            .into_iter()
            .zip(packaged)
            .filter(|((label, disk), _)| !of_the_system(label, disk))
            .unzip();
        assert_alike(&on_disk, &packaged);
    }

    /// [`Self::compare`] with what `prepare` makes of each deployment before the hooks are
    /// installed, such as handles the process opened earlier.
    pub(crate) fn compare_prepared<T>(
        &self,
        prepare: impl Fn(&Path) -> T,
        case: impl Fn(&Path, T) -> Answers,
    ) {
        let on_disk = case(&self.disk, prepare(&self.disk));
        let prepared = prepare(&self.packaged);
        let packaged = self.hooked(|| case(&self.packaged, prepared));
        assert_alike(&on_disk, &packaged);
    }

    /// [`Self::compare`] for a case that does some of its steps as another process would,
    /// without the hooks: it runs the others through the function it is given.
    pub(crate) fn compare_in_steps(
        &self,
        case: impl Fn(&Path, &dyn Fn(&mut dyn FnMut())) -> Answers,
    ) {
        let on_disk = case(&self.disk, &|step| step());
        let packaged = case(&self.packaged, &|step| self.hooked(step));
        assert_alike(&on_disk, &packaged);
    }

    pub(crate) fn hooked<T>(&self, case: impl FnOnce() -> T) -> T {
        let mut hooks = RuntimeHooks::install(self.service).expect("installing the hooks failed");
        let answer = case();
        hooks.restore().expect("restoring the hooks failed");
        answer
    }
}

fn assert_alike(on_disk: &Answers, packaged: &Answers) {
    assert_eq!(on_disk.len(), packaged.len());
    let differences: Vec<String> = on_disk
        .iter()
        .zip(packaged)
        .filter(|((_, disk), (_, package))| disk != package)
        .map(|((label, disk), (_, package))| format!("{label}: disk {disk}, package {package}"))
        .collect();
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

pub(crate) fn at(root: &Path, name: &str) -> String {
    format!(r"{}\{name}", text(root))
}

pub(crate) fn win32(ok: i32) -> String {
    if ok == 0 {
        format!("error {}", last_error())
    } else {
        "ok".to_owned()
    }
}

pub(crate) fn status(status: NTSTATUS) -> String {
    if status < 0 {
        format!("status {:#010X}", status.cast_unsigned())
    } else {
        "ok".to_owned()
    }
}

/// The answer of a call through `std`.
pub(crate) fn os_answer<T>(result: io::Result<T>) -> String {
    result.map_or_else(
        |error| format!("error {}", error.raw_os_error().unwrap()),
        |_| "ok".to_owned(),
    )
}

/// The answer of a call that returns a handle, which is closed.
pub(crate) fn handle(handle: HANDLE) -> String {
    if handle == INVALID_HANDLE_VALUE {
        return format!("error {}", last_error());
    }
    // SAFETY: the handle is open, and nothing else has it.
    unsafe { CloseHandle(handle) };
    "ok".to_owned()
}

/// `CreateFileW` with every sharing mode, answered as [`handle`] answers.
pub(crate) fn create(path: &str, desired_access: u32, disposition: u32, flags: u32) -> String {
    // SAFETY: the path is NUL-terminated; the other arguments are plain values.
    handle(unsafe {
        CreateFileW(
            wide_z(path).as_ptr(),
            desired_access,
            ALL,
            ptr::null(),
            disposition,
            flags,
            ptr::null_mut(),
        )
    })
}

/// [`create`] of a new file to write.
pub(crate) fn create_new(path: &str) -> String {
    create(path, access::GENERIC_WRITE, CREATE_NEW, 0)
}

/// Opens the existing `path` with every sharing mode; it must open.
pub(crate) fn open(path: &str, desired_access: u32, flags: u32) -> HANDLE {
    // SAFETY: the path is NUL-terminated; the other arguments are plain values.
    let handle = unsafe {
        CreateFileW(
            wide_z(path).as_ptr(),
            desired_access,
            ALL,
            ptr::null(),
            OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    assert_ne!(handle, INVALID_HANDLE_VALUE, "{path}: {}", last_error());
    handle
}

pub(crate) fn close(handle: HANDLE) {
    // SAFETY: the handle is open, and nothing else has it.
    unsafe { CloseHandle(handle) };
}

/// A status block filled with a pattern no call writes.
pub(crate) fn unwritten_block() -> IO_STATUS_BLOCK {
    IO_STATUS_BLOCK {
        Anonymous: IO_STATUS_BLOCK_0 {
            Status: 0x1111_1111,
        },
        Information: 0x5A5A,
    }
}

/// What a call wrote to an [`unwritten_block`], if it wrote it.
pub(crate) fn written(block: &IO_STATUS_BLOCK) -> Option<(u32, usize)> {
    // SAFETY: both variants of the union are plain data.
    let status = unsafe { block.Anonymous.Status };
    (status != 0x1111_1111 || block.Information != 0x5A5A)
        .then_some((status.cast_unsigned(), block.Information))
}

/// A manual-reset event, set, to see whether a call resets or sets it.
pub(crate) fn set_event() -> HANDLE {
    // SAFETY: no security attributes and no name.
    let event = unsafe { CreateEventW(ptr::null(), 1, 1, ptr::null()) };
    assert!(!event.is_null(), "{}", last_error());
    event
}

pub(crate) fn is_set(event: HANDLE) -> bool {
    // SAFETY: the event is open.
    unsafe { WaitForSingleObject(event, 0) == WAIT_OBJECT_0 }
}

/// The position `FilePositionInformation` reports.
pub(crate) fn position(handle: HANDLE) -> String {
    let mut position = -1i64;
    let mut block = IO_STATUS_BLOCK::default();
    // SAFETY: the position and the status block are writable.
    let code = unsafe {
        NtQueryInformationFile(
            handle,
            &raw mut block,
            (&raw mut position).cast(),
            8,
            FilePositionInformation,
        )
    };
    format!("{} at {position}", status(code))
}

/// The file index `GetFileInformationByHandle` reports.
pub(crate) fn file_index(handle: HANDLE) -> u64 {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the structure is writable.
    let ok = unsafe { GetFileInformationByHandle(handle, &raw mut info) };
    assert_ne!(ok, 0, "{}", last_error());
    u64::from(info.nFileIndexHigh) << 32 | u64::from(info.nFileIndexLow)
}

/// What the handle of an open reads, or the error of an open that failed; closes the handle.
pub(crate) fn opened(handle: HANDLE) -> String {
    if handle == INVALID_HANDLE_VALUE {
        return format!("error {}", last_error());
    }
    let data = read(handle, 64);
    close(handle);
    data
}

pub(crate) fn attributes(path: &str) -> String {
    // SAFETY: the path is NUL-terminated.
    let attributes = unsafe { GetFileAttributesW(wide_z(path).as_ptr()) };
    if attributes == u32::MAX {
        format!("error {}", last_error())
    } else {
        "ok".to_owned()
    }
}

/// Whether `name` is an entry another process made in a deployment: something on the host,
/// such as its virus scanner, creates `<NAME IN UPPER CASE>.tmp` for a moment beside a file
/// that is written, replaced or renamed (seen beside both deployments, with and without the
/// hooks), which a listing can catch. The cases make no such names.
pub(crate) fn is_foreign(name: &str) -> bool {
    name.strip_suffix(".tmp")
        .is_some_and(|stem| !stem.is_empty() && !stem.chars().any(char::is_lowercase))
}

pub(crate) fn find(pattern: &str) -> String {
    let mut data = WIN32_FIND_DATAW::default();
    // SAFETY: the pattern is NUL-terminated and the data is writable.
    let search = unsafe { FindFirstFileW(wide_z(pattern).as_ptr(), &raw mut data) };
    found(search, &mut data)
}

/// The names `search` finds from the one in `data` on, sorted and without foreign ones, or the
/// error of a search that failed to start. Closes the search.
pub(crate) fn found(search: HANDLE, data: &mut WIN32_FIND_DATAW) -> String {
    if search == INVALID_HANDLE_VALUE {
        return format!("error {}", last_error());
    }
    let mut names = Vec::new();
    loop {
        names.push(file_name(data));
        // SAFETY: the search is open and the data is writable.
        if unsafe { FindNextFileW(search, data) } == 0 {
            break;
        }
    }
    // SAFETY: the search is open.
    unsafe { FindClose(search) };
    names.retain(|name| !is_foreign(name));
    names.sort();
    names.join(" ")
}

pub(crate) fn file_name(data: &WIN32_FIND_DATAW) -> String {
    let end = data
        .cFileName
        .iter()
        .position(|&unit| unit == 0)
        .expect("a terminated name");
    String::from_utf16_lossy(&data.cFileName[..end])
}

/// `None` is an empty name without a buffer, as `ReOpenFile` passes it. `attributes` are the
/// object attributes, such as `OBJ_CASE_INSENSITIVE`.
pub(crate) fn with_name<T>(
    root: HANDLE,
    name: Option<&str>,
    attributes: u32,
    call: impl FnOnce(*const OBJECT_ATTRIBUTES) -> T,
) -> T {
    let mut units = name.map_or_default(utf16);
    let bytes = u16::try_from(units.len() * 2).unwrap();
    let name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: if name.is_some() {
            units.as_mut_ptr()
        } else {
            ptr::null_mut()
        },
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap(),
        RootDirectory: root,
        ObjectName: &raw const name,
        Attributes: attributes,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: ptr::null(),
    };
    call(&raw const attributes)
}

/// `NtCreateFile` of `name`, case-insensitive, with the status block `block`.
pub(crate) fn nt_create_file(
    root: HANDLE,
    name: Option<&str>,
    desired_access: u32,
    share_access: u32,
    disposition: u32,
    create_options: u32,
    block: &mut IO_STATUS_BLOCK,
) -> Result<HANDLE, NTSTATUS> {
    let mut handle = ptr::null_mut();
    // SAFETY: the attributes are valid for the call, and the handle and block are writable.
    let status = with_name(root, name, OBJ_CASE_INSENSITIVE, |attributes| unsafe {
        NtCreateFile(
            &raw mut handle,
            desired_access,
            attributes,
            block,
            ptr::null(),
            0,
            share_access,
            disposition,
            create_options,
            ptr::null(),
            0,
        )
    });
    if status < 0 {
        return Err(status);
    }
    Ok(handle)
}

pub(crate) fn nt_create(
    root: HANDLE,
    name: Option<&str>,
    desired_access: u32,
    disposition: u32,
    create_options: u32,
) -> Result<(HANDLE, usize), NTSTATUS> {
    let mut block = IO_STATUS_BLOCK::default();
    let handle = nt_create_file(
        root,
        name,
        desired_access,
        ALL,
        disposition,
        create_options,
        &mut block,
    )?;
    Ok((handle, block.Information))
}

/// A directory handle `NtCreateFile` opens for listing at `path`.
pub(crate) fn nt_directory(path: &Path) -> HANDLE {
    nt_create(
        ptr::null_mut(),
        Some(&format!(r"\??\{}", text(path))),
        access::FILE_READ_DATA | access::SYNCHRONIZE,
        FILE_OPEN,
        SYNC | options::DIRECTORY_FILE,
    )
    .unwrap()
    .0
}

pub(crate) fn nt_open(
    root: HANDLE,
    name: Option<&str>,
    desired_access: u32,
    disposition: u32,
    create_options: u32,
) -> String {
    match nt_create(root, name, desired_access, disposition, create_options) {
        Ok((handle, information)) => {
            // SAFETY: the handle is open, and nothing else has it.
            unsafe { CloseHandle(handle) };
            format!("ok {information}")
        }
        Err(code) => status(code),
    }
}

pub(crate) fn nt_query(root: HANDLE, name: Option<&str>) -> String {
    let mut information = FILE_BASIC_INFORMATION::default();
    // SAFETY: the attributes are valid for the call and the structure is writable.
    status(with_name(
        root,
        name,
        OBJ_CASE_INSENSITIVE,
        |attributes| unsafe { NtQueryAttributesFile(attributes, &raw mut information) },
    ))
}

pub(crate) fn read(handle: HANDLE, length: usize) -> String {
    let mut buffer = vec![0u8; length];
    let mut read = 0u32;
    // SAFETY: the buffer and count are writable.
    let ok = unsafe {
        ReadFile(
            handle,
            buffer.as_mut_ptr(),
            u32::try_from(length).unwrap(),
            &raw mut read,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return format!("error {}", last_error());
    }
    buffer.truncate(read as usize);
    String::from_utf8_lossy(&buffer).into_owned()
}

pub(crate) fn set_current_directory(path: &str) -> String {
    // SAFETY: the path is NUL-terminated.
    win32(unsafe { SetCurrentDirectoryW(wide_z(path).as_ptr()) })
}

/// The records a directory query wrote to `buffer`: each one's fixed part, which ends at `name`
/// and keeps the name's length at `name_length`, and the name.
pub(crate) fn directory_records(
    buffer: &[u64],
    name_length: usize,
    name: usize,
) -> Vec<(Vec<u8>, String)> {
    let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_le_bytes()).collect();
    let u32_at = |at: usize| u32::from_le_bytes(*bytes[at..].first_chunk().unwrap()) as usize;
    let mut records = Vec::new();
    let mut at = 0;
    loop {
        let name = at + name;
        records.push((
            bytes[at..name].to_vec(),
            utf16_le_text(&bytes[name..name + u32_at(at + name_length)]),
        ));
        match u32_at(at) {
            0 => return records,
            next => at += next,
        }
    }
}

/// Lists `directory` from the start in `class`, a buffer at a time, handing `page` the records
/// of each as [`directory_records`] reads them; the status that ended the listing.
pub(crate) fn list_records(
    directory: HANDLE,
    class: FILE_INFORMATION_CLASS,
    name_length: usize,
    name: usize,
    mut page: impl FnMut(Vec<(Vec<u8>, String)>),
) -> NTSTATUS {
    let mut buffer = vec![0u64; 512];
    let mut restart = 1;
    loop {
        let mut block = IO_STATUS_BLOCK::default();
        // SAFETY: the handle is open, and the block and buffer are writable for their sizes.
        let code = unsafe {
            NtQueryDirectoryFile(
                directory,
                ptr::null_mut(),
                None,
                ptr::null(),
                &raw mut block,
                buffer.as_mut_ptr().cast(),
                4096,
                class,
                0,
                ptr::null(),
                restart,
            )
        };
        restart = 0;
        if code < 0 {
            return code;
        }
        page(directory_records(&buffer, name_length, name));
    }
}

pub(crate) fn current_directory() -> String {
    let mut buffer = vec![0u16; 1024];
    // SAFETY: the buffer holds 1024 units.
    let length = unsafe { GetCurrentDirectoryW(1024, buffer.as_mut_ptr()) };
    buffer.truncate(length as usize);
    String::from_utf16(&buffer).unwrap()
}

pub(crate) fn on_disk(root: &Path) -> Vec<String> {
    fn walk(root: &Path, directory: &Path, found: &mut Vec<String>) {
        for entry in fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            if entry.file_name().to_str().is_some_and(is_foreign) {
                continue;
            }
            let path = entry.path();
            let name = path
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            if path.is_dir() {
                found.push(format!(r"{name}\"));
                walk(root, &path, found);
            } else {
                found.push(name);
            }
        }
    }
    let mut found = Vec::new();
    walk(root, root, &mut found);
    found.sort();
    found
}
