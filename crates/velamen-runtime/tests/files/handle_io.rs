//! Operations on handles of packaged files that only the runtime can answer, each compared with
//! the same operations on the deployment on disk: kernel32's profile functions, byte-range
//! locks, completion of requests by event and APC, the status block of failed requests, and
//! queries of the handle and its volume.

use std::ffi::{CString, c_void};
use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use velamen_runtime::file_service::FileService;
use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{dir, file};
use velamen_testkit::{Scratch, last_error, wide_z};
use velamen_vfs::{access, creation, flags, options, share};
use windows_sys::Wdk::Foundation::NtClose;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_OPEN, NtLockFile, NtQueryDirectoryFile, NtQueryEaFile,
    NtQueryInformationFile, NtQueryVolumeInformationFile, NtReadFile, NtSetInformationFile,
    NtUnlockFile,
};
use windows_sys::Win32::Foundation::{
    CloseHandle, DUPLICATE_SAME_ACCESS, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_CURRENT, GetVolumeInformationByHandleW, LOCKFILE_EXCLUSIVE_LOCK,
    LOCKFILE_FAIL_IMMEDIATELY, LockFile, LockFileEx, ReadFile, SetFileCompletionNotificationModes,
    SetFilePointerEx, UnlockFile, UnlockFileEx,
};
use windows_sys::Win32::System::IO::{
    CreateIoCompletionPort, DeviceIoControl, IO_STATUS_BLOCK, OVERLAPPED,
};
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, SetEvent, SleepEx};
use windows_sys::Win32::System::WindowsProgramming::{
    GetPrivateProfileIntA, GetPrivateProfileIntW, GetPrivateProfileSectionA,
    GetPrivateProfileSectionNamesA, GetPrivateProfileSectionNamesW, GetPrivateProfileSectionW,
    GetPrivateProfileStringA, GetPrivateProfileStringW, GetPrivateProfileStructA,
    GetPrivateProfileStructW,
};
use windows_sys::core::NTSTATUS;

use crate::common::{
    FSCTL_GET_COMPRESSION, FSCTL_GET_NTFS_VOLUME_DATA, FSCTL_GET_OBJECT_ID,
    FSCTL_GET_REPARSE_POINT, FSCTL_IS_VOLUME_MOUNTED, FSCTL_QUERY_ALLOCATED_RANGES,
    FSCTL_SET_SPARSE, FSCTL_UNKNOWN, IOCTL_DISK_GET_LENGTH_INFO, IOCTL_STORAGE_GET_DEVICE_NUMBER,
    duplicate, load_service, text, with_counted,
};
use crate::twins::{ALL, SYNC, is_set, nt_create_file, unwritten_block, written};

const DEPLOYMENT: &str = "Deployment";
const INI: &str = "settings.ini";
const INI_TEXT: &[u8] =
    b"[Settings]\r\nName=VALUE\r\nCount=42\r\nStruct=010203040A\r\n[Other]\r\nKey=other\r\n";
const DATA: &str = "data.bin";
const SUB: &str = "sub";
const LEAF: &str = r"sub\leaf.txt";

fn data() -> Vec<u8> {
    (0..100).collect()
}

/// The files of a deployment on disk, read-only as the package reports them.
fn on_disk() -> (Scratch, PathBuf) {
    let scratch = Scratch::new("handle-io-disk");
    let root = scratch.dir(DEPLOYMENT);
    for (name, bytes) in [
        (INI, INI_TEXT.to_vec()),
        (DATA, data()),
        (LEAF, b"leaf".to_vec()),
    ] {
        let path = scratch.write(Path::new(DEPLOYMENT).join(name), &bytes);
        let mut permissions = fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&path, permissions).unwrap();
    }
    (scratch, root)
}

/// `sub` exists only in the package.
fn packaged() -> (Scratch, PathBuf, &'static FileService) {
    let scratch = Scratch::new("handle-io");
    let root = scratch.dir(DEPLOYMENT);
    let items = [
        file(INI, INI_TEXT),
        file(DATA, &data()),
        dir(SUB),
        file(LEAF, b"leaf"),
    ];
    let service = load_service(&root, &items);
    (scratch, root, service)
}

fn compare<T: Debug + PartialEq>(observe: impl Fn(&Path) -> T) {
    let (_disk_scratch, disk) = on_disk();
    let truth = observe(&disk);
    let (_scratch, root, service) = packaged();
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let passed = observe(&disk);
    let packaged = observe(&root);
    hooks.restore().expect("restoring the hooks failed");
    assert_eq!(passed, truth, "the disk deployment under the hooks");
    assert_eq!(packaged, truth, "the packaged deployment");
}

fn open(path: &Path, desired_access: u32, share_mode: u32, flags: u32) -> Result<HANDLE, u32> {
    let wide = wide_z(text(path));
    // SAFETY: the path is NUL-terminated and the other arguments are plain values.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            desired_access,
            share_mode,
            ptr::null(),
            creation::OPEN_EXISTING,
            flags,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    Ok(handle)
}

fn open_read(path: &Path) -> HANDLE {
    open(path, access::GENERIC_READ, share::READ, 0).unwrap()
}

fn close(handle: HANDLE) {
    // SAFETY: the caller owns the handle and closes it once.
    assert_ne!(unsafe { CloseHandle(handle) }, 0, "{}", last_error());
}

fn nt_close(handle: HANDLE) {
    // SAFETY: the caller owns the handle and closes it once.
    assert_eq!(unsafe { NtClose(handle) }, 0);
}

fn nt_create(
    path: &Path,
    desired_access: u32,
    share_access: u32,
    disposition: u32,
    create_options: u32,
) -> (Result<HANDLE, String>, IO_STATUS_BLOCK) {
    let mut block = unwritten_block();
    let result = nt_create_file(
        ptr::null_mut(),
        Some(&format!(r"\??\{}", text(path))),
        desired_access | access::SYNCHRONIZE,
        share_access,
        disposition,
        create_options,
        &mut block,
    )
    .map_err(status_text);
    (result, block)
}

fn nt_open(path: &Path, desired_access: u32, create_options: u32) -> HANDLE {
    nt_create(path, desired_access, ALL, FILE_OPEN, create_options)
        .0
        .unwrap()
}

fn status_text(status: NTSTATUS) -> String {
    format!("{:#010x}", status.cast_unsigned())
}

fn event(signaled: bool) -> HANDLE {
    // SAFETY: null attributes and name create a nameless manual-reset event.
    let event = unsafe { CreateEventW(ptr::null(), 1, i32::from(signaled), ptr::null()) };
    assert!(!event.is_null());
    event
}

fn set(event: HANDLE, signaled: bool) {
    let ok = if signaled {
        // SAFETY: the event is a valid handle.
        unsafe { SetEvent(event) }
    } else {
        // SAFETY: as above.
        unsafe { ResetEvent(event) }
    };
    assert_ne!(ok, 0);
}

#[derive(Debug, PartialEq)]
struct Profile {
    string_w: String,
    string_a: String,
    keys_w: Vec<String>,
    int_w: i32,
    int_a: u32,
    section_w: Vec<String>,
    section_a: Vec<String>,
    names_w: Vec<String>,
    names_a: Vec<String>,
    struct_w: Option<[u8; 4]>,
    struct_a: Option<[u8; 4]>,
    /// Whether the file opens without sharing afterwards: the reads released their opens.
    exclusive_after: Result<(), u32>,
}

fn strings_w(buffer: &[u16]) -> Vec<String> {
    buffer
        .split(|&unit| unit == 0)
        .take_while(|part| !part.is_empty())
        .map(String::from_utf16_lossy)
        .collect()
}

fn strings_a(buffer: &[u8]) -> Vec<String> {
    buffer
        .split(|&unit| unit == 0)
        .take_while(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

#[expect(
    clippy::too_many_lines,
    reason = "one observation reads the file through every profile function"
)]
fn profile(root: &Path) -> Profile {
    let path = root.join(INI);
    let wide = wide_z(text(&path));
    let ansi = CString::new(text(&path)).unwrap();
    let section_w = wide_z("Settings");
    let section_a = c"Settings";
    let mut units = [0u16; 256];
    let mut bytes = [0u8; 256];
    let capacity = u32::try_from(units.len()).unwrap();

    // SAFETY: every string is NUL-terminated and every buffer holds the capacity passed.
    let length = unsafe {
        GetPrivateProfileStringW(
            section_w.as_ptr(),
            wide_z("Name").as_ptr(),
            wide_z("DEFAULT").as_ptr(),
            units.as_mut_ptr(),
            capacity,
            wide.as_ptr(),
        )
    };
    let string_w = String::from_utf16_lossy(&units[..length as usize]);
    // SAFETY: as above.
    let length = unsafe {
        GetPrivateProfileStringA(
            section_a.as_ptr().cast(),
            c"Name".as_ptr().cast(),
            c"DEFAULT".as_ptr().cast(),
            bytes.as_mut_ptr(),
            capacity,
            ansi.as_ptr().cast(),
        )
    };
    let string_a = String::from_utf8_lossy(&bytes[..length as usize]).into_owned();
    units.fill(0);
    // SAFETY: as above; a null key lists the section's keys.
    unsafe {
        GetPrivateProfileStringW(
            section_w.as_ptr(),
            ptr::null(),
            wide_z("").as_ptr(),
            units.as_mut_ptr(),
            capacity,
            wide.as_ptr(),
        )
    };
    let keys_w = strings_w(&units);
    // SAFETY: as above.
    let int_w = unsafe {
        GetPrivateProfileIntW(
            section_w.as_ptr(),
            wide_z("Count").as_ptr(),
            999,
            wide.as_ptr(),
        )
    };
    // SAFETY: as above.
    let int_a = unsafe {
        GetPrivateProfileIntA(
            section_a.as_ptr().cast(),
            c"Count".as_ptr().cast(),
            999,
            ansi.as_ptr().cast(),
        )
    };
    units.fill(0);
    // SAFETY: as above.
    unsafe {
        GetPrivateProfileSectionW(
            section_w.as_ptr(),
            units.as_mut_ptr(),
            capacity,
            wide.as_ptr(),
        )
    };
    let wide_section = strings_w(&units);
    bytes.fill(0);
    // SAFETY: as above.
    unsafe {
        GetPrivateProfileSectionA(
            section_a.as_ptr().cast(),
            bytes.as_mut_ptr(),
            capacity,
            ansi.as_ptr().cast(),
        )
    };
    let ansi_section = strings_a(&bytes);
    units.fill(0);
    // SAFETY: as above.
    unsafe { GetPrivateProfileSectionNamesW(units.as_mut_ptr(), capacity, wide.as_ptr()) };
    let names_w = strings_w(&units);
    bytes.fill(0);
    // SAFETY: as above.
    unsafe { GetPrivateProfileSectionNamesA(bytes.as_mut_ptr(), capacity, ansi.as_ptr().cast()) };
    let names_a = strings_a(&bytes);
    let mut value = [0u8; 4];
    // SAFETY: as above; the structure holds the four bytes passed.
    let struct_w = (unsafe {
        GetPrivateProfileStructW(
            section_w.as_ptr(),
            wide_z("Struct").as_ptr(),
            value.as_mut_ptr().cast(),
            4,
            wide.as_ptr(),
        )
    } != 0)
        .then_some(value);
    let mut value = [0u8; 4];
    // SAFETY: as above.
    let struct_a = (unsafe {
        GetPrivateProfileStructA(
            section_a.as_ptr().cast(),
            c"Struct".as_ptr().cast(),
            value.as_mut_ptr().cast(),
            4,
            ansi.as_ptr().cast(),
        )
    } != 0)
        .then_some(value);
    let exclusive_after = open(&path, access::GENERIC_READ, 0, 0).map(close);
    Profile {
        string_w,
        string_a,
        keys_w,
        int_w,
        int_a,
        section_w: wide_section,
        section_a: ansi_section,
        names_w,
        names_a,
        struct_w,
        struct_a,
        exclusive_after,
    }
}

pub(crate) fn profiles() {
    compare(|root| {
        let profile = profile(root);
        assert_eq!(profile.string_w, "VALUE", "{profile:#?}");
        profile
    });
}

fn lock(file: HANDLE, offset: u32, length: u32) -> Result<(), u32> {
    // SAFETY: the handle is open; the other arguments are plain values.
    if unsafe { LockFile(file, offset, 0, length, 0) } == 0 {
        return Err(last_error());
    }
    Ok(())
}

fn unlock(file: HANDLE, offset: u32, length: u32) -> Result<(), u32> {
    // SAFETY: as for `lock`.
    if unsafe { UnlockFile(file, offset, 0, length, 0) } == 0 {
        return Err(last_error());
    }
    Ok(())
}

fn at(offset: u32) -> OVERLAPPED {
    let mut overlapped = OVERLAPPED::default();
    overlapped.Anonymous.Anonymous.Offset = offset;
    overlapped
}

fn lock_ex(file: HANDLE, flags: u32, offset: u32, length: u32) -> Result<(), u32> {
    let mut overlapped = at(offset);
    // SAFETY: the handle is open and the OVERLAPPED outlives the synchronous call.
    if unsafe { LockFileEx(file, flags, 0, length, 0, &raw mut overlapped) } == 0 {
        return Err(last_error());
    }
    Ok(())
}

fn unlock_ex(file: HANDLE, offset: u32, length: u32) -> Result<(), u32> {
    let mut overlapped = at(offset);
    // SAFETY: as for `lock_ex`.
    if unsafe { UnlockFileEx(file, 0, length, 0, &raw mut overlapped) } == 0 {
        return Err(last_error());
    }
    Ok(())
}

fn read_at(file: HANDLE, offset: u32, length: u32) -> Result<u32, u32> {
    let mut buffer = vec![0u8; length as usize];
    let mut overlapped = at(offset);
    let mut read = 0;
    // SAFETY: the buffer holds `length` bytes and the OVERLAPPED outlives the call.
    let ok = unsafe {
        ReadFile(
            file,
            buffer.as_mut_ptr(),
            length,
            &raw mut read,
            &raw mut overlapped,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    Ok(read)
}

fn nt_read(
    file: HANDLE,
    offset: i64,
    length: u32,
    key: Option<u32>,
) -> (String, Option<(u32, usize)>) {
    let mut buffer = vec![0u8; length as usize];
    let mut block = unwritten_block();
    // SAFETY: the buffer holds `length` bytes, and the offset, key and status block outlive
    // the synchronous call.
    let status = unsafe {
        NtReadFile(
            file,
            ptr::null_mut(),
            None,
            ptr::null(),
            &raw mut block,
            buffer.as_mut_ptr().cast(),
            length,
            &raw const offset,
            key.as_ref().map_or(ptr::null(), ptr::from_ref),
        )
    };
    (status_text(status), written(&block))
}

fn nt_lock(
    file: HANDLE,
    offset: i64,
    length: i64,
    key: u32,
    exclusive: bool,
) -> (String, Option<(u32, usize)>) {
    let mut block = unwritten_block();
    // SAFETY: the offset, length and status block outlive the synchronous call.
    let status = unsafe {
        NtLockFile(
            file,
            ptr::null_mut(),
            None,
            ptr::null(),
            &raw mut block,
            &raw const offset,
            &raw const length,
            key,
            1,
            u8::from(exclusive),
        )
    };
    (status_text(status), written(&block))
}

fn nt_unlock(file: HANDLE, offset: i64, length: i64, key: u32) -> (String, Option<(u32, usize)>) {
    let mut block = unwritten_block();
    // SAFETY: as for `nt_lock`.
    let status = unsafe {
        NtUnlockFile(
            file,
            &raw mut block,
            &raw const offset,
            &raw const length,
            key,
        )
    };
    (status_text(status), written(&block))
}

fn locks(root: &Path) -> Vec<String> {
    let path = root.join(DATA);
    let mut log = Vec::new();
    let mut note = |label: &str, result: &dyn Debug| log.push(format!("{label}: {result:?}"));
    let a = open_read(&path);
    let b = open_read(&path);
    note("A locks 0..10", &lock(a, 0, 10));
    note("B locks 5..6", &lock(b, 5, 1));
    note("B reads 0..5", &read_at(b, 0, 5));
    note("A reads 0..5", &read_at(a, 0, 5));
    note(
        "B shares 5..15",
        &lock_ex(b, LOCKFILE_FAIL_IMMEDIATELY, 5, 10),
    );
    note(
        "A shares 2..5 inside its own",
        &lock_ex(a, LOCKFILE_FAIL_IMMEDIATELY, 2, 3),
    );
    note("A reads with key 1", &nt_read(a, 0, 5, Some(1)));
    note("A locks 20..25 with key 1", &nt_lock(a, 20, 5, 1, true));
    note("A reads 20..25 with key 1", &nt_read(a, 20, 5, Some(1)));
    note("A reads 20..25 without key", &nt_read(a, 20, 5, None));
    note("A reads beyond the end over B's lock", &{
        let lock = nt_lock(b, 150, 10, 0, true);
        (lock, nt_read(a, 150, 5, None), nt_unlock(b, 150, 10, 0))
    });
    note("A unlocks 0..5", &unlock(a, 0, 5));
    note("B unlocks 0..10", &unlock(b, 0, 10));
    note("A unlocks 20..25 with key 0", &nt_unlock(a, 20, 5, 0));
    note("A unlocks 20..25 with key 1", &nt_unlock(a, 20, 5, 1));
    note("A unlocks 0..10", &unlock(a, 0, 10));
    note("B locks 3..4 over A's shared lock", &lock(b, 3, 1));
    note("A unlocks 2..5", &unlock_ex(a, 2, 3));
    note("B locks 3..4", &lock(b, 3, 1));
    note("B unlocks 3..4", &unlock(b, 3, 1));
    note("A locks an invalid range", &nt_lock(a, -1, 2, 0, true));
    note("A locks zero bytes at 50", &lock(a, 50, 0));
    note("B locks 45..55", &lock(b, 45, 10));
    note("B locks 50..55", &lock(b, 50, 5));
    note("A unlocks zero bytes at 50", &unlock(a, 50, 0));
    note("B unlocks 50..55", &unlock(b, 50, 5));
    let attributes = open(&path, access::FILE_READ_ATTRIBUTES, ALL, 0).unwrap();
    note(
        "a handle without data access locks",
        &nt_lock(attributes, 0, 1, 0, true),
    );
    close(attributes);
    let directory = open(
        &root.join(SUB),
        access::GENERIC_READ,
        ALL,
        flags::BACKUP_SEMANTICS,
    )
    .unwrap();
    note("a directory locks", &nt_lock(directory, 0, 1, 0, true));
    close(directory);

    // The locks of an open end with its last handle.
    let c = open_read(&path);
    note("C locks 60..70", &lock(c, 60, 10));
    let c_copy = duplicate(c, 0, DUPLICATE_SAME_ACCESS).unwrap();
    close(c);
    note("B locks 60..70 while a copy of C is open", &lock(b, 60, 10));
    note("the copy of C reads 60..65", &read_at(c_copy, 60, 5));
    nt_close(c_copy);
    note("B locks 60..70 after the last close of C", &lock(b, 60, 10));
    note("B unlocks 60..70", &unlock(b, 60, 10));
    let d = open_read(&path);
    note("D locks 70..75", &lock(d, 70, 5));
    nt_close(d);
    note("B locks 70..75 after NtClose of D", &lock(b, 70, 5));
    note("B unlocks 70..75", &unlock(b, 70, 5));

    // A lock request that may wait is granted once the conflicting lock is released.
    note("A locks 80..90", &lock(a, 80, 10));
    let holder = a.expose_provenance();
    let release = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        unlock(ptr::with_exposed_provenance_mut(holder), 80, 10)
    });
    let started = Instant::now();
    let waited = lock_ex(b, LOCKFILE_EXCLUSIVE_LOCK, 80, 10);
    let elapsed = started.elapsed();
    note(
        "A unlocks 80..90 from another thread",
        &release.join().unwrap(),
    );
    note(
        "B waits for 80..90",
        &(waited, elapsed >= Duration::from_millis(200)),
    );
    note("B unlocks 80..90", &unlock(b, 80, 10));
    close(a);
    close(b);
    log
}

pub(crate) fn byte_range_locks() {
    compare(locks);
}

#[derive(Debug, PartialEq)]
struct OverlappedRead {
    result: Result<u32, u32>,
    data: Vec<u8>,
    signaled: bool,
    internal: usize,
    internal_high: usize,
    position: i64,
}

fn read_overlapped(
    file: HANDLE,
    offset: u32,
    length: u32,
    event: HANDLE,
    shown_event: HANDLE,
) -> OverlappedRead {
    let mut buffer = vec![0u8; length as usize];
    let mut overlapped = at(offset);
    overlapped.hEvent = shown_event;
    overlapped.Internal = 0x3333;
    overlapped.InternalHigh = 0x4444;
    let mut read = 0x55;
    // SAFETY: the buffer holds `length` bytes and the OVERLAPPED outlives the call.
    let ok = unsafe {
        ReadFile(
            file,
            buffer.as_mut_ptr(),
            length,
            &raw mut read,
            &raw mut overlapped,
        )
    };
    let result = if ok == 0 { Err(last_error()) } else { Ok(read) };
    let mut position = 0;
    // SAFETY: the handle is open and the position is writable.
    let moved = unsafe { SetFilePointerEx(file, 0, &raw mut position, FILE_CURRENT) };
    assert_ne!(moved, 0);
    OverlappedRead {
        result,
        data: buffer,
        signaled: !event.is_null() && is_set(event),
        internal: overlapped.Internal,
        internal_high: overlapped.InternalHigh,
        position,
    }
}

fn overlapped_reads(root: &Path) -> Vec<String> {
    let file = open_read(&root.join(DATA));
    let event = event(false);
    let mut log = Vec::new();
    log.push(format!("{:?}", read_overlapped(file, 1, 4, event, event)));
    set(event, false);
    let tagged = event.map_addr(|address| address | 1);
    log.push(format!("{:?}", read_overlapped(file, 2, 4, event, tagged)));
    set(event, true);
    log.push(format!(
        "{:?}",
        read_overlapped(file, 1000, 4, event, event)
    ));
    set(event, true);
    // Not an event: the read is refused before it runs.
    log.push(format!("{:?}", read_overlapped(file, 7, 4, event, file)));
    log.push(format!(
        "{:?}",
        read_overlapped(file, 0, 0, ptr::null_mut(), ptr::null_mut())
    ));
    close(event);
    close(file);
    log
}

pub(crate) fn overlapped_read() {
    compare(overlapped_reads);
}

static APCS: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());

unsafe extern "system" fn record(context: *mut c_void, block: *mut IO_STATUS_BLOCK, _: u32) {
    APCS.lock().unwrap().push((context.addr(), block.addr()));
}

/// The APCs that ran in an alertable wait, by whether their status block is `block`.
fn delivered(block: *mut IO_STATUS_BLOCK) -> Vec<bool> {
    // SAFETY: an alertable wait of zero time runs the thread's queued APCs.
    unsafe { SleepEx(0, 1) };
    APCS.lock()
        .unwrap()
        .drain(..)
        .map(|(context, apc_block)| context == CONTEXT.addr() && apc_block == block.addr())
        .collect()
}

const CONTEXT: *const c_void = ptr::without_provenance(0x77);

fn notified_read(
    file: HANDLE,
    event: HANDLE,
    apc: bool,
    offset: i64,
) -> (String, Option<(u32, usize)>, bool, Vec<bool>) {
    let mut buffer = [0u8; 4];
    let mut block = unwritten_block();
    // SAFETY: the buffer, offset and status block outlive the synchronous call and the APC.
    let status = unsafe {
        NtReadFile(
            file,
            event,
            apc.then_some(record as unsafe extern "system" fn(_, _, _)),
            CONTEXT,
            &raw mut block,
            buffer.as_mut_ptr().cast(),
            4,
            &raw const offset,
            ptr::null(),
        )
    };
    let signaled = !event.is_null() && is_set(event);
    (
        status_text(status),
        written(&block),
        signaled,
        delivered(&raw mut block),
    )
}

fn notified_query(
    directory: HANDLE,
    event: HANDLE,
    filter: Option<&str>,
) -> (String, Option<(u32, usize)>, bool, Vec<bool>) {
    let mut buffer = vec![0u8; 4096];
    let mut block = unwritten_block();
    // SAFETY: the filter outlives the synchronous call, and the buffer and status block also the
    // APC.
    let status = with_counted(filter, |filter| unsafe {
        NtQueryDirectoryFile(
            directory,
            event,
            Some(record),
            CONTEXT,
            &raw mut block,
            buffer.as_mut_ptr().cast(),
            4096,
            1,
            1,
            filter,
            0,
        )
    });
    (
        status_text(status),
        written(&block),
        is_set(event),
        delivered(&raw mut block),
    )
}

fn notifications(root: &Path) -> Vec<String> {
    let path = root.join(DATA);
    let mut log = Vec::new();
    let event = event(false);
    // The first read of an open queues its APC on NTFS too; a cached read there may not.
    let file = nt_open(&path, access::GENERIC_READ, SYNC);
    log.push(format!("read: {:?}", notified_read(file, event, true, 0)));
    set(event, true);
    log.push(format!(
        "read at the end: {:?}",
        notified_read(file, event, true, 1000)
    ));
    set(event, true);
    log.push(format!(
        "read at -5: {:?}",
        notified_read(file, event, true, -5)
    ));
    log.push(format!(
        "read with a file as event: {:?}",
        notified_read(file, file, false, 0)
    ));
    nt_close(file);

    let file = nt_open(&path, access::GENERIC_READ, SYNC);
    set(event, false);
    let mut block = unwritten_block();
    let (offset, length) = (0i64, 1i64);
    // SAFETY: the offset, length and status block outlive the synchronous call.
    let status = unsafe {
        NtLockFile(
            file,
            event,
            Some(record),
            CONTEXT,
            &raw mut block,
            &raw const offset,
            &raw const length,
            0,
            1,
            1,
        )
    };
    log.push(format!(
        "lock: {:?}",
        (
            status_text(status),
            written(&block),
            is_set(event),
            delivered(&raw mut block)
        )
    ));
    // A synchronous file object cannot be bound to a completion port.
    // SAFETY: the handle is open and no port exists yet.
    let port = unsafe { CreateIoCompletionPort(file, ptr::null_mut(), 7, 0) };
    log.push(format!("port: {:?}", (port.is_null(), last_error())));
    // SAFETY: the handle is open.
    let modes = unsafe { SetFileCompletionNotificationModes(file, 1) };
    log.push(format!("modes: {:?}", (modes, last_error())));
    nt_close(file);

    let open_directory = || {
        nt_open(
            &root.join(SUB),
            access::GENERIC_READ,
            SYNC | options::DIRECTORY_FILE,
        )
    };
    let directory = open_directory();
    log.push(format!(
        "listing: {:?}",
        notified_query(directory, event, None)
    ));
    nt_close(directory);
    let directory = open_directory();
    set(event, true);
    log.push(format!(
        "no match: {:?}",
        notified_query(directory, event, Some("none*"))
    ));
    set(event, true);
    log.push(format!(
        "after no match: {:?}",
        notified_query(directory, event, Some("none*"))
    ));
    nt_close(directory);
    close(event);
    log
}

pub(crate) fn completion() {
    compare(notifications);
}

fn query_information(
    file: HANDLE,
    class: i32,
    length: u32,
) -> (String, Option<(u32, usize)>, Vec<u8>) {
    let mut buffer = vec![0u8; 512];
    let mut block = unwritten_block();
    // SAFETY: the buffer holds at least `length` bytes and the status block is writable.
    let status = unsafe {
        NtQueryInformationFile(
            file,
            &raw mut block,
            buffer.as_mut_ptr().cast(),
            length,
            class,
        )
    };
    let written = written(&block);
    let information = written.map_or(0, |(_, information)| information);
    buffer.truncate(information.min(512));
    (status_text(status), written, buffer)
}

fn status_blocks(root: &Path) -> Vec<String> {
    let path = root.join(DATA);
    let mut log = Vec::new();
    let mut note = |label: &str, result: &dyn Debug| log.push(format!("{label}: {result:?}"));
    let (result, block) = nt_create(
        &path,
        access::GENERIC_READ,
        ALL,
        FILE_OPEN,
        SYNC | options::DIRECTORY_FILE,
    );
    note("open as a directory", &(result.err(), written(&block)));
    let (result, block) = nt_create(&path, access::GENERIC_READ, ALL, FILE_CREATE, SYNC);
    note("create", &(result.err(), written(&block)));
    let (exclusive, _) = nt_create(&path, access::GENERIC_READ, 0, FILE_OPEN, SYNC);
    let (result, block) = nt_create(&path, access::GENERIC_READ, ALL, FILE_OPEN, SYNC);
    note(
        "open while shared with none",
        &(result.err(), written(&block)),
    );
    nt_close(exclusive.unwrap());
    let (opened, block) = nt_create(&path, access::GENERIC_READ, ALL, FILE_OPEN, SYNC);
    let file = opened.unwrap();
    note("open", &written(&block));
    note("read", &nt_read(file, 0, 4, None));
    note("read at the end", &nt_read(file, 1000, 4, None));
    note("read at -5", &nt_read(file, -5, 4, None));
    note(
        "query an invalid class",
        &query_information(file, 0x7F, 512),
    );
    note("query a short standard", &query_information(file, 5, 4));
    let attributes = nt_open(&path, access::FILE_READ_ATTRIBUTES, SYNC);
    note("read without access", &nt_read(attributes, 0, 4, None));
    nt_close(attributes);
    let bare = nt_open(&path, 0, SYNC);
    note(
        "query basic without access",
        &query_information(bare, 4, 512),
    );
    nt_close(bare);
    let mut block = unwritten_block();
    let mut buffer = [0u8; 8];
    // SAFETY: the buffer holds the length passed and the status block is writable.
    let status = unsafe {
        NtQueryVolumeInformationFile(file, &raw mut block, buffer.as_mut_ptr().cast(), 4, 1)
    };
    note(
        "query a short volume",
        &(status_text(status), written(&block)),
    );
    nt_close(file);
    log
}

pub(crate) fn status_block_rule() {
    compare(status_blocks);
}

fn volume_by_handle(file: HANDLE) -> Result<(String, u32, u32, u32, String), u32> {
    let mut name = [0u16; 64];
    let mut system = [0u16; 64];
    let (mut serial, mut component, mut flags) = (0, 0, 0);
    // SAFETY: the buffers hold the capacities passed and the outputs are writable.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            file,
            name.as_mut_ptr(),
            64,
            &raw mut serial,
            &raw mut component,
            &raw mut flags,
            system.as_mut_ptr(),
            64,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    let text = |units: &[u16]| {
        String::from_utf16_lossy(&units[..units.iter().position(|&unit| unit == 0).unwrap()])
    };
    Ok((text(&name), serial, component, flags, text(&system)))
}

/// Classes whose answer counts free space, which changes between observations.
const FREE_SPACE_CLASSES: [i32; 4] = [3, 7, 13, 14];

fn volume_class(file: HANDLE, class: i32) -> (String, Option<(u32, usize)>, Vec<u8>) {
    let mut buffer = vec![0u8; 1024];
    let mut block = unwritten_block();
    // SAFETY: the buffer holds the length passed and the status block is writable.
    let status = unsafe {
        NtQueryVolumeInformationFile(
            file,
            &raw mut block,
            buffer.as_mut_ptr().cast(),
            1024,
            class,
        )
    };
    let written = written(&block);
    let stable = !FREE_SPACE_CLASSES.contains(&class);
    buffer.truncate(
        written
            .filter(|_| stable)
            .map_or(0, |(_, information)| information),
    );
    (status_text(status), written, buffer)
}

fn ea(file: HANDLE, index: Option<u32>) -> (String, Option<(u32, usize)>) {
    let mut buffer = [0u8; 64];
    let mut block = unwritten_block();
    // SAFETY: the buffer holds the length passed and the index and status block outlive the
    // call.
    let status = unsafe {
        NtQueryEaFile(
            file,
            &raw mut block,
            buffer.as_mut_ptr().cast(),
            64,
            0,
            ptr::null(),
            0,
            index.as_ref().map_or(ptr::null(), ptr::from_ref),
            1,
        )
    };
    (status_text(status), written(&block))
}

#[derive(Debug)]
#[expect(dead_code, reason = "observations compare by their debug text")]
struct Control {
    result: Result<u32, u32>,
    output: Vec<u8>,
    overlapped: Option<(bool, usize, usize)>,
}

fn control(
    file: HANDLE,
    code: u32,
    input: &[u8],
    output_length: u32,
    event: Option<HANDLE>,
) -> Control {
    let mut output = vec![0u8; output_length as usize];
    let mut returned = 0x55;
    let mut overlapped = OVERLAPPED {
        hEvent: event.unwrap_or(ptr::null_mut()),
        ..OVERLAPPED::default()
    };
    // SAFETY: the buffers hold the lengths passed and the OVERLAPPED outlives the synchronous
    // call.
    let ok = unsafe {
        DeviceIoControl(
            file,
            code,
            if input.is_empty() {
                ptr::null()
            } else {
                input.as_ptr().cast()
            },
            u32::try_from(input.len()).unwrap(),
            output.as_mut_ptr().cast(),
            output_length,
            &raw mut returned,
            if event.is_some() {
                &raw mut overlapped
            } else {
                ptr::null_mut()
            },
        )
    };
    let result = if ok == 0 {
        Err(last_error())
    } else {
        Ok(returned)
    };
    let overlapped =
        event.map(|event| (is_set(event), overlapped.Internal, overlapped.InternalHigh));
    Control {
        result,
        output,
        overlapped,
    }
}

fn ranges(offset: i64, length: i64) -> Vec<u8> {
    [offset, length]
        .iter()
        .flat_map(|value| value.to_le_bytes())
        .collect()
}

/// The fields of a file's information that do not name its identity, times or allocation, which
/// the package reports as its own.
fn comparable_information(file: HANDLE) -> Vec<String> {
    let mut log = Vec::new();
    for (class, range) in [
        (5, 8..22),
        (7, 0..4),
        (8, 0..4),
        (14, 0..8),
        (28, 0..16),
        (35, 0..8),
        (71, 0..4),
        (4, 32..36),
        (34, 40..48),
    ] {
        let (status, written, buffer) = query_information(file, class, 512);
        let bytes = buffer.get(range).map(<[u8]>::to_vec);
        log.push(format!(
            "class {class}: {status} {:?} {bytes:?}",
            written.map(|(_, information)| information)
        ));
    }
    log
}

#[expect(
    clippy::too_many_lines,
    reason = "one log keeps the queries of one handle together"
)]
fn queries(root: &Path) -> Vec<String> {
    let path = root.join(DATA);
    let mut log = Vec::new();
    let mut note = |label: &str, result: &dyn Debug| log.push(format!("{label}: {result:?}"));
    let file = nt_open(&path, access::GENERIC_READ, SYNC);
    let bare = nt_open(&path, 0, SYNC);
    note("volume by handle", &volume_by_handle(file));
    note("volume by a bare handle", &volume_by_handle(bare));
    for class in 1..=16 {
        note(&format!("volume class {class}"), &volume_class(file, class));
        note(
            &format!("volume class {class} of a bare handle"),
            &volume_class(bare, class),
        );
    }
    note("read 3", &nt_read(file, 0, 3, None));
    for line in comparable_information(file) {
        note("information", &line);
    }
    let directory = nt_open(
        &root.join(SUB),
        access::GENERIC_READ,
        SYNC | options::DIRECTORY_FILE,
    );
    note(
        "directory standard",
        &query_information(directory, 5, 512)
            .2
            .get(8..22)
            .map(<[u8]>::to_vec),
    );
    nt_close(directory);
    let position = 3i64;
    let mut block = unwritten_block();
    // SAFETY: the position and status block outlive the call.
    let status =
        unsafe { NtSetInformationFile(file, &raw mut block, (&raw const position).cast(), 8, 14) };
    note("set the position", &(status_text(status), written(&block)));
    note("position", &query_information(file, 14, 8));
    let negative = -1i64;
    let mut block = unwritten_block();
    // SAFETY: as above.
    let status =
        unsafe { NtSetInformationFile(file, &raw mut block, (&raw const negative).cast(), 8, 14) };
    note(
        "set a negative position",
        &(status_text(status), written(&block)),
    );
    note("extended attributes", &ea(file, None));
    note("an extended attribute by index", &ea(file, Some(1)));
    note("extended attributes of a bare handle", &ea(bare, None));

    let handle = open_read(&path);
    let bare_win32 = open(&path, 0, ALL, 0).unwrap();
    note(
        "compression",
        &control(handle, FSCTL_GET_COMPRESSION, &[], 2, None),
    );
    note(
        "compression in no bytes",
        &control(handle, FSCTL_GET_COMPRESSION, &[], 0, None),
    );
    note(
        "compression in one byte",
        &control(handle, FSCTL_GET_COMPRESSION, &[], 1, None),
    );
    let event = event(false);
    note(
        "compression through an OVERLAPPED",
        &control(handle, FSCTL_GET_COMPRESSION, &[], 2, Some(event)),
    );
    close(event);
    note(
        "reparse point",
        &control(handle, FSCTL_GET_REPARSE_POINT, &[], 1024, None).result,
    );
    note(
        "object id",
        &control(handle, FSCTL_GET_OBJECT_ID, &[], 64, None).result,
    );
    for (offset, length) in [(0, 1 << 20), (50, 10), (150, 10)] {
        note(
            &format!("allocated ranges from {offset}"),
            &control(
                handle,
                FSCTL_QUERY_ALLOCATED_RANGES,
                &ranges(offset, length),
                32,
                None,
            ),
        );
    }
    note(
        "allocated ranges into 8 bytes",
        &control(
            handle,
            FSCTL_QUERY_ALLOCATED_RANGES,
            &ranges(0, 10),
            8,
            None,
        )
        .result,
    );
    note(
        "allocated ranges of a bare handle",
        &control(
            bare_win32,
            FSCTL_QUERY_ALLOCATED_RANGES,
            &ranges(0, 10),
            32,
            None,
        )
        .result,
    );
    note(
        "volume mounted",
        &control(handle, FSCTL_IS_VOLUME_MOUNTED, &[], 0, None).result,
    );
    note(
        "volume data",
        &control(handle, FSCTL_GET_NTFS_VOLUME_DATA, &[], 128, None).result,
    );
    note(
        "set sparse",
        &control(handle, FSCTL_SET_SPARSE, &[], 0, None).result,
    );
    note(
        "unknown file system control",
        &control(handle, FSCTL_UNKNOWN, &[], 64, None).result,
    );
    note(
        "device number",
        &control(handle, IOCTL_STORAGE_GET_DEVICE_NUMBER, &[], 64, None).result,
    );
    note(
        "disk length",
        &control(handle, IOCTL_DISK_GET_LENGTH_INFO, &[], 64, None).result,
    );
    note(
        "disk length of a bare handle",
        &control(bare_win32, IOCTL_DISK_GET_LENGTH_INFO, &[], 64, None).result,
    );
    close(bare_win32);
    close(handle);
    nt_close(bare);
    nt_close(file);
    log
}

pub(crate) fn handle_queries() {
    compare(queries);
}
