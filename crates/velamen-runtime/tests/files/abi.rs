use std::ffi::c_void;
use std::ptr;
use std::sync::Barrier;
use std::thread;

use velamen_runtime::abi::files;
use velamen_runtime::file_service::{FILE_OPENED, FileService};
use velamen_runtime::hook::{IatError, IatHookSet, ImportTarget, Module, iat, reentry};
use velamen_runtime::hooks::{HookError, RuntimeHooks};
use velamen_status::NtStatus;
use velamen_testkit::{ascii_z, last_error, wide_z};
use velamen_vfs::{access, creation, flags};
use windows_sys::Wdk::Storage::FileSystem::FILE_OPEN;
use windows_sys::Win32::Foundation::{
    CloseHandle as RealCloseHandle, DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS,
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, ERROR_FILE_NOT_FOUND,
    ERROR_HANDLE_EOF, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER, ERROR_NEGATIVE_SEEK,
    ERROR_NOT_SUPPORTED, ERROR_SHARING_VIOLATION, HANDLE, INVALID_HANDLE_VALUE, TRUE,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_BEGIN, FILE_CURRENT, FILE_TYPE_DISK, GetFileSize, GetFileSizeEx, SetFilePointer,
    SetFilePointerEx,
};
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

use crate::common::{Fixture, abi_nt_create, duplicate, nt_status};
use crate::twins::{ALL, SYNC, with_name};

fn open_read(root: &str, name: &str) -> HANDLE {
    open(root, name, access::GENERIC_READ, creation::OPEN_EXISTING, 0)
}

fn open(
    root: &str,
    name: &str,
    desired_access: u32,
    creation_disposition: u32,
    flags_and_attributes: u32,
) -> HANDLE {
    open_with_share(
        root,
        name,
        desired_access,
        ALL,
        creation_disposition,
        flags_and_attributes,
    )
}

fn open_with_share(
    root: &str,
    name: &str,
    desired_access: u32,
    share_mode: u32,
    creation_disposition: u32,
    flags_and_attributes: u32,
) -> HANDLE {
    let path = wide_z(&format!(r"{root}\{name}"));
    // SAFETY: the path is NUL-terminated and the other pointers are null.
    unsafe {
        files::create_file_w(
            path.as_ptr(),
            desired_access,
            share_mode,
            ptr::null(),
            creation_disposition,
            flags_and_attributes,
            ptr::null_mut(),
        )
    }
}

fn read(handle: HANDLE, capacity: usize) -> Result<Vec<u8>, u32> {
    let mut buffer = vec![0u8; capacity];
    let mut read = 0u32;
    // SAFETY: the buffer is writable for `capacity` bytes and the count is writable.
    let ok = unsafe {
        files::read_file(
            handle,
            buffer.as_mut_ptr(),
            u32::try_from(capacity).unwrap(),
            &raw mut read,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    buffer.truncate(usize::try_from(read).unwrap());
    Ok(buffer)
}

fn read_overlapped(handle: HANDLE, capacity: usize, offset: u64) -> Result<Vec<u8>, u32> {
    let mut buffer = vec![0u8; capacity];
    let mut overlapped = OVERLAPPED::default();
    overlapped.Anonymous.Anonymous.Offset = u32::try_from(offset & 0xFFFF_FFFF).unwrap();
    overlapped.Anonymous.Anonymous.OffsetHigh = u32::try_from(offset >> 32).unwrap();
    // SAFETY: the buffer is writable and the OVERLAPPED is writable for the call.
    let ok = unsafe {
        files::read_file(
            handle,
            buffer.as_mut_ptr(),
            u32::try_from(capacity).unwrap(),
            ptr::null_mut(),
            &raw mut overlapped,
        )
    };
    if ok == 0 {
        return Err(last_error());
    }
    buffer.truncate(overlapped.InternalHigh);
    Ok(buffer)
}

fn set_position(handle: HANDLE, position: i64) -> bool {
    let mut new = 0i64;
    // SAFETY: the out pointer is writable and the method is a SetFilePointer method.
    let ok = unsafe { SetFilePointerEx(handle, position, &raw mut new, FILE_BEGIN) };
    ok != 0 && new == position
}

fn position(handle: HANDLE) -> i64 {
    let mut current = 0i64;
    // SAFETY: the out pointer is writable and CURRENT keeps the position.
    let ok = unsafe { SetFilePointerEx(handle, 0, &raw mut current, FILE_CURRENT) };
    assert_eq!(ok, TRUE);
    current
}

fn size(handle: HANDLE) -> i64 {
    let mut size = -1i64;
    // SAFETY: the out pointer is writable.
    let ok = unsafe { GetFileSizeEx(handle, &raw mut size) };
    assert_eq!(ok, TRUE);
    size
}

fn file_type(handle: HANDLE) -> u32 {
    // SAFETY: GetFileType only reads the handle value.
    unsafe { files::get_file_type(handle) }
}

fn close(handle: HANDLE) -> bool {
    // SAFETY: the handle is one this test owns.
    unsafe { files::close_handle(handle) != 0 }
}

fn assert_ok_handle(handle: HANDLE) {
    assert_ne!(handle, INVALID_HANDLE_VALUE);
    assert!(!handle.is_null());
}

fn nt_open(name: &str, desired_access: u32, options: u32) -> Result<HANDLE, NtStatus> {
    let mut status_block = IO_STATUS_BLOCK::default();
    let mut handle = ptr::null_mut();
    // SAFETY: the attributes and name outlive the call, and both out pointers are valid.
    let status = with_name(ptr::null_mut(), Some(name), 0, |attributes| unsafe {
        files::nt_open_file(
            &raw mut handle,
            desired_access,
            attributes,
            &raw mut status_block,
            ALL,
            options,
        )
    });
    if status != 0 {
        return Err(nt_status(status));
    }
    Ok(handle)
}

fn nt_read(handle: HANDLE, capacity: usize, byte_offset: Option<i64>) -> Result<Vec<u8>, NtStatus> {
    let mut buffer = vec![0u8; capacity];
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: the buffer and status block are writable, and the offset is null or readable.
    let status = unsafe {
        files::nt_read_file(
            handle,
            ptr::null_mut(),
            None,
            ptr::null(),
            &raw mut status_block,
            buffer.as_mut_ptr().cast::<c_void>(),
            u32::try_from(capacity).unwrap(),
            byte_offset.as_ref().map_or(ptr::null(), ptr::from_ref),
            ptr::null(),
        )
    };
    if status != 0 {
        return Err(nt_status(status));
    }
    buffer.truncate(status_block.Information);
    Ok(buffer)
}

pub(crate) fn installation() {
    let fixture = Fixture::new();
    let mut held = IatHookSet::install(Vec::new()).expect("holding the IAT installation failed");
    let rejected = RuntimeHooks::install(fixture.service);
    assert!(
        matches!(rejected, Err(HookError::Iat(IatError::AlreadyInstalled))),
        "a held IAT set must refuse the hooks"
    );
    assert!(
        FileService::current().is_none(),
        "a failed install left the file service published"
    );
    held.restore().expect("releasing the held IAT set failed");

    let mut hooks = fixture.install();
    assert!(
        hooks.patch_count() > 0,
        "installing the hooks must patch loaded imports"
    );
    assert!(
        entry_image_import_patched("ReadFile", "kernel32", files::read_file as *const ()),
        "the entry image's own ReadFile import was not patched"
    );
    assert!(
        entry_image_import_patched("NtReadFile", "ntdll", files::nt_read_file as *const ()),
        "the entry image's own NtReadFile import was not patched"
    );
    assert!(
        RuntimeHooks::install(fixture.service).is_err(),
        "a second install must be refused"
    );

    // The entry image's patched imports serve disk I/O without reentering the hooks.
    let outside =
        std::fs::read(fixture.scratch.path("outside.txt")).expect("reading a disk file failed");
    assert_eq!(outside, b"outside-data");
    assert!(!reentry::is_active());

    hooks.restore().expect("restoring the hooks failed");
    assert_eq!(hooks.patch_count(), 0);
    assert!(hooks.restore().is_ok(), "restoring twice must succeed");

    assert_open_error(open_read(&fixture.root, "ascii.txt"), ERROR_FILE_NOT_FOUND);
    let handle = open_read(&fixture.root, "read.txt");
    assert_ok_handle(handle);
    assert_eq!(read(handle, 11).unwrap(), b"disk-copy");
    assert!(close(handle));
}

pub(crate) fn pass_through() {
    let fixture = Fixture::new();
    fixture.hooked(|root| {
        let handle = open_read(root, "outside.txt");
        assert_ok_handle(handle);
        assert_eq!(read(handle, 12).unwrap(), b"outside-data");
        assert_eq!(file_type(handle), FILE_TYPE_DISK);
        assert_eq!(size(handle), 12);
        assert!(close(handle));

        let handle = open_read(root, "product.exe");
        assert_ok_handle(handle);
        assert_eq!(read(handle, 1).unwrap(), [0xA5]);
        assert!(close(handle));
        assert!(fixture.product.exists());

        assert_open_error(open_read(root, "missing.txt"), ERROR_FILE_NOT_FOUND);
    });
}

/// The test image holds the runtime as a product's entry image does.
fn entry_image_import_patched(symbol: &str, module: &str, replacement: *const ()) -> bool {
    let current = Module::current().expect("this module is loaded");
    // SAFETY: the target only locates the slot and is never installed.
    let Ok(target) = (unsafe { ImportTarget::new(module, symbol, replacement) }) else {
        return false;
    };
    iat::locate(&current, &target).is_some_and(|slot| slot.value() == replacement)
}

pub(crate) fn basic_file(root: &str) {
    let handle = open_read(root, "read.txt");

    assert_ok_handle(handle);
    assert_eq!(last_error(), 0);
    assert_eq!(file_type(handle), FILE_TYPE_DISK);
    assert_eq!(size(handle), 11);
    assert_eq!(read(handle, 5).unwrap(), b"hello");
    assert_eq!(position(handle), 5);
    assert!(set_position(handle, 6));
    assert_eq!(read(handle, 5).unwrap(), b"world");
    assert_eq!(position(handle), 11);
    assert!(close(handle));

    let handle = open_read(root, "read.txt");
    assert_ok_handle(handle);
    let mut high = 0i32;
    // SAFETY: the high part is writable for the call.
    let low = unsafe { SetFilePointer(handle, 2, &raw mut high, FILE_BEGIN) };
    assert_eq!((low, high), (2, 0));
    assert_eq!(read(handle, 3).unwrap(), b"llo");
    // SAFETY: a null high pointer asks for a signed low-part distance.
    let low = unsafe { SetFilePointer(handle, -1, ptr::null_mut(), FILE_BEGIN) };
    assert_eq!(low, u32::MAX);
    assert_eq!(last_error(), ERROR_NEGATIVE_SEEK);
    assert!(close(handle));

    let handle = open_read(root, "large.bin");
    assert_ok_handle(handle);
    let mut high = 0u32;
    // SAFETY: the high part is writable for the call.
    let low = unsafe { GetFileSize(handle, &raw mut high) };
    assert_eq!((low, high), (200_000, 0));
    // SAFETY: a null high pointer asks for the low part only.
    let low = unsafe { GetFileSize(handle, ptr::null_mut()) };
    assert_eq!(low, 200_000);
    assert!(close(handle));
}

pub(crate) fn eof_modes(root: &str) {
    let handle = open_read(root, "read.txt");
    assert_ok_handle(handle);
    assert!(set_position(handle, 11));

    let mut buffer = [0u8; 4];
    let mut read = 99u32;
    // SAFETY: the buffer and count are writable.
    let ok = unsafe {
        files::read_file(
            handle,
            buffer.as_mut_ptr(),
            4,
            &raw mut read,
            ptr::null_mut(),
        )
    };
    assert_eq!((ok, read), (TRUE, 0));
    assert_eq!(position(handle), 11);

    let mut read = 99u32;
    // SAFETY: a zero-length read may reuse the buffer and count.
    let ok = unsafe {
        files::read_file(
            handle,
            buffer.as_mut_ptr(),
            0,
            &raw mut read,
            ptr::null_mut(),
        )
    };
    assert_eq!((ok, read), (TRUE, 0));
    assert_eq!(position(handle), 11);

    assert_eq!(read_overlapped(handle, 5, 6).unwrap(), b"world");
    assert_eq!(position(handle), 11);
    assert!(set_position(handle, 2));
    assert_eq!(read_overlapped(handle, 3, 0).unwrap(), b"hel");
    assert_eq!(position(handle), 3);
    assert!(set_position(handle, 11));

    assert_eq!(read_overlapped(handle, 4, 11), Err(ERROR_HANDLE_EOF));
    assert_eq!(read_overlapped(handle, 4, 12), Err(ERROR_HANDLE_EOF));
    assert_eq!(position(handle), 11);
    assert_eq!(read_overlapped(handle, 0, 11).unwrap(), b"");
    assert_eq!(position(handle), 11);
    assert!(close(handle));
}

pub(crate) fn independent_and_duplicate(root: &str) {
    let first = open_read(root, "read.txt");
    let second = open_read(root, "read.txt");
    assert_ok_handle(first);
    assert_ok_handle(second);
    assert_eq!(read(first, 3).unwrap(), b"hel");
    assert_eq!(read(second, 4).unwrap(), b"hell");
    assert_eq!(read(first, 2).unwrap(), b"lo");
    assert_eq!(read(second, 2).unwrap(), b"o ");
    assert!(close(first));
    assert!(close(second));

    let handle = open_read(root, "read.txt");
    assert_ok_handle(handle);
    let copy = duplicate(handle, 0, DUPLICATE_SAME_ACCESS).unwrap();
    assert_ok_handle(copy);
    assert_eq!(read(handle, 4).unwrap(), b"hell");
    assert_eq!(read(copy, 4).unwrap(), b"o wo");
    assert_eq!(read(handle, 3).unwrap(), b"rld");
    assert!(close(copy));
    assert!(close(handle));

    let handle = open(root, "read.txt", 0, creation::OPEN_EXISTING, 0);
    assert_ok_handle(handle);
    assert_eq!(read(handle, 1).unwrap_err(), ERROR_ACCESS_DENIED);
    assert_eq!(duplicate(handle, access::FILE_READ_DATA, 0), None);
    assert_eq!(last_error(), ERROR_ACCESS_DENIED);
    let out = duplicate(handle, 0, DUPLICATE_SAME_ACCESS).unwrap();
    assert_eq!(read(out, 1).unwrap_err(), ERROR_ACCESS_DENIED);
    let replaced = duplicate(out, 0, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE).unwrap();
    assert_eq!(replaced, out, "the same process reuses the source value");
    assert_eq!(read(replaced, 1).unwrap_err(), ERROR_ACCESS_DENIED);
    assert!(close(replaced));

    let handle = open(root, "read.txt", 0, creation::OPEN_EXISTING, 0);
    assert_ok_handle(handle);
    assert_eq!(
        duplicate(handle, access::FILE_READ_DATA, DUPLICATE_CLOSE_SOURCE),
        None
    );
    assert_eq!(last_error(), ERROR_ACCESS_DENIED);
    assert!(!close(handle));
    assert_eq!(last_error(), ERROR_INVALID_HANDLE);
}

fn assert_open_error(handle: HANDLE, code: u32) {
    assert_eq!(handle, INVALID_HANDLE_VALUE);
    assert_eq!(last_error(), code);
}

pub(crate) fn open_semantics(root: &str) {
    for (desired_access, disposition, flags, code) in [
        (
            access::GENERIC_WRITE,
            creation::OPEN_EXISTING,
            0,
            ERROR_ACCESS_DENIED,
        ),
        (
            access::GENERIC_READ,
            creation::CREATE_NEW,
            0,
            ERROR_FILE_EXISTS,
        ),
        (
            access::GENERIC_READ,
            creation::CREATE_ALWAYS,
            0,
            ERROR_ACCESS_DENIED,
        ),
        (
            access::GENERIC_WRITE,
            creation::TRUNCATE_EXISTING,
            0,
            ERROR_ACCESS_DENIED,
        ),
        (
            access::GENERIC_READ,
            creation::TRUNCATE_EXISTING,
            0,
            ERROR_INVALID_PARAMETER,
        ),
        (
            access::GENERIC_READ,
            creation::OPEN_EXISTING,
            flags::OVERLAPPED,
            ERROR_NOT_SUPPORTED,
        ),
        (
            access::GENERIC_READ,
            creation::OPEN_EXISTING,
            flags::DELETE_ON_CLOSE,
            ERROR_ACCESS_DENIED,
        ),
    ] {
        assert_open_error(
            open(root, "read.txt", desired_access, disposition, flags),
            code,
        );
    }

    let handle = open(
        root,
        "read.txt",
        access::GENERIC_READ,
        creation::OPEN_ALWAYS,
        0,
    );
    assert_ok_handle(handle);
    assert_eq!(last_error(), ERROR_ALREADY_EXISTS);
    assert!(close(handle));

    let handle = open(
        root,
        "read.txt",
        access::GENERIC_EXECUTE,
        creation::OPEN_EXISTING,
        0,
    );
    assert_ok_handle(handle);
    assert_eq!(read(handle, 1).unwrap_err(), ERROR_ACCESS_DENIED);
    assert_eq!(size(handle), 11);
    assert!(close(handle));

    let handle = open_read(root, "empty.txt");
    assert_ok_handle(handle);
    assert_eq!(size(handle), 0);
    assert_eq!(read(handle, 4).unwrap(), b"");
    assert_eq!(read_overlapped(handle, 4, 0), Err(ERROR_HANDLE_EOF));
    assert!(close(handle));

    let path = ascii_z(&format!(r"{root}\ascii.txt"));
    // SAFETY: the ANSI path is NUL-terminated and the other pointers are null.
    let handle = unsafe {
        files::create_file_a(
            path.as_ptr(),
            access::GENERIC_READ,
            ALL,
            ptr::null(),
            creation::OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    assert_ok_handle(handle);
    assert_eq!(read(handle, 9).unwrap(), b"ansi-file");
    assert!(close(handle));
}

pub(crate) fn native_and_directory(root: &str) {
    let directory = open(
        root,
        "data",
        0,
        creation::OPEN_EXISTING,
        flags::BACKUP_SEMANTICS,
    );
    assert_ok_handle(directory);
    assert_eq!(file_type(directory), FILE_TYPE_DISK);
    assert!(set_position(directory, 3));
    assert_eq!(position(directory), 3);
    assert_eq!(size(directory), 0);
    // The handle may not read, which is checked before what it names.
    assert_eq!(read(directory, 1).unwrap_err(), ERROR_ACCESS_DENIED);

    let (child, status) = abi_nt_create(
        directory,
        "child.bin",
        access::GENERIC_READ | access::SYNCHRONIZE,
        FILE_OPEN,
        SYNC,
    )
    .expect("opening a package file relative to a package-only directory");
    assert_eq!(status.Information, FILE_OPENED);
    assert_eq!(nt_read(child, 10, None).unwrap(), b"child-data");
    assert_eq!(nt_read(child, 1, None).unwrap_err(), NtStatus::END_OF_FILE);
    assert!(close(child));

    let name = format!(r"\??\{root}\read.txt");
    let handle = nt_open(&name, access::GENERIC_READ | access::SYNCHRONIZE, SYNC)
        .expect("opening a package file with NtOpenFile");
    assert_eq!(nt_read(handle, 5, None).unwrap(), b"hello");
    assert_eq!(nt_read(handle, 5, Some(6)).unwrap(), b"world");
    assert_eq!(
        nt_read(handle, 5, Some(11)).unwrap_err(),
        NtStatus::END_OF_FILE
    );
    assert!(close(handle));

    let file = open_read(root, "read.txt");
    assert_ok_handle(file);
    let result = abi_nt_create(
        file,
        "child.bin",
        access::GENERIC_READ | access::SYNCHRONIZE,
        FILE_OPEN,
        SYNC,
    );
    // A file has no children (NTFS: STATUS_OBJECT_PATH_NOT_FOUND).
    assert_eq!(result.err().unwrap(), NtStatus::OBJECT_PATH_NOT_FOUND);
    assert!(close(file));

    let result = abi_nt_create(
        ptr::null_mut(),
        &name,
        access::GENERIC_WRITE | access::SYNCHRONIZE,
        FILE_OPEN,
        SYNC,
    );
    assert_eq!(result.err().unwrap(), NtStatus::ACCESS_DENIED);

    let handle = nt_open(&name, access::GENERIC_READ | access::SYNCHRONIZE, SYNC)
        .expect("opening a package file for the notified read");
    // SAFETY: the event has no name and default security, and is released below.
    let event = unsafe { CreateEventW(ptr::null(), 0, 0, ptr::null()) };
    assert!(!event.is_null());
    let mut status_block = IO_STATUS_BLOCK::default();
    let mut buffer = [0u8; 4];
    // SAFETY: the buffer and status block are writable and the event is a valid handle.
    let status = unsafe {
        files::nt_read_file(
            handle,
            event,
            None,
            ptr::null(),
            &raw mut status_block,
            buffer.as_mut_ptr().cast::<c_void>(),
            4,
            ptr::null(),
            ptr::null(),
        )
    };
    assert_eq!(nt_status(status), NtStatus::SUCCESS);
    assert_eq!(&buffer, b"hell");
    // SAFETY: the event is a valid handle.
    assert_eq!(unsafe { WaitForSingleObject(event, 0) }, WAIT_OBJECT_0);
    let key = 0u32;
    // SAFETY: the buffer, status block, and key are readable or writable for the call.
    let status = unsafe {
        files::nt_read_file(
            handle,
            ptr::null_mut(),
            None,
            ptr::null(),
            &raw mut status_block,
            buffer.as_mut_ptr().cast::<c_void>(),
            4,
            ptr::null(),
            &raw const key,
        )
    };
    // A lock key is no asynchrony.
    assert_eq!(nt_status(status), NtStatus::SUCCESS);
    assert_eq!(&buffer, b"o wo");
    // SAFETY: the event came from CreateEventW and is released once.
    let _ = unsafe { RealCloseHandle(event) };
    assert!(close(handle));
    assert!(close(directory));
}

pub(crate) fn handle_reuse(root: &str) {
    let handle = open_read(root, "read.txt");
    assert_ok_handle(handle);
    // Close behind the hook, as a direct NtClose would.
    // SAFETY: the handle is one this test owns.
    assert_eq!(unsafe { RealCloseHandle(handle) }, TRUE);
    assert_eq!(read(handle, 4).unwrap_err(), ERROR_INVALID_HANDLE);

    let handle = open_read(root, "read.txt");
    assert_ok_handle(handle);
    assert_eq!(read(handle, 5).unwrap(), b"hello");
    assert!(close(handle));

    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                for _ in 0..100 {
                    let handle = open_read(root, "read.txt");
                    assert_ok_handle(handle);
                    assert_eq!(read(handle, 5).unwrap(), b"hello");
                    assert!(close(handle));
                }
            });
        }
    });

    let handle = open_read(root, "read.txt");
    assert_ok_handle(handle);
    let value = handle.expose_provenance();
    let barrier = Barrier::new(2);
    // One read races the close: a second read would rightly continue at the advanced position.
    // No thread opens a handle until the read returns, so the closed value names nothing else.
    thread::scope(|scope| {
        scope.spawn(|| {
            barrier.wait();
            let handle = ptr::with_exposed_provenance_mut::<c_void>(value);
            match read(handle, 5) {
                Ok(bytes) => assert_eq!(bytes, b"hello"),
                Err(error) => assert_eq!(error, ERROR_INVALID_HANDLE),
            }
        });
        barrier.wait();
        assert!(close(handle));
    });
}

/// More handles than the table counts bound values by, so that values share counts: closing
/// some leaves the others bound.
pub(crate) fn many_handles(root: &str) {
    let handles: Vec<HANDLE> = (0..1500)
        .map(|_| {
            let handle = open_read(root, "read.txt");
            assert_ok_handle(handle);
            handle
        })
        .collect();
    for &handle in handles.iter().step_by(2) {
        assert!(close(handle));
    }
    for &handle in handles.iter().skip(1).step_by(2) {
        assert_eq!(read(handle, 5).unwrap(), b"hello");
        assert!(close(handle));
    }
}

pub(crate) fn share_release(root: &str) {
    let exclusive = || {
        open_with_share(
            root,
            "read.txt",
            access::GENERIC_READ,
            0,
            creation::OPEN_EXISTING,
            0,
        )
    };
    let first = exclusive();
    assert_ok_handle(first);
    assert_open_error(exclusive(), ERROR_SHARING_VIOLATION);
    assert!(close(first));
    let third = exclusive();
    assert_ok_handle(third);
    assert!(close(third));
}
