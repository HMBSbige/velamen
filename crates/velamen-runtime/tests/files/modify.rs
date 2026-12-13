use std::fs;
use std::ptr;

use velamen_runtime::abi::files;
use velamen_runtime::abi::modify as abi;
use velamen_testkit::{ascii_z, last_error, wide_z};
use velamen_vfs::access;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_DIR_NOT_EMPTY, ERROR_FILE_NOT_FOUND,
    ERROR_NOT_SUPPORTED, FILETIME, HANDLE, SetLastError, TRUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_NORMAL, FILE_BEGIN, GetFileSizeEx, MOVEFILE_REPLACE_EXISTING, SetFilePointerEx,
    WriteFile,
};
use windows_sys::core::BOOL;

use crate::common::{Fixture, close, merged_fixture, open_at};
use crate::twins::BEFORE;

fn wide(root: &str, name: &str) -> Vec<u16> {
    wide_z(&format!(r"{root}\{name}"))
}

fn narrow(root: &str, name: &str) -> Vec<u8> {
    ascii_z(&format!(r"{root}\{name}"))
}

fn assert_refused(result: BOOL, code: u32) {
    assert_eq!(result, 0, "the call was expected to fail");
    assert_eq!(last_error(), code);
}

fn read(handle: HANDLE, capacity: usize) -> Vec<u8> {
    let mut buffer = vec![0u8; capacity];
    let mut read = 0u32;
    // SAFETY: the buffer is writable and the count is writable.
    let ok = unsafe {
        files::read_file(
            handle,
            buffer.as_mut_ptr(),
            u32::try_from(capacity).unwrap(),
            &raw mut read,
            ptr::null_mut(),
        )
    };
    assert_eq!(ok, TRUE, "reading failed: {}", last_error());
    buffer.truncate(usize::try_from(read).unwrap());
    buffer
}

fn write(handle: HANDLE, data: &[u8]) -> (BOOL, u32) {
    let mut written = 0u32;
    // SAFETY: the handle is open, `data` outlives the call and the count is writable.
    let ok = unsafe {
        WriteFile(
            handle,
            data.as_ptr(),
            u32::try_from(data.len()).unwrap(),
            &raw mut written,
            ptr::null_mut(),
        )
    };
    (ok, written)
}

fn truncate(handle: HANDLE) -> BOOL {
    // SAFETY: the handle is open for writing.
    unsafe { abi::set_end_of_file(handle) }
}

fn set_time(handle: HANDLE) -> BOOL {
    let time = FILETIME::default();
    // SAFETY: the handle is open and the time is readable for the call.
    unsafe { abi::set_file_time(handle, ptr::null(), ptr::null(), &raw const time) }
}

fn seek_start(handle: HANDLE) {
    let mut position = 0i64;
    // SAFETY: the out pointer is writable and BEGIN is a SetFilePointer method.
    let ok = unsafe { SetFilePointerEx(handle, 0, &raw mut position, FILE_BEGIN) };
    assert_eq!(ok, TRUE);
}

fn file_size(handle: HANDLE) -> i64 {
    let mut size = -1i64;
    // SAFETY: the out pointer is writable.
    let ok = unsafe { GetFileSizeEx(handle, &raw mut size) };
    assert_eq!(ok, TRUE);
    size
}

fn delete_file_w(path: &[u16]) -> BOOL {
    // SAFETY: `path` is NUL-terminated and outlives the call.
    unsafe { abi::delete_file_w(path.as_ptr()) }
}

fn delete_file_a(path: &[u8]) -> BOOL {
    // SAFETY: `path` is NUL-terminated and outlives the call.
    unsafe { abi::delete_file_a(path.as_ptr()) }
}

fn set_file_attributes_w(path: &[u16], attributes: u32) -> BOOL {
    // SAFETY: `path` is NUL-terminated and outlives the call.
    unsafe { abi::set_file_attributes_w(path.as_ptr(), attributes) }
}

fn set_file_attributes_a(path: &[u8], attributes: u32) -> BOOL {
    // SAFETY: `path` is NUL-terminated and outlives the call.
    unsafe { abi::set_file_attributes_a(path.as_ptr(), attributes) }
}

fn move_file_w(existing: &[u16], new: &[u16]) -> BOOL {
    // SAFETY: both paths are NUL-terminated and outlive the call.
    unsafe { abi::move_file_w(existing.as_ptr(), new.as_ptr()) }
}

fn move_file_a(existing: &[u8], new: &[u8]) -> BOOL {
    // SAFETY: both paths are NUL-terminated and outlive the call.
    unsafe { abi::move_file_a(existing.as_ptr(), new.as_ptr()) }
}

fn move_file_ex_w(existing: &[u16], new: &[u16], flags: u32) -> BOOL {
    // SAFETY: both paths are NUL-terminated and outlive the call.
    unsafe { abi::move_file_ex_w(existing.as_ptr(), new.as_ptr(), flags) }
}

fn move_file_ex_a(existing: &[u8], new: &[u8], flags: u32) -> BOOL {
    // SAFETY: both paths are NUL-terminated and outlive the call.
    unsafe { abi::move_file_ex_a(existing.as_ptr(), new.as_ptr(), flags) }
}

fn replace_file_w(replaced: &[u16], replacement: &[u16], backup: Option<&[u16]>) -> BOOL {
    // SAFETY: the paths are NUL-terminated; `backup`, the flags and the reserved
    // pointers are null when unused, as ReplaceFileW accepts.
    unsafe {
        abi::replace_file_w(
            replaced.as_ptr(),
            replacement.as_ptr(),
            backup.map_or(ptr::null(), <[u16]>::as_ptr),
            0,
            ptr::null(),
            ptr::null(),
        )
    }
}

fn create_hard_link_w(new: &[u16], existing: &[u16]) -> BOOL {
    // SAFETY: both paths are NUL-terminated and the attributes are null.
    unsafe { abi::create_hard_link_w(new.as_ptr(), existing.as_ptr(), ptr::null()) }
}

fn create_hard_link_a(new: &[u8], existing: &[u8]) -> BOOL {
    // SAFETY: both paths are NUL-terminated and the attributes are null.
    unsafe { abi::create_hard_link_a(new.as_ptr(), existing.as_ptr(), ptr::null()) }
}

fn create_directory_w(path: &[u16]) -> BOOL {
    // SAFETY: the path is NUL-terminated and the attributes are null.
    unsafe { abi::create_directory_w(path.as_ptr(), ptr::null()) }
}

fn create_directory_a(path: &[u8]) -> BOOL {
    // SAFETY: the path is NUL-terminated and the attributes are null.
    unsafe { abi::create_directory_a(path.as_ptr(), ptr::null()) }
}

fn remove_directory_w(path: &[u16]) -> BOOL {
    // SAFETY: `path` is NUL-terminated and outlives the call.
    unsafe { abi::remove_directory_w(path.as_ptr()) }
}

fn remove_directory_a(path: &[u8]) -> BOOL {
    // SAFETY: `path` is NUL-terminated and outlives the call.
    unsafe { abi::remove_directory_a(path.as_ptr()) }
}

fn handle_modifications_on(root: &str) {
    let handle = open_at(root, "read.txt", access::GENERIC_READ, 0);
    assert_refused(write(handle, b"x").0, ERROR_ACCESS_DENIED);
    assert_refused(truncate(handle), ERROR_ACCESS_DENIED);
    assert_refused(set_time(handle), ERROR_ACCESS_DENIED);
    close(handle);
}

#[expect(
    clippy::too_many_lines,
    reason = "one scenario keeps the related path operations together"
)]
fn path_modifications_on(root: &str) {
    assert_refused(delete_file_w(&wide(root, "read.txt")), ERROR_ACCESS_DENIED);
    assert_refused(
        delete_file_a(&narrow(root, "ascii.txt")),
        ERROR_ACCESS_DENIED,
    );
    assert_refused(
        set_file_attributes_w(&wide(root, "read.txt"), FILE_ATTRIBUTE_NORMAL),
        ERROR_ACCESS_DENIED,
    );
    assert_refused(
        set_file_attributes_a(&narrow(root, "read.txt"), FILE_ATTRIBUTE_NORMAL),
        ERROR_ACCESS_DENIED,
    );
    assert_refused(remove_directory_w(&wide(root, "data")), ERROR_DIR_NOT_EMPTY);
    assert_refused(
        remove_directory_w(&wide(root, r"data\sub")),
        ERROR_DIR_NOT_EMPTY,
    );
    assert_refused(
        remove_directory_a(&narrow(root, r"data\sub")),
        ERROR_DIR_NOT_EMPTY,
    );
    assert_refused(
        create_directory_w(&wide(root, r"data\sub")),
        ERROR_ALREADY_EXISTS,
    );
    assert_refused(
        create_directory_a(&narrow(root, "data")),
        ERROR_ALREADY_EXISTS,
    );

    // The application's own imports reach the same hooks.
    let error = fs::remove_file(format!(r"{root}\read.txt")).unwrap_err();
    assert_eq!(
        error.raw_os_error(),
        Some(ERROR_ACCESS_DENIED.cast_signed())
    );
    let error = fs::rename(
        format!(r"{root}\read.txt"),
        format!(r"{root}\renamed-std.txt"),
    )
    .unwrap_err();
    assert_eq!(
        error.raw_os_error(),
        Some(ERROR_ACCESS_DENIED.cast_signed())
    );

    assert_refused(
        move_file_w(&wide(root, "read.txt"), &wide(root, "renamed.txt")),
        ERROR_ACCESS_DENIED,
    );
    assert_refused(
        move_file_a(&narrow(root, "read.txt"), &narrow(root, "renamed-a.txt")),
        ERROR_ACCESS_DENIED,
    );
    assert_refused(
        move_file_w(&wide(root, "outside.txt"), &wide(root, "read.txt")),
        ERROR_ALREADY_EXISTS,
    );
    assert_refused(
        move_file_ex_w(
            &wide(root, "read.txt"),
            &wide(root, "outside.txt"),
            MOVEFILE_REPLACE_EXISTING,
        ),
        ERROR_ACCESS_DENIED,
    );
    assert_refused(
        move_file_ex_w(
            &wide(root, "outside3.txt"),
            &wide(root, "read.txt"),
            MOVEFILE_REPLACE_EXISTING,
        ),
        ERROR_ACCESS_DENIED,
    );
    assert_refused(
        move_file_ex_a(
            &narrow(root, "read.txt"),
            &narrow(root, "outside3.txt"),
            MOVEFILE_REPLACE_EXISTING,
        ),
        ERROR_ACCESS_DENIED,
    );

    assert_refused(
        replace_file_w(&wide(root, "read.txt"), &wide(root, "outside2.txt"), None),
        ERROR_ACCESS_DENIED,
    );
    assert_refused(
        replace_file_w(&wide(root, "outside.txt"), &wide(root, "read.txt"), None),
        ERROR_ACCESS_DENIED,
    );
    assert_refused(
        replace_file_w(
            &wide(root, "outside.txt"),
            &wide(root, "outside2.txt"),
            Some(&wide(root, "read.txt")),
        ),
        ERROR_ACCESS_DENIED,
    );

    assert_refused(
        create_hard_link_w(&wide(root, "hard.txt"), &wide(root, "read.txt")),
        ERROR_NOT_SUPPORTED,
    );
    assert_refused(
        create_hard_link_w(&wide(root, "read.txt"), &wide(root, "outside3.txt")),
        ERROR_ALREADY_EXISTS,
    );
    assert_refused(
        create_hard_link_a(&narrow(root, "hard-a.txt"), &narrow(root, "ascii.txt")),
        ERROR_NOT_SUPPORTED,
    );
}

/// A successful pass-through leaves the caller's last error in place.
fn outside_modifications_on(root: &str) {
    let handle = open_at(
        root,
        "outside3.txt",
        access::GENERIC_READ | access::GENERIC_WRITE,
        0,
    );
    let (ok, written) = write(handle, b"new!");
    assert_eq!((ok, written), (TRUE, 4), "writing failed: {}", last_error());
    seek_start(handle);
    assert_eq!(&read(handle, 16)[..4], b"new!");
    assert_eq!(set_time(handle), TRUE, "setting the time failed");
    close(handle);

    let handle = open_at(root, "outside3.txt", access::GENERIC_WRITE, 0);
    assert_eq!(
        truncate(handle),
        TRUE,
        "truncating failed: {}",
        last_error()
    );
    close(handle);
    let handle = open_at(root, "outside3.txt", access::GENERIC_READ, 0);
    assert_eq!(file_size(handle), 0);
    close(handle);

    assert_eq!(
        move_file_w(&wide(root, "outside2.txt"), &wide(root, "moved.txt")),
        TRUE,
        "moving a disk file failed: {}",
        last_error()
    );
    assert_eq!(
        delete_file_w(&wide(root, "moved.txt")),
        TRUE,
        "deleting a disk file failed: {}",
        last_error()
    );
    assert_refused(
        delete_file_w(&wide(root, "moved.txt")),
        ERROR_FILE_NOT_FOUND,
    );

    assert_eq!(
        create_directory_w(&wide(root, "newdir")),
        TRUE,
        "creating a directory failed: {}",
        last_error()
    );
    assert_eq!(remove_directory_w(&wide(root, "newdir")), TRUE);
    assert_eq!(
        set_file_attributes_w(&wide(root, "outside3.txt"), FILE_ATTRIBUTE_NORMAL),
        TRUE
    );

    // SAFETY: SetLastError writes one thread-local value.
    unsafe { SetLastError(BEFORE) };
    assert_eq!(
        set_file_attributes_w(&wide(root, "outside3.txt"), FILE_ATTRIBUTE_NORMAL),
        TRUE
    );
    assert_eq!(last_error(), BEFORE);

    assert_eq!(
        create_hard_link_w(&wide(root, "hard.txt"), &wide(root, "outside.txt")),
        TRUE,
        "creating a hard link failed: {}",
        last_error()
    );
    assert_eq!(delete_file_w(&wide(root, "hard.txt")), TRUE);

    assert_eq!(delete_file_w(&wide(root, "outside3.txt")), TRUE);
}

fn merged_directory_on(root: &str) {
    let handle = open_at(root, r"data\disk.txt", access::GENERIC_READ, 0);
    assert_eq!(read(handle, 16), b"disk-data");
    close(handle);

    let handle = open_at(root, r"data\child.bin", access::GENERIC_READ, 0);
    assert_eq!(read(handle, 16), b"child-data");
    assert_refused(write(handle, b"x").0, ERROR_ACCESS_DENIED);
    close(handle);
    assert_refused(
        delete_file_w(&wide(root, r"data\child.bin")),
        ERROR_ACCESS_DENIED,
    );
    assert_refused(
        set_file_attributes_w(&wide(root, r"data\child.bin"), FILE_ATTRIBUTE_NORMAL),
        ERROR_ACCESS_DENIED,
    );
    assert_refused(remove_directory_w(&wide(root, "data")), ERROR_DIR_NOT_EMPTY);
    assert_refused(
        create_directory_w(&wide(root, r"data\sub")),
        ERROR_ALREADY_EXISTS,
    );

    assert_eq!(
        move_file_w(
            &wide(root, r"data\disk.txt"),
            &wide(root, r"data\disk2.txt")
        ),
        TRUE,
        "moving a disk-only entry failed: {}",
        last_error()
    );
    let handle = open_at(root, r"data\disk2.txt", access::GENERIC_READ, 0);
    assert_eq!(read(handle, 16), b"disk-data");
    close(handle);
    assert_eq!(
        move_file_w(
            &wide(root, r"data\disk2.txt"),
            &wide(root, r"data\disk.txt")
        ),
        TRUE
    );

    let handle = open_at(
        root,
        r"data\disk.txt",
        access::GENERIC_READ | access::GENERIC_WRITE,
        0,
    );
    let (ok, written) = write(handle, b"disk-W");
    assert_eq!((ok, written), (TRUE, 6), "writing failed: {}", last_error());
    seek_start(handle);
    let (ok, written) = write(handle, b"disk-data");
    assert_eq!((ok, written), (TRUE, 9), "writing failed: {}", last_error());
    close(handle);
}

fn refused(scenario: impl FnOnce(&str)) -> Fixture {
    let fixture = Fixture::new();
    fixture.scratch.write("outside2.txt", b"outside-second");
    fixture.scratch.write("outside3.txt", b"outside-third");
    fixture.hooked(scenario);
    let scratch = &fixture.scratch;
    assert_eq!(fs::read(scratch.path("read.txt")).unwrap(), b"disk-copy");
    assert_eq!(fs::read(scratch.path("empty.txt")).unwrap(), b"disk-empty");
    assert_eq!(
        fs::read(scratch.path("outside.txt")).unwrap(),
        b"outside-data"
    );
    for absent in [
        "renamed.txt",
        "renamed-a.txt",
        "renamed-std.txt",
        "hard.txt",
        "hard-a.txt",
        "newdir",
        "moved.txt",
    ] {
        assert!(!scratch.path(absent).exists(), "{absent} was left behind");
    }
    fixture
}

pub(crate) fn handle_modifications() {
    refused(handle_modifications_on);
}

pub(crate) fn path_modifications() {
    refused(path_modifications_on);
}

pub(crate) fn outside_modifications() {
    let fixture = refused(outside_modifications_on);
    for gone in ["outside2.txt", "outside3.txt"] {
        assert!(
            !fixture.scratch.path(gone).exists(),
            "{gone} is still there"
        );
    }
}

pub(crate) fn merged_directory() {
    let fixture = merged_fixture();
    fixture.hooked(merged_directory_on);
    let data = fixture.scratch.path("data");
    assert_eq!(fs::read(data.join("child.bin")).unwrap(), b"shadowed");
    assert!(data.join("disk.txt").exists());
}
