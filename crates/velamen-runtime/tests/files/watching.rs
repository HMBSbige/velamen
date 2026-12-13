//! Directory watchers: a recursive watcher of the root sees a directory only the package has
//! become one on disk as one new directory with the package's attributes and creation time, and
//! such a directory can itself be watched, as a deployed one can, or fails to open as creating a
//! name in it fails where it cannot become one.

use std::path::Path;
use std::{ptr, slice};

use velamen_testkit::package::{CREATION_TIME, Item, dir, file};
use velamen_testkit::{last_error, wide_z};
use velamen_vfs::{access, flags};
use windows_sys::Win32::Foundation::{FALSE, INVALID_HANDLE_VALUE, LocalFree, TRUE};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, SetFileSecurityW};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED,
    FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME, FILE_ATTRIBUTE_HIDDEN,
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
    FILE_NOTIFY_INFORMATION, GetFileAttributesExW, GetFileExInfoStandard, OPEN_EXISTING,
    ReadDirectoryChangesW, WIN32_FILE_ATTRIBUTE_DATA,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, GetOverlappedResult, GetOverlappedResultEx, OVERLAPPED,
};
use windows_sys::Win32::System::Threading::CreateEventW;

use crate::common::{from_filetime, text};
use crate::twins::{ALL, Answers, Twins, at, close, create_new};

/// How long a watcher waits for more after the last change, which Windows queues as it makes it.
const SETTLED_MS: u32 = 500;

fn items() -> Vec<Item> {
    vec![
        dir("w"),
        file(r"w\in.txt", b"in w"),
        dir("h").with_attributes(FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED),
        dir("a"),
        file(r"a\in.txt", b"in a"),
    ]
}

fn watched(directory: &str, act: impl FnOnce()) -> Result<Vec<String>, String> {
    // SAFETY: the path is NUL-terminated; the other arguments are plain values.
    let watcher = unsafe {
        CreateFileW(
            wide_z(directory).as_ptr(),
            access::FILE_READ_DATA,
            ALL,
            ptr::null(),
            OPEN_EXISTING,
            flags::BACKUP_SEMANTICS | flags::OVERLAPPED,
            ptr::null_mut(),
        )
    };
    if watcher == INVALID_HANDLE_VALUE {
        return Err(format!("error {}", last_error()));
    }
    // SAFETY: null attributes and name make a nameless manual-reset event.
    let event = unsafe { CreateEventW(ptr::null(), TRUE, FALSE, ptr::null()) };
    assert!(!event.is_null(), "{}", last_error());
    let mut overlapped = OVERLAPPED {
        hEvent: event,
        ..OVERLAPPED::default()
    };
    // `FILE_NOTIFY_INFORMATION` is aligned to a `DWORD`.
    let mut buffer = vec![0u32; 4096];
    let watch = |buffer: &mut [u32], overlapped: &mut OVERLAPPED| {
        // SAFETY: the handle is open, and the buffer and `OVERLAPPED` stay valid until the
        // request completes or is canceled below.
        let ok = unsafe {
            ReadDirectoryChangesW(
                watcher,
                buffer.as_mut_ptr().cast(),
                u32::try_from(size_of_val(buffer)).unwrap(),
                TRUE,
                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME,
                ptr::null_mut(),
                overlapped,
                None,
            )
        };
        assert_ne!(ok, 0, "{}", last_error());
    };
    watch(&mut buffer, &mut overlapped);
    act();
    let mut names = Vec::new();
    loop {
        let mut bytes = 0;
        // SAFETY: the request was made with this handle and `OVERLAPPED`.
        let done = unsafe {
            GetOverlappedResultEx(
                watcher,
                &raw const overlapped,
                &raw mut bytes,
                SETTLED_MS,
                FALSE,
            )
        };
        if done == 0 {
            break;
        }
        names.extend(changes(&buffer, bytes));
        watch(&mut buffer, &mut overlapped);
    }
    // SAFETY: the handle is open; the request is canceled and waited for before its buffer and
    // `OVERLAPPED` go.
    unsafe { CancelIoEx(watcher, &raw const overlapped) };
    let mut bytes = 0;
    // SAFETY: as above.
    unsafe { GetOverlappedResult(watcher, &raw const overlapped, &raw mut bytes, TRUE) };
    close(watcher);
    close(event);
    Ok(names)
}

fn changes(buffer: &[u32], len: u32) -> Vec<String> {
    let mut changes = Vec::new();
    let mut at = 0;
    while at < len as usize {
        let record = buffer
            .as_ptr()
            .wrapping_byte_add(at)
            .cast::<FILE_NOTIFY_INFORMATION>();
        // SAFETY: Windows wrote whole records, each aligned to a `DWORD`, into the buffer.
        let record = unsafe { &*record };
        let units = record.FileNameLength as usize / 2;
        // SAFETY: the record holds its name's `FileNameLength` bytes.
        let name = unsafe { slice::from_raw_parts(record.FileName.as_ptr(), units) };
        let action = match record.Action {
            FILE_ACTION_ADDED => "added",
            FILE_ACTION_REMOVED => "removed",
            FILE_ACTION_MODIFIED => "modified",
            FILE_ACTION_RENAMED_OLD_NAME => "renamed from",
            FILE_ACTION_RENAMED_NEW_NAME => "renamed to",
            other => panic!("action {other}"),
        };
        changes.push(format!("{action} {}", String::from_utf16_lossy(name)));
        if record.NextEntryOffset == 0 {
            break;
        }
        at += record.NextEntryOffset as usize;
    }
    changes
}

fn metadata(path: &str) -> String {
    let mut data = WIN32_FILE_ATTRIBUTE_DATA::default();
    // SAFETY: the path is NUL-terminated and the data is the level's structure.
    let ok = unsafe {
        GetFileAttributesExW(
            wide_z(path).as_ptr(),
            GetFileExInfoStandard,
            (&raw mut data).cast(),
        )
    };
    assert_ne!(ok, 0, "{path}: {}", last_error());
    format!(
        "attributes {:#x}, package creation time: {}",
        data.dwFileAttributes,
        from_filetime(data.ftCreationTime) == CREATION_TIME
    )
}

pub(crate) fn root_watcher() {
    let twins = Twins::new(&items());
    let run = |root: &Path| {
        let names = watched(text(root), || {
            assert_eq!(create_new(&at(root, r"w\new.txt")), "ok");
        });
        assert_eq!(create_new(&at(root, r"h\new.txt")), "ok");
        (names, metadata(&at(root, "h")))
    };
    let (on_disk, deployed) = run(&twins.disk);
    let (packaged, materialized) = twins.hooked(|| run(&twins.packaged));
    assert_eq!(on_disk, Ok(vec![r"added w\new.txt".to_owned()]));
    assert_eq!(
        packaged,
        Ok(vec!["added w".to_owned(), r"added w\new.txt".to_owned()])
    );
    assert_eq!(materialized, deployed);
}

pub(crate) fn package_directory_like_disk() {
    Twins::new(&items()).compare(|root| -> Answers {
        let directory = at(root, "a");
        let names = watched(&directory, || {
            assert_eq!(create_new(&at(root, r"a\new.txt")), "ok");
        });
        vec![("watch a directory".to_owned(), format!("{names:?}"))]
    });
}

/// Where the product's directory refuses new subdirectories, a directory only the package has
/// cannot become one on disk: opening it for watching fails as creating a name in it does.
pub(crate) fn refused_package_directory() {
    let twins = Twins::new(&items());
    // Everyone may do anything but add a subdirectory (`FILE_ADD_SUBDIRECTORY`).
    let sddl = wide_z("D:(D;;0x4;;;WD)(A;OICI;FA;;;WD)");
    let mut descriptor = ptr::null_mut();
    // SAFETY: the string is NUL-terminated and the descriptor writable; the size is optional.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            ptr::null_mut(),
        )
    };
    assert_ne!(ok, 0, "{}", last_error());
    // SAFETY: the path is NUL-terminated and the descriptor came from the conversion.
    let ok = unsafe {
        SetFileSecurityW(
            wide_z(text(&twins.packaged)).as_ptr(),
            DACL_SECURITY_INFORMATION,
            descriptor,
        )
    };
    assert_ne!(ok, 0, "{}", last_error());
    // SAFETY: the conversion allocated the descriptor, which is freed once.
    unsafe { LocalFree(descriptor) };
    let root = &twins.packaged;
    let (created, watching) = twins.hooked(|| {
        (
            create_new(&at(root, r"a\new.txt")),
            watched(&at(root, "a"), || {}),
        )
    });
    assert_eq!(created, "error 5");
    assert_eq!(watching, Err("error 5".to_owned()));
}
