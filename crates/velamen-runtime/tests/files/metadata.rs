use std::fs;
use std::os::windows::fs::MetadataExt;
use std::ptr;

use velamen_format::DATA_ALIGNMENT;
use velamen_format::attributes::ARCHIVE;
use velamen_runtime::abi::query as abi;
use velamen_testkit::last_error;
use velamen_testkit::package::{CREATION_TIME, LAST_WRITE_TIME};
use velamen_testkit::{Scratch, ascii_z, utf16, wide_z};
use velamen_vfs::{access, flags};
use windows_sys::Win32::Foundation::{
    ERROR_BAD_LENGTH, ERROR_INVALID_PARAMETER, FALSE, FILETIME, HANDLE, TRUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY,
    FILE_STANDARD_INFO, FileStandardInfo, GetFileInformationByHandleEx, WIN32_FILE_ATTRIBUTE_DATA,
};

use crate::common::{close, from_filetime, open_at, open_with, size_u32};
use crate::volume::VOLUME;

fn by_handle(handle: HANDLE) -> BY_HANDLE_FILE_INFORMATION {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is live and the out pointer is writable.
    let ok = unsafe { abi::get_file_information_by_handle(handle, &raw mut info) };
    assert_eq!(ok, TRUE);
    info
}

fn index(info: &BY_HANDLE_FILE_INFORMATION) -> u64 {
    (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow)
}

fn size(info: &BY_HANDLE_FILE_INFORMATION) -> u64 {
    (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow)
}

fn standard(handle: HANDLE) -> FILE_STANDARD_INFO {
    let mut standard = FILE_STANDARD_INFO::default();
    // SAFETY: the handle is live and the out pointer is writable for the size passed.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileStandardInfo,
            (&raw mut standard).cast(),
            size_u32::<FILE_STANDARD_INFO>(),
        )
    };
    assert_eq!(ok, TRUE);
    standard
}

fn attributes(path: &str) -> u32 {
    let path = wide_z(path);
    // SAFETY: the path is NUL-terminated.
    unsafe { abi::get_file_attributes_w(path.as_ptr()) }
}

fn attributes_ex(path: &str) -> WIN32_FILE_ATTRIBUTE_DATA {
    let path = wide_z(path);
    let mut data = WIN32_FILE_ATTRIBUTE_DATA::default();
    // SAFETY: the path is NUL-terminated and the out pointer is writable.
    let ok = unsafe { abi::get_file_attributes_ex_w(path.as_ptr(), 0, (&raw mut data).cast()) };
    assert_eq!(
        ok,
        TRUE,
        "GetFileAttributesExW failed with {}",
        last_error()
    );
    data
}

fn short_path(path: &str) -> (String, u32) {
    let path = wide_z(path);
    let mut buffer = vec![0u16; 32_768];
    // SAFETY: the path is NUL-terminated and the buffer is writable for its capacity.
    let length = unsafe {
        abi::get_short_path_name_w(
            path.as_ptr(),
            buffer.as_mut_ptr(),
            u32::try_from(buffer.len()).unwrap(),
        )
    };
    assert_ne!(length, 0, "GetShortPathNameW failed with {}", last_error());
    buffer.truncate(usize::try_from(length).unwrap());
    (String::from_utf16(&buffer).unwrap(), length)
}

pub(crate) fn package_file(root: &str) {
    let handle = open_at(root, "read.txt", access::GENERIC_READ, 0);
    let info = by_handle(handle);
    assert_eq!(info.dwFileAttributes, ARCHIVE | FILE_ATTRIBUTE_READONLY);
    assert_eq!(from_filetime(info.ftCreationTime), CREATION_TIME);
    assert_eq!(from_filetime(info.ftLastAccessTime), LAST_WRITE_TIME);
    assert_eq!(from_filetime(info.ftLastWriteTime), LAST_WRITE_TIME);
    assert_eq!(info.dwVolumeSerialNumber, VOLUME);
    assert_eq!((info.nFileSizeHigh, info.nFileSizeLow), (0, 11));
    assert_eq!(info.nNumberOfLinks, 1);

    let mut standard = standard(handle);
    assert_eq!(standard.AllocationSize, DATA_ALIGNMENT.cast_signed());
    assert_eq!(standard.EndOfFile, 11);
    assert_eq!(standard.NumberOfLinks, 1);
    assert_eq!((standard.DeletePending, standard.Directory), (0, 0));

    // A smaller buffer is `ERROR_BAD_LENGTH`, as on disk.
    assert_eq!(
        // SAFETY: the handle is live and the out pointer is writable for the size passed.
        unsafe {
            GetFileInformationByHandleEx(handle, FileStandardInfo, (&raw mut standard).cast(), 4)
        },
        FALSE
    );
    assert_eq!(last_error(), ERROR_BAD_LENGTH);

    let mut creation = FILETIME::default();
    let mut last_access = FILETIME::default();
    let mut last_write = FILETIME::default();
    assert_eq!(
        // SAFETY: the handle is live and all three out pointers are writable.
        unsafe {
            abi::get_file_time(
                handle,
                &raw mut creation,
                &raw mut last_access,
                &raw mut last_write,
            )
        },
        TRUE
    );
    assert_eq!(from_filetime(creation), CREATION_TIME);
    assert_eq!(from_filetime(last_access), LAST_WRITE_TIME);
    assert_eq!(from_filetime(last_write), LAST_WRITE_TIME);
    close(handle);

    let second = open_at(root, "read.txt", access::GENERIC_READ, 0);
    assert_eq!(
        index(&by_handle(second)),
        index(&info),
        "the entry index must be stable"
    );
    close(second);

    let other = open_at(root, "ascii.txt", access::GENERIC_READ, 0);
    assert_ne!(
        index(&by_handle(other)),
        index(&info),
        "different entries need different indexes"
    );
    close(other);

    let path = format!(r"{root}\read.txt");
    assert_eq!(attributes(&path), ARCHIVE | FILE_ATTRIBUTE_READONLY);
    let data = attributes_ex(&path);
    assert_eq!(data.dwFileAttributes, ARCHIVE | FILE_ATTRIBUTE_READONLY);
    assert_eq!(from_filetime(data.ftCreationTime), CREATION_TIME);
    assert_eq!((data.nFileSizeHigh, data.nFileSizeLow), (0, 11));

    let ansi = ascii_z(&path);
    let mut data = WIN32_FILE_ATTRIBUTE_DATA::default();
    assert_eq!(
        // SAFETY: the ANSI path is NUL-terminated and the out pointer is writable.
        unsafe { abi::get_file_attributes_ex_a(ansi.as_ptr(), 0, (&raw mut data).cast()) },
        TRUE
    );
    assert_eq!(data.nFileSizeLow, 11);
    assert_eq!(
        // SAFETY: the ANSI path is NUL-terminated.
        unsafe { abi::get_file_attributes_a(ansi.as_ptr()) },
        ARCHIVE | FILE_ATTRIBUTE_READONLY
    );

    // `GetFileAttributesEx` rejects an unknown level before any path lookup.
    let mut ignored = WIN32_FILE_ATTRIBUTE_DATA::default();
    assert_eq!(
        // SAFETY: the path is NUL-terminated and the out pointer is writable.
        unsafe {
            abi::get_file_attributes_ex_w(wide_z(&path).as_ptr(), 1, (&raw mut ignored).cast())
        },
        FALSE
    );
    assert_eq!(last_error(), ERROR_INVALID_PARAMETER);
}

pub(crate) fn package_directory(root: &str) {
    let handle = open_at(
        root,
        r"data\sub",
        access::GENERIC_READ,
        flags::BACKUP_SEMANTICS,
    );
    let info = by_handle(handle);
    assert_eq!(info.dwFileAttributes, ARCHIVE | FILE_ATTRIBUTE_DIRECTORY);
    assert_eq!(from_filetime(info.ftCreationTime), CREATION_TIME);
    assert_eq!((info.nFileSizeHigh, info.nFileSizeLow), (0, 0));
    assert_eq!(info.nNumberOfLinks, 1);
    close(handle);

    assert_eq!(
        attributes(&format!(r"{root}\data\sub")),
        ARCHIVE | FILE_ATTRIBUTE_DIRECTORY
    );
}

/// A package directory that is a directory on disk too answers by the disk's, at its path as by
/// its real handle: the deployment has the one directory there.
pub(crate) fn merged_directory(root: &str) {
    let path = format!(r"{root}\data");
    let disk = fs::metadata(&path).unwrap();
    assert_eq!(attributes(&path), disk.file_attributes());
    let handle = open_at(root, "data", access::GENERIC_READ, flags::BACKUP_SEMANTICS);
    let info = by_handle(handle);
    assert_ne!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY, 0);
    assert_eq!(info.dwFileAttributes, disk.file_attributes());
    let data = attributes_ex(&path);
    assert_eq!(
        (
            from_filetime(data.ftCreationTime),
            from_filetime(data.ftLastWriteTime)
        ),
        (
            from_filetime(info.ftCreationTime),
            from_filetime(info.ftLastWriteTime)
        )
    );
    close(handle);
}

pub(crate) fn short_names(root: &str) {
    let (root_with_separator, _) = short_path(&format!(r"{root}\"));
    let (got, length) = short_path(&format!(r"{root}\read.txt"));
    assert_eq!(got, format!("{root_with_separator}read.txt"));
    let units = utf16(&got);
    assert_eq!(length as usize, units.len());

    let path = wide_z(&format!(r"{root}\read.txt"));
    // SAFETY: the path is NUL-terminated; a null output asks for the required size.
    let required = unsafe { abi::get_short_path_name_w(path.as_ptr(), ptr::null_mut(), 0) };
    assert_eq!(required, length + 1);

    let mut small = vec![0u16; 4];
    // SAFETY: the path is NUL-terminated and the buffer is writable.
    let truncated = unsafe {
        abi::get_short_path_name_w(
            path.as_ptr(),
            small.as_mut_ptr(),
            u32::try_from(small.len()).unwrap(),
        )
    };
    assert_eq!(truncated, required);
    assert_eq!(small[3], 0);

    let ansi = ascii_z(&format!(r"{root}\read.txt"));
    let mut buffer = vec![0u8; 1024];
    // SAFETY: the ANSI path is NUL-terminated and the buffer is writable.
    let bytes = unsafe {
        abi::get_short_path_name_a(
            ansi.as_ptr(),
            buffer.as_mut_ptr(),
            u32::try_from(buffer.len()).unwrap(),
        )
    };
    assert_ne!(bytes, 0);
    buffer.truncate(usize::try_from(bytes).unwrap());
    assert_eq!(String::from_utf8(buffer).unwrap(), got);

    // Windows lets the path's own buffer take the result.
    let mut wide = path;
    wide.resize(1024, 0xFFFF);
    let pointer = wide.as_mut_ptr();
    // SAFETY: the buffer holds the NUL-terminated path and 1024 units.
    let written = unsafe { abi::get_short_path_name_w(pointer, pointer, 1024) };
    assert_eq!(written, length);
    assert_eq!(wide[..units.len()], units);
    assert_eq!(wide[units.len()], 0);
    let mut narrow = ansi;
    narrow.resize(1024, 0xFF);
    let pointer = narrow.as_mut_ptr();
    // SAFETY: the buffer holds the NUL-terminated path and 1024 bytes.
    let written = unsafe { abi::get_short_path_name_a(pointer, pointer, 1024) };
    assert_eq!(written, bytes);
    assert_eq!(narrow[..got.len()], *got.as_bytes());
    assert_eq!(narrow[got.len()], 0);
}

/// Package entries are named below the real directory that holds them, as a merged directory
/// keeps its real name.
pub(crate) fn final_paths(root: &str) {
    let final_path = |handle: HANDLE| {
        let mut buffer = [0u16; 260];
        // SAFETY: the handle is live and the buffer is writable.
        let length =
            unsafe { abi::get_final_path_name_by_handle_w(handle, buffer.as_mut_ptr(), 260, 0) };
        assert!(length > 0, "{}", last_error());
        close(handle);
        String::from_utf16(&buffer[..length as usize]).unwrap()
    };
    let data = final_path(open_at(
        root,
        "data",
        access::GENERIC_READ,
        flags::BACKUP_SEMANTICS,
    ));
    let file = final_path(open_at(root, r"data\child.bin", access::GENERIC_READ, 0));
    assert_eq!(file, format!(r"{data}\child.bin"));
    let directory = final_path(open_at(
        root,
        r"data\sub",
        access::GENERIC_READ,
        flags::BACKUP_SEMANTICS,
    ));
    assert_eq!(directory, format!(r"{data}\sub"));
    let root_file = final_path(open_at(root, "read.txt", access::GENERIC_READ, 0));
    let parent = data.strip_suffix(r"\data").unwrap();
    assert_eq!(root_file, format!(r"{parent}\read.txt"));
}

pub(crate) fn outside_file(outside: &Scratch) {
    let path = outside.path("plain.bin");
    fs::write(&path, b"outside-bytes").unwrap();
    let text = path.to_str().unwrap();
    let metadata = fs::metadata(&path).unwrap();

    assert_eq!(attributes(text), metadata.file_attributes());
    let data = attributes_ex(text);
    assert_eq!(data.dwFileAttributes, metadata.file_attributes());
    assert_eq!(
        (u64::from(data.nFileSizeHigh) << 32) | u64::from(data.nFileSizeLow),
        metadata.file_size()
    );
    assert_eq!(from_filetime(data.ftCreationTime), metadata.creation_time());
    assert_eq!(
        from_filetime(data.ftLastWriteTime),
        metadata.last_write_time()
    );

    let handle = open_with(text, access::GENERIC_READ, 0);
    let info = by_handle(handle);
    assert_eq!(info.dwFileAttributes, metadata.file_attributes());
    assert_eq!(size(&info), metadata.file_size());
    assert_eq!(from_filetime(info.ftCreationTime), metadata.creation_time());
    assert_eq!(
        from_filetime(info.ftLastAccessTime),
        metadata.last_access_time()
    );
    assert_eq!(
        from_filetime(info.ftLastWriteTime),
        metadata.last_write_time()
    );

    assert_eq!(
        standard(handle).EndOfFile,
        metadata.file_size().cast_signed()
    );
    close(handle);
}
