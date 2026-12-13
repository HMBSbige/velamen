use std::collections::BTreeSet;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::ptr;

use velamen_runtime::abi::files;
use velamen_runtime::abi::find as abi;
use velamen_testkit::last_error;
use velamen_testkit::package::{CREATION_TIME, LAST_WRITE_TIME};
use velamen_testkit::{Scratch, wide_z};
use velamen_vfs::access;
use windows_sys::Win32::Foundation::{
    ERROR_DIRECTORY, ERROR_FILE_NOT_FOUND, ERROR_INVALID_HANDLE, ERROR_INVALID_PARAMETER,
    ERROR_NO_MORE_FILES, ERROR_NOT_SUPPORTED, FALSE, HANDLE, INVALID_HANDLE_VALUE, TRUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY, FIND_FIRST_EX_LARGE_FETCH, FindExInfoBasic,
    FindExInfoStandard, FindExSearchNameMatch, WIN32_FIND_DATAW,
};

use crate::common::{close, from_filetime, open_at, search_entries};
use crate::twins::file_name;

fn find_first(path: &str) -> (HANDLE, WIN32_FIND_DATAW) {
    let path = wide_z(path);
    let mut data = WIN32_FIND_DATAW::default();
    // SAFETY: the path is NUL-terminated and the out pointer is writable.
    let handle = unsafe { abi::find_first_file_w(path.as_ptr(), &raw mut data) };
    (handle, data)
}

fn collect(path: &str) -> Vec<WIN32_FIND_DATAW> {
    let (handle, first) = find_first(path);
    search_entries(handle, &first)
}

fn names(entries: &[WIN32_FIND_DATAW]) -> Vec<String> {
    entries.iter().map(file_name).collect()
}

pub(crate) fn package_only(root: &str) {
    let entries = collect(&format!("{root}\\data\\sub\\*"));
    assert_eq!(names(&entries), vec![".", "..", "leaf.bin"]);
    assert_eq!(
        names(&collect(&format!("{root}\\data\\sub\\?eaf.bin"))),
        vec!["leaf.bin"],
        "`?` matches one character"
    );
    let leaf = &entries[2];
    assert_eq!(leaf.dwFileAttributes, 0x20 | FILE_ATTRIBUTE_READONLY);
    assert_eq!((leaf.nFileSizeHigh, leaf.nFileSizeLow), (0, 4));
    assert_eq!(from_filetime(leaf.ftCreationTime), CREATION_TIME);
    assert_eq!(from_filetime(leaf.ftLastAccessTime), LAST_WRITE_TIME);
    assert_eq!(from_filetime(leaf.ftLastWriteTime), LAST_WRITE_TIME);
    assert!(leaf.cAlternateFileName.iter().all(|&unit| unit == 0));
}

pub(crate) fn merged(root: &str) {
    let entries = collect(&format!("{root}\\data\\*"));
    let listed = names(&entries);
    assert_eq!(
        listed.iter().map(String::as_str).collect::<BTreeSet<_>>(),
        BTreeSet::from([
            ".",
            "..",
            "disk.txt",
            "disk_dir",
            "child.bin",
            "主题.txt",
            "sub",
        ])
    );
    assert_eq!(
        listed.iter().filter(|name| *name == "child.bin").count(),
        1,
        "a shadowed disk entry must appear once"
    );
    let child = entries
        .iter()
        .find(|data| file_name(data) == "child.bin")
        .unwrap();
    assert_eq!(
        child.dwFileAttributes,
        0x20 | FILE_ATTRIBUTE_READONLY,
        "the package entry wins the name"
    );
    assert_eq!((child.nFileSizeHigh, child.nFileSizeLow), (0, 10));

    let disk_path = format!("{root}\\data\\disk.txt");
    let disk = fs::metadata(&disk_path).unwrap();
    let record = entries
        .iter()
        .find(|data| file_name(data) == "disk.txt")
        .unwrap();
    assert_eq!(record.dwFileAttributes, disk.file_attributes());
    assert_eq!(
        (u64::from(record.nFileSizeHigh) << 32) | u64::from(record.nFileSizeLow),
        disk.file_size()
    );
    assert_eq!(from_filetime(record.ftCreationTime), disk.creation_time());
    assert_eq!(
        from_filetime(record.ftLastAccessTime),
        disk.last_access_time()
    );
    assert_eq!(
        from_filetime(record.ftLastWriteTime),
        disk.last_write_time()
    );

    let disk_dir = entries
        .iter()
        .find(|data| file_name(data) == "disk_dir")
        .unwrap();
    assert_ne!(disk_dir.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY, 0);

    // The filter is applied to both layers; the dots do not match.
    let filtered = names(&collect(&format!("{root}\\data\\*.txt")));
    assert_eq!(
        filtered.iter().map(String::as_str).collect::<BTreeSet<_>>(),
        BTreeSet::from(["disk.txt", "主题.txt"])
    );

    assert_eq!(
        names(&collect(&format!("{root}\\data\\*.bin"))),
        vec!["child.bin"]
    );
    assert_eq!(
        names(&collect(&format!("{root}\\data\\?hild.bin"))),
        vec!["child.bin"],
        "`?` matches one character"
    );
}

pub(crate) fn root_listing(root: &str) {
    let found = names(&collect(&format!("{root}\\*.txt")));
    assert_eq!(
        found.iter().map(String::as_str).collect::<BTreeSet<_>>(),
        BTreeSet::from(["read.txt", "ascii.txt", "empty.txt", "outside.txt"])
    );
}

pub(crate) fn outside_listing(outside: &Scratch) {
    let path = outside.str();
    let entries = collect(&format!("{path}\\*"));
    let mut found: BTreeSet<String> = names(&entries).into_iter().collect();
    found.remove(".");
    found.remove("..");
    let expected: BTreeSet<String> = fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(found, expected);

    let plain = entries
        .iter()
        .find(|data| file_name(data) == "plain.bin")
        .expect("the outside fixture exists");
    let metadata = fs::metadata(outside.path("plain.bin")).unwrap();
    assert_eq!(plain.dwFileAttributes, metadata.file_attributes());
    assert_eq!(
        (u64::from(plain.nFileSizeHigh) << 32) | u64::from(plain.nFileSizeLow),
        metadata.file_size()
    );
    assert_eq!(
        from_filetime(plain.ftCreationTime),
        metadata.creation_time()
    );
    assert_eq!(
        from_filetime(plain.ftLastAccessTime),
        metadata.last_access_time()
    );
    assert_eq!(
        from_filetime(plain.ftLastWriteTime),
        metadata.last_write_time()
    );
}

pub(crate) fn merged_filters(root: &str, twin: &Scratch) {
    for directory in [
        twin.path("mixed").to_str().unwrap().to_owned(),
        format!("{root}\\mixed"),
    ] {
        let found = |pattern: &str| {
            let mut names = names(&collect(&format!("{directory}\\{pattern}")));
            names.sort();
            names
        };
        assert_eq!(found("*.txt"), ["a.txt"], "{directory}");
        assert_eq!(found("*.bin"), ["on-disk.bin"], "{directory}");
        assert_eq!(found("a.txt"), ["a.txt"], "{directory}");
        assert_eq!(
            found("*"),
            [".", "..", "a.txt", "on-disk.bin"],
            "{directory}"
        );

        let (handle, _) = find_first(&format!("{directory}\\*.none"));
        assert_eq!(handle, INVALID_HANDLE_VALUE, "{directory}");
        assert_eq!(last_error(), ERROR_FILE_NOT_FOUND, "{directory}");

        let path = wide_z(&format!("{directory}\\*.txt"));
        let mut data = WIN32_FIND_DATAW::default();
        // SAFETY: the path is NUL-terminated and the out pointer is writable.
        let handle = unsafe {
            abi::find_first_file_ex_w(
                path.as_ptr(),
                FindExInfoBasic,
                (&raw mut data).cast(),
                FindExSearchNameMatch,
                ptr::null(),
                FIND_FIRST_EX_LARGE_FETCH,
            )
        };
        assert_ne!(handle, INVALID_HANDLE_VALUE, "{directory}");
        assert_eq!(file_name(&data), "a.txt", "{directory}");
        // SAFETY: the search is live and the out pointer is writable.
        let more = unsafe { abi::find_next_file_w(handle, &raw mut data) };
        assert_eq!(more, FALSE, "{directory}");
        assert_eq!(last_error(), ERROR_NO_MORE_FILES, "{directory}");
        // SAFETY: the search is live.
        assert_eq!(unsafe { abi::find_close(handle) }, TRUE);
    }
}

pub(crate) fn errors(root: &str) {
    let (handle, _) = find_first(&format!("{root}\\data\\sub\\missing*"));
    assert_eq!(handle, INVALID_HANDLE_VALUE);
    assert_eq!(last_error(), ERROR_FILE_NOT_FOUND);

    let path = wide_z(&format!("{root}\\data\\sub\\*"));
    let mut data = WIN32_FIND_DATAW::default();
    // SAFETY: the path is NUL-terminated and the out pointer is writable.
    let handle = unsafe {
        abi::find_first_file_ex_w(
            path.as_ptr(),
            2,
            (&raw mut data).cast(),
            FindExSearchNameMatch,
            ptr::null(),
            0,
        )
    };
    assert_eq!(handle, INVALID_HANDLE_VALUE);
    assert_eq!(last_error(), ERROR_INVALID_PARAMETER);

    // SAFETY: as above.
    let handle = unsafe {
        abi::find_first_file_ex_w(
            path.as_ptr(),
            FindExInfoStandard,
            (&raw mut data).cast(),
            2,
            ptr::null(),
            0,
        )
    };
    assert_eq!(handle, INVALID_HANDLE_VALUE);
    assert_eq!(last_error(), ERROR_NOT_SUPPORTED);

    // SAFETY: as above.
    let handle = unsafe {
        abi::find_first_file_ex_w(
            path.as_ptr(),
            FindExInfoStandard,
            (&raw mut data).cast(),
            FindExSearchNameMatch,
            ptr::null(),
            0x8000_0000,
        )
    };
    assert_eq!(handle, INVALID_HANDLE_VALUE);
    assert_eq!(last_error(), ERROR_INVALID_PARAMETER);

    let (handle, _) = find_first(&format!("{root}\\read.txt\\*"));
    assert_eq!(handle, INVALID_HANDLE_VALUE);
    assert_eq!(last_error(), ERROR_DIRECTORY);
}

pub(crate) fn close_separation(root: &str) {
    let (token, _) = find_first(&format!("{root}\\data\\sub\\*"));
    assert_ne!(token, INVALID_HANDLE_VALUE);
    // Windows refuses CloseHandle on a search handle and leaves it open.
    // SAFETY: the value is the token this test owns.
    assert_eq!(unsafe { files::close_handle(token) }, FALSE);
    assert_eq!(last_error(), ERROR_INVALID_HANDLE);
    let mut data = WIN32_FIND_DATAW::default();
    // SAFETY: the token is still live.
    assert_eq!(unsafe { abi::find_next_file_w(token, &raw mut data) }, TRUE);
    // SAFETY: the token is live.
    assert_eq!(unsafe { abi::find_close(token) }, TRUE);
    // A stale token is recognised as one of ours and never reaches the original.
    assert_eq!(
        // SAFETY: the token was closed.
        unsafe { abi::find_close(token) },
        FALSE
    );
    assert_eq!(last_error(), ERROR_INVALID_HANDLE);
    assert_eq!(
        // SAFETY: the token was closed.
        unsafe { abi::find_next_file_w(token, &raw mut data) },
        FALSE
    );
    assert_eq!(last_error(), ERROR_INVALID_HANDLE);

    let file = open_at(root, "read.txt", access::GENERIC_READ, 0);
    // SAFETY: the handle is live.
    assert_eq!(unsafe { abi::find_close(file) }, FALSE);
    assert_eq!(last_error(), ERROR_INVALID_HANDLE);
    let mut buffer = [0u8; 5];
    let mut read = 0u32;
    assert_eq!(
        // SAFETY: the buffer and count are writable.
        unsafe { files::read_file(file, buffer.as_mut_ptr(), 5, &raw mut read, ptr::null_mut()) },
        TRUE
    );
    assert_eq!(&buffer[..usize::try_from(read).unwrap()], b"hello");
    close(file);
}
