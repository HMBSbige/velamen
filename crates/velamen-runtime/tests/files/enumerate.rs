use std::collections::BTreeSet;
use std::ffi::c_void;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::ptr;

use velamen_format::DATA_ALIGNMENT;
use velamen_runtime::abi::directory as abi;
use velamen_runtime::abi::files;
use velamen_runtime::abi::find as abi_find;
use velamen_runtime::file_service::FILE_OPENED;
use velamen_status::NtStatus;
use velamen_testkit::package::{CREATION_TIME, LAST_WRITE_TIME};
use velamen_testkit::{Scratch, last_error, utf16_le_text, wide_z};
use velamen_vfs::{access, flags};
use windows_sys::Wdk::Storage::FileSystem::FILE_OPEN;
use windows_sys::Win32::Foundation::{
    HANDLE, STATUS_BUFFER_OVERFLOW, STATUS_INVALID_INFO_CLASS, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY, FindExInfoStandard, FindExSearchNameMatch,
    WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::IO::{
    CreateIoCompletionPort, GetQueuedCompletionStatus, IO_STATUS_BLOCK,
};

use crate::common::{
    abi_nt_create, close, nt_status, open_directory, open_path, open_with, search_entries, u32_at,
    with_counted,
};
use crate::twins::{SYNC, file_name};

#[derive(Debug, Clone)]
struct Record {
    name: String,
    attributes: u32,
    creation_time: u64,
    last_access_time: u64,
    last_write_time: u64,
    change_time: u64,
    size: u64,
    allocation_size: u64,
    file_index: u32,
    ea_size: u32,
    next: u32,
}

fn nt_query(
    handle: HANDLE,
    class: i32,
    filter: Option<&str>,
    restart: bool,
    single: bool,
    buffer: &mut [u8],
) -> (NtStatus, usize) {
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: the filter and buffer outlive the call and both out pointers are valid.
    let status = with_counted(filter, |filter| unsafe {
        abi::nt_query_directory_file(
            handle,
            ptr::null_mut(),
            None,
            ptr::null(),
            &raw mut status_block,
            buffer.as_mut_ptr().cast(),
            u32::try_from(buffer.len()).unwrap(),
            class,
            u8::from(single),
            filter,
            u8::from(restart),
        )
    });
    (nt_status(status), status_block.Information)
}

fn parse(buffer: &[u8], information: usize) -> Vec<Record> {
    let mut records = Vec::new();
    let mut offset = 0usize;
    loop {
        assert!(
            offset + 68 <= information,
            "record header runs past Information at {offset}"
        );
        let slice = &buffer[offset..information];
        let u32_at = |at: usize| u32::from_le_bytes(*slice[at..].first_chunk().unwrap());
        let i64_at = |at: usize| i64::from_le_bytes(*slice[at..].first_chunk().unwrap());
        let next = u32_at(0);
        let name_len = u32_at(60) as usize;
        assert_eq!(name_len % 2, 0);
        records.push(Record {
            name: utf16_le_text(&slice[68..68 + name_len]),
            attributes: u32_at(56),
            creation_time: i64_at(8).cast_unsigned(),
            last_access_time: i64_at(16).cast_unsigned(),
            last_write_time: i64_at(24).cast_unsigned(),
            change_time: i64_at(32).cast_unsigned(),
            size: i64_at(40).cast_unsigned(),
            allocation_size: i64_at(48).cast_unsigned(),
            file_index: u32_at(4),
            ea_size: u32_at(64),
            next,
        });
        if next == 0 {
            assert_eq!(
                offset + 68 + name_len,
                information,
                "Information must end at the last name"
            );
            break;
        }
        assert_eq!(next % 8, 0, "the next record must be 8-byte aligned");
        offset += next as usize;
    }
    records
}

fn names(records: &[Record]) -> Vec<String> {
    records.iter().map(|record| record.name.clone()).collect()
}

fn find_names(root: &str, pattern: &str) -> Vec<String> {
    let path = wide_z(&format!(r"{root}\{pattern}"));
    let mut data = WIN32_FIND_DATAW::default();
    // SAFETY: the path is NUL-terminated and the out pointer is writable.
    let handle = unsafe {
        abi_find::find_first_file_ex_w(
            path.as_ptr(),
            FindExInfoStandard,
            (&raw mut data).cast(),
            FindExSearchNameMatch,
            ptr::null(),
            0,
        )
    };
    search_entries(handle, &data)
        .iter()
        .map(file_name)
        .collect()
}

pub(crate) fn package_only(root: &str) {
    let handle = open_directory(root, r"data\sub");
    let mut buffer = vec![0u8; 4096];
    let (status, information) = nt_query(handle, 2, Some("*"), true, false, &mut buffer);
    assert_eq!(status, NtStatus::SUCCESS);
    let records = parse(&buffer, information);
    assert_eq!(names(&records), vec![".", "..", "leaf.bin"]);
    assert_eq!(records[0].next, 72);
    assert_eq!(records[1].next, 72);
    assert_eq!(records[2].next, 0);
    assert_eq!(information, 144 + 68 + 8 * 2);
    assert_eq!(records[2].attributes, 0x20 | FILE_ATTRIBUTE_READONLY);
    assert_eq!(records[2].size, 4);
    assert_eq!(records[2].allocation_size, DATA_ALIGNMENT);
    assert_eq!(records[2].ea_size, 0);
    assert_eq!(records[2].creation_time, CREATION_TIME);
    assert_eq!(records[2].last_access_time, LAST_WRITE_TIME);
    assert_eq!(records[2].last_write_time, LAST_WRITE_TIME);
    assert_eq!(records[2].change_time, LAST_WRITE_TIME);
    assert_ne!(records[2].file_index, 0);
    assert_eq!(
        records[0].attributes & FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_DIRECTORY
    );

    assert_eq!(
        names(&records),
        find_names(root, r"data\sub\*"),
        "the native and Win32 views must agree"
    );

    let (status, information) = nt_query(handle, 2, Some("*"), true, false, &mut buffer);
    assert_eq!(status, NtStatus::SUCCESS);
    assert_eq!(names(&parse(&buffer, information)), names(&records));
    close(handle);
}

pub(crate) fn batching(root: &str) {
    let handle = open_directory(root, r"data\sub");
    let mut buffer = vec![0u8; 72];
    let (status, information) = nt_query(handle, 2, Some("*"), true, false, &mut buffer);
    assert_eq!(status, NtStatus::SUCCESS);
    assert_eq!(information, 70);
    let first = parse(&buffer, information);
    assert_eq!(names(&first), vec!["."]);
    assert_eq!(first[0].next, 0);

    let (status, information) = nt_query(handle, 2, None, false, false, &mut buffer);
    assert_eq!(status, NtStatus::SUCCESS);
    assert_eq!(information, 72);
    assert_eq!(names(&parse(&buffer, information)), vec![".."]);

    // `leaf.bin` is 84 bytes; 72 fits the fixed part only.
    let (status, information) = nt_query(handle, 2, None, false, false, &mut buffer);
    assert_eq!(status, nt_status(STATUS_BUFFER_OVERFLOW));
    assert_eq!(information, 72);
    assert_eq!(
        u32_at(&buffer, 60),
        16,
        "the partial record carries the full name length"
    );
    assert_eq!(u32_at(&buffer, 0), 0);
    assert_eq!(&buffer[68..72], &[b'l', 0, b'e', 0]);

    let mut large = vec![0u8; 4096];
    let (status, information) = nt_query(handle, 2, None, false, false, &mut large);
    assert_eq!(status, NtStatus::SUCCESS);
    let records = parse(&large, information);
    assert_eq!(names(&records), vec!["leaf.bin"]);
    assert_eq!(information, 84);

    let (status, information) = nt_query(handle, 2, None, false, false, &mut large);
    assert_eq!(status, NtStatus::NO_MORE_FILES);
    assert_eq!(information, 0);
    close(handle);
}

pub(crate) fn single_entry(root: &str) {
    let handle = open_directory(root, r"data\sub");
    let mut buffer = vec![0u8; 4096];
    let expected = [".", "..", "leaf.bin"];
    for (index, name) in expected.iter().enumerate() {
        let (status, information) = nt_query(handle, 2, Some("*"), index == 0, true, &mut buffer);
        assert_eq!(status, NtStatus::SUCCESS);
        let records = parse(&buffer, information);
        assert_eq!(names(&records), vec![*name]);
    }
    let (status, information) = nt_query(handle, 2, None, false, true, &mut buffer);
    assert_eq!(status, NtStatus::NO_MORE_FILES);
    assert_eq!(information, 0);

    let (status, information) = nt_query(handle, 2, Some("*"), true, true, &mut buffer);
    assert_eq!(status, NtStatus::SUCCESS);
    assert_eq!(names(&parse(&buffer, information)), vec!["."]);
    close(handle);
}

pub(crate) fn small_and_classes(root: &str) {
    let handle = open_directory(root, r"data\sub");
    let mut small = vec![0u8; 71];
    let (status, information) = nt_query(handle, 2, Some("*"), true, false, &mut small);
    assert_eq!(status, NtStatus::INFO_LENGTH_MISMATCH);
    assert_eq!(information, 0);

    let (status, information) = nt_query(handle, 2, Some("*"), true, false, &mut []);
    assert_eq!(status, NtStatus::INFO_LENGTH_MISMATCH);
    assert_eq!(information, 0);

    let mut buffer = vec![0u8; 4096];
    let (status, information) = nt_query(handle, 50, Some("*"), true, false, &mut buffer);
    assert_eq!(status, NtStatus::NOT_SUPPORTED);
    assert_eq!(information, 0);
    let (status, information) = nt_query(handle, 4, Some("*"), true, false, &mut buffer);
    assert_eq!(status, nt_status(STATUS_INVALID_INFO_CLASS));
    assert_eq!(information, 0);

    let (status, information) = nt_query(handle, 2, Some("missing*"), true, false, &mut buffer);
    assert_eq!(status, NtStatus::NO_SUCH_FILE);
    assert_eq!(information, 0);
    let (status, information) = nt_query(handle, 2, None, false, false, &mut buffer);
    assert_eq!(status, NtStatus::NO_MORE_FILES);
    assert_eq!(information, 0);

    let (status, _) = nt_query(handle, 2, Some("bad:name"), true, false, &mut buffer);
    assert_eq!(status, NtStatus::OBJECT_NAME_INVALID);
    close(handle);
}

pub(crate) fn merged(root: &str) {
    let handle = open_directory(root, "data");
    let mut buffer = vec![0u8; 8192];
    let (status, information) = nt_query(handle, 2, Some("*"), true, false, &mut buffer);
    assert_eq!(status, NtStatus::SUCCESS);
    let records = parse(&buffer, information);
    let found: BTreeSet<&str> = records.iter().map(|record| record.name.as_str()).collect();
    assert_eq!(
        found,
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

    let disk = fs::metadata(format!(r"{root}\data\disk.txt")).unwrap();
    let record = records
        .iter()
        .find(|record| record.name == "disk.txt")
        .unwrap();
    assert_eq!(record.attributes, disk.file_attributes());
    assert_eq!(record.size, disk.file_size());
    assert_eq!(record.last_write_time, disk.last_write_time());

    let child = records
        .iter()
        .find(|record| record.name == "child.bin")
        .unwrap();
    assert_eq!(child.attributes, 0x20 | FILE_ATTRIBUTE_READONLY);
    assert_eq!(child.size, 10, "the package entry wins the name");
    assert_eq!(child.allocation_size, DATA_ALIGNMENT);

    let from_find = find_names(root, r"data\*");
    let from_find: BTreeSet<&str> = from_find.iter().map(String::as_str).collect();
    assert_eq!(found, from_find);

    let disk_file = nt_create_relative(handle, "disk.txt").expect("opening the disk child");
    assert_eq!(nt_read_all(disk_file), b"disk-data");
    close(disk_file);
    let package_file = nt_create_relative(handle, "child.bin").expect("opening the package child");
    assert_eq!(nt_read_all(package_file), b"child-data");
    close(package_file);

    let sub = nt_create_relative(handle, "sub").expect("opening the package-only child");
    let leaf = nt_create_relative(sub, "leaf.bin").expect("opening through the package child");
    assert_eq!(nt_read_all(leaf), b"leaf");
    close(leaf);
    close(sub);
    close(handle);
}

pub(crate) fn outside_listing(outside: &Scratch) {
    let handle = open_path(outside.str());
    let mut buffer = vec![0u8; 4096];
    let (status, information) = nt_query(handle, 2, Some("*"), true, false, &mut buffer);
    assert_eq!(status, NtStatus::SUCCESS);
    let records = parse(&buffer, information);
    let mut found: BTreeSet<String> = names(&records).into_iter().collect();
    found.remove(".");
    found.remove("..");
    let expected: BTreeSet<String> = fs::read_dir(outside.str())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(found, expected);

    let plain = records
        .iter()
        .find(|record| record.name == "plain.bin")
        .expect("the outside fixture exists");
    let metadata = fs::metadata(outside.path("plain.bin")).unwrap();
    assert_eq!(plain.attributes, metadata.file_attributes());
    assert_eq!(plain.size, metadata.file_size());
    assert_eq!(plain.creation_time, metadata.creation_time());
    assert_eq!(plain.last_access_time, metadata.last_access_time());
    assert_eq!(plain.last_write_time, metadata.last_write_time());
    close(handle);
}

/// A handle open for asynchronous I/O: NTFS pends the first query of one bound to a
/// completion port, and the listing must not leave that request writing into memory it
/// released. The port gets no packet for the disk listing.
pub(crate) fn merged_asynchronous(root: &str) {
    let path = format!(r"{root}\mixed");
    for bound in [false, true] {
        let handle = open_with(
            &path,
            access::GENERIC_READ,
            flags::BACKUP_SEMANTICS | flags::OVERLAPPED,
        );
        // SAFETY: the handle is open, and a null existing port creates one.
        let port = bound.then(|| unsafe { CreateIoCompletionPort(handle, ptr::null_mut(), 1, 0) });
        if let Some(port) = port {
            assert!(!port.is_null(), "binding the port failed: {}", last_error());
        }
        let mut buffer = vec![0u8; 4096];
        let (status, information) = nt_query(handle, 2, None, true, false, &mut buffer);
        assert_eq!(status, NtStatus::SUCCESS, "bound to a port: {bound}");
        let mut found = names(&parse(&buffer, information));
        found.sort();
        assert_eq!(
            found,
            [".", "..", "a.txt", "on-disk.bin"],
            "bound to a port: {bound}"
        );
        let (status, _) = nt_query(handle, 2, None, false, false, &mut buffer);
        assert_eq!(status, NtStatus::NO_MORE_FILES, "bound to a port: {bound}");
        if let Some(port) = port {
            let mut bytes = 0;
            let mut key = 0;
            let mut overlapped = ptr::null_mut();
            // SAFETY: the port is open and the out pointers are writable.
            let dequeued = unsafe {
                GetQueuedCompletionStatus(
                    port,
                    &raw mut bytes,
                    &raw mut key,
                    &raw mut overlapped,
                    0,
                )
            };
            assert_eq!(dequeued, 0, "the port got a packet");
            assert!(overlapped.is_null());
            assert_eq!(last_error(), WAIT_TIMEOUT);
            close(port);
        }
        close(handle);
    }
}

#[derive(Debug, Clone, Copy)]
struct Call {
    filter: Option<&'static str>,
    restart: bool,
    single: bool,
    len: usize,
}

const fn query(filter: Option<&'static str>) -> Call {
    Call {
        filter,
        restart: false,
        single: false,
        len: 4096,
    }
}

impl Call {
    const fn restart(self) -> Self {
        Self {
            restart: true,
            ..self
        }
    }

    const fn single(self) -> Self {
        Self {
            single: true,
            ..self
        }
    }

    const fn len(self, len: usize) -> Self {
        Self { len, ..self }
    }
}

/// The status of a call and the names it returned, sorted: NTFS lists by name, a merged
/// directory lists the disk names first.
type Answer<'a> = (NtStatus, &'a [&'a str]);

fn listed<'a>(names: &'a [&'a str]) -> Answer<'a> {
    (NtStatus::SUCCESS, names)
}

fn failed(status: NtStatus) -> Answer<'static> {
    (status, &[])
}

fn answers(path: &str, access: u32, calls: &[Call]) -> Vec<(NtStatus, Vec<String>)> {
    let handle = open_with(path, access, flags::BACKUP_SEMANTICS);
    let answers = calls
        .iter()
        .map(|call| {
            let mut buffer = vec![0u8; call.len];
            let (status, information) = nt_query(
                handle,
                2,
                call.filter,
                call.restart,
                call.single,
                &mut buffer,
            );
            let mut names = if status == NtStatus::SUCCESS {
                names(&parse(&buffer, information))
            } else {
                Vec::new()
            };
            names.sort();
            (status, names)
        })
        .collect();
    close(handle);
    answers
}

fn assert_as_on_disk(view: &str, disk: &str, scenarios: &[(&str, &[Call], &[Answer<'_>])]) {
    for (what, calls, expected) in scenarios {
        let expected: Vec<(NtStatus, Vec<String>)> = expected
            .iter()
            .map(|&(status, names)| (status, names.iter().map(|&name| name.to_owned()).collect()))
            .collect();
        for (path, place) in [(disk, "on disk"), (view, "in the package view")] {
            assert_eq!(
                answers(path, access::GENERIC_READ, calls),
                expected,
                "{what}, {place}"
            );
        }
    }
}

pub(crate) fn merged_filters(root: &str, twin: &Scratch) {
    let all = [".", "..", "a.txt", "on-disk.bin"];
    let no_more = failed(NtStatus::NO_MORE_FILES);
    let view = format!(r"{root}\mixed");
    let disk = twin.path("mixed");
    let disk = disk.to_str().unwrap();

    // A handle that may not list the directory: the failure of the disk listing is the
    // answer of every call, never a listing of the package alone.
    let calls = [
        query(Some("*.txt")),
        query(None),
        query(Some("*")).restart(),
    ];
    for path in [disk, &view] {
        assert_eq!(
            answers(path, access::FILE_READ_ATTRIBUTES, &calls),
            vec![(NtStatus::ACCESS_DENIED, Vec::new()); 3],
            "{path}"
        );
    }

    assert_as_on_disk(
        &view,
        disk,
        &[
            (
                "only the package matches the first query",
                &[query(Some("*.txt")), query(None), query(None)],
                &[listed(&["a.txt"]), no_more, no_more],
            ),
            (
                "only the package matches a first query that restarts",
                &[query(Some("*.txt")).restart(), query(None)],
                &[listed(&["a.txt"]), no_more],
            ),
            (
                "only the package matches, one entry a call",
                &[query(Some("*.txt")).single(), query(None).single()],
                &[listed(&["a.txt"]), no_more],
            ),
            (
                "nothing matches the first query",
                &[
                    query(Some("*.none")),
                    query(None),
                    query(Some("*.none")).restart(),
                    query(Some("*.txt")).restart(),
                    query(None),
                    query(Some("*.bin")).restart(),
                    query(Some("*")).restart(),
                ],
                &[
                    failed(NtStatus::NO_SUCH_FILE),
                    no_more,
                    no_more,
                    listed(&["a.txt"]),
                    no_more,
                    listed(&["on-disk.bin"]),
                    listed(&all),
                ],
            ),
            (
                "nothing matches a restart",
                &[
                    query(Some("*")),
                    query(None),
                    query(Some("*.none")).restart(),
                    query(None).restart(),
                ],
                &[listed(&all), no_more, no_more, no_more],
            ),
            (
                "a buffer below the fixed part does not start the listing",
                &[query(Some("*.none")).len(71), query(None), query(None)],
                &[
                    failed(NtStatus::INFO_LENGTH_MISMATCH),
                    listed(&all),
                    no_more,
                ],
            ),
            (
                "a buffer below the fixed part is refused before the filter",
                &[query(Some("bad:name")).len(71), query(Some("*.none"))],
                &[
                    failed(NtStatus::INFO_LENGTH_MISMATCH),
                    failed(NtStatus::NO_SUCH_FILE),
                ],
            ),
            (
                "a refused filter does not start the listing",
                &[query(Some("bad:name")), query(Some("*.none")), query(None)],
                &[
                    failed(NtStatus::OBJECT_NAME_INVALID),
                    failed(NtStatus::NO_SUCH_FILE),
                    no_more,
                ],
            ),
        ],
    );
}

pub(crate) fn package_only_filters(root: &str, twin: &Scratch) {
    let all = [".", "..", "leaf.bin"];
    let no_more = failed(NtStatus::NO_MORE_FILES);
    assert_as_on_disk(
        &format!(r"{root}\data\sub"),
        twin.path("sub").to_str().unwrap(),
        &[
            (
                "nothing matches the first query",
                &[
                    query(Some("*.txt")),
                    query(None),
                    query(Some("*.txt")).restart(),
                    query(Some("*.bin")).restart(),
                    query(None),
                ],
                &[
                    failed(NtStatus::NO_SUCH_FILE),
                    no_more,
                    no_more,
                    listed(&["leaf.bin"]),
                    no_more,
                ],
            ),
            (
                "nothing matches a restart",
                &[query(None), query(Some("*.txt")).restart()],
                &[listed(&all), no_more],
            ),
            (
                "a buffer below the fixed part does not start the listing",
                &[query(Some("*.txt")).len(71), query(None), query(None)],
                &[
                    failed(NtStatus::INFO_LENGTH_MISMATCH),
                    listed(&all),
                    no_more,
                ],
            ),
        ],
    );
}

fn nt_create_relative(root: HANDLE, name: &str) -> Result<HANDLE, NtStatus> {
    let (handle, status_block) = abi_nt_create(
        root,
        name,
        access::GENERIC_READ | access::SYNCHRONIZE,
        FILE_OPEN,
        SYNC,
    )?;
    assert_eq!(status_block.Information, FILE_OPENED);
    Ok(handle)
}

fn nt_read_all(handle: HANDLE) -> Vec<u8> {
    let mut buffer = vec![0u8; 64];
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: the buffer and status block are writable.
    let status = unsafe {
        files::nt_read_file(
            handle,
            ptr::null_mut(),
            None,
            ptr::null(),
            &raw mut status_block,
            buffer.as_mut_ptr().cast::<c_void>(),
            u32::try_from(buffer.len()).unwrap(),
            ptr::null(),
            ptr::null(),
        )
    };
    assert_eq!(status, 0);
    buffer.truncate(status_block.Information);
    buffer
}
