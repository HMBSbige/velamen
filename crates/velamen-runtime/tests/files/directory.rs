//! Directory queries of a merged directory through every entry: the native classes, the
//! `NtQueryDirectoryFileEx` flags, `GetFileInformationByHandleEx`, and the searches Windows
//! itself starts on handles the hooks opened. Disk entries are compared with what Windows
//! returned for the same directory before the hooks were installed, and the order with a real
//! directory holding the same names.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs;
use std::mem::offset_of;
use std::path::Path;
use std::ptr;

use velamen_runtime::abi::{directory as abi, find, query as abi_query};
use velamen_status::NtStatus;
use velamen_testkit::{Scratch, last_error, utf16_le_text, wide_z};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_BOTH_DIR_INFORMATION, FILE_DIRECTORY_INFORMATION, FILE_FULL_DIR_INFORMATION,
    FILE_ID_BOTH_DIR_INFORMATION, FILE_ID_EXTD_BOTH_DIR_INFORMATION, FILE_ID_EXTD_DIR_INFORMATION,
    FILE_ID_FULL_DIR_INFORMATION, FILE_NAMES_INFORMATION,
};
use windows_sys::Wdk::System::SystemServices::{
    SL_INDEX_SPECIFIED as INDEX_SPECIFIED, SL_NO_CURSOR_UPDATE as NO_CURSOR_UPDATE,
    SL_RESTART_SCAN as RESTART, SL_RETURN_ON_DISK_ENTRIES_ONLY as ON_DISK,
    SL_RETURN_SINGLE_ENTRY as SINGLE,
};
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, ERROR_BAD_LENGTH, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER,
    ERROR_MORE_DATA, ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE, STATUS_BUFFER_OVERFLOW,
    STATUS_INVALID_INFO_CLASS, TRUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, FILE_INFO_BY_HANDLE_CLASS, FILE_STANDARD_INFO,
    FIND_FIRST_EX_ON_DISK_ENTRIES_ONLY, FINDEX_INFO_LEVELS, FINDEX_SEARCH_OPS,
    FileFullDirectoryInfo, FileFullDirectoryRestartInfo, FileIdBothDirectoryInfo,
    FileIdBothDirectoryRestartInfo, FileIdExtdDirectoryInfo, FileIdExtdDirectoryRestartInfo,
    FileStandardInfo, FindExInfoBasic, FindExInfoStandard, FindExSearchNameMatch,
    GetFileInformationByHandleEx, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};

use crate::common::{
    close, duplicate, export, from_filetime, merged_fixture, module, nt_status, open_directory,
    open_path, search_entries, u32_at, with_counted,
};
use crate::twins::file_name;

/// `order` as the application sees it, in the order NTFS lists these names.
const LISTED: &[&str] = &[
    ".",
    "..",
    "!bang",
    "-dash",
    ".hidden",
    "23",
    "a longer name.txt",
    "alpha.txt",
    "Beta.bin",
    "disk_dir",
    "gamma.txt",
    "pkgdir",
    "zeta",
    "[x]",
    "_under",
    "~tilde",
];
/// What `order` holds on disk; the package shadows `a longer name.txt` and `alpha.txt`.
const DISK: &[&str] = &[
    ".",
    "..",
    "!bang",
    "-dash",
    ".hidden",
    "23",
    "a longer name.txt",
    "alpha.txt",
    "disk_dir",
    "gamma.txt",
    "_under",
    "~tilde",
];
/// What `order` holds in the package (`common::sample`).
const PACKAGE: &[&str] = &[
    "a longer name.txt",
    "alpha.txt",
    "Beta.bin",
    "pkgdir",
    "zeta",
    "[x]",
];

fn write_disk(directory: &Path, package_too: bool) {
    fs::create_dir_all(directory.join("disk_dir")).unwrap();
    for name in [
        "!bang",
        "-dash",
        ".hidden",
        "23",
        "gamma.txt",
        "_under",
        "~tilde",
    ] {
        fs::write(directory.join(name), name.as_bytes()).unwrap();
    }
    fs::write(directory.join("alpha.txt"), b"the disk copy of alpha").unwrap();
    fs::write(directory.join("a longer name.txt"), b"disk").unwrap();
    if package_too {
        fs::create_dir(directory.join("pkgdir")).unwrap();
        for name in ["Beta.bin", "zeta", "[x]"] {
            fs::write(directory.join(name), b"twin").unwrap();
        }
    }
}

/// `order` in the product's directory merges the names of [`DISK`] with those of
/// [`PACKAGE`]. The case gets the twin, a real directory holding all of [`LISTED`], and what
/// Windows returned for the real `order` in every class before the hooks were installed.
pub(crate) fn ordered(case: impl FnOnce(&str, &Baseline, &Scratch)) {
    let fixture = merged_fixture();
    let order = Path::new(&fixture.root).join("order");
    write_disk(&order, false);
    let twin = Scratch::new("twin-order");
    write_disk(&twin.path("order"), true);
    let baseline = Baseline::read(order.to_str().unwrap());
    fixture.hooked(|root| case(root, &baseline, &twin));
}

#[derive(Debug)]
struct Layout {
    class: i32,
    size: usize,
    name: usize,
    name_length: usize,
    details: bool,
    file_id: Option<usize>,
}

macro_rules! class {
    ($class:literal, $record:ident) => {
        Layout {
            class: $class,
            size: size_of::<$record>(),
            name: offset_of!($record, FileName),
            name_length: offset_of!($record, FileNameLength),
            details: true,
            file_id: None,
        }
    };
    ($class:literal, $record:ident, FileId) => {
        Layout {
            file_id: Some(offset_of!($record, FileId)),
            ..class!($class, $record)
        }
    };
}

const CLASSES: [Layout; 8] = [
    class!(1, FILE_DIRECTORY_INFORMATION),
    class!(2, FILE_FULL_DIR_INFORMATION),
    class!(3, FILE_BOTH_DIR_INFORMATION),
    Layout {
        details: false,
        ..class!(12, FILE_NAMES_INFORMATION)
    },
    class!(37, FILE_ID_BOTH_DIR_INFORMATION, FileId),
    class!(38, FILE_ID_FULL_DIR_INFORMATION, FileId),
    class!(60, FILE_ID_EXTD_DIR_INFORMATION, FileId),
    class!(63, FILE_ID_EXTD_BOTH_DIR_INFORMATION, FileId),
];

fn class(class: i32) -> &'static Layout {
    CLASSES.iter().find(|layout| layout.class == class).unwrap()
}

/// One record with `NextEntryOffset` cleared.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Record {
    name: String,
    fixed: Vec<u8>,
}

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

/// `information` is the `IoStatusBlock.Information` of a native answer, which must end at
/// the last name; `GetFileInformationByHandleEx` has none.
fn parse(class: &Layout, buffer: &[u8], information: Option<usize>) -> Vec<Record> {
    let mut records = Vec::new();
    let mut offset = 0;
    loop {
        let record = &buffer[offset..];
        let next = u32_at(record, 0) as usize;
        let name_len = u32_at(record, class.name_length) as usize;
        let mut fixed = record[..class.name].to_vec();
        fixed[..4].fill(0);
        records.push(Record {
            name: utf16_le_text(&record[class.name..class.name + name_len]),
            fixed,
        });
        if next == 0 {
            if let Some(information) = information {
                assert_eq!(offset + class.name + name_len, information);
            }
            return records;
        }
        assert_eq!(next % 8, 0, "records are 8-byte aligned");
        offset += next;
    }
}

/// `record` as it compares with what Windows returned earlier: listing a directory updates its
/// last access time, which `.` and `..` report.
fn comparable(class: &Layout, record: &Record) -> Record {
    let mut record = record.clone();
    if class.details && matches!(record.name.as_str(), "." | "..") {
        let at = offset_of!(FILE_DIRECTORY_INFORMATION, LastAccessTime);
        record.fixed[at..at + 8].fill(0);
    }
    record
}

fn names(records: &[Record]) -> Vec<String> {
    records.iter().map(|record| record.name.clone()).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    Legacy,
    Ex,
}

struct Answer {
    status: NtStatus,
    information: usize,
    buffer: Vec<u8>,
}

impl Answer {
    fn records(&self, class: &Layout) -> Vec<Record> {
        assert_eq!(self.status, NtStatus::SUCCESS);
        parse(class, &self.buffer, Some(self.information))
    }

    fn names(&self, class: &Layout) -> Vec<String> {
        names(&self.records(class))
    }
}

/// One call of `entry`; the legacy entry takes `RESTART` and `SINGLE` of `flags`.
fn query(
    entry: Entry,
    handle: HANDLE,
    class: i32,
    flags: u32,
    filter: Option<&str>,
    len: usize,
) -> Answer {
    let mut buffer = vec![0u8; len];
    let mut status_block = IO_STATUS_BLOCK::default();
    let length = u32::try_from(len).unwrap();
    let status = with_counted(filter, |filter| match entry {
        // SAFETY: the filter and buffer outlive the call and both out pointers are valid.
        Entry::Legacy => unsafe {
            abi::nt_query_directory_file(
                handle,
                ptr::null_mut(),
                None,
                ptr::null(),
                &raw mut status_block,
                buffer.as_mut_ptr().cast(),
                length,
                class,
                u8::from(flags & SINGLE != 0),
                filter,
                u8::from(flags & RESTART != 0),
            )
        },
        // SAFETY: as above.
        Entry::Ex => unsafe {
            abi::nt_query_directory_file_ex(
                handle,
                ptr::null_mut(),
                None,
                ptr::null(),
                &raw mut status_block,
                buffer.as_mut_ptr().cast(),
                length,
                class,
                flags,
                filter,
            )
        },
    });
    Answer {
        status: nt_status(status),
        information: status_block.Information,
        buffer,
    }
}

fn listing(handle: HANDLE, class: i32) -> Vec<Record> {
    query(Entry::Legacy, handle, class, RESTART, None, 16 * 1024).records(self::class(class))
}

pub(crate) struct Baseline(BTreeMap<i32, BTreeMap<String, Record>>);

impl Baseline {
    /// Before the hooks are installed: the entries pass every call through.
    fn read(path: &str) -> Self {
        let handle = open_path(path);
        let classes = CLASSES
            .iter()
            .map(|class| {
                let records = listing(handle, class.class)
                    .into_iter()
                    .map(|record| (record.name.clone(), record))
                    .collect();
                (class.class, records)
            })
            .collect();
        close(handle);
        Self(classes)
    }

    fn record(&self, class: i32, name: &str) -> &Record {
        &self.0[&class][name]
    }

    fn short_name(&self, name: &str) -> Option<String> {
        let fixed = &self.record(3, name).fixed;
        let length = usize::try_from(
            fixed[offset_of!(FILE_BOTH_DIR_INFORMATION, ShortNameLength)].cast_signed(),
        )
        .unwrap();
        let at = offset_of!(FILE_BOTH_DIR_INFORMATION, ShortName);
        let short = utf16_le_text(&fixed[at..at + length]);
        (!short.is_empty()).then_some(short)
    }
}

/// The fixed part a package entry's record must have: what the per-handle queries report for
/// the entry, and zero for what package entries lack (EA size, reparse tag, short name).
fn package_record(root: &str, class: &Layout, name: &str) -> Vec<u8> {
    let handle = open_path(&format!(r"{root}\order\{name}"));
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is live and the out pointer is writable.
    let ok = unsafe { abi_query::get_file_information_by_handle(handle, &raw mut info) };
    assert_eq!(ok, TRUE);
    let mut standard = FILE_STANDARD_INFO::default();
    // SAFETY: the handle is live and the out pointer is writable for the size passed.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileStandardInfo,
            (&raw mut standard).cast(),
            u32::try_from(size_of::<FILE_STANDARD_INFO>()).unwrap(),
        )
    };
    assert_eq!(ok, TRUE);
    close(handle);

    let file_id = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
    let write = from_filetime(info.ftLastWriteTime);
    let mut fixed = vec![0; class.name];
    put(
        &mut fixed,
        offset_of!(FILE_DIRECTORY_INFORMATION, FileIndex),
        &info.nFileIndexLow.to_le_bytes(),
    );
    if class.details {
        for (at, value) in [
            (
                offset_of!(FILE_DIRECTORY_INFORMATION, CreationTime),
                from_filetime(info.ftCreationTime),
            ),
            (
                offset_of!(FILE_DIRECTORY_INFORMATION, LastAccessTime),
                from_filetime(info.ftLastAccessTime),
            ),
            (offset_of!(FILE_DIRECTORY_INFORMATION, LastWriteTime), write),
            (offset_of!(FILE_DIRECTORY_INFORMATION, ChangeTime), write),
            (
                offset_of!(FILE_DIRECTORY_INFORMATION, EndOfFile),
                (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow),
            ),
            (
                offset_of!(FILE_DIRECTORY_INFORMATION, AllocationSize),
                standard.AllocationSize.cast_unsigned(),
            ),
        ] {
            put(&mut fixed, at, &value.to_le_bytes());
        }
        put(
            &mut fixed,
            offset_of!(FILE_DIRECTORY_INFORMATION, FileAttributes),
            &info.dwFileAttributes.to_le_bytes(),
        );
    }
    let name_bytes = u32::try_from(name.encode_utf16().count() * 2).unwrap();
    put(&mut fixed, class.name_length, &name_bytes.to_le_bytes());
    if let Some(at) = class.file_id {
        put(&mut fixed, at, &file_id.to_le_bytes());
    }
    fixed
}

pub(crate) fn classes(root: &str, baseline: &Baseline, _: &Scratch) {
    for class in &CLASSES {
        let handle = open_directory(root, "order");
        let records = listing(handle, class.class);
        assert_eq!(names(&records), LISTED, "class {}", class.class);
        for record in &records {
            if PACKAGE.contains(&record.name.as_str()) {
                assert_eq!(
                    record.fixed,
                    package_record(root, class, &record.name),
                    "{} in class {}",
                    record.name,
                    class.class
                );
            } else {
                assert_eq!(
                    comparable(class, record),
                    comparable(class, baseline.record(class.class, &record.name)),
                    "class {}",
                    class.class
                );
            }
        }
        close(handle);
    }

    let handle = open_directory(root, "order");
    for (class, status) in [
        (50, NtStatus::NOT_SUPPORTED),
        (78, NtStatus::NOT_SUPPORTED),
        (81, NtStatus::NOT_SUPPORTED),
        (4, nt_status(STATUS_INVALID_INFO_CLASS)),
    ] {
        let answer = query(Entry::Ex, handle, class, RESTART, None, 4096);
        assert_eq!(answer.status, status, "class {class}");
    }
    close(handle);
}

pub(crate) fn order(root: &str, _: &Baseline, twin: &Scratch) {
    let class = class(2);
    let handle = open_path(twin.path("order").to_str().unwrap());
    let on_disk = names(&listing(handle, 2));
    close(handle);
    assert_eq!(on_disk, LISTED, "Windows' own order");

    let handle = open_directory(root, "order");
    assert_eq!(names(&listing(handle, 2)), LISTED);
    // Small batches concatenate to the same listing; restarts begin again at `.`.
    for _ in 0..2 {
        let mut batches = Vec::new();
        let mut flags = RESTART;
        loop {
            let answer = query(Entry::Ex, handle, 2, flags, None, 160);
            flags = 0;
            if answer.status == NtStatus::NO_MORE_FILES {
                break;
            }
            batches.extend(answer.names(class));
        }
        assert_eq!(batches, LISTED);
    }
    close(handle);
}

pub(crate) fn query_flags(root: &str, baseline: &Baseline, _: &Scratch) {
    let class = class(2);
    let handle = open_directory(root, "order");
    let next = |flags: u32, filter: Option<&str>| query(Entry::Ex, handle, 2, flags, filter, 4096);
    assert_eq!(next(SINGLE, None).names(class), ["."]);
    assert_eq!(next(SINGLE, None).names(class), [".."]);
    assert_eq!(next(RESTART | SINGLE, None).names(class), ["."]);
    // No index to start from reaches the call; the flag and unknown ones change nothing.
    assert_eq!(next(SINGLE | INDEX_SPECIFIED, None).names(class), [".."]);
    assert_eq!(next(SINGLE | 0x8000_0020, None).names(class), ["!bang"]);

    // A scan of its own from the start, with its own filter; the handle's scan goes on.
    assert_eq!(next(NO_CURSOR_UPDATE | SINGLE, None).names(class), ["."]);
    assert_eq!(next(NO_CURSOR_UPDATE | SINGLE, None).names(class), ["."]);
    assert_eq!(
        next(NO_CURSOR_UPDATE | RESTART, Some("*.txt")).names(class),
        ["a longer name.txt", "alpha.txt", "gamma.txt"]
    );
    assert_eq!(
        next(NO_CURSOR_UPDATE, Some("*.none")).status,
        NtStatus::NO_SUCH_FILE
    );
    assert_eq!(next(SINGLE, None).names(class), ["-dash"]);

    let answer = next(RESTART | ON_DISK, None);
    let records = answer.records(class);
    assert_eq!(names(&records), DISK);
    for record in &records {
        assert_eq!(
            comparable(class, record),
            comparable(class, baseline.record(2, &record.name))
        );
    }
    assert_eq!(next(ON_DISK, None).status, NtStatus::NO_MORE_FILES);
    // The listing goes on after the names the other view passed.
    assert_eq!(next(RESTART | ON_DISK | SINGLE, None).names(class), ["."]);
    assert_eq!(
        next(ON_DISK, Some("ignored")).names(class)[..2],
        ["..", "!bang"]
    );
    assert_eq!(next(0, None).status, NtStatus::NO_MORE_FILES);
    close(handle);

    // Windows matches a disk entry by its 8.3 name, which the package entry of the same name
    // lacks: the disk entry stays shadowed.
    if let Some(short) = baseline.short_name("a longer name.txt") {
        let handle = open_directory(root, "order");
        let answer = query(Entry::Ex, handle, 2, RESTART, Some(&short), 4096);
        assert_eq!(answer.status, NtStatus::NO_SUCH_FILE, "{short}");
        let answer = query(Entry::Ex, handle, 2, RESTART | ON_DISK, Some(&short), 4096);
        assert_eq!(
            answer.records(class),
            [baseline.record(2, "a longer name.txt").clone()]
        );
        close(handle);
    }

    // Both entries signal an event when they answer, and an APC context without a completion
    // port changes nothing, as on the synchronous handle the merged directory is.
    let handle = open_directory(root, "order");
    // SAFETY: null attributes and name create a nameless event.
    let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
    assert!(!event.is_null());
    let context = ptr::dangling::<c_void>();
    let mut buffer = vec![0u8; 4096];
    for (event, context) in [(event, ptr::null()), (ptr::null_mut(), context)] {
        let mut status_block = IO_STATUS_BLOCK::default();
        // SAFETY: the event is a valid handle, or null.
        let _ = unsafe { ResetEvent(event) };
        // SAFETY: the buffer and status block outlive the call.
        let legacy = unsafe {
            abi::nt_query_directory_file(
                handle,
                event,
                None,
                context,
                &raw mut status_block,
                buffer.as_mut_ptr().cast(),
                4096,
                2,
                0,
                ptr::null(),
                1,
            )
        };
        // SAFETY: as above.
        let ex = unsafe {
            abi::nt_query_directory_file_ex(
                handle,
                event,
                None,
                context,
                &raw mut status_block,
                buffer.as_mut_ptr().cast(),
                4096,
                2,
                RESTART,
                ptr::null(),
            )
        };
        for status in [legacy, ex] {
            assert_eq!(nt_status(status), NtStatus::SUCCESS);
        }
        if !event.is_null() {
            // SAFETY: the event is a valid handle.
            assert_eq!(unsafe { WaitForSingleObject(event, 0) }, WAIT_OBJECT_0);
        }
    }
    close(event);
    close(handle);
}

pub(crate) fn interleaved(root: &str, _: &Baseline, _: &Scratch) {
    let class = class(37);
    let handle = open_directory(root, "order");
    let duplicate = duplicate(handle, 0, DUPLICATE_SAME_ACCESS).unwrap();
    let single = |entry: Entry, handle: HANDLE, flags: u32| {
        query(entry, handle, 37, flags | SINGLE, None, 4096).names(class)
    };
    // The cursor belongs to the open, not to the entry or the handle.
    assert_eq!(single(Entry::Legacy, handle, 0), ["."]);
    assert_eq!(single(Entry::Ex, duplicate, 0), [".."]);
    assert_eq!(single(Entry::Legacy, handle, 0), ["!bang"]);
    assert_eq!(single(Entry::Ex, duplicate, RESTART), ["."]);
    assert_eq!(single(Entry::Legacy, handle, 0), [".."]);
    // Another class goes on from the same place.
    assert_eq!(
        query(Entry::Ex, duplicate, 60, SINGLE, None, 4096).names(self::class(60)),
        ["!bang"]
    );
    assert_eq!(single(Entry::Legacy, handle, 0), ["-dash"]);
    close(duplicate);
    close(handle);
}

pub(crate) fn overflow(root: &str, _: &Baseline, _: &Scratch) {
    let class = class(37);
    let handle = open_directory(root, "order");
    let small = |flags: u32| query(Entry::Legacy, handle, 37, flags, None, class.size);
    assert_eq!(small(RESTART).names(class), ["."]);
    assert_eq!(small(0).names(class), [".."]);
    // `!bang` needs 114 bytes: its fixed part and the start of its name come back, and it
    // stays the next entry.
    let answer = small(0);
    assert_eq!(answer.status, nt_status(STATUS_BUFFER_OVERFLOW));
    assert_eq!(answer.information, class.size);
    assert_eq!(u32_at(&answer.buffer, 0), 0);
    assert_eq!(u32_at(&answer.buffer, class.name_length), 10);
    assert_eq!(&answer.buffer[class.name..], b"!\0b\0a\0n\0");
    let answer = query(Entry::Ex, handle, 37, 0, None, 4096);
    assert_eq!(answer.names(class)[..2], ["!bang", "-dash"]);

    let answer = query(Entry::Legacy, handle, 37, RESTART, None, class.size - 1);
    assert_eq!(answer.status, NtStatus::INFO_LENGTH_MISMATCH);
    close(handle);
}

fn by_handle(
    handle: HANDLE,
    class: FILE_INFO_BY_HANDLE_CLASS,
    buffer: &mut [u8],
) -> Result<(), u32> {
    // SAFETY: the buffer is writable for the length passed.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            class,
            buffer.as_mut_ptr().cast(),
            u32::try_from(buffer.len()).unwrap(),
        )
    };
    if ok == TRUE {
        Ok(())
    } else {
        Err(last_error())
    }
}

pub(crate) fn by_handle_classes(root: &str, _: &Baseline, _: &Scratch) {
    for (next, restart, native) in [
        (FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo, 37),
        (FileFullDirectoryInfo, FileFullDirectoryRestartInfo, 2),
        (FileIdExtdDirectoryInfo, FileIdExtdDirectoryRestartInfo, 60),
    ] {
        let class = class(native);
        let handle = open_directory(root, "order");
        let expected = listing(handle, native);
        let mut buffer = vec![0u8; 512];
        let mut found = Vec::new();
        by_handle(handle, restart, &mut buffer).unwrap();
        found.extend(parse(class, &buffer, None));
        while by_handle(handle, next, &mut buffer)
            .map_err(|error| assert_eq!(error, ERROR_NO_MORE_FILES))
            .is_ok()
        {
            found.extend(parse(class, &buffer, None));
        }
        assert_eq!(found, expected, "class {native}");
        by_handle(handle, restart, &mut buffer).unwrap();
        assert_eq!(parse(class, &buffer, None)[0].name, ".");
        close(handle);
    }

    let class = class(2);
    let handle = open_directory(root, r"data\sub");
    let mut buffer = vec![0u8; 4096];
    by_handle(handle, FileFullDirectoryInfo, &mut buffer).unwrap();
    assert_eq!(names(&parse(class, &buffer, None)), [".", "..", "leaf.bin"]);
    assert_eq!(
        by_handle(handle, FileFullDirectoryInfo, &mut buffer),
        Err(ERROR_NO_MORE_FILES)
    );
    close(handle);

    // As on disk: a buffer below the structure is refused, a record that does not fit is
    // `ERROR_MORE_DATA` and comes back first on the retry.
    let class = self::class(37);
    let handle = open_directory(root, "order");
    let mut small = vec![0u8; class.size];
    assert_eq!(
        by_handle(
            handle,
            FileIdBothDirectoryInfo,
            &mut small[..class.size - 1]
        ),
        Err(ERROR_BAD_LENGTH)
    );
    for expected in [".", ".."] {
        by_handle(handle, FileIdBothDirectoryInfo, &mut small).unwrap();
        assert_eq!(names(&parse(class, &small, None)), [expected]);
    }
    assert_eq!(
        by_handle(handle, FileIdBothDirectoryInfo, &mut small),
        Err(ERROR_MORE_DATA)
    );
    by_handle(handle, FileIdBothDirectoryInfo, &mut buffer).unwrap();
    assert_eq!(parse(class, &buffer, None)[0].name, "!bang");
    close(handle);

    let file = open_path(&format!(r"{root}\order\Beta.bin"));
    assert_eq!(
        by_handle(file, FileIdBothDirectoryInfo, &mut buffer),
        Err(ERROR_INVALID_PARAMETER)
    );
    close(file);
}

fn find_first(path: &str, level: FINDEX_INFO_LEVELS, flags: u32) -> (HANDLE, WIN32_FIND_DATAW) {
    let path = wide_z(path);
    let mut data = WIN32_FIND_DATAW::default();
    // SAFETY: the path is NUL-terminated and the out pointer is writable.
    let handle = unsafe {
        find::find_first_file_ex_w(
            path.as_ptr(),
            level,
            (&raw mut data).cast(),
            FindExSearchNameMatch,
            ptr::null(),
            flags,
        )
    };
    (handle, data)
}

pub(crate) fn find_on_disk(root: &str, _: &Baseline, _: &Scratch) {
    let pattern = format!(r"{root}\order\*");
    let (handle, first) = find_first(&pattern, FindExInfoStandard, 0);
    let found = search_entries(handle, &first);
    assert_eq!(found.iter().map(file_name).collect::<Vec<_>>(), LISTED);

    let (handle, first) = find_first(
        &pattern,
        FindExInfoBasic,
        FIND_FIRST_EX_ON_DISK_ENTRIES_ONLY,
    );
    let found = search_entries(handle, &first);
    assert_eq!(found.iter().map(file_name).collect::<Vec<_>>(), DISK);
    let alpha = found
        .iter()
        .find(|data| file_name(data) == "alpha.txt")
        .unwrap();
    assert_eq!(
        alpha.nFileSizeLow,
        u32::try_from(b"the disk copy of alpha".len()).unwrap(),
        "the disk entry the package shadows"
    );

    // A directory only in the package has nothing on disk.
    let (handle, _) = find_first(
        &format!(r"{root}\data\sub\*"),
        FindExInfoStandard,
        FIND_FIRST_EX_ON_DISK_ENTRIES_ONLY,
    );
    assert_eq!(handle, INVALID_HANDLE_VALUE);
    assert_eq!(last_error(), ERROR_FILE_NOT_FOUND);
}

type FindFirstFileExFromApp = unsafe extern "system" fn(
    *const u16,
    FINDEX_INFO_LEVELS,
    *mut c_void,
    FINDEX_SEARCH_OPS,
    *const c_void,
    u32,
) -> HANDLE;

/// `FindFirstFileExFromAppW` is not intercepted: Windows opens the directory and queries it
/// with `NtQueryDirectoryFileEx`, and `FindNextFileW` continues its search.
pub(crate) fn from_app(root: &str, _: &Baseline, _: &Scratch) {
    // SAFETY: the export has this signature.
    let from_app: FindFirstFileExFromApp =
        unsafe { export(module("kernelbase.dll"), c"FindFirstFileExFromAppW") }.unwrap();
    for (directory, expected) in [
        ("order", LISTED),
        (r"data\sub", &[".", "..", "leaf.bin"][..]),
    ] {
        let path = wide_z(&format!(r"{root}\{directory}\*"));
        let mut data = WIN32_FIND_DATAW::default();
        // SAFETY: the path is NUL-terminated and the out pointer is writable.
        let handle = unsafe {
            from_app(
                path.as_ptr(),
                FindExInfoBasic,
                (&raw mut data).cast(),
                FindExSearchNameMatch,
                ptr::null(),
                0,
            )
        };
        let found = search_entries(handle, &data);
        assert_eq!(
            found.iter().map(file_name).collect::<Vec<_>>(),
            expected,
            "{directory}"
        );
    }
}
