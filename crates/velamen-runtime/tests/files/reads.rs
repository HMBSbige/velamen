//! Reads of a packaged file answer as reads of the deployed file: where a read that fails
//! leaves the file position, and so which bytes the next read returns, what an unbuffered open
//! requires of a read and of a new position, and how a synchronous open refuses scatter and
//! gather requests.

use std::ffi::c_void;
use std::path::Path;
use std::{ptr, slice};

use velamen_format::attributes::{ARCHIVE, READONLY};
use velamen_testkit::last_error;
use velamen_testkit::package::{Item, dir, file};
use velamen_vfs::{access, flags};
use windows_sys::Wdk::Storage::FileSystem::{
    FilePositionInformation, NtReadFile, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_BEGIN, FILE_SEGMENT_ELEMENT, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    LockFileEx, ReadFile, ReadFileScatter, SetFilePointerEx, WriteFileGather,
};
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, OVERLAPPED, PIO_APC_ROUTINE};
use windows_sys::core::NTSTATUS;

use crate::twins::{
    Answers, Twins, at, close, is_set, open, position, set_event, status, unwritten_block, win32,
    written,
};

type Segmented = unsafe extern "system" fn(
    HANDLE,
    HANDLE,
    PIO_APC_ROUTINE,
    *const c_void,
    *mut IO_STATUS_BLOCK,
    *const FILE_SEGMENT_ELEMENT,
    u32,
    *const i64,
    *const u32,
) -> NTSTATUS;

#[link(name = "ntdll.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn NtReadFileScatter(
        file_handle: HANDLE,
        event: HANDLE,
        apc_routine: PIO_APC_ROUTINE,
        apc_context: *const c_void,
        io_status_block: *mut IO_STATUS_BLOCK,
        segment_array: *const FILE_SEGMENT_ELEMENT,
        length: u32,
        byte_offset: *const i64,
        key: *const u32,
    ) -> NTSTATUS;
    fn NtWriteFileGather(
        file_handle: HANDLE,
        event: HANDLE,
        apc_routine: PIO_APC_ROUTINE,
        apc_context: *const c_void,
        io_status_block: *mut IO_STATUS_BLOCK,
        segment_array: *const FILE_SEGMENT_ELEMENT,
        length: u32,
        byte_offset: *const i64,
        key: *const u32,
    ) -> NTSTATUS;
}

const NAME: &str = "f.bin";
const DIRECTORY: &str = "d";
/// One byte more than two pages.
const SIZE: usize = 8193;

/// Each four bytes hold their offset, so the bytes a read returns tell where it read.
fn content() -> Vec<u8> {
    (0..SIZE)
        .map(|at| u32::try_from(at / 4 * 4).unwrap().to_le_bytes()[at % 4])
        .collect()
}

fn items() -> Vec<Item> {
    vec![
        file(NAME, &content()).with_attributes(ARCHIVE | READONLY),
        dir(DIRECTORY),
    ]
}

/// Pages for buffers, aligned as any unbuffered read requires.
#[repr(C, align(4096))]
struct Pages([u8; 3 * 4096]);

impl Pages {
    fn new() -> Box<Self> {
        Box::new(Self([0; 3 * 4096]))
    }
}

fn open_with(root: &Path, name: &str, desired_access: u32, extra: u32) -> HANDLE {
    open(
        &at(root, name),
        desired_access,
        extra | flags::BACKUP_SEMANTICS,
    )
}

fn open_read(root: &Path, name: &str, extra: u32) -> HANDLE {
    open_with(root, name, access::GENERIC_READ, extra)
}

fn close_event(event: HANDLE) -> &'static str {
    let signaled = is_set(event);
    close(event);
    if signaled { "signaled" } else { "reset" }
}

fn describe(bytes: &[u8]) -> String {
    let word = |at: usize| u32::from_le_bytes(*bytes[at..].first_chunk().unwrap());
    match bytes.len() {
        0 => "0 bytes".to_owned(),
        length @ 1..4 => format!("{length} bytes {bytes:?}"),
        length => format!(
            "{length} bytes from {} to {}",
            word(0),
            word((length - 4) / 4 * 4)
        ),
    }
}

fn read_file(handle: HANDLE, buffer: *mut u8, length: u32, offset: Option<u64>) -> String {
    let mut read = 99u32;
    let mut overlapped = OVERLAPPED {
        Internal: 77,
        ..OVERLAPPED::default()
    };
    let overlapped_pointer = match offset {
        Some(offset) => {
            overlapped.Anonymous.Anonymous.Offset = u32::try_from(offset & 0xFFFF_FFFF).unwrap();
            overlapped.Anonymous.Anonymous.OffsetHigh = u32::try_from(offset >> 32).unwrap();
            overlapped.hEvent = set_event();
            &raw mut overlapped
        }
        None => ptr::null_mut(),
    };
    // SAFETY: the buffer is null or holds `length` writable bytes, and the count and the
    // OVERLAPPED are writable.
    let ok = unsafe { ReadFile(handle, buffer, length, &raw mut read, overlapped_pointer) };
    let answer = if ok == 0 {
        format!("error {} count {read}", last_error())
    } else if read == 0 {
        describe(&[])
    } else {
        // SAFETY: the read wrote `read` bytes to the buffer.
        describe(unsafe { slice::from_raw_parts(buffer, read as usize) })
    };
    if offset.is_none() {
        return answer;
    }
    format!(
        "{answer}, internal {:#X} {}, event {}",
        overlapped.Internal,
        overlapped.InternalHigh,
        close_event(overlapped.hEvent)
    )
}

fn nt_read(handle: HANDLE, buffer: *mut u8, length: u32, offset: Option<i64>) -> String {
    let mut block = unwritten_block();
    let event = set_event();
    let offset = offset.as_ref().map_or(ptr::null(), ptr::from_ref);
    // SAFETY: the buffer is null or holds `length` writable bytes, the block is writable and
    // the offset null or readable.
    let code = unsafe {
        NtReadFile(
            handle,
            event,
            None,
            ptr::null(),
            &raw mut block,
            buffer.cast(),
            length,
            offset,
            ptr::null(),
        )
    };
    format!(
        "{}, block {:?}, event {}",
        status(code),
        written(&block),
        close_event(event)
    )
}

fn seek(handle: HANDLE, position: i64) -> String {
    let mut new = -1i64;
    // SAFETY: the new position is writable.
    let ok = unsafe { SetFilePointerEx(handle, position, &raw mut new, FILE_BEGIN) };
    format!("{} at {new}", win32(ok))
}

fn native_seek(handle: HANDLE, position: i64) -> String {
    let mut block = IO_STATUS_BLOCK::default();
    // SAFETY: the position is readable and the status block writable.
    status(unsafe {
        NtSetInformationFile(
            handle,
            &raw mut block,
            (&raw const position).cast(),
            8,
            FilePositionInformation,
        )
    })
}

fn lock(handle: HANDLE, offset: u32, length: u32) {
    let mut overlapped = OVERLAPPED::default();
    overlapped.Anonymous.Anonymous.Offset = offset;
    // SAFETY: the OVERLAPPED is writable.
    let ok = unsafe {
        LockFileEx(
            handle,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            length,
            0,
            &raw mut overlapped,
        )
    };
    assert_ne!(ok, 0, "{}", last_error());
}

fn failed_reads_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    let mut pages = Pages::new();
    let buffer = pages.0.as_mut_ptr();
    let locker = open_read(root, NAME, 0);
    lock(locker, 4096, 4096);
    for (mode, extra) in [("buffered", 0), ("unbuffered", flags::NO_BUFFERING)] {
        let mut offsets = vec![8704, 1 << 40, 4096];
        if extra == 0 {
            offsets.extend([8193, 9000]);
        }
        for offset in offsets {
            for history in ["new", "after a read"] {
                for call in ["ReadFile", "NtReadFile", "empty NtReadFile"] {
                    let handle = open_read(root, NAME, extra);
                    let label = format!("{mode} {history}, {call} at {offset}");
                    if history == "after a read" {
                        answers.push((
                            format!("{label}: first"),
                            read_file(handle, buffer, 512, None),
                        ));
                    }
                    let answer = match call {
                        "ReadFile" => read_file(handle, buffer, 512, Some(offset)),
                        "NtReadFile" => nt_read(handle, buffer, 512, Some(offset.cast_signed())),
                        _ => nt_read(handle, buffer, 0, Some(offset.cast_signed())),
                    };
                    answers.push((label.clone(), answer));
                    answers.push((format!("{label}: position"), position(handle)));
                    answers.push((
                        format!("{label}: next"),
                        read_file(handle, buffer, 512, None),
                    ));
                    close(handle);
                }
            }
        }
    }
    close(locker);
    answers
}

pub(crate) fn failed_reads_like_disk() {
    Twins::new(&items()).compare(failed_reads_on);
}

fn unbuffered_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    let mut pages = Pages::new();
    let page = pages.0.as_mut_ptr().wrapping_add(4096);
    let requests = [
        (4, 512, Some(0)),
        (1, 512, Some(0)),
        (2, 512, Some(0)),
        (4, 512, Some(1)),
        (4, 1, Some(0)),
        (4, 513, Some(0)),
        (4, 0, Some(1)),
        (1, 0, Some(0)),
        (0, 0, Some(0)),
        (4, 512, Some(-1)),
        (4, 512, Some(-2)),
        (4, 512, Some(-512)),
        (4, 512, Some(512)),
        (4, 1024, Some(4608)),
        (4, 512, Some(8192)),
        (4, 512, None),
        (1, 512, None),
        (4, 1, None),
    ];
    for (mode, name, extra) in [
        ("unbuffered", NAME, flags::NO_BUFFERING),
        ("buffered", NAME, 0),
        ("unbuffered directory", DIRECTORY, flags::NO_BUFFERING),
    ] {
        let handle = open_read(root, name, extra);
        for (address, length, offset) in requests {
            let buffer = if address == 0 {
                ptr::null_mut()
            } else {
                page.wrapping_add(address)
            };
            let label = format!("{mode}: +{address} {length} at {offset:?}");
            answers.push((
                format!("{label}: native"),
                nt_read(handle, buffer, length, offset),
            ));
            let win32_offset = offset.map(i64::cast_unsigned);
            if offset.is_none_or(|offset| offset >= 0) {
                answers.push((
                    format!("{label}: ReadFile"),
                    read_file(handle, buffer, length, win32_offset),
                ));
            }
            answers.push((format!("{label}: position"), position(handle)));
        }
        for to in [1, 512, 1000, 8192, 8193, 4096] {
            answers.push((format!("{mode}: seek to {to}"), seek(handle, to)));
            answers.push((
                format!("{mode}: native seek to {to}"),
                native_seek(handle, to),
            ));
            answers.push((format!("{mode}: after seeking to {to}"), position(handle)));
        }
        answers.push((
            format!("{mode}: read at the position"),
            read_file(handle, page, 512, None),
        ));
        close(handle);
    }
    answers
}

pub(crate) fn unbuffered_like_disk() {
    Twins::new(&items()).compare(unbuffered_on);
}

fn segmented(handle: HANDLE, call: Segmented, segments: &[FILE_SEGMENT_ELEMENT]) -> String {
    let mut block = unwritten_block();
    let event = set_event();
    let offset = 0i64;
    // SAFETY: the segments hold two writable pages and end with a null one; the block is
    // writable and the offset readable.
    let code = unsafe {
        call(
            handle,
            event,
            None,
            ptr::null(),
            &raw mut block,
            segments.as_ptr(),
            8192,
            &raw const offset,
            ptr::null(),
        )
    };
    format!(
        "{}, block {:?}, event {}",
        status(code),
        written(&block),
        close_event(event)
    )
}

fn win32_segmented(
    handle: HANDLE,
    call: unsafe extern "system" fn(
        HANDLE,
        *const FILE_SEGMENT_ELEMENT,
        u32,
        *const u32,
        *mut OVERLAPPED,
    ) -> i32,
    segments: &[FILE_SEGMENT_ELEMENT],
) -> String {
    let mut overlapped = OVERLAPPED {
        Internal: 77,
        hEvent: set_event(),
        ..OVERLAPPED::default()
    };
    // SAFETY: the segments hold two writable pages and end with a null one, and the
    // OVERLAPPED is writable.
    let ok = unsafe {
        call(
            handle,
            segments.as_ptr(),
            8192,
            ptr::null(),
            &raw mut overlapped,
        )
    };
    format!(
        "{}, internal {:#X}, event {}",
        win32(ok),
        overlapped.Internal,
        close_event(overlapped.hEvent)
    )
}

fn scatter_gather_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    let mut pages = Pages::new();
    let first = pages.0.as_mut_ptr();
    let segments = [
        FILE_SEGMENT_ELEMENT {
            Buffer: first.cast(),
        },
        FILE_SEGMENT_ELEMENT {
            Buffer: first.wrapping_add(4096).cast(),
        },
        FILE_SEGMENT_ELEMENT {
            Buffer: ptr::null_mut(),
        },
    ];
    for (mode, extra) in [("buffered", 0), ("unbuffered", flags::NO_BUFFERING)] {
        for desired_access in [
            access::GENERIC_READ,
            access::FILE_READ_ATTRIBUTES | access::SYNCHRONIZE,
        ] {
            let handle = open_with(root, NAME, desired_access, extra);
            let label = format!("{mode} {desired_access:#X}");
            answers.push((
                format!("{label}: NtReadFileScatter"),
                segmented(handle, NtReadFileScatter, &segments),
            ));
            answers.push((
                format!("{label}: NtWriteFileGather"),
                segmented(handle, NtWriteFileGather, &segments),
            ));
            answers.push((
                format!("{label}: ReadFileScatter"),
                win32_segmented(handle, ReadFileScatter, &segments),
            ));
            answers.push((
                format!("{label}: WriteFileGather"),
                win32_segmented(handle, WriteFileGather, &segments),
            ));
            answers.push((format!("{label}: position"), position(handle)));
            close(handle);
        }
    }
    answers
}

pub(crate) fn scatter_gather_like_disk() {
    Twins::new(&items()).compare(scatter_gather_on);
}
