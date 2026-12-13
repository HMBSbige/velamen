//! The structures the queries of packaged files and directories write, as the deployed entries'
//! queries write them: the padding after the fields, and the alignment each query needs of the
//! caller's buffer, checked after its length and before the access, without writing the status
//! block or signaling the event when unmet.

use std::fs;
use std::path::Path;
use std::ptr;

use velamen_testkit::last_error;
use velamen_testkit::package::{Item, dir, file};
use velamen_vfs::{access, flags};
use windows_sys::Wdk::Storage::FileSystem::{
    NtFsControlFile, NtQueryDirectoryFile, NtQueryDirectoryFileEx, NtQueryFullAttributesFile,
    NtQueryInformationByName, NtQueryInformationFile,
};
use windows_sys::Wdk::System::SystemServices::SL_RESTART_SCAN;
use windows_sys::Win32::Foundation::{HANDLE, OBJ_CASE_INSENSITIVE, TRUE};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Threading::CreateEventW;
use windows_sys::core::NTSTATUS;

use crate::common::FSCTL_QUERY_ALLOCATED_RANGES;
use crate::twins::{
    Answers, NtQueryAttributesFile, Twins, at, close, is_set, open, status, unwritten_block,
    with_name, written,
};

const FILL: u64 = 0xA5A5_A5A5_A5A5_A5A5;
/// What every query is given, more than any answer here needs.
const LENGTH: u32 = 512;

/// The alignment `NtQueryInformationFile` needs for each class (measured).
const INFORMATION_ALIGNMENTS: [(i32, usize); 44] = [
    (4, 8),
    (5, 8),
    (6, 8),
    (14, 8),
    (18, 8),
    (22, 8),
    (26, 8),
    (28, 8),
    (34, 8),
    (43, 8),
    (44, 8),
    (46, 8),
    (47, 8),
    (54, 8),
    (55, 8),
    (62, 8),
    (67, 8),
    (68, 8),
    (70, 8),
    (77, 8),
    (82, 8),
    (7, 4),
    (8, 4),
    (9, 4),
    (16, 4),
    (17, 4),
    (21, 4),
    (23, 4),
    (24, 4),
    (25, 4),
    (29, 4),
    (32, 4),
    (33, 4),
    (35, 4),
    (41, 4),
    (45, 4),
    (48, 4),
    (49, 4),
    (58, 4),
    (59, 4),
    (71, 4),
    (74, 4),
    (75, 4),
    (76, 4),
];
/// The alignment directory queries need for each class (measured).
const DIRECTORY_ALIGNMENTS: [(i32, usize); 10] = [
    (1, 8),
    (2, 8),
    (3, 8),
    (12, 4),
    (37, 8),
    (38, 8),
    (50, 8),
    (60, 8),
    (63, 8),
    (78, 8),
];
/// The alignment `NtQueryInformationByName` needs for each class it accepts (measured).
const BY_NAME_ALIGNMENTS: [(i32, usize); 4] = [(68, 8), (70, 8), (71, 4), (77, 8)];

fn items() -> Vec<Item> {
    vec![
        file("f.txt", b"data"),
        dir("d"),
        file(r"d\inner.txt", b"inner"),
        dir("m"),
        file(r"m\packed.txt", b"packed"),
    ]
}

fn misaligned(alignment: usize) -> impl Iterator<Item = usize> {
    [1_usize, 2, 4]
        .into_iter()
        .filter(move |&offset| !offset.is_multiple_of(alignment))
}

fn answer(code: NTSTATUS, block: &IO_STATUS_BLOCK) -> String {
    match written(block) {
        Some((written, _)) => format!("{} block {}", status(code), status(written.cast_signed())),
        None => format!("{} block unwritten", status(code)),
    }
}

fn event() -> HANDLE {
    // SAFETY: an unnamed event without security attributes.
    let event = unsafe { CreateEventW(ptr::null(), TRUE, 0, ptr::null()) };
    assert!(!event.is_null(), "{}", last_error());
    event
}

fn answer_with_event(code: NTSTATUS, block: &IO_STATUS_BLOCK, event: HANDLE) -> String {
    let signaled = is_set(event);
    close(event);
    format!("{} signaled {signaled}", answer(code, block))
}

/// The status, the padding after the last field and the 8 bytes after the structure. The last
/// field, the attributes, differs: package files are read-only.
fn path_attributes(root: &Path, name: &str, full: bool, offset: usize) -> String {
    let mut buffer = [FILL; 10];
    let path = format!(r"\??\{}", at(root, name));
    let information = buffer.as_mut_ptr().cast::<u8>().wrapping_add(offset);
    let code = with_name(
        ptr::null_mut(),
        Some(&path),
        OBJ_CASE_INSENSITIVE,
        |attributes| {
            if full {
                // SAFETY: the attributes are valid for the call, and the buffer holds 80 writable
                // bytes, more than the structure after `offset`.
                unsafe { NtQueryFullAttributesFile(attributes, information.cast()) }
            } else {
                // SAFETY: as above.
                unsafe { NtQueryAttributesFile(attributes, information.cast()) }
            }
        },
    );
    let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_le_bytes()).collect();
    let padding = offset + if full { 52 } else { 36 };
    format!("{} {:02X?}", status(code), &bytes[padding..padding + 12])
}

fn information(handle: HANDLE, class: i32, offset: usize, length: u32) -> String {
    let mut buffer = [FILL; 80];
    let mut block = unwritten_block();
    // SAFETY: the buffer holds 640 writable bytes, `LENGTH` of them after `offset`.
    let code = unsafe {
        NtQueryInformationFile(
            handle,
            &raw mut block,
            buffer.as_mut_ptr().cast::<u8>().wrapping_add(offset).cast(),
            length,
            class,
        )
    };
    answer(code, &block)
}

fn directory(handle: HANDLE, class: i32, offset: usize, ex: bool) -> String {
    let mut buffer = [FILL; 80];
    let output = buffer.as_mut_ptr().cast::<u8>().wrapping_add(offset).cast();
    let mut block = unwritten_block();
    let event = event();
    let code = if ex {
        // SAFETY: the buffer holds `LENGTH` writable bytes after `offset`.
        unsafe {
            NtQueryDirectoryFileEx(
                handle,
                event,
                None,
                ptr::null(),
                &raw mut block,
                output,
                LENGTH,
                class,
                SL_RESTART_SCAN,
                ptr::null(),
            )
        }
    } else {
        // SAFETY: the buffer holds `LENGTH` writable bytes after `offset`.
        unsafe {
            NtQueryDirectoryFile(
                handle,
                event,
                None,
                ptr::null(),
                &raw mut block,
                output,
                LENGTH,
                class,
                0,
                ptr::null(),
                1,
            )
        }
    };
    answer_with_event(code, &block, event)
}

fn by_name(root: &Path, name: &str, class: i32, offset: usize) -> String {
    let mut buffer = [FILL; 80];
    let path = format!(r"\??\{}", at(root, name));
    let mut block = unwritten_block();
    // SAFETY: the attributes are valid for the call, and the buffer holds `LENGTH` writable
    // bytes after `offset`.
    let code = with_name(
        ptr::null_mut(),
        Some(&path),
        OBJ_CASE_INSENSITIVE,
        |attributes| unsafe {
            NtQueryInformationByName(
                attributes,
                &raw mut block,
                buffer.as_mut_ptr().cast::<u8>().wrapping_add(offset).cast(),
                LENGTH,
                class,
            )
        },
    );
    answer(code, &block)
}

fn allocated_ranges(handle: HANDLE, offset: usize, length: u32) -> String {
    let input = [0u64, 100];
    let mut output = [FILL; 4];
    let mut block = unwritten_block();
    let event = event();
    // SAFETY: the input holds 16 readable bytes and the output 32 writable ones, `length` of
    // them after `offset`.
    let code = unsafe {
        NtFsControlFile(
            handle,
            event,
            None,
            ptr::null(),
            &raw mut block,
            FSCTL_QUERY_ALLOCATED_RANGES,
            input.as_ptr().cast(),
            16,
            output.as_mut_ptr().cast::<u8>().wrapping_add(offset).cast(),
            length,
        )
    };
    answer_with_event(code, &block, event)
}

fn layout_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    for name in ["f.txt", "d", r"d\inner.txt"] {
        for (function, full) in [
            ("NtQueryAttributesFile", false),
            ("NtQueryFullAttributesFile", true),
        ] {
            for offset in [0, 1, 2, 4] {
                answers.push((
                    format!("{name}: {function} at {offset}"),
                    path_attributes(root, name, full, offset),
                ));
            }
        }
        for (class, alignment) in BY_NAME_ALIGNMENTS {
            for offset in misaligned(alignment) {
                answers.push((
                    format!("{name}: by name {class} at {offset}"),
                    by_name(root, name, class, offset),
                ));
            }
        }
    }
    for name in ["f.txt", "d"] {
        for desired_access in [0, access::GENERIC_READ] {
            let handle = open(&at(root, name), desired_access, flags::BACKUP_SEMANTICS);
            for (class, alignment) in INFORMATION_ALIGNMENTS {
                for offset in misaligned(alignment) {
                    answers.push((
                        format!("{name} {desired_access:#X}: class {class} at {offset}"),
                        information(handle, class, offset, LENGTH),
                    ));
                }
            }
            // The length is checked first.
            answers.push((
                format!("{name} {desired_access:#X}: class 4 short at 1"),
                information(handle, 4, 1, 39),
            ));
            close(handle);
        }
    }
    for name in ["d", "m"] {
        let handle = open(
            &at(root, name),
            access::FILE_READ_DATA | access::SYNCHRONIZE,
            flags::BACKUP_SEMANTICS,
        );
        for (class, alignment) in DIRECTORY_ALIGNMENTS {
            for offset in misaligned(alignment) {
                for ex in [false, true] {
                    answers.push((
                        format!("{name}: directory {class} at {offset}, ex {ex}"),
                        directory(handle, class, offset, ex),
                    ));
                }
            }
        }
        close(handle);
    }
    let handle = open(
        &at(root, "f.txt"),
        access::GENERIC_READ,
        flags::BACKUP_SEMANTICS,
    );
    for (offset, length) in [(0, 16), (1, 16), (2, 16), (4, 16), (1, 8), (2, 0), (0, 8)] {
        answers.push((
            format!("allocated ranges at {offset} in {length}"),
            allocated_ranges(handle, offset, length),
        ));
    }
    close(handle);
    answers
}

pub(crate) fn like_disk() {
    let twins = Twins::new(&items());
    fs::create_dir(twins.packaged.join("m")).unwrap();
    twins.compare(layout_on);
}
