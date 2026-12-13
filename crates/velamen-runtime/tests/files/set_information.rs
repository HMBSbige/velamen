//! `SetFileInformationByHandle` and `NtSetInformationFile` on handles of a packaged file and
//! directory answer as on the deployed ones, opened to read: every class with too short,
//! misaligned and null structures, checked in the order Windows checks them.
//!
//! kernelbase itself reads a null `FILE_RENAME_INFO` and a null priority hint of a sufficient
//! length, raising an access violation in the caller on disk too, so those are not made.

use std::ffi::c_void;
use std::path::Path;
use std::ptr;

use velamen_format::attributes::{ARCHIVE, READONLY};
use velamen_testkit::package::{Item, dir, file};
use velamen_testkit::wide_z;
use velamen_vfs::{access, flags};
use windows_sys::Wdk::Storage::FileSystem::{
    FileIoPriorityHintInformation, FilePositionInformation, NtQueryInformationFile,
    NtSetInformationFile,
};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Storage::FileSystem::{
    FileIoPriorityHintInfo, FileRenameInfo, FileRenameInfoEx, SetFileInformationByHandle,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use crate::common::NAME_OFFSET;
use crate::twins::{Answers, Twins, at, close, open, status, win32};

fn items() -> Vec<Item> {
    vec![
        file("f.txt", b"data").with_attributes(ARCHIVE | READONLY),
        dir("d"),
    ]
}

#[repr(C, align(64))]
struct Buffer([u8; 1024]);

impl Buffer {
    fn filled(byte: u8) -> Box<Self> {
        Box::new(Self([byte; 1024]))
    }

    fn rename(name: &str) -> Box<Self> {
        let mut buffer = Self::filled(0);
        let units = wide_z(name);
        let length = u32::try_from((units.len() - 1) * 2).unwrap();
        buffer.0[NAME_OFFSET - 4..NAME_OFFSET].copy_from_slice(&length.to_le_bytes());
        let (pairs, _) = buffer.0[NAME_OFFSET..].as_chunks_mut();
        for (pair, unit) in pairs.iter_mut().zip(units) {
            *pair = unit.to_le_bytes();
        }
        buffer
    }
}

fn by_handle(handle: HANDLE, class: i32, information: *const u8, length: u32) -> String {
    // SAFETY: the information is null or readable for `length` bytes.
    win32(unsafe {
        SetFileInformationByHandle(handle, class, information.cast::<c_void>(), length)
    })
}

fn native(handle: HANDLE, class: i32, information: *const u8, length: u32) -> String {
    let mut block = IO_STATUS_BLOCK::default();
    // SAFETY: the information is null or readable for `length` bytes, and the block writable.
    status(unsafe {
        NtSetInformationFile(
            handle,
            &raw mut block,
            information.cast::<c_void>(),
            length,
            class,
        )
    })
}

fn handle_state(handle: HANDLE) -> String {
    [FilePositionInformation, FileIoPriorityHintInformation]
        .map(|class| {
            let mut value = 0u64;
            let mut block = IO_STATUS_BLOCK::default();
            // SAFETY: the value and the block are writable; both classes need 8 bytes at most.
            let code = unsafe {
                NtQueryInformationFile(handle, &raw mut block, (&raw mut value).cast(), 8, class)
            };
            format!("{} {value}", status(code))
        })
        .join(", ")
}

/// kernelbase reads these structures before it checks anything else.
fn read_by_kernelbase(class: i32) -> bool {
    [FileRenameInfo, FileRenameInfoEx, FileIoPriorityHintInfo].contains(&class)
}

fn set_information_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    let zeros = Buffer::filled(0);
    let ones = Buffer::filled(0xFF);
    let rename = Buffer::rename(&at(root, "renamed.txt"));
    let empty_rename = Buffer::rename("");
    for (name, desired_access) in [
        ("f.txt", access::GENERIC_READ),
        ("f.txt", access::FILE_READ_ATTRIBUTES | access::SYNCHRONIZE),
        ("d", access::GENERIC_READ),
    ] {
        let handle = open(&at(root, name), desired_access, flags::BACKUP_SEMANTICS);
        let label = format!("{name} {desired_access:#X}");
        let mut push =
            |case: String, answer: String| answers.push((format!("{label} {case}"), answer));
        for class in (-1..=27).chain([100]) {
            for (contents, buffer) in [("zeros", &zeros), ("ones", &ones)] {
                // A name of 4 GiB would be read beyond the buffer.
                if contents == "ones" && [FileRenameInfo, FileRenameInfoEx].contains(&class) {
                    continue;
                }
                let base = buffer.0.as_ptr();
                for offset in [0, 1, 2, 4] {
                    push(
                        format!("Win32 {class} {contents} at +{offset}"),
                        by_handle(handle, class, base.wrapping_add(offset), 512),
                    );
                }
                for length in [0, 1, 3, 4, 7, 8, 23, 24, 39] {
                    push(
                        format!("Win32 {class} {contents} in {length} bytes"),
                        by_handle(handle, class, base, length),
                    );
                }
            }
            if !read_by_kernelbase(class) {
                push(
                    format!("Win32 {class} null"),
                    by_handle(handle, class, ptr::null(), 512),
                );
            }
        }
        for (case, buffer) in [("rename", &rename), ("empty rename", &empty_rename)] {
            for class in [FileRenameInfo, FileRenameInfoEx] {
                push(
                    format!("Win32 {class} {case}"),
                    by_handle(handle, class, buffer.0.as_ptr(), 512),
                );
            }
        }
        for class in 0..=80 {
            let base = zeros.0.as_ptr();
            for offset in [0, 1, 2, 4] {
                push(
                    format!("native {class} at +{offset}"),
                    native(handle, class, base.wrapping_add(offset), 512),
                );
            }
            for length in [0, 1, 3, 7, 15, 23] {
                push(
                    format!("native {class} in {length} bytes"),
                    native(handle, class, base, length),
                );
            }
            push(
                format!("native {class} null"),
                native(handle, class, ptr::null(), 512),
            );
            push(
                format!("native {class} null without length"),
                native(handle, class, ptr::null(), 0),
            );
        }
        push("state".to_owned(), handle_state(handle));
        close(handle);
    }
    answers
}

pub(crate) fn like_disk() {
    Twins::new(&items()).compare(set_information_on);
}
