//! Reads of a packaged directory and the native control entries answer as for the deployed
//! entries: the status, whether the status block was written, and whether the event was set.

use std::ffi::c_void;
use std::path::Path;
use std::ptr;

use velamen_format::attributes;
use velamen_testkit::last_error;
use velamen_testkit::package::{Item, dir, file};
use velamen_vfs::{access, flags};
use windows_sys::Wdk::Storage::FileSystem::{NtFsControlFile, NtReadFile};
use windows_sys::Wdk::System::IO::NtDeviceIoControlFile;
use windows_sys::Win32::Foundation::{HANDLE, NTSTATUS};
use windows_sys::Win32::Storage::FileSystem::ReadFile;
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, PIO_APC_ROUTINE};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_FILESYSTEM_GET_STATISTICS, FSCTL_GET_BOOT_AREA_INFO, FSCTL_GET_EXTERNAL_BACKING,
    FSCTL_OFFLOAD_READ, FSCTL_OFFLOAD_WRITE, FSCTL_QUERY_PERSISTENT_VOLUME_STATE,
};

use crate::common::{
    FSCTL_GET_COMPRESSION, FSCTL_GET_NTFS_VOLUME_DATA, FSCTL_GET_OBJECT_ID,
    FSCTL_GET_REPARSE_POINT, FSCTL_IS_VOLUME_MOUNTED, FSCTL_QUERY_ALLOCATED_RANGES,
    FSCTL_SET_SPARSE, FSCTL_UNKNOWN, IOCTL_DISK_GET_LENGTH_INFO, IOCTL_STORAGE_GET_DEVICE_NUMBER,
};
use crate::twins::{Answers, Twins, at, close, is_set, open, set_event, unwritten_block, written};

type ControlEntry = unsafe extern "system" fn(
    HANDLE,
    HANDLE,
    PIO_APC_ROUTINE,
    *const c_void,
    *mut IO_STATUS_BLOCK,
    u32,
    *const c_void,
    u32,
    *mut c_void,
    u32,
) -> NTSTATUS;

/// File-system and device controls whose answers do not change between calls: questions of
/// the file and the volume, changes a handle that may only read cannot make, codes the access
/// check refuses, and codes no driver knows. `FSCTL_WRITE_USN_CLOSE_RECORD` is left out, as NTFS
/// writes the change journal for it.
const CODES: [u32; 18] = [
    FSCTL_IS_VOLUME_MOUNTED,
    FSCTL_GET_COMPRESSION,
    FSCTL_FILESYSTEM_GET_STATISTICS,
    FSCTL_GET_NTFS_VOLUME_DATA,
    FSCTL_GET_OBJECT_ID,
    FSCTL_GET_REPARSE_POINT,
    FSCTL_SET_SPARSE,
    FSCTL_GET_BOOT_AREA_INFO,
    FSCTL_QUERY_PERSISTENT_VOLUME_STATE,
    FSCTL_GET_EXTERNAL_BACKING,
    FSCTL_UNKNOWN,
    FSCTL_QUERY_ALLOCATED_RANGES,
    FSCTL_OFFLOAD_READ,
    FSCTL_OFFLOAD_WRITE, // needs write access
    IOCTL_STORAGE_GET_DEVICE_NUMBER,
    IOCTL_DISK_GET_LENGTH_INFO,
    0x1_2345,  // a device type no driver defines
    0x12_0003, // a code of the network device type, as Winsock sends
];

fn items() -> Vec<Item> {
    let read_only = attributes::READONLY | attributes::ARCHIVE;
    vec![
        file("f.txt", b"0123456789").with_attributes(read_only),
        dir("a"),
        file(r"a\in.txt", b"in a"),
    ]
}

fn nt_read(handle: HANDLE, event: HANDLE, offset: Option<i64>) -> String {
    let mut buffer = [0u8; 16];
    let mut block = unwritten_block();
    // SAFETY: the buffer holds 16 bytes, and the status block and offset outlive the call,
    // which completes on a synchronous handle before it returns.
    let status = unsafe {
        NtReadFile(
            handle,
            event,
            None,
            ptr::null(),
            &raw mut block,
            buffer.as_mut_ptr().cast(),
            16,
            offset.as_ref().map_or(ptr::null(), ptr::from_ref),
            ptr::null(),
        )
    };
    format!("{:#010X} {:?}", status.cast_unsigned(), written(&block))
}

fn directory_reads(root: &Path, answers: &mut Answers) {
    for (label, desired) in [
        ("readable", access::GENERIC_READ),
        ("bare", 0),
        ("attributes", access::FILE_READ_ATTRIBUTES),
    ] {
        let handle = open(&at(root, "a"), desired, flags::BACKUP_SEMANTICS);
        let event = set_event();
        let read = nt_read(handle, event, None);
        answers.push((
            format!("{label} directory: NtReadFile"),
            format!("{read} event set {}", is_set(event)),
        ));
        close(event);
        answers.push((
            format!("{label} directory: NtReadFile at an offset"),
            nt_read(handle, ptr::null_mut(), Some(0)),
        ));
        answers.push((
            format!("{label} directory: NtReadFile at a negative offset"),
            nt_read(handle, ptr::null_mut(), Some(-5)),
        ));
        answers.push((
            format!("{label} directory: NtReadFile with a file handle as event"),
            nt_read(handle, handle, None),
        ));
        let mut buffer = [0u8; 16];
        let mut read = 0x55u32;
        // SAFETY: the buffer and count are writable.
        let ok = unsafe {
            ReadFile(
                handle,
                buffer.as_mut_ptr(),
                16,
                &raw mut read,
                ptr::null_mut(),
            )
        };
        answers.push((
            format!("{label} directory: ReadFile"),
            format!(
                "{ok} error {} read {read}",
                if ok == 0 { last_error() } else { 0 }
            ),
        ));
        close(handle);
    }
}

fn control(entry: ControlEntry, handle: HANDLE, code: u32) -> String {
    let event = set_event();
    let mut block = unwritten_block();
    let input: [i64; 2] = [0, 100];
    let input_length = if code == FSCTL_QUERY_ALLOCATED_RANGES {
        16
    } else {
        0
    };
    let mut output = [0xA5u8; 1024];
    // SAFETY: the input holds 16 readable bytes and the output 1024 writable ones, and the
    // status block outlives the call, which completes on a synchronous handle before it returns.
    let status = unsafe {
        entry(
            handle,
            event,
            None,
            ptr::null(),
            &raw mut block,
            code,
            input.as_ptr().cast(),
            input_length,
            output.as_mut_ptr().cast(),
            1024,
        )
    };
    let written = written(&block);
    let shown = match code {
        FSCTL_GET_COMPRESSION | FSCTL_QUERY_ALLOCATED_RANGES => {
            let length = written.map_or(0, |(_, information)| information.min(1024));
            format!("{:?}", &output[..length])
        }
        _ => String::new(),
    };
    let answer = format!(
        "{:#010X} {written:?} event set {} {shown}",
        status.cast_unsigned(),
        is_set(event)
    );
    close(event);
    answer
}

fn controls(root: &Path, answers: &mut Answers) {
    for (label, name, desired, flags) in [
        ("file", "f.txt", access::GENERIC_READ, 0),
        ("bare file", "f.txt", 0, 0),
        ("attributes file", "f.txt", access::FILE_READ_ATTRIBUTES, 0),
        (
            "directory",
            "a",
            access::GENERIC_READ,
            flags::BACKUP_SEMANTICS,
        ),
        ("bare directory", "a", 0, flags::BACKUP_SEMANTICS),
    ] {
        let handle = open(&at(root, name), desired, flags);
        for (entry_name, entry) in [
            ("NtFsControlFile", NtFsControlFile as ControlEntry),
            (
                "NtDeviceIoControlFile",
                NtDeviceIoControlFile as ControlEntry,
            ),
        ] {
            for code in CODES {
                answers.push((
                    format!("{label}: {entry_name} {code:#x}"),
                    control(entry, handle, code),
                ));
            }
            // SAFETY: a null status block, which the call must refuse before it writes it.
            let status = unsafe {
                entry(
                    handle,
                    ptr::null_mut(),
                    None,
                    ptr::null(),
                    ptr::null_mut(),
                    FSCTL_GET_COMPRESSION,
                    ptr::null(),
                    0,
                    ptr::null_mut(),
                    0,
                )
            };
            answers.push((
                format!("{label}: {entry_name} without a status block"),
                format!("{:#010X}", status.cast_unsigned()),
            ));
        }
        close(handle);
    }
}

fn controls_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    directory_reads(root, &mut answers);
    controls(root, &mut answers);
    answers
}

/// The package answers an offload read as NTFS does on storage that takes offloads. On storage
/// that takes none the disk answers that the request is not supported or, of a directory or
/// through the device entry, that a parameter is invalid (seen on GitHub's Windows Server 2025
/// runner); those answers are the storage's and are not compared.
pub(crate) fn like_disk() {
    let offload_read = format!("{FSCTL_OFFLOAD_READ:#x}");
    Twins::new(&items()).compare_but(controls_on, |label, on_disk| {
        label.ends_with(&offload_read)
            && ["0xC00000BB", "0xC000000D"]
                .iter()
                .any(|status| on_disk.starts_with(status))
    });
}
