//! The hard links of packaged files and directories answer as those of the deployed entries:
//! `FileHardLinkInformation`, the parent it names, which opens by its identifier relative to
//! the entry as `FindNextFileNameW` opens it, and the full names `FindFirstFileNameW` and
//! `FindNextFileNameW` build from them, for entries in the root, in nested package directories
//! and in a directory that also exists on disk.

use std::fs;
use std::path::Path;
use std::ptr;

use velamen_testkit::package::{Item, dir, file};
use velamen_testkit::{last_error, wide_z};
use velamen_vfs::{access, flags, options};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_OPEN, FileHardLinkInformation, FileNameInformation, FileNormalizedNameInformation,
    NtCreateFile, NtQueryInformationFile,
};
use windows_sys::Win32::Foundation::{
    HANDLE, INVALID_HANDLE_VALUE, OBJ_CASE_INSENSITIVE, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{FindClose, FindFirstFileNameW, FindNextFileNameW};

use crate::common::{u32_at, u64_at, utf16_at};
use crate::twins::{
    ALL, Answers, Twins, at, close, file_index, open, status, unwritten_block, written,
};

fn items() -> Vec<Item> {
    vec![
        file("f.txt", b"root"),
        file("A Long File Name.txt", b"long"),
        dir("a"),
        dir(r"a\b"),
        file(r"a\b\leaf.txt", b"leaf"),
        dir("mixed"),
        file(r"mixed\in.txt", b"in mixed"),
    ]
}

const ENTRIES: [&str; 6] = [
    "f.txt",
    "A Long File Name.txt",
    "a",
    r"a\b",
    r"a\b\leaf.txt",
    r"mixed\in.txt",
];

fn query(handle: HANDLE, class: i32, length: u32) -> (i32, Option<(u32, usize)>, Vec<u8>) {
    let mut buffer = vec![0xA5A5_A5A5_A5A5_A5A5_u64; 512];
    let mut block = unwritten_block();
    // SAFETY: the buffer holds 4096 bytes, at least `length`, and the status block is writable.
    let code = unsafe {
        NtQueryInformationFile(
            handle,
            &raw mut block,
            buffer.as_mut_ptr().cast(),
            length,
            class,
        )
    };
    let written = written(&block);
    let mut bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_le_bytes()).collect();
    bytes.truncate(written.map_or(0, |(_, information)| information));
    (code, written, bytes)
}

/// `name` with `root`, whose length differs between the twins, shown as `<root>`.
fn rooted(name: String, root: &str) -> String {
    match name.strip_prefix(root) {
        Some(rest) => format!("<root>{rest}"),
        None => name,
    }
}

/// Opens `id` relative to `root` as `FindNextFileNameW` opens a link's parent.
fn open_by_id(root: HANDLE, id: &[u8]) -> Result<HANDLE, i32> {
    let mut units: Vec<u16> = id
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    let length = u16::try_from(id.len()).unwrap();
    let name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: units.as_mut_ptr(),
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap(),
        RootDirectory: root,
        ObjectName: &raw const name,
        Attributes: OBJ_CASE_INSENSITIVE,
        ..Default::default()
    };
    let mut handle = ptr::null_mut();
    let mut block = unwritten_block();
    // SAFETY: the attributes name a counted string that outlives the call, and the handle and
    // status block are writable.
    let code = unsafe {
        NtCreateFile(
            &raw mut handle,
            access::FILE_READ_ATTRIBUTES | access::SYNCHRONIZE,
            &raw const attributes,
            &raw mut block,
            ptr::null(),
            0,
            ALL,
            FILE_OPEN,
            options::OPEN_BY_FILE_ID | options::SYNCHRONOUS_IO_NONALERT,
            ptr::null(),
            0,
        )
    };
    if code < 0 { Err(code) } else { Ok(handle) }
}

/// The name `class` reports for `handle`, from the volume's root.
fn volume_name(handle: HANDLE, class: i32) -> String {
    let (code, _, bytes) = query(handle, class, 4096);
    assert!(code >= 0, "{}", status(code));
    utf16_at(&bytes, 4, u32_at(&bytes, 0) as usize)
}

/// Names and lengths relative to `root`, whose length differs between the twins.
fn names(path: &str, capacity: u32, root: &str) -> String {
    let root_units = i64::try_from(root.encode_utf16().count()).unwrap();
    let relative_length = |length: u32| i64::from(length) - root_units;
    let mut buffer = vec![0u16; 1024];
    let mut length = capacity;
    // SAFETY: the path is NUL-terminated and the buffer holds 1024 units, at least `capacity`.
    let search = unsafe {
        FindFirstFileNameW(
            wide_z(path).as_ptr(),
            0,
            &raw mut length,
            buffer.as_mut_ptr(),
        )
    };
    if search == INVALID_HANDLE_VALUE {
        return format!("error {} length {}", last_error(), relative_length(length));
    }
    let relative = |buffer: &[u16]| {
        let end = buffer
            .iter()
            .position(|&unit| unit == 0)
            .unwrap_or(buffer.len());
        rooted(String::from_utf16_lossy(&buffer[..end]), root)
    };
    let mut answers = vec![format!(
        "{} length {}",
        relative(&buffer),
        relative_length(length)
    )];
    loop {
        let mut length = capacity;
        // SAFETY: the search is open and the buffer holds at least `capacity` units.
        let ok = unsafe { FindNextFileNameW(search, &raw mut length, buffer.as_mut_ptr()) };
        if ok == 0 {
            answers.push(format!("then error {}", last_error()));
            break;
        }
        answers.push(format!(
            "{} length {}",
            relative(&buffer),
            relative_length(length)
        ));
    }
    // SAFETY: the search is open.
    unsafe { FindClose(search) };
    answers.join("; ")
}

fn links(handle: HANDLE, root: &str, answers: &mut Answers, label: &str) {
    let (code, written, bytes) = query(handle, FileHardLinkInformation, 4096);
    let needed = u32_at(&bytes, 0);
    let parent = u64_at(&bytes, 16);
    let name_length = u32_at(&bytes, 24) as usize;
    answers.push((
        format!("{label}: links"),
        format!(
            "{} {written:?} needed {needed} entries {} next {} name {} padding {:?}",
            status(code),
            u32_at(&bytes, 4),
            u32_at(&bytes, 8),
            utf16_at(&bytes, 28, 2 * name_length),
            bytes.get(12..16).zip(bytes.get(28 + 2 * name_length..)),
        ),
    ));
    let parent_answer = match open_by_id(handle, &parent.to_le_bytes()) {
        Ok(opened) => {
            let answer = format!(
                "{} same index {}",
                rooted(volume_name(opened, FileNameInformation), root),
                file_index(opened) == parent
            );
            close(opened);
            answer
        }
        Err(code) => status(code),
    };
    answers.push((format!("{label}: parent"), parent_answer));
    for length in [
        0,
        31,
        32,
        33,
        needed.saturating_sub(2),
        needed.saturating_sub(1),
        needed,
    ] {
        let (code, written, bytes) = query(handle, FileHardLinkInformation, length);
        answers.push((
            format!("{label}: links in {length}"),
            format!(
                "{} {written:?} needed {} entries {}",
                status(code),
                u32_at(&bytes, 0),
                u32_at(&bytes, 4)
            ),
        ));
    }
}

fn identifiers(handle: HANDLE, answers: &mut Answers, label: &str) {
    for (case, id) in [
        ("short", &[1u8, 2, 3, 4][..]),
        ("odd", &[1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10][..]),
        ("unused", &0x0000_0000_7FFF_FFF0_u64.to_le_bytes()[..]),
        (
            "unused tagged",
            &0xFFFF_0000_7FFF_FFF0_u64.to_le_bytes()[..],
        ),
        ("long unused", &[0xF0u8; 16][..]),
    ] {
        let answer = match open_by_id(handle, id) {
            Ok(opened) => {
                close(opened);
                "ok".to_owned()
            }
            Err(code) => status(code),
        };
        answers.push((format!("{label}: open by {case} identifier"), answer));
    }
}

fn links_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    let root_handle = open(&at(root, ""), 0, flags::BACKUP_SEMANTICS);
    // A link and an object opened by its identifier are named without the 8.3 aliases the
    // root's path may use, as the temporary directory of some systems does.
    let root_name = volume_name(root_handle, FileNormalizedNameInformation);
    close(root_handle);
    for entry in ENTRIES {
        let path = at(root, entry);
        let handle = open(&path, access::FILE_READ_ATTRIBUTES, flags::BACKUP_SEMANTICS);
        links(handle, &root_name, &mut answers, entry);
        close(handle);
        for capacity in [1024, 4] {
            answers.push((
                format!("{entry}: names with {capacity} units"),
                names(&path, capacity, &root_name),
            ));
        }
    }
    let handle = open(&at(root, "f.txt"), 0, flags::BACKUP_SEMANTICS);
    identifiers(handle, &mut answers, "f.txt");
    close(handle);
    answers
}

pub(crate) fn like_disk() {
    let twins = Twins::new(&items());
    fs::create_dir(twins.packaged.join("mixed")).unwrap();
    twins.compare(links_on);
}
