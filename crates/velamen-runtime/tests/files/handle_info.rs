//! Queries and settings of the handle of a packaged file or directory answer as for the deployed
//! one: its names in every form, the information classes native and Win32 callers query, and the
//! handle state a read-only handle may change.

use std::fmt::Write as _;
use std::path::Path;
use std::ptr;

use velamen_format::attributes;
use velamen_testkit::last_error;
use velamen_testkit::package::{Item, dir, file};
use velamen_vfs::{access, flags};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_OPEN, NtQueryInformationFile, NtSetInformationFile,
};
use windows_sys::Win32::Foundation::{HANDLE, STATUS_OBJECT_NAME_NOT_FOUND, SetLastError};
use windows_sys::Win32::Storage::FileSystem::{
    GetFileInformationByHandleEx, GetFinalPathNameByHandleA, GetFinalPathNameByHandleW, ReOpenFile,
};

use crate::common::{text, u32_at, u64_at, utf16_at};
use crate::twins::{
    ALL, Answers, BEFORE, SYNC, Twins, at, close, file_index, nt_create, open, unwritten_block,
    written,
};

fn items() -> Vec<Item> {
    let read_only = attributes::READONLY | attributes::ARCHIVE;
    vec![
        file("f.txt", b"0123456789").with_attributes(read_only),
        dir("a"),
        file(r"a\File.txt", b"in a").with_attributes(read_only),
        dir(r"a\Sub"),
    ]
}

/// Every flag combination `GetFinalPathNameByHandleW` accepts.
const FINAL_FLAGS: [u32; 8] = [0, 1, 2, 4, 8, 9, 10, 12];

fn final_path_w(handle: HANDLE, flags: u32) -> Result<(String, u32), u32> {
    let mut buffer = vec![0u16; 1024];
    let (length, error) = answered(|| {
        // SAFETY: the buffer holds 1024 units.
        unsafe { GetFinalPathNameByHandleW(handle, buffer.as_mut_ptr(), 1024, flags) }
    });
    if length == 0 {
        return Err(error);
    }
    buffer.truncate(length as usize);
    Ok((String::from_utf16(&buffer).unwrap(), error))
}

/// The names of the deployment's directory, which answers differ in, by the flags and by the
/// spelling of the directory they were opened by.
struct Roots(Vec<String>);

impl Roots {
    fn of(spellings: &[String]) -> Self {
        let mut forms = Vec::new();
        for spelling in spellings {
            let root = open(spelling, 0, flags::BACKUP_SEMANTICS);
            for flags in FINAL_FLAGS {
                forms.push(final_path_w(root, flags).unwrap().0);
            }
            close(root);
        }
        // The longest form first, so that a form's prefix does not shadow it.
        forms.sort_by_key(|form| std::cmp::Reverse(form.len()));
        Self(forms)
    }

    fn relative(&self, name: &str) -> String {
        for form in &self.0 {
            if let Some(rest) = name.strip_prefix(form.as_str()) {
                return format!("<root>{rest}");
            }
        }
        format!("outside: {name}")
    }
}

fn answered(call: impl FnOnce() -> u32) -> (u32, u32) {
    // SAFETY: SetLastError writes one thread-local value.
    unsafe { SetLastError(BEFORE) };
    let answer = call();
    (answer, last_error())
}

fn final_paths(handle: HANDLE, roots: &Roots, answers: &mut Answers, label: &str) {
    for flags in FINAL_FLAGS.into_iter().chain([3, 5, 0x10]) {
        let answer = match final_path_w(handle, flags) {
            Ok((path, error)) => {
                let units = u32::try_from(path.encode_utf16().count()).unwrap();
                let mut short = vec![0xA5A5u16; units as usize];
                let (needed, short_error) = answered(|| {
                    // SAFETY: the buffer holds `units` units.
                    unsafe { GetFinalPathNameByHandleW(handle, short.as_mut_ptr(), units, flags) }
                });
                let short = if short.iter().all(|&unit| unit == 0xA5A5) {
                    "untouched".to_owned()
                } else {
                    roots.relative(&String::from_utf16_lossy(&short))
                };
                let (sized, sized_error) = answered(|| {
                    // SAFETY: a null buffer of no units asks for the size.
                    unsafe { GetFinalPathNameByHandleW(handle, ptr::null_mut(), 0, flags) }
                });
                let mut ansi = vec![0xA5u8; 1024];
                let (ansi_length, ansi_error) = answered(|| {
                    // SAFETY: the buffer holds 1024 bytes.
                    unsafe { GetFinalPathNameByHandleA(handle, ansi.as_mut_ptr(), 1024, flags) }
                });
                ansi.truncate(ansi_length as usize);
                let mut ansi_short = vec![0xA5u8; ansi.len()];
                let (ansi_needed, ansi_short_error) = answered(|| {
                    // SAFETY: the buffer holds `ansi_length` bytes.
                    unsafe {
                        GetFinalPathNameByHandleA(
                            handle,
                            ansi_short.as_mut_ptr(),
                            ansi_length,
                            flags,
                        )
                    }
                });
                format!(
                    "{} error {error} short {} error {short_error} {short} sized {} \
                     error {sized_error} ansi {} error {ansi_error} short {} \
                     error {ansi_short_error} untouched {}",
                    roots.relative(&path),
                    i64::from(needed) - i64::from(units),
                    i64::from(sized) - i64::from(units),
                    roots.relative(&String::from_utf8_lossy(&ansi)),
                    i64::from(ansi_needed) - i64::from(ansi_length),
                    ansi_short.iter().all(|&byte| byte == 0xA5),
                )
            }
            Err(error) => format!("error {error}"),
        };
        answers.push((format!("{label}: final path {flags:#x}"), answer));
    }
}

fn query(handle: HANDLE, class: i32, length: u32) -> (i32, Option<(u32, usize)>, Vec<u8>) {
    let mut buffer = vec![0xA5u8; 4096];
    let mut block = unwritten_block();
    // SAFETY: the buffer holds at least `length` bytes and the status block is writable.
    let status = unsafe {
        NtQueryInformationFile(
            handle,
            &raw mut block,
            buffer.as_mut_ptr().cast(),
            length,
            class,
        )
    };
    let written = written(&block);
    buffer.truncate(written.map_or(0, |(_, information)| information.min(4096)));
    (status, written, buffer)
}

fn less(a: usize, b: usize) -> i64 {
    i64::try_from(a).unwrap() - i64::try_from(b).unwrap()
}

fn name_class(handle: HANDLE, class: i32, at: usize, roots: &Roots) -> String {
    let (status, block, bytes) = query(handle, class, 4096);
    if status < 0 {
        return format!("status {:#010X} {block:?}", status.cast_unsigned());
    }
    let full = u32_at(&bytes, at) as usize;
    let mut answer = format!(
        "{} information {:?}",
        roots.relative(&utf16_at(&bytes, at + 4, full)),
        block.map(|(_, information)| less(information, at + 4 + full)),
    );
    for (cut, room) in [
        ("no room", 0),
        ("half", full / 4 * 2),
        ("-4", full - 4),
        ("-2", full - 2),
        ("-1", full - 1),
        ("all", full),
    ] {
        let length = at + 4 + room;
        let (status, block, bytes) = query(handle, class, u32::try_from(length).unwrap());
        let _ = write!(
            answer,
            "; {cut}: {:#010X} {:?} name length {:?} copied {}",
            status.cast_unsigned(),
            block.map(|(status, information)| (status, less(information, length))),
            (bytes.len() >= at + 4).then(|| less(u32_at(&bytes, at) as usize, full)),
            less(bytes.len().saturating_sub(at + 4), room),
        );
    }
    answer
}

/// What the native classes answer that holds no times the deployment set on disk, no allocation
/// and no identity but the handle's own.
fn native_classes(handle: HANDLE, roots: &Roots, answers: &mut Answers, label: &str) {
    let index = file_index(handle);
    let mut answer = |class: &str, value: String| {
        answers.push((format!("{label}: class {class}"), value));
    };
    answer("9", name_class(handle, 9, 0, roots));
    answer("48", name_class(handle, 48, 0, roots));
    answer("18 name", name_class(handle, 18, 96, roots));
    let (status, block, bytes) = query(handle, 18, 4096);
    answer(
        "18",
        format!(
            "{:#010X} {:?} creation {:#x} write {:#x} attributes {:#x} end {} links {} pending {} directory {} index {} ea {} access {:#x} position {} mode {:#x} alignment {}",
            status.cast_unsigned(),
            block.map(|(status, _)| status),
            u64_at(&bytes, 0),
            u64_at(&bytes, 16),
            u32_at(&bytes, 32),
            u64_at(&bytes, 48),
            u32_at(&bytes, 56),
            bytes.get(60).copied().unwrap_or(9),
            bytes.get(61).copied().unwrap_or(9),
            u64_at(&bytes, 64) == index,
            u32_at(&bytes, 72),
            u32_at(&bytes, 76),
            u64_at(&bytes, 80),
            u32_at(&bytes, 88),
            u32_at(&bytes, 92),
        ),
    );
    for length in [0, 103, 104] {
        let (status, block, _) = query(handle, 18, length);
        answer(
            &format!("18 in {length}"),
            format!("{:#010X} {block:?}", status.cast_unsigned()),
        );
    }
    for class in [16, 17] {
        let (status, block, bytes) = query(handle, class, 4096);
        answer(
            &class.to_string(),
            format!(
                "{:#010X} {block:?} {:#x}",
                status.cast_unsigned(),
                u32_at(&bytes, 0)
            ),
        );
        let (status, block, _) = query(handle, class, 3);
        answer(
            &format!("{class} in 3"),
            format!("{:#010X} {block:?}", status.cast_unsigned()),
        );
    }
    for length in [4096, 0, 24, 32, 38, 39, 40] {
        let (status, block, bytes) = query(handle, 22, length);
        let streams = (bytes.len() >= 24).then(|| {
            let name_length = u32_at(&bytes, 4) as usize;
            format!(
                "next {} size {} name {}",
                u32_at(&bytes, 0),
                u64_at(&bytes, 8),
                utf16_at(&bytes, 24, name_length)
            )
        });
        answer(
            &format!("22 in {length}"),
            format!("{:#010X} {block:?} {streams:?}", status.cast_unsigned()),
        );
    }
    let (status, block, bytes) = query(handle, 59, 4096);
    answer(
        "59",
        format!(
            "{:#010X} {block:?} id {} high {}",
            status.cast_unsigned(),
            u64_at(&bytes, 8) == index,
            u64_at(&bytes, 16)
        ),
    );
    for class in [43, 51, 53, 54, 55, 58] {
        let (status, block, bytes) = query(handle, class, 4096);
        answer(
            &class.to_string(),
            format!("{:#010X} {block:?} {bytes:?}", status.cast_unsigned()),
        );
    }
}

/// The padding of the structures of native classes, which Windows writes as zeros.
fn padding(handle: HANDLE, answers: &mut Answers, label: &str) {
    let classes: [(i32, &[(usize, usize)]); 4] = [
        (4, &[(36, 40)]),
        (5, &[(22, 24)]),
        (18, &[(36, 40), (62, 64)]),
        (34, &[(52, 56)]),
    ];
    for (class, padding) in classes {
        let (status, _, bytes) = query(handle, class, 4096);
        let padding: Vec<_> = padding
            .iter()
            .map(|&(start, end)| bytes.get(start..end))
            .collect();
        answers.push((
            format!("{label}: class {class} padding"),
            format!("{:#010X} {padding:?}", status.cast_unsigned()),
        ));
    }
}

/// Classes few callers query, with their shortest buffer (measured), one byte less and a long
/// one. The names of class 21 and the processes of class 47 are compared for short buffers
/// only: an 8.3 name of the deployed entry depends on its volume, and the processes using a
/// file on the system.
fn rare_classes(handle: HANDLE, answers: &mut Answers, label: &str) {
    for (class, shortest) in [
        (21, 8),
        (23, 8),
        (24, 40),
        (25, 16),
        (26, 24),
        (29, 72),
        (32, 56),
        (33, 16),
        (41, 4),
        (44, 20),
        (45, 12),
        (47, 16),
        (49, 8),
        (62, 36),
        (67, 8),
        (74, 4),
        (75, 4),
        (76, 4),
        (82, 16),
    ] {
        let lengths: &[u32] = if matches!(class, 21 | 47) {
            &[shortest - 1]
        } else {
            &[shortest - 1, shortest, 4096]
        };
        for &length in lengths {
            let (status, block, bytes) = query(handle, class, length);
            answers.push((
                format!("{label}: class {class} in {length}"),
                format!("{:#010X} {block:?} {bytes:02X?}", status.cast_unsigned()),
            ));
        }
    }
    for length in 5..16 {
        let (status, block, bytes) = query(handle, 74, length);
        answers.push((
            format!("{label}: class 74 in {length}"),
            format!("{:#010X} {block:?} {bytes:02X?}", status.cast_unsigned()),
        ));
    }
}

/// [`rare_classes`] for handles with fewer rights than `CreateFile` grants: it adds the right to
/// read attributes, which an open of the native API need not.
fn rare_rights(root: &Path, answers: &mut Answers) {
    for name in ["f.txt", "a"] {
        for (label, rights) in [("no rights", 0), ("data only", access::FILE_READ_DATA)] {
            let (handle, _) = nt_create(
                ptr::null_mut(),
                Some(&format!(r"\??\{}", at(root, name))),
                rights | access::SYNCHRONIZE,
                FILE_OPEN,
                SYNC,
            )
            .unwrap();
            rare_classes(handle, answers, &format!("{label} {name}"));
            close(handle);
        }
    }
    let attributes = open(
        &at(root, "a"),
        access::FILE_READ_ATTRIBUTES,
        flags::BACKUP_SEMANTICS,
    );
    rare_classes(attributes, answers, "attributes directory");
    close(attributes);
}

/// The Win32 classes `GetFileInformationByHandleEx` answers by querying.
fn win32_classes(handle: HANDLE, roots: &Roots, answers: &mut Answers, label: &str) {
    let index = file_index(handle);
    for class in [0, 1, 2, 7, 8, 9, 13, 16, 17, 18, 23, 24, 3, 25] {
        for size in [1024, 4, 0] {
            let mut buffer = vec![0xA5u8; 1024];
            // SAFETY: the buffer holds 1024 bytes.
            let ok = unsafe {
                GetFileInformationByHandleEx(handle, class, buffer.as_mut_ptr().cast(), size)
            };
            let answer = if ok == 0 {
                format!("error {}", last_error())
            } else {
                match class {
                    0 => format!(
                        "creation {:#x} write {:#x} attributes {:#x}",
                        u64_at(&buffer, 0),
                        u64_at(&buffer, 16),
                        u32_at(&buffer, 32)
                    ),
                    1 => format!("{:?}", &buffer[8..22]),
                    2 | 24 => roots.relative(&utf16_at(&buffer, 4, u32_at(&buffer, 0) as usize)),
                    7 => format!(
                        "next {} size {} name {}",
                        u32_at(&buffer, 0),
                        u64_at(&buffer, 8),
                        utf16_at(&buffer, 24, u32_at(&buffer, 4) as usize)
                    ),
                    18 => format!(
                        "id {} high {}",
                        u64_at(&buffer, 8) == index,
                        u64_at(&buffer, 16)
                    ),
                    _ => format!("{:?}", &buffer[..32]),
                }
            };
            answers.push((format!("{label}: Win32 class {class} in {size}"), answer));
        }
    }
}

fn settings(handle: HANDLE, answers: &mut Answers, label: &str) {
    let set = |class: i32, value: u64, length: u32| {
        // Aligned for every class.
        let mut buffer = [0u64; 64];
        buffer[0] = value;
        let mut block = unwritten_block();
        // SAFETY: the buffer holds 512 readable bytes and the status block is writable.
        let status = unsafe {
            NtSetInformationFile(
                handle,
                &raw mut block,
                buffer.as_ptr().cast(),
                length,
                class,
            )
        };
        // Whether Windows writes the status block of a refused change of case sensitivity
        // depends on the system: build 26300 writes it, GitHub's Windows Server 2025 runner
        // does not.
        if class == 71 {
            format!("{:#010X}", status.cast_unsigned())
        } else {
            format!("{:#010X} {:?}", status.cast_unsigned(), written(&block))
        }
    };
    for class in [
        1, 4, 10, 11, 13, 14, 16, 19, 20, 23, 27, 29, 31, 32, 33, 35, 36, 39, 40, 43, 44, 56, 57,
        61, 64, 65, 66, 67, 71, 72, 73, 74, 75, 80,
    ] {
        for length in [0, 512] {
            answers.push((
                format!("{label}: set class {class} in {length}"),
                set(class, 0, length),
            ));
        }
    }
    modes(handle, answers, label);
    for hint in [0u32, 1, 2, 3, 5] {
        let answer = set(43, u64::from(hint), 4);
        let (status, _, bytes) = query(handle, 43, 4);
        answers.push((
            format!("{label}: set priority {hint}"),
            format!("{answer} then {:#010X} {:?}", status.cast_unsigned(), bytes),
        ));
    }
}

fn modes(handle: HANDLE, answers: &mut Answers, label: &str) {
    let (_, _, bytes) = query(handle, 16, 4);
    answers.push((
        format!("{label}: mode as opened"),
        format!("{:#x}", u32_at(&bytes, 0)),
    ));
    for mode in [
        0x20u32, 0, 0x2, 0x4, 0x8, 0x10, 0x22, 0x24, 0x26, 0x30, 0x40, 0x1000, 0x20,
    ] {
        let value = u64::from(mode);
        let mut block = unwritten_block();
        // SAFETY: the value is readable and aligned for the class, and the status block is
        // writable.
        let status = unsafe {
            NtSetInformationFile(handle, &raw mut block, (&raw const value).cast(), 4, 16)
        };
        let (_, _, bytes) = query(handle, 16, 4);
        answers.push((
            format!("{label}: set mode {mode:#x}"),
            format!(
                "{:#010X} {:?} then {:#x}",
                status.cast_unsigned(),
                written(&block),
                u32_at(&bytes, 0)
            ),
        ));
    }
}

fn spellings(root: &Path) -> Vec<String> {
    let root = text(root);
    vec![root.to_owned(), root.to_uppercase()]
}

fn observe(handle: HANDLE, roots: &Roots, answers: &mut Answers, label: &str) {
    final_paths(handle, roots, answers, label);
    native_classes(handle, roots, answers, label);
    padding(handle, answers, label);
    rare_classes(handle, answers, label);
    win32_classes(handle, roots, answers, label);
    let (status, _, bytes) = query(handle, 16, 4);
    answers.push((
        format!("{label}: mode"),
        format!("{:#010X} {:#x}", status.cast_unsigned(), u32_at(&bytes, 0)),
    ));
}

fn names_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    let spellings = spellings(root);
    let roots = Roots::of(&spellings);
    let upper = &spellings[1];

    let file = open(&at(root, "f.txt"), access::GENERIC_READ, 0);
    observe(file, &roots, &mut answers, "file");
    settings(file, &mut answers, "file");
    // SAFETY: the handle is open; the other arguments are plain values.
    let reopened = unsafe { ReOpenFile(file, access::GENERIC_READ, ALL, 0) };
    observe(reopened, &roots, &mut answers, "reopened file");
    close(reopened);
    close(file);

    let file = open(&format!(r"{upper}\F.TXT"), access::GENERIC_READ, 0);
    observe(file, &roots, &mut answers, "upper-case file");
    close(file);
    let file = open(&at(root, "f.txt::$DATA"), access::GENERIC_READ, 0);
    observe(file, &roots, &mut answers, "data stream");
    close(file);
    let bare = open(&at(root, "f.txt"), 0, 0);
    observe(bare, &roots, &mut answers, "bare file");
    close(bare);
    rare_rights(root, &mut answers);
    let attributes = open(&at(root, "f.txt"), access::FILE_READ_ATTRIBUTES, 0);
    observe(attributes, &roots, &mut answers, "attributes file");
    close(attributes);
    let data = open(&at(root, "f.txt"), access::FILE_READ_DATA, 0);
    observe(data, &roots, &mut answers, "data file");
    close(data);
    for (label, flags) in [
        ("unbuffered", flags::NO_BUFFERING),
        ("write-through", flags::WRITE_THROUGH),
        ("sequential", flags::SEQUENTIAL_SCAN),
        ("random", flags::RANDOM_ACCESS),
    ] {
        let file = open(&at(root, "f.txt"), access::GENERIC_READ, flags);
        modes(file, &mut answers, label);
        close(file);
    }

    let directory = open(
        &at(root, "a"),
        access::GENERIC_READ,
        flags::BACKUP_SEMANTICS,
    );
    observe(directory, &roots, &mut answers, "directory");
    settings(directory, &mut answers, "directory");
    let (child, _) = nt_create(
        directory,
        Some(r"FILE.txt"),
        access::GENERIC_READ | access::SYNCHRONIZE,
        FILE_OPEN,
        SYNC,
    )
    .unwrap();
    observe(child, &roots, &mut answers, "relative file");
    close(child);
    let (sub, _) = nt_create(
        directory,
        Some(r"sub\"),
        access::GENERIC_READ | access::SYNCHRONIZE,
        FILE_OPEN,
        SYNC,
    )
    .unwrap();
    observe(sub, &roots, &mut answers, "relative directory");
    close(sub);
    close(directory);
    let nested = open(
        &format!(r"{upper}\A\SUB\"),
        access::GENERIC_READ,
        flags::BACKUP_SEMANTICS,
    );
    observe(nested, &roots, &mut answers, "nested directory");
    close(nested);

    for name in ["f.txt", r"a\File.txt", "a", r"A\sub"] {
        let path = at(root, name);
        answers.push((
            format!("canonicalize {name}"),
            match std::fs::canonicalize(&path) {
                Ok(path) => roots.relative(path.to_str().unwrap()),
                Err(error) => format!("{error}"),
            },
        ));
        answers.push((
            format!("metadata {name}"),
            match std::fs::metadata(&path) {
                Ok(metadata) => format!(
                    "{} {} {}",
                    metadata.len(),
                    metadata.is_dir(),
                    metadata.permissions().readonly()
                ),
                Err(error) => format!("{error}"),
            },
        ));
    }
    answers
}

pub(crate) fn like_disk() {
    Twins::new(&items()).compare(names_on);
}

/// `FileAlternateNameInformation` of package entries, which have no 8.3 name: NTFS completes it
/// with `STATUS_OBJECT_NAME_NOT_FOUND` on a volume that creates no 8.3 names, also for a name
/// that is one (measured). The scratch volume may create them, so the deployment on disk is not
/// compared.
pub(crate) fn no_alternate_names() {
    let twins = Twins::new(&items());
    for name in ["f.txt", "a", r"a\File.txt"] {
        let answer = twins.hooked(|| {
            let handle = open(&at(&twins.packaged, name), 0, flags::BACKUP_SEMANTICS);
            let answer = query(handle, 21, 4096);
            close(handle);
            answer
        });
        assert_eq!(
            answer,
            (
                STATUS_OBJECT_NAME_NOT_FOUND,
                Some((STATUS_OBJECT_NAME_NOT_FOUND.cast_unsigned(), 0)),
                Vec::new()
            ),
            "{name}"
        );
    }
}
