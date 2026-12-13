//! Sizes and positions of packaged files and directories answer as those of the deployed
//! entries: `GetFileSize[Ex]`, `SetFilePointer[Ex]`, the native position class and a duplicated
//! handle, which shares the position, for every access a directory handle may be opened with.

use std::path::Path;
use std::ptr;

use velamen_testkit::last_error;
use velamen_testkit::package::{Item, dir, file};
use velamen_vfs::{access, flags};
use windows_sys::Win32::Foundation::{DUPLICATE_SAME_ACCESS, HANDLE, SetLastError};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_BEGIN, FILE_CURRENT, FILE_END, GetFileSize, GetFileSizeEx, SetFilePointer,
    SetFilePointerEx,
};

use crate::common::duplicate;
use crate::twins::{Answers, BEFORE, Twins, at, close, open, position};

fn items() -> Vec<Item> {
    vec![
        file("f.txt", b"0123456789"),
        dir("d"),
        file(r"d\inner.txt", b"inner"),
        dir("empty"),
    ]
}

fn answer<T: std::fmt::Debug>(call: impl FnOnce() -> T) -> String {
    // SAFETY: SetLastError writes one thread-local value.
    unsafe { SetLastError(BEFORE) };
    let result = call();
    format!("{result:?} error {}", last_error())
}

fn size_ex(handle: HANDLE) -> String {
    let mut size = -1i64;
    // SAFETY: the size is writable.
    let ok = unsafe { GetFileSizeEx(handle, &raw mut size) };
    format!("{} size {size}", answer(|| ok))
}

fn size(handle: HANDLE, with_high: bool) -> String {
    let mut high = 0xA5A5_A5A5u32;
    let pointer = if with_high {
        &raw mut high
    } else {
        ptr::null_mut()
    };
    // SAFETY: the high part is null or writable.
    let low = answer(|| unsafe { GetFileSize(handle, pointer) });
    format!("{low} high {high:#X}")
}

fn seek_ex(handle: HANDLE, distance: i64, method: u32) -> String {
    let mut new = -1i64;
    // SAFETY: the new position is writable.
    let ok = answer(|| unsafe { SetFilePointerEx(handle, distance, &raw mut new, method) });
    format!("{ok} at {new}")
}

fn seek(handle: HANDLE, low: i32, high: Option<i32>, method: u32) -> String {
    let mut high_part = high.unwrap_or_default();
    let pointer = if high.is_some() {
        &raw mut high_part
    } else {
        ptr::null_mut()
    };
    // SAFETY: the high part is null or readable and writable.
    let low = answer(|| unsafe { SetFilePointer(handle, low, pointer, method) });
    format!("{low} high {high_part}")
}

fn positions(handle: HANDLE, answers: &mut Answers, label: &str) {
    let mut push = |case: &str, answer: String| answers.push((format!("{label}: {case}"), answer));
    push("size ex", size_ex(handle));
    push("size", size(handle, true));
    push("size without high", size(handle, false));
    for (distance, method) in [
        (3, FILE_BEGIN),
        (-1, FILE_CURRENT),
        (2, FILE_END),
        (-1, FILE_BEGIN),
        (-3, FILE_END),
        (0, FILE_CURRENT),
        (1, 3),
        (i64::MAX, FILE_BEGIN),
        (1, FILE_CURRENT),
    ] {
        push(
            &format!("seek ex {distance} from {method}"),
            seek_ex(handle, distance, method),
        );
    }
    push("native position", position(handle));
    // SAFETY: a null new position is allowed.
    let ok = answer(|| unsafe { SetFilePointerEx(handle, 4, ptr::null_mut(), FILE_BEGIN) });
    push("seek ex without new position", ok);
    for (case, low, high, method) in [
        ("legacy begin", 5, None, FILE_BEGIN),
        ("legacy negative", -1, None, FILE_BEGIN),
        ("legacy high", 0, Some(1), FILE_BEGIN),
        ("legacy current", 0, Some(0), FILE_CURRENT),
        ("legacy current without high", 0, None, FILE_CURRENT),
        ("legacy largest", i32::MAX, None, FILE_BEGIN),
        ("legacy twice largest", i32::MAX, None, FILE_CURRENT),
        ("legacy to all ones", -1, Some(0), FILE_BEGIN),
        ("legacy past 4 GiB", 1, None, FILE_CURRENT),
        ("legacy from end", -2, None, FILE_END),
    ] {
        push(case, seek(handle, low, high, method));
    }
    push("native after legacy", position(handle));
    let duplicate = duplicate(handle, 0, DUPLICATE_SAME_ACCESS).unwrap();
    push("seek original", seek_ex(handle, 7, FILE_BEGIN));
    push("duplicate position", seek_ex(duplicate, 0, FILE_CURRENT));
    push("seek duplicate", seek_ex(duplicate, 1, FILE_END));
    push("original position", position(handle));
    close(duplicate);
}

fn positions_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    for entry in ["f.txt", "d", "empty"] {
        for desired_access in [
            0,
            access::FILE_READ_ATTRIBUTES,
            access::FILE_READ_DATA,
            access::GENERIC_READ,
        ] {
            let handle = open(&at(root, entry), desired_access, flags::BACKUP_SEMANTICS);
            positions(
                handle,
                &mut answers,
                &format!("{entry} {desired_access:#X}"),
            );
            close(handle);
        }
    }
    answers
}

pub(crate) fn like_disk() {
    Twins::new(&items()).compare(positions_on);
}
