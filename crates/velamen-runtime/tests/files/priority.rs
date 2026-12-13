//! `SetFileInformationByHandle(FileIoPriorityHintInfo)` on packaged files and directories
//! answers as on the deployed entries: it changes the handle's I/O priority hint, which a
//! handle that may only read, or nothing, may change, and checks the length and the hint first.

use std::path::Path;

use velamen_testkit::last_error;
use velamen_testkit::package::{Item, dir, file};
use velamen_vfs::{access, flags};
use windows_sys::Wdk::Storage::FileSystem::{
    FileIoPriorityHintInformation, NtQueryInformationFile,
};
use windows_sys::Win32::Foundation::SetLastError;
use windows_sys::Win32::Storage::FileSystem::{FileIoPriorityHintInfo, SetFileInformationByHandle};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use crate::twins::{Answers, BEFORE, Twins, at, close, open, status};

fn items() -> Vec<Item> {
    vec![file("f.txt", b"data"), dir("d")]
}

fn priority_on(root: &Path) -> Answers {
    let mut answers = Answers::new();
    for entry in ["f.txt", "d"] {
        for desired_access in [0, access::FILE_READ_ATTRIBUTES, access::GENERIC_READ] {
            let handle = open(&at(root, entry), desired_access, flags::BACKUP_SEMANTICS);
            for (size, hint) in [
                (4, 1),
                (8, 0),
                (3, 2),
                (0, 2),
                (4, 2),
                (4, 3),
                (4, -1),
                (4, 5),
            ] {
                let information = [hint, 0];
                // SAFETY: SetLastError writes one thread-local value.
                unsafe { SetLastError(BEFORE) };
                // SAFETY: the information holds 8 bytes, at least `size`.
                let ok = unsafe {
                    SetFileInformationByHandle(
                        handle,
                        FileIoPriorityHintInfo,
                        information.as_ptr().cast(),
                        size,
                    )
                };
                let error = last_error();
                let mut block = IO_STATUS_BLOCK::default();
                // The class needs 8-byte alignment (measured).
                let mut current = u64::MAX;
                // SAFETY: the hint and the status block are writable.
                let code = unsafe {
                    NtQueryInformationFile(
                        handle,
                        &raw mut block,
                        (&raw mut current).cast(),
                        8,
                        FileIoPriorityHintInformation,
                    )
                };
                answers.push((
                    format!("{entry} {desired_access:#X}: hint {hint} in {size} bytes"),
                    format!(
                        "{ok} error {error}, then {} hint {current:#X}",
                        status(code)
                    ),
                ));
            }
            close(handle);
        }
    }
    answers
}

pub(crate) fn like_disk() {
    Twins::new(&items()).compare(priority_on);
}
