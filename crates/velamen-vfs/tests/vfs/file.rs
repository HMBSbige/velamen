//! File objects: positions, reads and their concurrency. Edge cases follow `ReadFile` and
//! `NtSetInformationFile(FilePositionInformation)` on a synchronous NTFS handle to a 10-byte
//! file (Windows 11 build 26300).

use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use velamen_vfs::{
    Error, FileObject, LockRange, OpenRequest, ReadOffset, Verdict, Vfs, access, creation, flags,
};

use crate::common::{bytes, file_data, open, open_with, resolve, vfs};

fn copy() -> impl FnOnce(Range<u64>) -> Result<Vec<u8>, Error> {
    |range| Ok(bytes(range).to_vec())
}

fn read(file: &FileObject<'_>, length: u32) -> Vec<u8> {
    file.read_file(length, None, copy()).unwrap()
}

fn read_at(file: &FileObject<'_>, offset: u64, length: u32) -> Result<Vec<u8>, Error> {
    file.read_file(length, Some(offset), copy())
}

#[derive(Debug, PartialEq)]
enum CopyError {
    Vfs(Error),
    Failed,
}

impl From<Error> for CopyError {
    fn from(error: Error) -> Self {
        Self::Vfs(error)
    }
}

fn fail(_: Range<u64>) -> Result<Vec<u8>, CopyError> {
    Err(CopyError::Failed)
}

#[test]
fn sequential_reads_stop_at_the_end() {
    let vfs = vfs();
    let file = open(&vfs, r"D:\Tools\ten.bin", access::GENERIC_READ);
    assert_eq!(file.size(), 10);
    assert_eq!(read(&file, 4), [1, 2, 3, 4]);
    assert_eq!(read(&file, 4), [5, 6, 7, 8]);
    assert_eq!(read(&file, 4), [9, 10]);
    assert_eq!(file.position(), 10);
    // At EOF ReadFile succeeds with zero bytes, also beyond it, and does not move.
    assert_eq!(read(&file, 4), []);
    assert_eq!(file.set_position(100), Ok(()));
    assert_eq!(read(&file, 5), []);
    assert_eq!(read(&file, 0), []);
    assert_eq!(file.position(), 100);
    // Natively the same read reports STATUS_END_OF_FILE.
    assert_eq!(
        file.read(5, ReadOffset::Current, 0, copy()),
        Err(Error::EndOfFile)
    );
}

#[test]
fn reads_never_leave_the_entry() {
    let vfs = vfs();
    let big = file_data(r"data\big.bin");
    let file = open(&vfs, r"D:\Tools\data\big.bin", access::GENERIC_READ);
    file.set_position(i64::try_from(big.len() - 4096).unwrap())
        .unwrap();
    assert_eq!(read(&file, 1 << 20), &big[big.len() - 4096..]);
    let empty = open(&vfs, r"D:\Tools\data\empty.txt", access::GENERIC_READ);
    assert_eq!(read(&empty, 100), []);
    assert_eq!(read_at(&empty, 0, 1), Err(Error::EndOfFile));
}

#[test]
fn overlapped_offsets_on_a_synchronous_handle() {
    let vfs = vfs();
    let file = open(&vfs, r"D:\Tools\ten.bin", access::GENERIC_READ);
    file.set_position(3).unwrap();
    assert_eq!(read_at(&file, 4, 3), Ok(vec![5, 6, 7]));
    assert_eq!(file.position(), 7);
    assert_eq!(read_at(&file, 8, 5), Ok(vec![9, 10]));
    assert_eq!(file.position(), 10);
    file.set_position(2).unwrap();
    // At or beyond EOF: ERROR_HANDLE_EOF, and the position of an open that read stays.
    for offset in [10, 50, 1 << 62] {
        assert_eq!(read_at(&file, offset, 5), Err(Error::EndOfFile), "{offset}");
    }
    assert_eq!(file.position(), 2);
    // Zero-length reads succeed anywhere and do not move.
    for offset in [5, 10, 50] {
        assert_eq!(read_at(&file, offset, 0), Ok(vec![]), "{offset}");
    }
    assert_eq!(file.position(), 2);
    // FILE_USE_FILE_POINTER_POSITION (-2) reads at the position; other negative offsets
    // are invalid.
    assert_eq!(
        read_at(&file, (-2_i64).cast_unsigned(), 3),
        Ok(vec![3, 4, 5])
    );
    assert_eq!(file.position(), 5);
    for offset in [-1_i64, -3] {
        assert_eq!(
            read_at(&file, offset.cast_unsigned(), 3),
            Err(Error::InvalidParameter)
        );
    }
    assert_eq!(file.position(), 5);
}

#[test]
fn failed_reads_move_the_position_until_the_open_is_cached() {
    let vfs = vfs();
    let buffered = open(&vfs, r"D:\Tools\ten.bin", access::GENERIC_READ);
    assert_eq!(read_at(&buffered, 0, 0), Ok(vec![]));
    assert_eq!(read_at(&buffered, 50, 5), Err(Error::EndOfFile));
    assert_eq!(buffered.position(), 50);
    buffered.set_position(9).unwrap();
    assert_eq!(read(&buffered, 4), [10]);
    assert_eq!(read_at(&buffered, 20, 5), Err(Error::EndOfFile));
    assert_eq!(buffered.position(), 10);
    let unbuffered = open_with(
        &vfs,
        r"D:\Tools\ten.bin",
        access::GENERIC_READ,
        flags::NO_BUFFERING,
    );
    assert_eq!(read(&unbuffered, 4), [1, 2, 3, 4]);
    assert_eq!(read_at(&unbuffered, 20, 5), Err(Error::EndOfFile));
    assert_eq!(unbuffered.position(), 20);
    let locker = open(&vfs, r"D:\Tools\ten.bin", access::GENERIC_READ);
    locker
        .lock(LockRange::new(6, 2).unwrap(), 0, true, false)
        .unwrap();
    assert_eq!(read_at(&buffered, 7, 1), Err(Error::FileLockConflict));
    assert_eq!(buffered.position(), 7);
}

#[test]
fn positions() {
    let vfs = vfs();
    let file = open(&vfs, r"D:\Tools\ten.bin", access::GENERIC_READ);
    assert_eq!(file.set_position(i64::MAX), Ok(()));
    assert_eq!(file.position(), i64::MAX.cast_unsigned());
    assert_eq!(file.set_position(-1), Err(Error::InvalidParameter));
    assert_eq!(file.position(), i64::MAX.cast_unsigned());
    assert_eq!(file.set_position(4), Ok(()));
    assert_eq!(file.position(), 4);
}

#[test]
fn duplicated_handles_share_the_position_and_opens_do_not() {
    let vfs = vfs();
    let first = Arc::new(open(&vfs, r"D:\Tools\ten.bin", access::GENERIC_READ));
    let duplicate = Arc::clone(&first);
    let second = open(&vfs, r"D:\Tools\ten.bin", access::GENERIC_READ);
    assert_eq!(read(&first, 3), [1, 2, 3]);
    assert_eq!(read(&duplicate, 3), [4, 5, 6]);
    assert_eq!(read(&second, 3), [1, 2, 3]);
    assert_eq!(first.position(), 6);
    assert_eq!(second.position(), 3);
}

/// `NtLockFile`, `NtUnlockFile` and `NtReadFile` on two opens of a 10-byte file.
#[test]
fn byte_range_locks_belong_to_the_open_and_end_with_it() {
    let vfs = vfs();
    let first = Arc::new(open(&vfs, r"D:\Tools\ten.bin", access::GENERIC_READ));
    let duplicate = Arc::clone(&first);
    let second = open(&vfs, r"D:\Tools\ten.bin", access::GENERIC_READ);
    let range = |offset, length| LockRange::new(offset, length).unwrap();
    first.lock(range(2, 4), 1, true, false).unwrap();
    assert_eq!(
        second.lock(range(5, 1), 0, false, false),
        Err(Error::LockNotGranted)
    );
    // The lock key is not the file position's: a read with the key passes, one without it
    // does not, also through the duplicate, and the lock blocks a read even past the end.
    assert_eq!(
        first.read(4, ReadOffset::At(2), 1, copy()),
        Ok(vec![3, 4, 5, 6])
    );
    assert_eq!(
        duplicate.read(4, ReadOffset::At(2), 0, copy()),
        Err(Error::FileLockConflict)
    );
    assert_eq!(
        second.read_file(1, Some(5), copy()),
        Err(Error::FileLockConflict)
    );
    second.lock(range(20, 5), 0, true, false).unwrap();
    assert_eq!(
        first.read(1, ReadOffset::At(20), 0, copy()),
        Err(Error::FileLockConflict)
    );
    assert_eq!(
        second.read(1, ReadOffset::At(20), 0, copy()),
        Err(Error::EndOfFile)
    );
    assert_eq!(duplicate.unlock(range(2, 4), 0), Err(Error::RangeNotLocked));
    duplicate.unlock(range(2, 4), 1).unwrap();
    first.lock(range(0, 10), 0, false, false).unwrap();
    drop(duplicate);
    assert_eq!(
        second.lock(range(0, 1), 0, true, false),
        Err(Error::LockNotGranted)
    );
    drop(first);
    second.lock(range(0, 1), 0, true, false).unwrap();
    let attributes = open(&vfs, r"D:\Tools\ten.bin", access::FILE_READ_ATTRIBUTES);
    assert_eq!(
        attributes.lock(range(0, 1), 0, true, false),
        Err(Error::AccessDenied)
    );
}

#[test]
fn a_failed_copy_does_not_move_the_position() {
    let vfs = vfs();
    let file = open(&vfs, r"D:\Tools\ten.bin", access::GENERIC_READ);
    assert_eq!(read(&file, 3), [1, 2, 3]);
    assert_eq!(file.read_file(3, None, fail), Err(CopyError::Failed));
    assert_eq!(file.position(), 3);
    assert_eq!(read(&file, 3), [4, 5, 6]);
    assert_eq!(file.read_file(5, Some(8), fail), Err(CopyError::Failed));
    assert_eq!(file.position(), 6);
    assert_eq!(read_at(&file, 8, 5), Ok(vec![9, 10]));
    assert_eq!(file.position(), 10);
    let refused = |_: Range<u64>| -> Result<Vec<u8>, CopyError> { panic!("copy ran") };
    assert_eq!(
        file.read_file(1, Some(10), refused),
        Err(CopyError::Vfs(Error::EndOfFile))
    );
    let attributes = open(&vfs, r"D:\Tools\ten.bin", access::FILE_READ_ATTRIBUTES);
    assert_eq!(
        attributes.read_file(1, None, refused),
        Err(CopyError::Vfs(Error::AccessDenied))
    );
}

/// Runs `wait` on another thread while a read through `file` is inside its copy, then
/// lets that copy fail. Returns whether `wait` was still waiting just before, and what
/// it returned.
fn during_a_failing_read<'f, 'v, T: Send>(
    file: &'f FileObject<'v>,
    wait: impl FnOnce(&'f FileObject<'v>) -> T + Send,
) -> (bool, T) {
    let copying = Barrier::new(2);
    let release = Barrier::new(2);
    thread::scope(|scope| {
        let reader = scope.spawn(|| {
            file.read_file(1000, None, |_| {
                copying.wait();
                release.wait();
                Err::<(), _>(CopyError::Failed)
            })
        });
        copying.wait();
        let waiter = scope.spawn(move || wait(file));
        thread::sleep(Duration::from_millis(100));
        // Checked before releasing the reader, so a failure cannot leave it blocked.
        let blocked = !waiter.is_finished();
        release.wait();
        assert_eq!(reader.join().unwrap(), Err(CopyError::Failed));
        (blocked, waiter.join().unwrap())
    })
}

#[test]
fn a_position_change_waits_for_a_read_and_survives_its_failure() {
    let vfs = vfs();
    let big = file_data(r"data\big.bin");
    let file = open(&vfs, r"D:\Tools\data\big.bin", access::GENERIC_READ);
    let (waited, set) = during_a_failing_read(&file, |file| file.set_position(5000));
    assert!(waited, "the position change did not wait for the read");
    assert_eq!(set, Ok(()));
    assert_eq!(file.position(), 5000);
    assert_eq!(read(&file, 10), &big[5000..5010]);
}

#[test]
fn a_read_waiting_for_a_failing_read_takes_its_range() {
    let vfs = vfs();
    let big = file_data(r"data\big.bin");
    let file = open(&vfs, r"D:\Tools\data\big.bin", access::GENERIC_READ);
    let (waited, chunk) = during_a_failing_read(&file, |file| read(file, 1000));
    assert!(waited, "the second read did not wait for the first");
    assert_eq!(chunk, &big[..1000]);
    assert_eq!(file.position(), 1000);
}

#[test]
fn concurrent_reads_lose_no_bytes_when_copies_fail() {
    let vfs = vfs();
    let big = file_data(r"data\big.bin");
    let file = open(&vfs, r"D:\Tools\data\big.bin", access::GENERIC_READ);
    let attempts = AtomicU64::new(0);
    let failures = AtomicU64::new(0);
    let chunks: Vec<Vec<(u64, Vec<u8>)>> = thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    let mut seen = Vec::new();
                    loop {
                        let attempt = attempts.fetch_add(1, Ordering::Relaxed);
                        let result = file.read_file(997, None, |range| {
                            if attempt.is_multiple_of(3) {
                                return Err(CopyError::Failed);
                            }
                            Ok((range.start, bytes(range).to_vec()))
                        });
                        match result {
                            Err(CopyError::Failed) => {
                                failures.fetch_add(1, Ordering::Relaxed);
                            }
                            Ok((_, chunk)) if chunk.is_empty() => break seen,
                            Ok(item) => seen.push(item),
                            Err(error) => panic!("{error:?}"),
                        }
                    }
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().unwrap()).collect()
    });
    assert!(failures.into_inner() > 0);
    let mut all: Vec<(u64, Vec<u8>)> = chunks.into_iter().flatten().collect();
    all.sort();
    let starts: BTreeSet<u64> = all.iter().map(|(start, _)| *start).collect();
    assert_eq!(starts.len(), all.len(), "a range was read twice");
    let joined: Vec<u8> = all.into_iter().flat_map(|(_, chunk)| chunk).collect();
    assert_eq!(joined, big);
    assert_eq!(file.position(), big.len() as u64);
}

#[test]
fn concurrent_positional_reads_and_independent_opens() {
    let vfs = vfs();
    let big = file_data(r"data\big.bin");
    thread::scope(|scope| {
        for worker in 0..8_u64 {
            let vfs = &vfs;
            let big = &big;
            scope.spawn(move || {
                let file = open(vfs, r"D:\Tools\data\big.bin", access::GENERIC_READ);
                for step in 0..200_u64 {
                    let offset = (worker * 7919 + step * 104_729) % 200_000;
                    let data = read_at(&file, offset, 333).unwrap();
                    let end = (offset as usize + 333).min(big.len());
                    assert_eq!(data, &big[offset as usize..end]);
                }
            });
        }
    });
}

#[test]
fn shared_state_is_thread_safe() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Vfs<'static>>();
    assert_send_sync::<FileObject<'static>>();
    assert_send_sync::<velamen_vfs::PackageDirectory<'static>>();
    assert_send_sync::<velamen_vfs::Enumeration<'static, Vec<u16>>>();
}

#[test]
fn concurrent_opens_and_closes_keep_share_counts_exact() {
    let vfs = vfs();
    let path = r"D:\Tools\ten.bin";
    let exclusive = |vfs: &Vfs<'static>| {
        let request =
            OpenRequest::from_create_file(access::GENERIC_READ, 0, creation::OPEN_EXISTING, 0)
                .unwrap();
        let Verdict::Package(target) = resolve(vfs, path) else {
            panic!()
        };
        vfs.open(target, &request).map(drop)
    };
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..500 {
                    let file = open(&vfs, path, access::GENERIC_READ);
                    assert_eq!(exclusive(&vfs), Err(Error::SharingViolation));
                    drop(file);
                }
            });
        }
    });
    assert_eq!(exclusive(&vfs), Ok(()));
}
