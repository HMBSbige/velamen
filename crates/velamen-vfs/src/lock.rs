//! Byte-range locks of package files, with the rules of the NTFS file lock package (measured
//! with `NtLockFile`, `NtUnlockFile` and `NtReadFile` on Windows 11 build 26300).
//!
//! A lock belongs to one open (the file object every duplicated handle shares) and a key. An
//! exclusive lock conflicts with every lock it overlaps, the open's own included; a shared lock
//! only with exclusive locks of another open or key. A read conflicts with exclusive locks of
//! another open or key. The last close of an open releases its locks.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use crate::status::Error;

/// The bytes a lock covers, `NtLockFile`'s `ByteOffset` and `Length` taken as unsigned.
///
/// A zero-length range locks no byte, yet a zero-length lock and a range of bytes conflict when
/// the zero-length offset lies inside the range past its first byte, as NTFS compares them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockRange {
    offset: u64,
    length: u64,
}

impl LockRange {
    /// # Errors
    ///
    /// [`Error::InvalidLockRange`] when the last byte lies beyond the 64-bit offset space.
    pub fn new(offset: u64, length: u64) -> Result<Self, Error> {
        if length != 0 && offset.checked_add(length - 1).is_none() {
            return Err(Error::InvalidLockRange);
        }
        Ok(Self { offset, length })
    }

    /// Saturates for a read, whose range [`Self::new`] does not check.
    fn last(self) -> Option<u64> {
        self.length
            .checked_sub(1)
            .map(|tail| self.offset.saturating_add(tail))
    }

    fn overlaps(self, other: Self) -> bool {
        match (self.last(), other.last()) {
            (Some(last), Some(other_last)) => self.offset <= other_last && other.offset <= last,
            (None, Some(other_last)) => other.offset < self.offset && self.offset <= other_last,
            (Some(last), None) => self.offset < other.offset && other.offset <= last,
            (None, None) => false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Owner {
    open: u64,
    key: u32,
}

#[derive(Debug, Clone, Copy)]
struct Lock {
    owner: Owner,
    range: LockRange,
    exclusive: bool,
}

impl Lock {
    fn blocks(&self, owner: Owner, range: LockRange, exclusive: bool) -> bool {
        self.range.overlaps(range) && (exclusive || (self.exclusive && self.owner != owner))
    }
}

#[derive(Default)]
struct Locks {
    /// The locks of each entry that has any.
    files: BTreeMap<u32, Vec<Lock>>,
    next_open: u64,
}

#[derive(Default)]
pub(crate) struct LockTable {
    locks: Mutex<Locks>,
    /// Signaled whenever locks are released, for requests that wait.
    released: Condvar,
}

impl fmt::Debug for LockTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockTable")
            .field("locked_entries", &self.lock().files.len())
            .finish_non_exhaustive()
    }
}

impl LockTable {
    fn lock(&self) -> MutexGuard<'_, Locks> {
        // Every update leaves the table consistent, so a panic elsewhere does not poison it.
        self.locks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The lock state of a new open of `entry`.
    pub(crate) fn register(&self, entry: u32) -> LockOwner<'_> {
        let mut locks = self.lock();
        let open = locks.next_open;
        locks.next_open += 1;
        LockOwner {
            table: self,
            entry,
            open,
        }
    }
}

/// The byte-range locks of one open; dropping it releases them.
pub(crate) struct LockOwner<'v> {
    table: &'v LockTable,
    entry: u32,
    open: u64,
}

impl LockOwner<'_> {
    fn owner(&self, key: u32) -> Owner {
        Owner {
            open: self.open,
            key,
        }
    }

    /// Takes a lock; with `wait`, waits until no other lock conflicts.
    pub(crate) fn lock(
        &self,
        range: LockRange,
        key: u32,
        exclusive: bool,
        wait: bool,
    ) -> Result<(), Error> {
        let owner = self.owner(key);
        let mut locks = self.table.lock();
        loop {
            let held = locks.files.get(&self.entry);
            let conflict = held
                .is_some_and(|held| held.iter().any(|lock| lock.blocks(owner, range, exclusive)));
            if !conflict {
                break;
            }
            if !wait {
                return Err(Error::LockNotGranted);
            }
            locks = self
                .table
                .released
                .wait(locks)
                .unwrap_or_else(PoisonError::into_inner);
        }
        locks.files.entry(self.entry).or_default().push(Lock {
            owner,
            range,
            exclusive,
        });
        Ok(())
    }

    /// Releases the lock of exactly this range and key, an exclusive one first.
    pub(crate) fn unlock(&self, range: LockRange, key: u32) -> Result<(), Error> {
        let owner = self.owner(key);
        let mut locks = self.table.lock();
        let held = locks
            .files
            .get_mut(&self.entry)
            .ok_or(Error::RangeNotLocked)?;
        let matches = |lock: &Lock, exclusive: bool| {
            lock.owner == owner && lock.range == range && lock.exclusive == exclusive
        };
        let index = held
            .iter()
            .position(|lock| matches(lock, true))
            .or_else(|| held.iter().position(|lock| matches(lock, false)))
            .ok_or(Error::RangeNotLocked)?;
        held.swap_remove(index);
        if held.is_empty() {
            locks.files.remove(&self.entry);
        }
        drop(locks);
        self.table.released.notify_all();
        Ok(())
    }

    /// Whether a read of `length` bytes at `offset` with `key` may proceed.
    pub(crate) fn check_read(&self, offset: u64, length: u64, key: u32) -> Result<(), Error> {
        if length == 0 {
            return Ok(());
        }
        let owner = self.owner(key);
        let range = LockRange { offset, length };
        let locks = self.table.lock();
        let blocked = locks.files.get(&self.entry).is_some_and(|held| {
            held.iter()
                .any(|lock| lock.exclusive && lock.owner != owner && lock.range.overlaps(range))
        });
        if blocked {
            Err(Error::FileLockConflict)
        } else {
            Ok(())
        }
    }
}

impl Drop for LockOwner<'_> {
    fn drop(&mut self) {
        let mut locks = self.table.lock();
        let Some(held) = locks.files.get_mut(&self.entry) else {
            return;
        };
        let before = held.len();
        held.retain(|lock| lock.owner.open != self.open);
        let released = held.len() != before;
        if held.is_empty() {
            locks.files.remove(&self.entry);
        }
        drop(locks);
        if released {
            self.table.released.notify_all();
        }
    }
}

impl fmt::Debug for LockOwner<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockOwner")
            .field("entry", &self.entry)
            .field("open", &self.open)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(offset: u64, length: u64) -> LockRange {
        LockRange::new(offset, length).unwrap()
    }

    #[test]
    fn ranges_follow_ntfs() {
        assert_eq!(LockRange::new(u64::MAX, 1).map(drop), Ok(()));
        assert_eq!(
            LockRange::new(u64::MAX, 2).map(drop),
            Err(Error::InvalidLockRange)
        );
        assert_eq!(LockRange::new(1, u64::MAX).map(drop), Ok(()));
        assert_eq!(LockRange::new(u64::MAX, 0).map(drop), Ok(()));
        // Pairs measured with NtLockFile: a zero-length lock against [30, 40).
        let bytes = range(30, 10);
        for (offset, overlaps) in [(30, false), (35, true), (39, true), (40, false)] {
            assert_eq!(range(offset, 0).overlaps(bytes), overlaps, "{offset}");
            assert_eq!(bytes.overlaps(range(offset, 0)), overlaps, "{offset}");
        }
        assert!(!range(0, 0).overlaps(range(0, 1)));
        assert!(!range(5, 0).overlaps(range(5, 0)));
        assert!(range(0, 10).overlaps(range(9, 1)));
        assert!(!range(0, 10).overlaps(range(10, 5)));
    }

    #[test]
    fn owners_keys_and_kinds_follow_ntfs() {
        let table = LockTable::default();
        let first = table.register(1);
        let second = table.register(1);
        let other_entry = table.register(2);
        first.lock(range(0, 10), 0, true, false).unwrap();
        assert_eq!(
            second.lock(range(5, 1), 0, false, false),
            Err(Error::LockNotGranted)
        );
        other_entry.lock(range(0, 10), 0, true, false).unwrap();
        // An exclusive lock may overlap no lock, not even the open's own.
        assert_eq!(
            first.lock(range(0, 10), 0, true, false),
            Err(Error::LockNotGranted)
        );
        // A shared lock may overlap an exclusive lock of the same open and key only.
        first.lock(range(2, 3), 0, false, false).unwrap();
        assert_eq!(
            first.lock(range(0, 10), 1, false, false),
            Err(Error::LockNotGranted)
        );
        assert_eq!(first.check_read(0, 5, 0), Ok(()));
        assert_eq!(first.check_read(0, 5, 1), Err(Error::FileLockConflict));
        assert_eq!(second.check_read(8, 5, 0), Err(Error::FileLockConflict));
        assert_eq!(second.check_read(5, 0, 0), Ok(()));
        assert_eq!(second.check_read(10, 5, 0), Ok(()));
        // Unlocking needs the exact range and key and takes the exclusive lock first.
        assert_eq!(first.unlock(range(0, 5), 0), Err(Error::RangeNotLocked));
        assert_eq!(first.unlock(range(0, 10), 1), Err(Error::RangeNotLocked));
        assert_eq!(second.unlock(range(0, 10), 0), Err(Error::RangeNotLocked));
        first.unlock(range(0, 10), 0).unwrap();
        second.lock(range(0, 2), 0, false, false).unwrap();
        // Shared locks of different opens coexist and do not block reads.
        second.lock(range(2, 3), 0, false, false).unwrap();
        assert_eq!(first.check_read(0, 10, 7), Ok(()));
        assert_eq!(
            first.lock(range(4, 1), 0, true, false),
            Err(Error::LockNotGranted)
        );
    }

    #[test]
    fn dropping_an_open_releases_its_locks_and_wakes_waiters() {
        let table = LockTable::default();
        let holder = table.register(1);
        let waiter = table.register(1);
        holder.lock(range(0, 10), 0, true, false).unwrap();
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| waiter.lock(range(5, 10), 0, true, true));
            std::thread::sleep(std::time::Duration::from_millis(50));
            assert!(!waiting.is_finished());
            drop(holder);
            assert_eq!(waiting.join().unwrap(), Ok(()));
        });
        drop(waiter);
        assert!(table.lock().files.is_empty());
    }
}
