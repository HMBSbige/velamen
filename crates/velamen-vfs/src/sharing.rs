use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt;
use std::sync::{Mutex, PoisonError};

use crate::request::{access, share};
use crate::status::Error;

/// Write and delete access to package objects is refused before sharing is checked, so of
/// the `IoCheckShareAccess` rules only one is left: a read open that does not share read
/// excludes every other read open.
#[derive(Debug)]
enum Readers {
    Exclusive,
    Shared(u32),
}

#[derive(Default)]
pub(crate) struct ShareTable {
    entries: Mutex<BTreeMap<u32, Readers>>,
}

impl fmt::Debug for ShareTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let open = self.entries.lock().map_or(0, |entries| entries.len());
        f.debug_struct("ShareTable")
            .field("open_entries", &open)
            .finish()
    }
}

impl ShareTable {
    /// Opens that do not read or execute data are not recorded, as on Windows.
    pub(crate) fn acquire(
        &self,
        id: u32,
        granted: u32,
        share: u32,
    ) -> Result<ShareGuard<'_>, Error> {
        if granted & (access::FILE_READ_DATA | access::FILE_EXECUTE) == 0 {
            return Ok(ShareGuard { slot: None });
        }
        let shares_read = share & share::READ != 0;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        match entries.entry(id) {
            Entry::Vacant(slot) => {
                slot.insert(if shares_read {
                    Readers::Shared(1)
                } else {
                    Readers::Exclusive
                });
            }
            Entry::Occupied(mut slot) => match slot.get_mut() {
                Readers::Shared(count) if shares_read => *count += 1,
                _ => return Err(Error::SharingViolation),
            },
        }
        Ok(ShareGuard {
            slot: Some((self, id)),
        })
    }

    fn release(&self, id: u32) {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Entry::Occupied(mut slot) = entries.entry(id) {
            match slot.get_mut() {
                Readers::Shared(count) if *count > 1 => *count -= 1,
                _ => {
                    slot.remove();
                }
            }
        }
    }
}

pub(crate) struct ShareGuard<'v> {
    slot: Option<(&'v ShareTable, u32)>,
}

impl Drop for ShareGuard<'_> {
    fn drop(&mut self) {
        if let Some((table, id)) = self.slot.take() {
            table.release(id);
        }
    }
}

impl fmt::Debug for ShareGuard<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShareGuard")
            .field("entry", &self.slot.map(|(_, id)| id))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const READ: u32 = access::FILE_READ_DATA;
    const ATTRIBUTES: u32 = access::FILE_READ_ATTRIBUTES;
    const ALL: u32 = share::READ | share::WRITE | share::DELETE;

    fn second_open(first: (u32, u32), second: (u32, u32)) -> Result<(), Error> {
        let table = ShareTable::default();
        let _first = table.acquire(1, first.0, first.1).unwrap();
        table.acquire(1, second.0, second.1).map(drop)
    }

    // Pairs of CreateFileW calls on Windows 11 build 26300 (NTFS).
    #[test]
    fn read_sharing_follows_windows() {
        assert_eq!(
            second_open((READ, 0), (READ, ALL)),
            Err(Error::SharingViolation)
        );
        assert_eq!(
            second_open((READ, share::READ), (READ, share::READ)),
            Ok(())
        );
        assert_eq!(
            second_open((READ, share::READ), (READ, share::WRITE | share::DELETE)),
            Err(Error::SharingViolation)
        );
        assert_eq!(second_open((ATTRIBUTES, 0), (READ, ALL)), Ok(()));
        assert_eq!(second_open((READ, ALL), (ATTRIBUTES, 0)), Ok(()));
        assert_eq!(
            second_open((READ, ALL), (READ, 0)),
            Err(Error::SharingViolation)
        );
        assert_eq!(
            second_open((access::FILE_EXECUTE, 0), (READ, ALL)),
            Err(Error::SharingViolation)
        );
        assert_eq!(second_open((access::READ_CONTROL, 0), (READ, ALL)), Ok(()));
        assert_eq!(
            second_open((READ, ALL), (READ, share::READ | share::WRITE)),
            Ok(())
        );
    }

    #[test]
    fn release_restores_access_and_separates_entries() {
        let table = ShareTable::default();
        let exclusive = table.acquire(1, READ, 0).unwrap();
        assert!(table.acquire(2, READ, 0).is_ok());
        assert_eq!(
            table.acquire(1, READ, ALL).map(drop),
            Err(Error::SharingViolation)
        );
        drop(exclusive);
        let again = table.acquire(1, READ, 0);
        assert!(again.is_ok());
        drop(again);
        assert!(table.entries.lock().unwrap().is_empty());
    }
}
