use std::sync::atomic::{AtomicU32, Ordering};

use crate::request::options;
use crate::status::Error;

const SYNCHRONOUS: u32 = options::SYNCHRONOUS_IO_ALERT | options::SYNCHRONOUS_IO_NONALERT;
/// The open options `FileModeInformation` reports.
const MODE: u32 = options::WRITE_THROUGH
    | options::SEQUENTIAL_ONLY
    | options::NO_INTERMEDIATE_BUFFERING
    | SYNCHRONOUS;
/// The part of the mode `NtSetInformationFile(FileModeInformation)` replaces.
const SETTABLE: u32 = options::WRITE_THROUGH | options::SEQUENTIAL_ONLY | SYNCHRONOUS;
/// `IoPriorityNormal`, the hint of a new open; the hints above it are refused.
const NORMAL_PRIORITY: u32 = 2;

/// What one open of a package object reports and changes without touching the object: its mode
/// and I/O priority hint, as the I/O manager keeps them in a file object (measured with
/// `NtSetInformationFile` and `NtQueryInformationFile` on NTFS, build 26300). Handles duplicated
/// from the open share it.
#[derive(Debug)]
pub struct HandleState {
    mode: AtomicU32,
    priority: AtomicU32,
}

impl HandleState {
    pub(crate) fn new(open_options: u32) -> Self {
        Self {
            mode: AtomicU32::new(open_options & MODE),
            priority: AtomicU32::new(NORMAL_PRIORITY),
        }
    }

    /// The `FILE_MODE_INFORMATION` flags: the open options among `FILE_WRITE_THROUGH`,
    /// `FILE_SEQUENTIAL_ONLY`, `FILE_NO_INTERMEDIATE_BUFFERING` and the synchronous I/O options,
    /// as last set.
    #[must_use]
    pub fn mode(&self) -> u32 {
        self.mode.load(Ordering::Relaxed)
    }

    /// Sets the mode as `NtSetInformationFile(FileModeInformation)` does: write-through,
    /// sequential-only and the synchronous I/O option replace the old ones, but
    /// `FILE_NO_INTERMEDIATE_BUFFERING` and, on an unbuffered open, write-through stay as opened.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] for another flag, and unless a synchronous open keeps exactly
    /// one synchronous I/O option and an asynchronous one none.
    pub fn set_mode(&self, mode: u32) -> Result<(), Error> {
        let synchronous = mode & SYNCHRONOUS;
        let valid = if self.mode() & SYNCHRONOUS == 0 {
            synchronous == 0
        } else {
            synchronous != 0 && synchronous != SYNCHRONOUS
        };
        if mode & !SETTABLE != 0 || !valid {
            return Err(Error::InvalidParameter);
        }
        self.mode
            .update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                let replaced = if old & options::NO_INTERMEDIATE_BUFFERING == 0 {
                    SETTABLE
                } else {
                    SETTABLE & !options::WRITE_THROUGH
                };
                old & !replaced | mode & replaced
            });
        Ok(())
    }

    /// The `IO_PRIORITY_HINT` of `FileIoPriorityHintInformation`, `IoPriorityNormal` until set.
    #[must_use]
    pub fn priority(&self) -> u32 {
        self.priority.load(Ordering::Relaxed)
    }

    /// Sets the hint as `NtSetInformationFile(FileIoPriorityHintInformation)` does.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] above `IoPriorityNormal`.
    pub fn set_priority(&self, hint: u32) -> Result<(), Error> {
        if hint > NORMAL_PRIORITY {
            return Err(Error::InvalidParameter);
        }
        self.priority.store(hint, Ordering::Relaxed);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_change_as_the_io_manager_changes_them() {
        // NtSetInformationFile(FileModeInformation) on NTFS, build 26300, from a handle opened
        // synchronous non-alert.
        let state =
            HandleState::new(options::SYNCHRONOUS_IO_NONALERT | options::NON_DIRECTORY_FILE);
        assert_eq!(state.mode(), 0x20);
        for mode in [0, 0x2, 0x4, 0x8, 0x30, 0x40, 0x1000] {
            assert_eq!(
                state.set_mode(mode),
                Err(Error::InvalidParameter),
                "{mode:#x}"
            );
            assert_eq!(state.mode(), 0x20);
        }
        for mode in [0x10, 0x22, 0x24, 0x26, 0x20] {
            assert_eq!(state.set_mode(mode), Ok(()));
            assert_eq!(state.mode(), mode);
        }
        let unbuffered =
            HandleState::new(options::SYNCHRONOUS_IO_NONALERT | options::NO_INTERMEDIATE_BUFFERING);
        assert_eq!(unbuffered.mode(), 0x28);
        assert_eq!(unbuffered.set_mode(0x10), Ok(()));
        assert_eq!(unbuffered.mode(), 0x18);
        assert_eq!(unbuffered.set_mode(0x26), Ok(()));
        assert_eq!(unbuffered.mode(), 0x2c);
        let unbuffered = HandleState::new(
            options::SYNCHRONOUS_IO_NONALERT
                | options::NO_INTERMEDIATE_BUFFERING
                | options::WRITE_THROUGH,
        );
        assert_eq!(unbuffered.set_mode(0x10), Ok(()));
        assert_eq!(unbuffered.mode(), 0x1a);
        let deleting =
            HandleState::new(options::SYNCHRONOUS_IO_NONALERT | options::DELETE_ON_CLOSE);
        assert_eq!(deleting.mode(), 0x20);
    }

    #[test]
    fn asynchronous_opens_stay_asynchronous() {
        let state = HandleState::new(options::WRITE_THROUGH);
        assert_eq!(state.mode(), 0x2);
        for mode in [0x10, 0x20, 0x22] {
            assert_eq!(
                state.set_mode(mode),
                Err(Error::InvalidParameter),
                "{mode:#x}"
            );
        }
        for mode in [0, 0x4, 0x6] {
            assert_eq!(state.set_mode(mode), Ok(()));
            assert_eq!(state.mode(), mode);
        }
    }

    #[test]
    fn priority_hints_up_to_normal() {
        let state = HandleState::new(options::SYNCHRONOUS_IO_NONALERT);
        assert_eq!(state.priority(), 2);
        assert_eq!(state.set_priority(0), Ok(()));
        assert_eq!(state.priority(), 0);
        assert_eq!(state.set_priority(3), Err(Error::InvalidParameter));
        assert_eq!(state.priority(), 0);
    }
}
