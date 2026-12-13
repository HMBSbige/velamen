use std::fmt;

use velamen_status::{NtStatus, Win32Error};

/// Why an operation on a package object fails, as one Windows failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Error {
    /// The last path component does not exist.
    ObjectNameNotFound,
    /// A directory on the way does not exist or is a file.
    ObjectPathNotFound,
    /// The name is syntactically invalid.
    ObjectNameInvalid,
    /// A create request names an existing entry.
    ObjectNameCollision,
    /// The request would modify a read-only entry or lacks the access it needs.
    AccessDenied,
    /// The request conflicts with the share mode of an open in this process.
    SharingViolation,
    /// The request needs a privilege the caller does not hold.
    PrivilegeNotHeld,
    /// The operation is outside the supported surface for package objects.
    NotSupported,
    /// The request does not apply to the object, such as reading a directory.
    InvalidDeviceRequest,
    /// A parameter is invalid regardless of the target, or a target or relative-open base
    /// belongs to another view.
    InvalidParameter,
    /// A directory was required but the entry is a file.
    NotADirectory,
    /// A file was required but the entry is a directory.
    FileIsADirectory,
    /// A directory to remove has entries.
    DirectoryNotEmpty,
    /// A read starts at or beyond the end of the file.
    EndOfFile,
    /// The first query of a directory found no matching name.
    NoSuchFile,
    /// A directory query has returned every matching name.
    NoMoreFiles,
    /// A mapping of an empty file was requested with size zero.
    MappedFileSizeZero,
    /// A read-only mapping larger than the file was requested.
    SectionTooBig,
    /// A view offset is not a multiple of the allocation granularity.
    MappedAlignment,
    /// A view extends beyond its section.
    InvalidViewSize,
    /// A byte-range lock conflicts with a lock of another open or key.
    LockNotGranted,
    /// A read touches bytes another open or key locked exclusively.
    FileLockConflict,
    /// An unlock names no lock this open and key hold.
    RangeNotLocked,
    /// A byte range ends beyond the 64-bit offset space.
    InvalidLockRange,
}

impl Error {
    /// The `NTSTATUS` a native API returns for this failure.
    #[must_use]
    pub fn nt_status(self) -> NtStatus {
        match self {
            Self::ObjectNameNotFound => NtStatus::OBJECT_NAME_NOT_FOUND,
            Self::ObjectPathNotFound => NtStatus::OBJECT_PATH_NOT_FOUND,
            Self::ObjectNameInvalid => NtStatus::OBJECT_NAME_INVALID,
            Self::ObjectNameCollision => NtStatus::OBJECT_NAME_COLLISION,
            Self::AccessDenied => NtStatus::ACCESS_DENIED,
            Self::SharingViolation => NtStatus::SHARING_VIOLATION,
            Self::PrivilegeNotHeld => NtStatus::PRIVILEGE_NOT_HELD,
            Self::NotSupported => NtStatus::NOT_SUPPORTED,
            Self::InvalidDeviceRequest => NtStatus::INVALID_DEVICE_REQUEST,
            Self::InvalidParameter => NtStatus::INVALID_PARAMETER,
            Self::NotADirectory => NtStatus::NOT_A_DIRECTORY,
            Self::FileIsADirectory => NtStatus::FILE_IS_A_DIRECTORY,
            Self::DirectoryNotEmpty => NtStatus::DIRECTORY_NOT_EMPTY,
            Self::EndOfFile => NtStatus::END_OF_FILE,
            Self::NoSuchFile => NtStatus::NO_SUCH_FILE,
            Self::NoMoreFiles => NtStatus::NO_MORE_FILES,
            Self::MappedFileSizeZero => NtStatus::MAPPED_FILE_SIZE_ZERO,
            Self::SectionTooBig => NtStatus::SECTION_TOO_BIG,
            Self::MappedAlignment => NtStatus::MAPPED_ALIGNMENT,
            Self::InvalidViewSize => NtStatus::INVALID_VIEW_SIZE,
            Self::LockNotGranted => NtStatus::LOCK_NOT_GRANTED,
            Self::FileLockConflict => NtStatus::FILE_LOCK_CONFLICT,
            Self::RangeNotLocked => NtStatus::RANGE_NOT_LOCKED,
            Self::InvalidLockRange => NtStatus::INVALID_LOCK_RANGE,
        }
    }

    /// The Win32 error code `KernelBase` sets for this failure (`RtlNtStatusToDosError`).
    #[must_use]
    pub fn win32(self) -> Win32Error {
        match self {
            Self::ObjectNameNotFound | Self::NoSuchFile => Win32Error::FILE_NOT_FOUND,
            Self::ObjectPathNotFound => Win32Error::PATH_NOT_FOUND,
            Self::ObjectNameInvalid => Win32Error::INVALID_NAME,
            Self::ObjectNameCollision => Win32Error::ALREADY_EXISTS,
            Self::AccessDenied | Self::FileIsADirectory | Self::InvalidViewSize => {
                Win32Error::ACCESS_DENIED
            }
            Self::SharingViolation => Win32Error::SHARING_VIOLATION,
            Self::PrivilegeNotHeld => Win32Error::PRIVILEGE_NOT_HELD,
            Self::NotSupported => Win32Error::NOT_SUPPORTED,
            Self::InvalidDeviceRequest => Win32Error::INVALID_FUNCTION,
            Self::InvalidParameter => Win32Error::INVALID_PARAMETER,
            Self::NotADirectory => Win32Error::DIRECTORY,
            Self::DirectoryNotEmpty => Win32Error::DIR_NOT_EMPTY,
            Self::EndOfFile => Win32Error::HANDLE_EOF,
            Self::NoMoreFiles => Win32Error::NO_MORE_FILES,
            Self::MappedFileSizeZero => Win32Error::FILE_INVALID,
            Self::SectionTooBig => Win32Error::NOT_ENOUGH_MEMORY,
            Self::MappedAlignment => Win32Error::MAPPED_ALIGNMENT,
            Self::LockNotGranted | Self::FileLockConflict => Win32Error::LOCK_VIOLATION,
            Self::RangeNotLocked => Win32Error::NOT_LOCKED,
            Self::InvalidLockRange => Win32Error::INVALID_LOCK_RANGE,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ObjectNameNotFound => "the file does not exist",
            Self::ObjectPathNotFound => "the path does not exist",
            Self::ObjectNameInvalid => "the name is invalid",
            Self::ObjectNameCollision => "the entry already exists",
            Self::AccessDenied => "access denied",
            Self::SharingViolation => "sharing violation",
            Self::PrivilegeNotHeld => "privilege not held",
            Self::NotSupported => "not supported for package objects",
            Self::InvalidDeviceRequest => "the request does not apply to the object",
            Self::InvalidParameter => "invalid parameter",
            Self::NotADirectory => "the entry is not a directory",
            Self::FileIsADirectory => "the entry is a directory",
            Self::DirectoryNotEmpty => "the directory is not empty",
            Self::EndOfFile => "end of file",
            Self::NoSuchFile => "no matching name",
            Self::NoMoreFiles => "no more names",
            Self::MappedFileSizeZero => "cannot map an empty file",
            Self::SectionTooBig => "mapping larger than the file",
            Self::MappedAlignment => "view offset is not aligned",
            Self::InvalidViewSize => "view extends beyond the mapping",
            Self::LockNotGranted => "the byte range is locked",
            Self::FileLockConflict => "the bytes are locked by another open or key",
            Self::RangeNotLocked => "the byte range is not locked",
            Self::InvalidLockRange => "the byte range ends beyond the offset space",
        })
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_map_like_rtl_nt_status_to_dos_error() {
        // RtlNtStatusToDosError on Windows 11 build 26300.
        let expected = [
            (NtStatus::OBJECT_NAME_NOT_FOUND, 2),
            (NtStatus::OBJECT_PATH_NOT_FOUND, 3),
            (NtStatus::OBJECT_NAME_INVALID, 123),
            (NtStatus::OBJECT_NAME_COLLISION, 183),
            (NtStatus::ACCESS_DENIED, 5),
            (NtStatus::SHARING_VIOLATION, 32),
            (NtStatus::NOT_SUPPORTED, 50),
            (NtStatus::INVALID_DEVICE_REQUEST, 1),
            (NtStatus::PRIVILEGE_NOT_HELD, 1314),
            (NtStatus::INVALID_PARAMETER, 87),
            (NtStatus::NOT_A_DIRECTORY, 267),
            (NtStatus::FILE_IS_A_DIRECTORY, 5),
            (NtStatus::DIRECTORY_NOT_EMPTY, 145),
            (NtStatus::END_OF_FILE, 38),
            (NtStatus::NO_SUCH_FILE, 2),
            (NtStatus::NO_MORE_FILES, 18),
            (NtStatus::MAPPED_FILE_SIZE_ZERO, 1006),
            (NtStatus::SECTION_TOO_BIG, 8),
            (NtStatus::MAPPED_ALIGNMENT, 1132),
            (NtStatus::INVALID_VIEW_SIZE, 5),
            (NtStatus::LOCK_NOT_GRANTED, 33),
            (NtStatus::FILE_LOCK_CONFLICT, 33),
            (NtStatus::RANGE_NOT_LOCKED, 158),
            (NtStatus::INVALID_LOCK_RANGE, 307),
        ];
        let all = [
            Error::ObjectNameNotFound,
            Error::ObjectPathNotFound,
            Error::ObjectNameInvalid,
            Error::ObjectNameCollision,
            Error::AccessDenied,
            Error::SharingViolation,
            Error::PrivilegeNotHeld,
            Error::NotSupported,
            Error::InvalidDeviceRequest,
            Error::InvalidParameter,
            Error::NotADirectory,
            Error::FileIsADirectory,
            Error::DirectoryNotEmpty,
            Error::EndOfFile,
            Error::NoSuchFile,
            Error::NoMoreFiles,
            Error::MappedFileSizeZero,
            Error::SectionTooBig,
            Error::MappedAlignment,
            Error::InvalidViewSize,
            Error::LockNotGranted,
            Error::FileLockConflict,
            Error::RangeNotLocked,
            Error::InvalidLockRange,
        ];
        for error in all {
            let status = error.nt_status();
            let (_, code) = expected
                .iter()
                .find(|(s, _)| *s == status)
                .unwrap_or_else(|| panic!("{error:?}"));
            assert_eq!(error.win32(), Win32Error(*code), "{error:?}");
        }
    }
}
