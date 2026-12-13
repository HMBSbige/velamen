use velamen_status::Win32Error;

use crate::status::Error;

/// Access rights of file objects (`ACCESS_MASK` bits).
pub mod access {
    /// `FILE_READ_DATA`, also `FILE_LIST_DIRECTORY`.
    pub const FILE_READ_DATA: u32 = 0x1;
    /// `FILE_WRITE_DATA`, also `FILE_ADD_FILE`.
    pub const FILE_WRITE_DATA: u32 = 0x2;
    /// `FILE_APPEND_DATA`, also `FILE_ADD_SUBDIRECTORY`.
    pub const FILE_APPEND_DATA: u32 = 0x4;
    /// `FILE_READ_EA`.
    pub const FILE_READ_EA: u32 = 0x8;
    /// `FILE_WRITE_EA`.
    pub const FILE_WRITE_EA: u32 = 0x10;
    /// `FILE_EXECUTE`, also `FILE_TRAVERSE`.
    pub const FILE_EXECUTE: u32 = 0x20;
    /// `FILE_DELETE_CHILD`.
    pub const FILE_DELETE_CHILD: u32 = 0x40;
    /// `FILE_READ_ATTRIBUTES`.
    pub const FILE_READ_ATTRIBUTES: u32 = 0x80;
    /// `FILE_WRITE_ATTRIBUTES`.
    pub const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
    /// `DELETE`.
    pub const DELETE: u32 = 0x1_0000;
    /// `READ_CONTROL`.
    pub const READ_CONTROL: u32 = 0x2_0000;
    /// `WRITE_DAC`.
    pub const WRITE_DAC: u32 = 0x4_0000;
    /// `WRITE_OWNER`.
    pub const WRITE_OWNER: u32 = 0x8_0000;
    /// `SYNCHRONIZE`.
    pub const SYNCHRONIZE: u32 = 0x10_0000;
    /// `ACCESS_SYSTEM_SECURITY`.
    pub const ACCESS_SYSTEM_SECURITY: u32 = 0x100_0000;
    /// `MAXIMUM_ALLOWED`.
    pub const MAXIMUM_ALLOWED: u32 = 0x200_0000;
    /// `GENERIC_ALL`.
    pub const GENERIC_ALL: u32 = 0x1000_0000;
    /// `GENERIC_EXECUTE`.
    pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
    /// `GENERIC_WRITE`.
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    /// `GENERIC_READ`.
    pub const GENERIC_READ: u32 = 0x8000_0000;

    /// `FILE_GENERIC_READ`.
    pub const FILE_GENERIC_READ: u32 =
        READ_CONTROL | FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_READ_EA | SYNCHRONIZE;
    /// `FILE_GENERIC_WRITE`.
    pub const FILE_GENERIC_WRITE: u32 = READ_CONTROL
        | FILE_WRITE_DATA
        | FILE_WRITE_ATTRIBUTES
        | FILE_WRITE_EA
        | FILE_APPEND_DATA
        | SYNCHRONIZE;
    /// `FILE_GENERIC_EXECUTE`.
    pub const FILE_GENERIC_EXECUTE: u32 =
        READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_EXECUTE | SYNCHRONIZE;
    /// `FILE_ALL_ACCESS`.
    pub const FILE_ALL_ACCESS: u32 = 0x1F_01FF;

    /// Rights that change an object.
    pub const MODIFYING: u32 = FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_DELETE_CHILD
        | FILE_WRITE_ATTRIBUTES
        | DELETE
        | WRITE_DAC
        | WRITE_OWNER;

    /// Replaces generic rights with the file rights they stand for. `MAXIMUM_ALLOWED`
    /// becomes every right a read-only object grants.
    #[must_use]
    pub fn map_generic(mask: u32) -> u32 {
        let mut mapped = mask
            & !(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL | MAXIMUM_ALLOWED);
        for (generic, specific) in [
            (GENERIC_READ, FILE_GENERIC_READ),
            (GENERIC_WRITE, FILE_GENERIC_WRITE),
            (GENERIC_EXECUTE, FILE_GENERIC_EXECUTE),
            (GENERIC_ALL, FILE_ALL_ACCESS),
            (MAXIMUM_ALLOWED, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE),
        ] {
            if mask & generic != 0 {
                mapped |= specific;
            }
        }
        mapped
    }
}

/// `FILE_*` create options of `NtCreateFile`.
pub mod options {
    /// `FILE_DIRECTORY_FILE`.
    pub const DIRECTORY_FILE: u32 = 0x1;
    /// `FILE_WRITE_THROUGH`.
    pub const WRITE_THROUGH: u32 = 0x2;
    /// `FILE_SEQUENTIAL_ONLY`.
    pub const SEQUENTIAL_ONLY: u32 = 0x4;
    /// `FILE_NO_INTERMEDIATE_BUFFERING`.
    pub const NO_INTERMEDIATE_BUFFERING: u32 = 0x8;
    /// `FILE_SYNCHRONOUS_IO_ALERT`.
    pub const SYNCHRONOUS_IO_ALERT: u32 = 0x10;
    /// `FILE_SYNCHRONOUS_IO_NONALERT`.
    pub const SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
    /// `FILE_NON_DIRECTORY_FILE`.
    pub const NON_DIRECTORY_FILE: u32 = 0x40;
    /// `FILE_RANDOM_ACCESS`.
    pub const RANDOM_ACCESS: u32 = 0x800;
    /// `FILE_DELETE_ON_CLOSE`.
    pub const DELETE_ON_CLOSE: u32 = 0x1000;
    /// `FILE_OPEN_BY_FILE_ID`.
    pub const OPEN_BY_FILE_ID: u32 = 0x2000;
    /// `FILE_OPEN_FOR_BACKUP_INTENT`.
    pub const OPEN_FOR_BACKUP_INTENT: u32 = 0x4000;
    /// `FILE_OPEN_REQUIRING_OPLOCK`.
    pub const OPEN_REQUIRING_OPLOCK: u32 = 0x1_0000;
    /// `FILE_OPEN_REPARSE_POINT`.
    pub const OPEN_REPARSE_POINT: u32 = 0x20_0000;
}

/// `FILE_SHARE_*` bits.
pub mod share {
    /// `FILE_SHARE_READ`.
    pub const READ: u32 = 0x1;
    /// `FILE_SHARE_WRITE`.
    pub const WRITE: u32 = 0x2;
    /// `FILE_SHARE_DELETE`.
    pub const DELETE: u32 = 0x4;
}

/// `CreateFileW` creation dispositions.
pub mod creation {
    /// `CREATE_NEW`.
    pub const CREATE_NEW: u32 = 1;
    /// `CREATE_ALWAYS`.
    pub const CREATE_ALWAYS: u32 = 2;
    /// `OPEN_EXISTING`.
    pub const OPEN_EXISTING: u32 = 3;
    /// `OPEN_ALWAYS`.
    pub const OPEN_ALWAYS: u32 = 4;
    /// `TRUNCATE_EXISTING`.
    pub const TRUNCATE_EXISTING: u32 = 5;
}

/// `FILE_FLAG_*` bits of `CreateFileW` that change the native request.
pub mod flags {
    /// `FILE_FLAG_WRITE_THROUGH`.
    pub const WRITE_THROUGH: u32 = 0x8000_0000;
    /// `FILE_FLAG_OVERLAPPED`.
    pub const OVERLAPPED: u32 = 0x4000_0000;
    /// `FILE_FLAG_NO_BUFFERING`.
    pub const NO_BUFFERING: u32 = 0x2000_0000;
    /// `FILE_FLAG_RANDOM_ACCESS`.
    pub const RANDOM_ACCESS: u32 = 0x1000_0000;
    /// `FILE_FLAG_SEQUENTIAL_SCAN`.
    pub const SEQUENTIAL_SCAN: u32 = 0x0800_0000;
    /// `FILE_FLAG_DELETE_ON_CLOSE`.
    pub const DELETE_ON_CLOSE: u32 = 0x0400_0000;
    /// `FILE_FLAG_BACKUP_SEMANTICS`.
    pub const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    /// `FILE_FLAG_OPEN_REPARSE_POINT`.
    pub const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    /// `FILE_FLAG_OPEN_REQUIRING_OPLOCK`.
    pub const OPEN_REQUIRING_OPLOCK: u32 = 0x0004_0000;
}

/// The create disposition of `NtCreateFile`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// `FILE_SUPERSEDE`: replace or create.
    Supersede,
    /// `FILE_OPEN`: open an existing object.
    Open,
    /// `FILE_CREATE`: create, failing if it exists.
    Create,
    /// `FILE_OPEN_IF`: open or create.
    OpenIf,
    /// `FILE_OVERWRITE`: open and truncate an existing file.
    Overwrite,
    /// `FILE_OVERWRITE_IF`: truncate or create.
    OverwriteIf,
}

impl Disposition {
    #[must_use]
    pub(crate) fn from_native(value: u32) -> Option<Self> {
        Some(match value {
            0 => Self::Supersede,
            1 => Self::Open,
            2 => Self::Create,
            3 => Self::OpenIf,
            4 => Self::Overwrite,
            5 => Self::OverwriteIf,
            _ => return None,
        })
    }

    /// Whether the disposition replaces the contents of an existing object.
    #[must_use]
    pub(crate) fn truncates(self) -> bool {
        matches!(self, Self::Supersede | Self::Overwrite | Self::OverwriteIf)
    }

    /// Whether the disposition creates an object that does not exist.
    #[must_use]
    pub fn creates(self) -> bool {
        !matches!(self, Self::Open | Self::Overwrite)
    }
}

/// A validated open request in the form `NtCreateFile` receives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenRequest {
    access: u32,
    share: u32,
    disposition: Disposition,
    options: u32,
    /// `TRUNCATE_EXISTING`, which `KernelBase` performs as an open followed by setting the
    /// end of file to zero (measured: it truncates a hidden file, which `FILE_OVERWRITE`
    /// refuses).
    truncate_after_open: bool,
}

impl OpenRequest {
    /// Validates native arguments the way the I/O manager does before any file system
    /// sees them.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] for arguments the I/O manager rejects.
    pub fn new(access: u32, share: u32, disposition: u32, options: u32) -> Result<Self, Error> {
        use self::{access as a, options as o};
        let disposition = Disposition::from_native(disposition).ok_or(Error::InvalidParameter)?;
        let both = |mask: u32| options & mask == mask;
        let invalid = both(o::DIRECTORY_FILE | o::NON_DIRECTORY_FILE)
            || both(o::SYNCHRONOUS_IO_ALERT | o::SYNCHRONOUS_IO_NONALERT)
            || (options & (o::SYNCHRONOUS_IO_ALERT | o::SYNCHRONOUS_IO_NONALERT) != 0
                && access & a::SYNCHRONIZE == 0)
            || (options & o::DIRECTORY_FILE != 0 && disposition.truncates())
            || (options & o::DELETE_ON_CLOSE != 0 && access & a::DELETE == 0);
        if invalid {
            return Err(Error::InvalidParameter);
        }
        Ok(Self {
            access,
            share,
            disposition,
            options,
            truncate_after_open: false,
        })
    }

    /// Converts `CreateFileW` arguments into the native request `KernelBase` issues, an open
    /// for `TRUNCATE_EXISTING`, which it then truncates. Attribute bits and `SECURITY_*` flags
    /// do not affect opening an existing object and are ignored.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidParameter`] for an unknown creation disposition, and for
    /// `TRUNCATE_EXISTING` without `GENERIC_WRITE` itself (`FILE_WRITE_DATA` or
    /// `GENERIC_ALL` do not satisfy `CreateFileW`).
    pub fn from_create_file(
        desired_access: u32,
        share_mode: u32,
        creation_disposition: u32,
        flags_and_attributes: u32,
    ) -> Result<Self, Error> {
        use self::{access as a, flags as f, options as o};
        let truncate_after_open = creation_disposition == creation::TRUNCATE_EXISTING;
        let disposition = match creation_disposition {
            creation::CREATE_NEW => 2,
            creation::CREATE_ALWAYS => 5,
            creation::OPEN_EXISTING => 1,
            creation::OPEN_ALWAYS => 3,
            creation::TRUNCATE_EXISTING if desired_access & a::GENERIC_WRITE != 0 => 1,
            _ => return Err(Error::InvalidParameter),
        };
        let mut access = desired_access | a::SYNCHRONIZE | a::FILE_READ_ATTRIBUTES;
        let mut options = 0;
        for (flag, option) in [
            (f::WRITE_THROUGH, o::WRITE_THROUGH),
            (f::NO_BUFFERING, o::NO_INTERMEDIATE_BUFFERING),
            (f::RANDOM_ACCESS, o::RANDOM_ACCESS),
            (f::SEQUENTIAL_SCAN, o::SEQUENTIAL_ONLY),
            (f::DELETE_ON_CLOSE, o::DELETE_ON_CLOSE),
            (f::BACKUP_SEMANTICS, o::OPEN_FOR_BACKUP_INTENT),
            (f::OPEN_REPARSE_POINT, o::OPEN_REPARSE_POINT),
            (f::OPEN_REQUIRING_OPLOCK, o::OPEN_REQUIRING_OPLOCK),
        ] {
            if flags_and_attributes & flag != 0 {
                options |= option;
            }
        }
        if flags_and_attributes & f::OVERLAPPED == 0 {
            options |= o::SYNCHRONOUS_IO_NONALERT;
        }
        if flags_and_attributes & f::BACKUP_SEMANTICS == 0 {
            options |= o::NON_DIRECTORY_FILE;
        }
        if flags_and_attributes & f::DELETE_ON_CLOSE != 0 {
            access |= a::DELETE;
        }
        Self::new(access, share_mode, disposition, options).map(|request| Self {
            truncate_after_open,
            ..request
        })
    }

    /// Requested access, possibly with generic rights.
    #[must_use]
    pub fn access(&self) -> u32 {
        self.access
    }

    #[must_use]
    pub(crate) fn share(&self) -> u32 {
        self.share
    }

    /// The create disposition.
    #[must_use]
    pub fn disposition(&self) -> Disposition {
        self.disposition
    }

    /// Whether the request replaces the contents of an existing object: by its disposition,
    /// or by the truncation `TRUNCATE_EXISTING` adds after the open.
    #[must_use]
    pub(crate) fn truncates(&self) -> bool {
        self.disposition.truncates() || self.truncate_after_open
    }

    pub(crate) fn truncates_after_open(&self) -> bool {
        self.truncate_after_open
    }

    #[must_use]
    pub(crate) fn options(&self) -> u32 {
        self.options
    }

    /// Whether I/O on the handle is synchronous, which package objects require.
    #[must_use]
    pub fn is_synchronous(&self) -> bool {
        self.options & (options::SYNCHRONOUS_IO_ALERT | options::SYNCHRONOUS_IO_NONALERT) != 0
    }

    pub(crate) fn has_option(&self, option: u32) -> bool {
        self.options & option != 0
    }
}

/// The error `CreateFileW` reports for a failed open: like [`Error::win32`], except that
/// an existing name reports `ERROR_FILE_EXISTS`.
#[must_use]
pub fn create_file_error(error: Error) -> Win32Error {
    match error {
        Error::ObjectNameCollision => Win32Error::FILE_EXISTS,
        _ => error.win32(),
    }
}

/// The last-error value `CreateFileW` leaves after opening an existing package object:
/// `ERROR_ALREADY_EXISTS` for `OPEN_ALWAYS` (and `CREATE_ALWAYS`, which never succeeds
/// on a package object), `ERROR_SUCCESS` otherwise.
#[must_use]
pub fn create_file_success(creation_disposition: u32) -> Win32Error {
    match creation_disposition {
        creation::OPEN_ALWAYS | creation::CREATE_ALWAYS => Win32Error::ALREADY_EXISTS,
        _ => Win32Error::SUCCESS,
    }
}

#[cfg(test)]
mod tests {
    use super::{access::*, *};

    #[test]
    fn native_validation_matches_the_io_manager() {
        // NtCreateFile on Windows 11 build 26300.
        let sync = options::SYNCHRONOUS_IO_NONALERT;
        let read = GENERIC_READ | SYNCHRONIZE;
        assert!(OpenRequest::new(read, 7, 1, sync).is_ok());
        let invalid = [
            (GENERIC_READ, 1, sync),
            (
                read,
                1,
                sync | options::DIRECTORY_FILE | options::NON_DIRECTORY_FILE,
            ),
            (read, 1, sync | options::SYNCHRONOUS_IO_ALERT),
            (read, 5, sync | options::DIRECTORY_FILE),
            (read, 4, sync | options::DIRECTORY_FILE),
            (read, 0, sync | options::DIRECTORY_FILE),
            (read, 1, sync | options::DELETE_ON_CLOSE),
            (read, 6, sync),
        ];
        for (access, disposition, options) in invalid {
            assert_eq!(
                OpenRequest::new(access, 7, disposition, options),
                Err(Error::InvalidParameter),
                "{access:#x} {disposition} {options:#x}"
            );
        }
        assert!(OpenRequest::new(GENERIC_READ, 7, 1, 0).is_ok());
    }

    #[test]
    fn create_file_conversion() {
        let request =
            OpenRequest::from_create_file(GENERIC_READ, 1, creation::OPEN_ALWAYS, 0).unwrap();
        assert_eq!(request.disposition(), Disposition::OpenIf);
        assert_eq!(
            request.access(),
            GENERIC_READ | SYNCHRONIZE | FILE_READ_ATTRIBUTES
        );
        assert_eq!(
            request.options(),
            options::SYNCHRONOUS_IO_NONALERT | options::NON_DIRECTORY_FILE
        );
        let directory = OpenRequest::from_create_file(
            0,
            7,
            creation::OPEN_EXISTING,
            flags::BACKUP_SEMANTICS | flags::OVERLAPPED,
        )
        .unwrap();
        assert_eq!(directory.options(), options::OPEN_FOR_BACKUP_INTENT);
        assert!(!directory.is_synchronous());
        let delete =
            OpenRequest::from_create_file(GENERIC_READ, 7, 3, flags::DELETE_ON_CLOSE).unwrap();
        assert_ne!(delete.access() & DELETE, 0);

        // CreateFileW on Windows 11 build 26300: TRUNCATE_EXISTING needs GENERIC_WRITE
        // itself; dispositions 0 and 6 are invalid.
        for (access, disposition) in [
            (GENERIC_READ, creation::TRUNCATE_EXISTING),
            (FILE_WRITE_DATA, creation::TRUNCATE_EXISTING),
            (GENERIC_ALL, creation::TRUNCATE_EXISTING),
            (GENERIC_READ, 0),
            (GENERIC_READ, 6),
        ] {
            assert_eq!(
                OpenRequest::from_create_file(access, 7, disposition, 0),
                Err(Error::InvalidParameter)
            );
        }
        let truncate =
            OpenRequest::from_create_file(GENERIC_WRITE, 7, creation::TRUNCATE_EXISTING, 0)
                .unwrap();
        assert_eq!(truncate.disposition(), Disposition::Open);
        assert!(truncate.truncates());
    }

    #[test]
    fn create_file_codes() {
        assert_eq!(
            create_file_error(Error::ObjectNameCollision),
            Win32Error::FILE_EXISTS
        );
        assert_eq!(
            create_file_error(Error::AccessDenied),
            Win32Error::ACCESS_DENIED
        );
        assert_eq!(
            create_file_success(creation::OPEN_ALWAYS),
            Win32Error::ALREADY_EXISTS
        );
        assert_eq!(
            create_file_success(creation::OPEN_EXISTING),
            Win32Error::SUCCESS
        );
    }

    #[test]
    fn generic_mapping() {
        assert_eq!(map_generic(GENERIC_READ), FILE_GENERIC_READ);
        assert_eq!(map_generic(GENERIC_EXECUTE) & FILE_EXECUTE, FILE_EXECUTE);
        assert_ne!(map_generic(GENERIC_WRITE) & MODIFYING, 0);
        assert_ne!(map_generic(GENERIC_ALL) & MODIFYING, 0);
        assert_eq!(map_generic(MAXIMUM_ALLOWED) & MODIFYING, 0);
    }
}
