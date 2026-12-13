//! The Win32 error codes and `NTSTATUS` values the rule crates name; the runtime takes the others
//! from `windows-sys`.
#![forbid(unsafe_code)]

use std::fmt;

/// A Win32 error code, the value `GetLastError` reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Win32Error(pub u32);

impl Win32Error {
    /// `ERROR_SUCCESS`.
    pub const SUCCESS: Self = Self(0);
    /// `ERROR_INVALID_FUNCTION`.
    pub const INVALID_FUNCTION: Self = Self(1);
    /// `ERROR_FILE_NOT_FOUND`.
    pub const FILE_NOT_FOUND: Self = Self(2);
    /// `ERROR_PATH_NOT_FOUND`.
    pub const PATH_NOT_FOUND: Self = Self(3);
    /// `ERROR_ACCESS_DENIED`.
    pub const ACCESS_DENIED: Self = Self(5);
    /// `ERROR_NOT_ENOUGH_MEMORY`.
    pub const NOT_ENOUGH_MEMORY: Self = Self(8);
    /// `ERROR_NO_MORE_FILES`.
    pub const NO_MORE_FILES: Self = Self(18);
    /// `ERROR_SHARING_VIOLATION`.
    pub const SHARING_VIOLATION: Self = Self(32);
    /// `ERROR_LOCK_VIOLATION`.
    pub const LOCK_VIOLATION: Self = Self(33);
    /// `ERROR_HANDLE_EOF`.
    pub const HANDLE_EOF: Self = Self(38);
    /// `ERROR_NOT_SUPPORTED`.
    pub const NOT_SUPPORTED: Self = Self(50);
    /// `ERROR_FILE_EXISTS`.
    pub const FILE_EXISTS: Self = Self(80);
    /// `ERROR_INVALID_PARAMETER`.
    pub const INVALID_PARAMETER: Self = Self(87);
    /// `ERROR_INVALID_NAME`.
    pub const INVALID_NAME: Self = Self(123);
    /// `ERROR_MOD_NOT_FOUND`.
    pub const MOD_NOT_FOUND: Self = Self(126);
    /// `ERROR_PROC_NOT_FOUND`.
    pub const PROC_NOT_FOUND: Self = Self(127);
    /// `ERROR_DIR_NOT_EMPTY`.
    pub const DIR_NOT_EMPTY: Self = Self(145);
    /// `ERROR_NOT_LOCKED`.
    pub const NOT_LOCKED: Self = Self(158);
    /// `ERROR_INVALID_ORDINAL`.
    pub const INVALID_ORDINAL: Self = Self(182);
    /// `ERROR_ALREADY_EXISTS`.
    pub const ALREADY_EXISTS: Self = Self(183);
    /// `ERROR_BAD_EXE_FORMAT`.
    pub const BAD_EXE_FORMAT: Self = Self(193);
    /// `ERROR_DIRECTORY`.
    pub const DIRECTORY: Self = Self(267);
    /// `ERROR_INVALID_LOCK_RANGE`.
    pub const INVALID_LOCK_RANGE: Self = Self(307);
    /// `ERROR_FILE_INVALID`.
    pub const FILE_INVALID: Self = Self(1006);
    /// `ERROR_DLL_INIT_FAILED`.
    pub const DLL_INIT_FAILED: Self = Self(1114);
    /// `ERROR_MAPPED_ALIGNMENT`.
    pub const MAPPED_ALIGNMENT: Self = Self(1132);
    /// `ERROR_PRIVILEGE_NOT_HELD`.
    pub const PRIVILEGE_NOT_HELD: Self = Self(1314);

    /// `HRESULT_FROM_WIN32(error)`, as COM-style functions such as `CopyFile2` return it.
    #[must_use]
    pub const fn hresult(self) -> i32 {
        if self.0 == 0 {
            0
        } else {
            (0x8007_0000 | (self.0 & 0xFFFF)).cast_signed()
        }
    }
}

impl fmt::Display for Win32Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Win32 error {}", self.0)
    }
}

/// An `NTSTATUS` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NtStatus(pub u32);

impl NtStatus {
    /// `STATUS_SUCCESS`.
    pub const SUCCESS: Self = Self(0);
    /// `STATUS_NO_MORE_FILES`.
    pub const NO_MORE_FILES: Self = Self(0x8000_0006);
    /// `STATUS_INFO_LENGTH_MISMATCH`.
    pub const INFO_LENGTH_MISMATCH: Self = Self(0xC000_0004);
    /// `STATUS_INVALID_PARAMETER`.
    pub const INVALID_PARAMETER: Self = Self(0xC000_000D);
    /// `STATUS_NO_SUCH_FILE`.
    pub const NO_SUCH_FILE: Self = Self(0xC000_000F);
    /// `STATUS_INVALID_DEVICE_REQUEST`.
    pub const INVALID_DEVICE_REQUEST: Self = Self(0xC000_0010);
    /// `STATUS_END_OF_FILE`.
    pub const END_OF_FILE: Self = Self(0xC000_0011);
    /// `STATUS_INVALID_VIEW_SIZE`.
    pub const INVALID_VIEW_SIZE: Self = Self(0xC000_001F);
    /// `STATUS_ACCESS_DENIED`.
    pub const ACCESS_DENIED: Self = Self(0xC000_0022);
    /// `STATUS_OBJECT_NAME_INVALID`.
    pub const OBJECT_NAME_INVALID: Self = Self(0xC000_0033);
    /// `STATUS_OBJECT_NAME_NOT_FOUND`.
    pub const OBJECT_NAME_NOT_FOUND: Self = Self(0xC000_0034);
    /// `STATUS_OBJECT_NAME_COLLISION`.
    pub const OBJECT_NAME_COLLISION: Self = Self(0xC000_0035);
    /// `STATUS_OBJECT_PATH_NOT_FOUND`.
    pub const OBJECT_PATH_NOT_FOUND: Self = Self(0xC000_003A);
    /// `STATUS_SECTION_TOO_BIG`.
    pub const SECTION_TOO_BIG: Self = Self(0xC000_0040);
    /// `STATUS_SHARING_VIOLATION`.
    pub const SHARING_VIOLATION: Self = Self(0xC000_0043);
    /// `STATUS_FILE_LOCK_CONFLICT`.
    pub const FILE_LOCK_CONFLICT: Self = Self(0xC000_0054);
    /// `STATUS_LOCK_NOT_GRANTED`.
    pub const LOCK_NOT_GRANTED: Self = Self(0xC000_0055);
    /// `STATUS_PRIVILEGE_NOT_HELD`.
    pub const PRIVILEGE_NOT_HELD: Self = Self(0xC000_0061);
    /// `STATUS_RANGE_NOT_LOCKED`.
    pub const RANGE_NOT_LOCKED: Self = Self(0xC000_007E);
    /// `STATUS_FILE_IS_A_DIRECTORY`.
    pub const FILE_IS_A_DIRECTORY: Self = Self(0xC000_00BA);
    /// `STATUS_NOT_SUPPORTED`.
    pub const NOT_SUPPORTED: Self = Self(0xC000_00BB);
    /// `STATUS_DIRECTORY_NOT_EMPTY`.
    pub const DIRECTORY_NOT_EMPTY: Self = Self(0xC000_0101);
    /// `STATUS_NOT_A_DIRECTORY`.
    pub const NOT_A_DIRECTORY: Self = Self(0xC000_0103);
    /// `STATUS_MAPPED_FILE_SIZE_ZERO`.
    pub const MAPPED_FILE_SIZE_ZERO: Self = Self(0xC000_011E);
    /// `STATUS_INVALID_LOCK_RANGE`.
    pub const INVALID_LOCK_RANGE: Self = Self(0xC000_01A1);
    /// `STATUS_MAPPED_ALIGNMENT`.
    pub const MAPPED_ALIGNMENT: Self = Self(0xC000_0220);

    /// Whether the status is of the error severity (`NT_ERROR`).
    #[must_use]
    pub const fn is_error(self) -> bool {
        self.0 >> 30 == 3
    }

    /// `NTSTATUS_FROM_WIN32(error)`, which `RtlNtStatusToDosError` maps back to `error`.
    #[must_use]
    pub const fn from_win32(error: Win32Error) -> Self {
        if error.0 == 0 {
            Self::SUCCESS
        } else {
            Self(0xC007_0000 | (error.0 & 0xFFFF))
        }
    }
}

impl From<i32> for NtStatus {
    fn from(status: i32) -> Self {
        Self(status.cast_unsigned())
    }
}

impl From<NtStatus> for i32 {
    fn from(status: NtStatus) -> Self {
        status.0.cast_signed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_win32_error_travels_in_its_own_status() {
        assert_eq!(NtStatus::from_win32(Win32Error::SUCCESS), NtStatus::SUCCESS);
        assert_eq!(
            NtStatus::from_win32(Win32Error::SHARING_VIOLATION),
            NtStatus(0xC007_0020)
        );
        assert_eq!(NtStatus::from_win32(Win32Error(59)), NtStatus(0xC007_003B));
    }

    #[test]
    fn a_win32_error_travels_in_its_own_hresult() {
        assert_eq!(Win32Error::SUCCESS.hresult(), 0);
        // E_INVALIDARG and E_ACCESSDENIED.
        assert_eq!(
            Win32Error::INVALID_PARAMETER.hresult(),
            0x8007_0057_u32.cast_signed()
        );
        assert_eq!(
            Win32Error::ACCESS_DENIED.hresult(),
            0x8007_0005_u32.cast_signed()
        );
    }
}
