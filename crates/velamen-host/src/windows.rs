use std::fs::{Metadata, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FileIdInfo,
    GetFileInformationByHandleEx,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, IsWow64Process2};

use crate::FileId;

pub(super) type Identifier = [u8; 16];

const FILE_ID_INFO_LEN: u32 = 24;
const _: () = assert!(size_of::<FILE_ID_INFO>() == FILE_ID_INFO_LEN as usize);

pub(crate) const fn from_metadata(_: &Metadata) -> Option<FileId> {
    None
}

pub(crate) fn file_id(path: &Path) -> io::Result<FileId> {
    let file = OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    let mut info = FILE_ID_INFO::default();
    // SAFETY: `file` stays open for the call, and `info` is a writable FILE_ID_INFO of the
    // size passed.
    let done = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&raw mut info).cast(),
            FILE_ID_INFO_LEN,
        )
    };
    if done == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(FileId {
        volume: info.VolumeSerialNumber,
        file: info.FileId.Identifier,
    })
}

pub(crate) fn native_machine() -> io::Result<u16> {
    // SAFETY: GetCurrentProcess has no preconditions.
    let process = unsafe { GetCurrentProcess() };
    let (mut process_machine, mut native_machine) = (0, 0);
    // SAFETY: `process` is valid and both pointers are writable.
    let done =
        unsafe { IsWow64Process2(process, &raw mut process_machine, &raw mut native_machine) };
    if done == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(native_machine)
}
