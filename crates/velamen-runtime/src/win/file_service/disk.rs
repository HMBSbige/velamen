//! The disk below the virtual root: whether a package directory is also a directory there, and
//! making it one when a request creates a name in it or opens it for asynchronous I/O.
//!
//! In the deployment every package directory is a directory on disk, so a new file, directory,
//! copy, move or link destination, or the current directory, may be put in it. A package
//! directory the disk lacks becomes one for such a request, and is merged from then on: the
//! runtime creates it and every package directory above it the disk lacks, below the product's
//! directory, with the package's spelling, the security the parent passes on, and the package
//! entry's attributes and creation time, so its own handles report what its path reports.
//! Windows then performs the request itself. Nothing else is ever created.
//!
//! Each directory is created in place, only where nothing has the name, with the entry's
//! attributes, and then given its creation time, so that a recursive watcher of the root sees
//! one new directory before what is created in it (measured on NTFS): a creation under a
//! temporary name and a rename show three more events, and setting a last write or access time
//! shows a change to watchers of those times. Its last write time is that of its creation,
//! which a write into it updates anyway, and no write into it by its name is ever followed by
//! a time being set. NTFS gives a new directory its parent's `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`
//! whatever is asked, so the attributes are set again with the time: a watcher of attributes
//! sees a change only where the package's differs (measured). Neither can be given at creation,
//! so another process may see the directory without them for a moment, and a process that ends
//! in between leaves it so. Nothing repairs it later: such a directory cannot be told from one
//! changed since.

use std::ptr;
use std::sync::PoisonError;

use velamen_format::Entry;
use velamen_path::units::{DOT, STAR};
use velamen_path::{eq_ignore_case, join};
use velamen_vfs::{
    EntryInfo, Error, PackageDirectory, Resolution, Verdict, access, options, share,
};
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_BASIC_INFORMATION, FILE_CREATE, FILE_OPEN, FileBasicInformation,
};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, HANDLE, INVALID_HANDLE_VALUE,
    STATUS_OBJECT_NAME_COLLISION,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FindExInfoBasic, FindExSearchNameMatch,
    WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::core::NTSTATUS;

use super::{FileError, FileService, counted_string, object_attributes, size_of_u32};
use crate::win::hook::abi::last_error;
use crate::win::query::{DiskDirectory, units_before_nul};
use crate::win::sys::files::{
    FindClose, FindFirstFileExW, FindNextFileW, GetFileAttributesW, NtClose, NtCreateFile,
    NtQueryAttributesFile, NtSetInformationFile,
};
use crate::win::wide::terminated;

pub(super) enum DiskState {
    /// A directory, with these attributes.
    Directory(u32),
    Absent,
    Error,
}

pub(super) fn disk_directory(path: &[u16]) -> DiskState {
    let wide = terminated(path);
    // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives the call.
    let attributes = unsafe { GetFileAttributesW::call(wide.as_ptr()) };
    if attributes == u32::MAX {
        return match last_error() {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => DiskState::Absent,
            _ => DiskState::Error,
        };
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        DiskState::Directory(attributes)
    } else {
        // The package entry wins the name; a disk file at the same path is shadowed.
        DiskState::Absent
    }
}

/// The long name of the entry that the directory `directory` holds on disk under the 8.3 name
/// `short`, as the [`velamen_vfs::LongName`] of the view: a name without wildcards finds an
/// entry by either name.
pub(super) fn long_name(directory: &[u16], short: &[u16]) -> Option<Vec<u16>> {
    let mut data = WIN32_FIND_DATAW::default();
    let mut pattern = join(directory, short);
    pattern.push(0);
    let search = find_first(&pattern, &mut data)?;
    // SAFETY: the search is open, and nothing else has it.
    let _ = unsafe { FindClose::call(search) };
    let name = units_before_nul(&data.cFileName);
    (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 && !eq_ignore_case(name, short))
        .then(|| name.to_vec())
}

/// The original `FindFirstFileExW` of the NUL-terminated `pattern` at the basic level; `None`
/// when it fails.
fn find_first(pattern: &[u16], data: &mut WIN32_FIND_DATAW) -> Option<HANDLE> {
    debug_assert_eq!(pattern.last(), Some(&0));
    // SAFETY: the pattern is NUL-terminated and the data is the level's structure.
    let search = unsafe {
        FindFirstFileExW::call(
            pattern.as_ptr(),
            FindExInfoBasic,
            ptr::from_mut(data).cast(),
            FindExSearchNameMatch,
            ptr::null(),
            0,
        )
    };
    (!search.is_null() && search != INVALID_HANDLE_VALUE).then_some(search)
}

impl FileService {
    /// The extended-length path of a package entry on disk.
    pub(super) fn disk_path(&self, entry: &Entry<'_>) -> Vec<u16> {
        join(
            &self.vfs.root().directory().to_extended_length(),
            &entry.path(),
        )
    }

    /// The path of a package entry on disk in the object manager's namespace.
    pub(super) fn nt_path(&self, entry: &Entry<'_>) -> Vec<u16> {
        join(&self.root_name, &entry.path())
    }

    /// Whether the package directory `entry` is a directory on disk too. Windows answers for
    /// one that cannot be queried.
    pub(super) fn has_directory(&self, entry: &Entry<'_>) -> bool {
        !matches!(disk_directory(&self.disk_path(entry)), DiskState::Absent)
    }

    pub(super) fn has_disk_entries(&self, entry: &Entry<'_>) -> bool {
        let mut data = WIN32_FIND_DATAW::default();
        let pattern = join(&self.disk_path(entry), &[STAR, 0]);
        let Some(search) = find_first(&pattern, &mut data) else {
            return false;
        };
        let found = loop {
            if !matches!(units_before_nul(&data.cFileName), [DOT] | [DOT, DOT]) {
                break true;
            }
            // SAFETY: the search is open and the data writable.
            if unsafe { FindNextFileW::call(search, &raw mut data) } == 0 {
                break false;
            }
        };
        // SAFETY: the search is open, and nothing else has it.
        let _ = unsafe { FindClose::call(search) };
        found
    }

    /// The metadata of a package-only directory handle: once a request has made the directory
    /// one on disk, its attributes and times are the real directory's, as for the handles
    /// opened since.
    pub(super) fn directory_info(&self, directory: &PackageDirectory<'_>) -> EntryInfo {
        let mut info = directory.info();
        let path = self.nt_path(&directory.entry());
        let Ok(name) = counted_string(&path) else {
            return info;
        };
        let attributes = object_attributes(&name);
        let mut basic = FILE_BASIC_INFORMATION::default();
        // SAFETY: the attributes name a counted string that outlives the call, and the
        // structure is writable.
        let status = unsafe { NtQueryAttributesFile::call(&raw const attributes, &raw mut basic) };
        // The package directory wins the name over a disk file.
        if status >= 0 && basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            info.attributes = basic.FileAttributes;
            info.creation_time = basic.CreationTime.cast_unsigned();
            info.last_access_time = basic.LastAccessTime.cast_unsigned();
            info.last_write_time = basic.LastWriteTime.cast_unsigned();
            info.change_time = basic.ChangeTime.cast_unsigned();
        }
        info
    }

    /// A handle that lists the package directory `entry` on disk, where a request made it a
    /// directory.
    pub(super) fn open_disk_directory(&self, entry: &Entry<'_>) -> Option<DiskDirectory> {
        if !matches!(
            disk_directory(&self.disk_path(entry)),
            DiskState::Directory(_)
        ) {
            return None;
        }
        let handle = create_disk_directory(
            &self.nt_path(entry),
            access::FILE_READ_DATA | access::SYNCHRONIZE,
            FILE_OPEN,
            0,
        )
        .ok()?;
        // SAFETY: the open returned the handle, and nothing else has it.
        Some(unsafe { DiskDirectory::new(handle) })
    }

    /// The verdict on a request that creates nothing: a name the package lacks is the disk's
    /// where its package directory is a directory on disk.
    pub(crate) fn decide<T>(&self, resolution: Resolution<'static, T>) -> Verdict<T> {
        match resolution {
            Resolution::Decided(verdict) => verdict,
            Resolution::Missed(miss) if self.has_directory(&miss.directory()) => {
                Verdict::PassThrough
            }
            Resolution::Missed(miss) => Verdict::Fail(miss.error()),
        }
    }

    /// [`Self::decide`] for a request that creates its target where it `creates` is set: a new
    /// name directly in a package directory makes that a directory on disk first, so Windows
    /// creates the name there.
    pub(crate) fn decide_creating<T>(
        &self,
        resolution: Resolution<'static, T>,
        creates: bool,
    ) -> Result<Verdict<T>, FileError> {
        match resolution {
            Resolution::Missed(miss) if creates && miss.names_child() => self
                .materialize(miss.directory())
                .map(|()| Verdict::PassThrough),
            other => Ok(self.decide(other)),
        }
    }

    /// Makes the package directory `entry` a directory on disk, creating the package
    /// directories from the deepest one the disk has. Creations are serialized, so a second
    /// request finds the directories complete.
    pub(crate) fn materialize(&self, entry: Entry<'static>) -> Result<(), FileError> {
        let _serial = self
            .materializing
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut missing = Vec::new();
        let mut current = Some(entry);
        while let Some(directory) = current {
            if !matches!(
                disk_directory(&self.disk_path(&directory)),
                DiskState::Absent
            ) {
                break;
            }
            missing.push(directory);
            current = directory.parent();
        }
        missing
            .iter()
            .rev()
            .try_for_each(|directory| self.create_directory(directory))
    }

    fn create_directory(&self, entry: &Entry<'_>) -> Result<(), FileError> {
        let attributes = entry.attributes();
        let created = create_disk_directory(
            &self.nt_path(entry),
            access::FILE_WRITE_ATTRIBUTES | access::SYNCHRONIZE,
            FILE_CREATE,
            attributes,
        );
        let handle = match created {
            Ok(handle) => handle,
            Err(STATUS_OBJECT_NAME_COLLISION) => {
                return match disk_directory(&self.disk_path(entry)) {
                    // Another thread or process created it meanwhile.
                    DiskState::Directory(_) => Ok(()),
                    // A disk file that the package directory shadows holds the name.
                    DiskState::Absent | DiskState::Error => {
                        Err(FileError::Vfs(Error::AccessDenied))
                    }
                };
            }
            Err(status) => return Err(FileError::Status(status.into())),
        };
        let basic = FILE_BASIC_INFORMATION {
            CreationTime: EntryInfo::of(entry).creation_time.cast_signed(),
            // Zero would keep what the directory inherited.
            FileAttributes: attributes | FILE_ATTRIBUTE_DIRECTORY,
            ..FILE_BASIC_INFORMATION::default()
        };
        // SAFETY: the structure is the class's, readable for its size. A failure leaves the
        // directory with the time of its creation.
        let _ = unsafe { set_information(handle, &basic, FileBasicInformation) };
        // SAFETY: the create returned the handle, and nothing else has it.
        let _ = unsafe { NtClose::call(handle) };
        Ok(())
    }
}

/// Opens or creates the directory of the native name `name`, a new one with `attributes`;
/// without a security descriptor it gets the security its parent passes on.
fn create_disk_directory(
    name: &[u16],
    rights: u32,
    disposition: u32,
    attributes: u32,
) -> Result<HANDLE, NTSTATUS> {
    let name = counted_string(name).map_err(NTSTATUS::from)?;
    let object = object_attributes(&name);
    let mut block = IO_STATUS_BLOCK::default();
    let mut handle = ptr::null_mut();
    // SAFETY: the object attributes name a counted string that outlives the call, and the
    // handle and status block are writable.
    let status = unsafe {
        NtCreateFile::call(
            &raw mut handle,
            rights,
            &raw const object,
            &raw mut block,
            ptr::null(),
            attributes,
            share::READ | share::WRITE | share::DELETE,
            disposition,
            options::DIRECTORY_FILE | options::SYNCHRONOUS_IO_NONALERT,
            ptr::null(),
            0,
        )
    };
    if status < 0 { Err(status) } else { Ok(handle) }
}

/// # Safety
///
/// `T` must be the structure of `class`.
unsafe fn set_information<T>(handle: HANDLE, information: &T, class: i32) -> i32 {
    let mut block = IO_STATUS_BLOCK::default();
    // SAFETY: the handle is open, and the caller's `T` is the class's structure, readable for
    // its size.
    unsafe {
        NtSetInformationFile::call(
            handle,
            &raw mut block,
            ptr::from_ref(information).cast(),
            size_of_u32::<T>(),
            class,
        )
    }
}
