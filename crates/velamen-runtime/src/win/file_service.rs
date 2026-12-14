//! Pairs the `velamen-vfs` file rules with what only Windows can answer. It never calls a
//! hooked entry: its own I/O goes to the originals in `sys`.
//!
//! A merged directory keeps the real handle Windows opened and is recorded so relative opens
//! still see package children. A name the package lacks in a package directory is the disk's
//! where that directory is on disk, and missing where it is not; the `disk` module creates it
//! on disk for the requests that need it.

use std::borrow::Cow;
use std::ffi::c_void;
use std::fmt;
use std::fs::File;
use std::io;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use velamen_format::Directory;
#[cfg(target_arch = "x86_64")]
use velamen_format::{EntryKind, Lookup};
use velamen_path::units::{BACKSLASH, QUESTION};
use velamen_path::{
    CurrentDirectories, FullPath, Namespace, PathKind, Placement, VirtualRoot, directory_part,
    full_path, join,
};
use velamen_status::{NtStatus, Win32Error};
use velamen_vfs::{
    Base, DirectoryCandidate, EntryInfo, Error, FileObject, LockRange, Modification, OpenRequest,
    Opened, PackageDirectory, ReadOffset, Resolution, SearchDirectory, Target, Verdict, Vfs,
    access, create_file_error, options, share,
};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{FILE_OPEN, FileModeInformation};
use windows_sys::Win32::Foundation::{
    DUPLICATE_CLOSE_SOURCE, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_FUNCTION,
    ERROR_INVALID_HANDLE, HANDLE, OBJ_CASE_INSENSITIVE, RtlNtStatusToDosError, STATUS_FILE_INVALID,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_HANDLE, STATUS_NAME_TOO_LONG,
    STATUS_UNEXPECTED_IO_ERROR, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_TYPE_DISK, FINDEX_INFO_LEVELS, GetFullPathNameW, GetLongPathNameW,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::core::NTSTATUS;

use super::handle::{DuplicateRequest, HandleTable, Lease, OpenObject, PublishError, same_process};
use super::hook::abi::last_error;
use super::outcome::Outcome;
use super::query::{DirectoryQuery, DirectoryState, FindSearch, FindTable};
use super::section::SectionTable;
use super::sys::{
    self,
    files::{
        CloseHandle, GetShortPathNameW, NtClose, NtOpenFile, NtQueryInformationByName,
        NtQueryInformationFile,
    },
};
use crate::mapping::MapError;
use crate::package::{LoadError, PackageFile, PackageReader, ReadError};

mod binary_type;
mod copy;
mod disk;
mod links;
mod names;
mod new_names;
mod placement;
mod sections;
mod unbuffered;

pub(crate) use copy::{Action, CopyFlags, CopyFunction, Phase, Progress, Report, Step};
use disk::{DiskState, disk_directory, long_name};
pub(crate) use links::ById;
pub(crate) use new_names::{NAME_LENGTH, NewName, rename_information};
use placement::DiskRoot;
pub(crate) use sections::SectionRequest;

/// `FILE_OPENED`, as `IoStatusBlock.Information` holds it.
pub const FILE_OPENED: usize = windows_sys::Win32::System::WindowsProgramming::FILE_OPENED as usize;
/// `\??\`, the object manager's prefix for drive and UNC paths.
const NT_PREFIX: [u16; 4] = [BACKSLASH, QUESTION, QUESTION, BACKSLASH];
const NUL: u16 = 0;
/// A control character, which no name may hold either.
const INVALID_IN_NAME: u16 = 0x1;

#[derive(Debug)]
pub(crate) enum Open {
    Handle(HANDLE),
    /// The entry has Windows open the real directory, then calls
    /// [`FileService::attach_merged`].
    Merged(MergedDirectory),
}

/// What a native request names relative to a package directory handle, on disk: the directory
/// is merged now, so Windows answers for a name the package lacks, by its absolute native
/// name, as the handle has no real directory behind it.
#[derive(Debug)]
pub(crate) struct DiskName(Vec<u16>);

impl DiskName {
    pub(crate) fn into_units(self) -> Vec<u16> {
        self.0
    }
}

/// The answer to a native request by name.
#[derive(Debug)]
pub(crate) enum Answer<T> {
    Package(T),
    /// The entry has Windows answer the request by this name instead.
    Disk(DiskName),
}

#[derive(Debug)]
pub struct MergedDirectory {
    directory: Directory<'static>,
    path: Arc<[u16]>,
    root: Arc<[u16]>,
    /// The absolute native name Windows opens the directory by, in place of a name relative
    /// to a package directory handle.
    disk_name: Option<DiskName>,
}

impl MergedDirectory {
    fn new(directory: Directory<'static>, path: Arc<[u16]>, root: Arc<[u16]>) -> Self {
        Self {
            directory,
            path,
            root,
            disk_name: None,
        }
    }

    /// The name the entry has Windows open the directory by instead of the caller's.
    pub(crate) fn take_disk_name(&mut self) -> Option<DiskName> {
        self.disk_name.take()
    }
}

#[derive(Debug)]
pub enum FileError {
    Vfs(Error),
    Io(io::Error),
    /// A native call on the disk failed.
    Status(NtStatus),
    /// The backing ended inside the package after it was loaded.
    Truncated,
    /// A package object did not belong to this service.
    Internal,
    OutOfMemory,
}

impl FileError {
    #[must_use]
    pub fn win32(&self) -> Win32Error {
        match self {
            Self::Vfs(error) => error.win32(),
            Self::Io(error) => Win32Error(
                error
                    .raw_os_error()
                    .map_or(ERROR_INVALID_FUNCTION, i32::cast_unsigned),
            ),
            // SAFETY: the function only translates the value.
            Self::Status(status) => Win32Error(unsafe { RtlNtStatusToDosError((*status).into()) }),
            Self::Truncated => Win32Error::FILE_INVALID,
            Self::Internal => Win32Error(ERROR_INVALID_HANDLE),
            Self::OutOfMemory => Win32Error::NOT_ENOUGH_MEMORY,
        }
    }

    #[must_use]
    pub fn nt_status(&self) -> NtStatus {
        match self {
            Self::Vfs(error) => error.nt_status(),
            Self::OutOfMemory => STATUS_INSUFFICIENT_RESOURCES.into(),
            Self::Io(error) => error
                .raw_os_error()
                .map_or(STATUS_UNEXPECTED_IO_ERROR.into(), |code| {
                    NtStatus::from_win32(Win32Error(code.cast_unsigned()))
                }),
            Self::Status(status) => *status,
            Self::Truncated => STATUS_FILE_INVALID.into(),
            Self::Internal => STATUS_INVALID_HANDLE.into(),
        }
    }
}

impl From<Error> for FileError {
    fn from(error: Error) -> Self {
        Self::Vfs(error)
    }
}

impl From<ReadError> for FileError {
    fn from(error: ReadError) -> Self {
        match error {
            ReadError::Vfs(error) => Self::Vfs(error),
            ReadError::Io(error) => Self::Io(error),
            ReadError::BackingTruncated => Self::Truncated,
            ReadError::NoFile(_) | ReadError::ForeignEntry => Self::Internal,
        }
    }
}

impl From<MapError> for FileError {
    fn from(error: MapError) -> Self {
        match error {
            MapError::Vfs(error) => Self::Vfs(error),
            MapError::ForeignEntry => Self::Internal,
            MapError::Io(error) => Self::Io(error),
            MapError::Status(status) => Self::Status(status),
        }
    }
}

impl From<PublishError> for FileError {
    fn from(error: PublishError) -> Self {
        match error {
            PublishError::Io(error) => Self::Io(error),
            PublishError::OutOfMemory => Self::OutOfMemory,
        }
    }
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vfs(error) => error.fmt(f),
            Self::Io(error) => write!(f, "the backing failed: {error}"),
            Self::Status(status) => write!(f, "the file system failed with {:#010x}", status.0),
            Self::Truncated => f.write_str("the backing was truncated after loading the package"),
            Self::Internal => f.write_str("the package object belongs to another view"),
            Self::OutOfMemory => f.write_str("not enough memory for a package handle"),
        }
    }
}

impl std::error::Error for FileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Vfs(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Status(_) | Self::Truncated | Self::Internal | Self::OutOfMemory => None,
        }
    }
}

pub struct FileService {
    reader: PackageReader<'static, File>,
    vfs: &'static Vfs<'static>,
    /// The virtual root in the object manager's namespace.
    root_name: Arc<[u16]>,
    /// The same without the 8.3 aliases its path may use, queried on first use.
    long_root_name: OnceLock<Arc<[u16]>>,
    table: HandleTable,
    sections: SectionTable,
    find: FindTable,
    /// Serializes creating package directories on disk.
    materializing: Mutex<()>,
    /// Queried on first use; `None` when the file system cannot name the root.
    disk_root: OnceLock<Option<DiskRoot>>,
    /// Queried at the first request on an unbuffered open that needs it.
    unbuffered: OnceLock<unbuffered::Unbuffered>,
}

static PACKAGE: OnceLock<PackageFile<File>> = OnceLock::new();
static VIEW: OnceLock<Vfs<'static>> = OnceLock::new();
static SERVICE: OnceLock<FileService> = OnceLock::new();
static PUBLISHED: AtomicBool = AtomicBool::new(false);

impl FileService {
    /// Mounts `package` at `root` for the rest of the process. The package, its view and the
    /// service live in never-freed statics: package objects borrow them and hooks may still
    /// reach them while the process ends.
    ///
    /// # Errors
    ///
    /// [`MountError::AlreadyMounted`] after any earlier mount, even a failed one;
    /// [`MountError::Load`] when the package cannot be mounted.
    pub fn mount(
        package: PackageFile<File>,
        root: VirtualRoot,
        volume_serial: u32,
    ) -> Result<&'static Self, MountError> {
        PACKAGE
            .set(package)
            .map_err(|_| MountError::AlreadyMounted)?;
        let package = PACKAGE.get().ok_or(MountError::AlreadyMounted)?;
        let reader = package.mount().map_err(MountError::Load)?;
        let view = VIEW.get_or_init(|| {
            Vfs::new(
                *reader.index(),
                with_system_spellings(root),
                volume_serial,
                long_name,
            )
        });
        Ok(SERVICE.get_or_init(|| Self {
            reader,
            vfs: view,
            root_name: Arc::from(nt_name(view.root().directory())),
            long_root_name: OnceLock::new(),
            table: HandleTable::default(),
            sections: SectionTable::default(),
            find: FindTable::default(),
            materializing: Mutex::new(()),
            disk_root: OnceLock::new(),
            unbuffered: OnceLock::new(),
        }))
    }

    /// `None` while the hooks do not publish the service.
    #[must_use]
    pub fn current() -> Option<&'static Self> {
        if PUBLISHED.load(Ordering::Acquire) {
            SERVICE.get()
        } else {
            None
        }
    }

    pub(crate) fn set_published(published: bool) {
        PUBLISHED.store(published, Ordering::Release);
    }

    /// Takes and releases a lease, so it also proves the kernel object is still the one
    /// recorded.
    #[must_use]
    pub(crate) fn owns(&self, handle: HANDLE) -> bool {
        self.table.lookup(handle).is_some()
    }

    /// The package file or package-only directory `handle` names, held for one request;
    /// `None` for any other handle, merged directories included, which Windows answers.
    #[must_use]
    pub(crate) fn package_object(&self, handle: HANDLE) -> Option<Lease> {
        self.table
            .lookup(handle)
            .filter(|lease| lease.object().merged().is_none())
    }

    /// Whether `handle` is open for synchronous I/O, as every package handle is; a merged
    /// directory asks Windows. `false` for a handle that is not the package's.
    #[must_use]
    pub(crate) fn is_synchronous(&self, handle: HANDLE) -> bool {
        let Some(lease) = self.table.lookup(handle) else {
            return false;
        };
        if lease.object().merged().is_none() {
            return true;
        }
        // SAFETY: the handle is the merged directory's live real handle, and the class's
        // structure is one `u32`.
        let mode = unsafe {
            query_information::<u32>(NtQueryInformationFile::call, handle, FileModeInformation)
        };
        mode.is_ok_and(|mode| {
            mode & (options::SYNCHRONOUS_IO_ALERT | options::SYNCHRONOUS_IO_NONALERT) != 0
        })
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn index(&self) -> velamen_format::Index<'static> {
        *self.reader.index()
    }

    pub(crate) fn reader(&self) -> &PackageReader<'static, File> {
        &self.reader
    }

    pub(crate) fn resolve(&self, path: &[u16]) -> Verdict<Target<'static>> {
        self.decide(self.vfs.resolve(path, &WindowsDirectories::new()))
    }

    pub(crate) fn root(&self) -> &VirtualRoot {
        self.vfs.root()
    }

    /// `logical` is root-relative.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn module_bytes(&self, logical: &[u16]) -> Option<Vec<u8>> {
        let Lookup::Entry(entry) = self.reader.index().find(logical) else {
            return None;
        };
        if entry.kind() != EntryKind::File || !entry.is_module() {
            return None;
        }
        let size = usize::try_from(entry.size()).ok()?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).ok()?;
        bytes.resize(size, 0);
        let read = self.reader.read_at(entry.id(), 0, &mut bytes).ok()?;
        (read == size).then_some(bytes)
    }

    /// The metadata `GetFileAttributes[Ex]` reports for a path.
    #[must_use]
    pub(crate) fn attributes(&self, path: &[u16]) -> Verdict<EntryInfo> {
        self.resolve(path).and_then(|target| self.path_info(target))
    }

    /// What a path query reports for `target`. Windows answers for the root, and for a package
    /// directory that is a directory on disk too, whose times change as names are created in
    /// it: its handles and its parent's listing report the real directory as well.
    fn path_info(&self, target: Target<'static>) -> Verdict<EntryInfo> {
        match target {
            Target::Directory(entry) if self.has_directory(&entry) => Verdict::PassThrough,
            target => target.info(),
        }
    }

    /// Whether `path` names an object of the merged view, as ntdll's existence check reads
    /// the status of a path query: a query the object refuses counts when `busy` does. `None`
    /// when Windows answers for the path.
    #[must_use]
    pub(crate) fn exists(&self, path: &[u16], busy: bool) -> Option<bool> {
        match self.attributes(path) {
            Verdict::PassThrough => None,
            Verdict::Package(_) => Some(true),
            Verdict::Fail(error) => {
                Some(busy && matches!(error, Error::AccessDenied | Error::SharingViolation))
            }
        }
    }

    #[must_use]
    pub(crate) fn info(&self, handle: HANDLE) -> Outcome<EntryInfo, FileError> {
        let Some(lease) = self.package_object(handle) else {
            return Outcome::PassThrough;
        };
        self.object_info(&lease).into()
    }

    pub(crate) fn object_info(&self, lease: &Lease) -> Result<EntryInfo, FileError> {
        let object = lease.object();
        if let Some(file) = object.file() {
            return Ok(file.info());
        }
        object
            .directory()
            .map(|directory| self.directory_info(directory))
            .ok_or(FileError::Internal)
    }

    #[must_use]
    pub(crate) fn volume_serial(&self) -> u32 {
        self.vfs.volume_serial()
    }

    #[must_use]
    pub(crate) fn is_package_object(&self, handle: HANDLE) -> bool {
        self.package_object(handle).is_some()
    }

    /// Whether `handle` names what only this process can read: a package file or package-only
    /// directory, or a mapping of a package file.
    #[must_use]
    pub(crate) fn is_process_local(&self, handle: HANDLE) -> bool {
        self.sections.owns(handle) || self.is_package_object(handle)
    }

    /// The length of the physical prefix of `path` that `GetShortPathName` may shorten.
    #[must_use]
    pub(crate) fn short_path(&self, path: &[u16]) -> Verdict<usize> {
        self.decide(self.vfs.short_path(path, &WindowsDirectories::new()))
    }

    /// `Ok` means Windows performs it unchanged. A modification that creates its name in a
    /// package directory makes that a directory on disk first.
    pub(crate) fn check_modification(
        &self,
        path: &[u16],
        modification: Modification,
    ) -> Result<(), FileError> {
        let resolution = self.vfs.resolve(path, &WindowsDirectories::new());
        let verdict = self.decide_creating(resolution, modification.creates())?;
        // A package directory on disk reports the real directory's attributes, and holds what
        // the disk adds.
        if modification == Modification::RemoveDirectory
            && let Verdict::Package(Target::Directory(entry)) = verdict
            && let DiskState::Directory(attributes) = disk_directory(&self.disk_path(&entry))
        {
            let error = Modification::remove_directory_error(attributes, || {
                entry
                    .as_directory()
                    .is_none_or(|directory| directory.is_empty())
                    && !self.has_disk_entries(&entry)
            });
            return Err(FileError::Vfs(error));
        }
        modification.check(verdict).map_err(FileError::Vfs)
    }

    /// Answers a directory query of a package or merged directory: the status and the
    /// `IoStatusBlock.Information` value. The scan is created on first use and shared by
    /// every duplicate of the open; a detached query (`SL_NO_CURSOR_UPDATE`) runs a scan of
    /// its own, still under the open's lock, because a merged directory reads the disk
    /// through the one file object all its handles share. A package directory that a request
    /// has made a directory on disk since it was opened lists as merged from the call that
    /// starts or restarts its listing.
    pub(crate) fn query_directory(
        &self,
        handle: HANDLE,
        query: &DirectoryQuery<'_>,
        buffer: &mut [u8],
    ) -> Outcome<(NtStatus, usize), NtStatus> {
        let Some(lease) = self.table.lookup(handle) else {
            return Outcome::PassThrough;
        };
        let object = lease.object();
        let Some(slot) = object.directory_state() else {
            // What NTFS answers for a directory query of a file.
            return Outcome::Fail(NtStatus::INVALID_PARAMETER);
        };
        let mut guard = slot.lock().unwrap_or_else(PoisonError::into_inner);
        let mut detached;
        let state = if query.detached() {
            detached = Self::directory_state(object);
            detached.as_mut()
        } else {
            if guard.is_none() {
                *guard = Self::directory_state(object);
            }
            guard.as_mut()
        };
        let Some(state) = state else {
            return Outcome::Fail(FileError::Internal.nt_status());
        };
        if state.starts_package_only(query)
            && let Some(directory) = object.directory()
            && let Some(disk) = self.open_disk_directory(&directory.entry())
        {
            state.adopt_disk(disk);
        }
        state.query(handle, query, buffer).into()
    }

    fn directory_state(object: &OpenObject) -> Option<DirectoryState> {
        if let Some((directory, _)) = object.merged() {
            Some(DirectoryState::merged(*directory))
        } else {
            DirectoryState::package_only(object.directory()?.entry())
        }
    }

    /// `level` and `flags` are those of `FindFirstFileExW`.
    pub(crate) fn plan_find(
        &self,
        path: &[u16],
        level: FINDEX_INFO_LEVELS,
        flags: u32,
    ) -> Outcome<FindSearch, Win32Error> {
        let directories = WindowsDirectories::new();
        let search = match self.decide(self.vfs.find(path, &directories)) {
            Verdict::PassThrough => return Outcome::PassThrough,
            Verdict::Fail(error) => return Outcome::Fail(error.win32()),
            Verdict::Package(search) => search,
        };
        let Ok(full) = full_path(path, &directories) else {
            return Outcome::PassThrough;
        };
        let on_disk = match search.directory {
            SearchDirectory::Root(_) => true,
            SearchDirectory::Directory(_) => {
                let Some(parent) = full.parent() else {
                    return Outcome::PassThrough;
                };
                match disk_directory(&parent.to_extended_length()) {
                    DiskState::Directory(_) => true,
                    DiskState::Absent => false,
                    DiskState::Error => return Outcome::PassThrough,
                }
            }
        };
        // The disk search gets the caller's own spelling, so Win32 transformations such as
        // the trailing dot in `*.` happen in the original.
        FindSearch::new(search, on_disk, path, level, flags)
            .map_err(Win32Error)
            .into()
    }

    pub(crate) fn install_find(&self, search: FindSearch) -> Result<usize, FileError> {
        self.find
            .insert(search)
            .map_err(|()| FileError::OutOfMemory)
    }

    /// `None` for a token that is no search of the service's.
    pub(crate) fn with_find<T>(
        &self,
        token: usize,
        run: impl FnOnce(&mut FindSearch) -> T,
    ) -> Option<T> {
        self.find.with(token, run)
    }

    /// Whether `token` was a search of the service's, which is now closed.
    pub(crate) fn close_find(&self, token: usize) -> bool {
        self.find.close(token)
    }

    #[must_use]
    pub(crate) fn create_file(
        &self,
        path: &[u16],
        desired_access: u32,
        share_mode: u32,
        creation_disposition: u32,
        flags_and_attributes: u32,
    ) -> Outcome<Open, Win32Error> {
        let dirs = WindowsDirectories::new();
        let Ok(full) = full_path(path, &dirs) else {
            return Outcome::PassThrough;
        };
        if full.namespace() == Namespace::Device {
            self.prepare_device_directory(path, &dirs);
            return Outcome::PassThrough;
        }
        let resolution = self.vfs.resolve_full(&full);
        if matches!(resolution, Resolution::Decided(Verdict::PassThrough)) {
            return Outcome::PassThrough;
        }
        let request = match OpenRequest::from_create_file(
            desired_access,
            share_mode,
            creation_disposition,
            flags_and_attributes,
        ) {
            Ok(request) => request,
            Err(error) => return Outcome::Fail(create_file_error(error)),
        };
        match self.decide_creating(resolution, request.disposition().creates()) {
            Err(error) => Outcome::Fail(create_file_failure(error)),
            Ok(Verdict::PassThrough) => Outcome::PassThrough,
            Ok(Verdict::Fail(error)) => Outcome::Fail(create_file_error(error)),
            Ok(Verdict::Package(target)) => self
                .open_target(
                    target,
                    &request,
                    &self.spelled_root(&full),
                    DiskPath::Full(&full),
                )
                .map_fail(create_file_failure),
        }
    }

    /// Readies `path` for an open that Windows performs through `NtCreateFile`, as
    /// `CreateFile2` does: ntdll checks the directory of a DOS device name itself, which the
    /// hooks do not see.
    pub(crate) fn prepare_device_name(&self, path: &[u16]) {
        let dirs = WindowsDirectories::new();
        if full_path(path, &dirs).is_ok_and(|full| full.namespace() == Namespace::Device) {
            self.prepare_device_directory(path, &dirs);
        }
    }

    /// ntdll makes a DOS device name such as `dir\NUL` the device only where `dir` exists
    /// (measured with `RtlGetFullPathName_UstrEx`), as every directory of the deployment does:
    /// a package directory it names becomes a directory on disk. Path queries leave it alone.
    fn prepare_device_directory(&self, path: &[u16], dirs: &WindowsDirectories) {
        if matches!(
            PathKind::of(path),
            PathKind::LocalDevice | PathKind::Verbatim
        ) {
            return;
        }
        let Some(directory) = directory_part(path).filter(|directory| !directory.is_empty()) else {
            return;
        };
        let Ok(directory) = full_path(directory, dirs) else {
            return;
        };
        if let Resolution::Decided(Verdict::Package(Target::Directory(entry))) =
            self.vfs.resolve_full(&directory)
        {
            // Windows answers the open whatever this did.
            let _ = self.materialize(entry);
        }
    }

    /// What a native name (`ObjectName` and `RootDirectory`) starts from: a full path for a
    /// null root, a handle of the table, or a real handle the runtime did not open, placed by
    /// its name, whose requests Windows performs as made unless the package owns them.
    ///
    /// A native name may hold a NUL, which ends a Win32 path: a path places it with another
    /// unit no name may hold, which a directory lacks alike (measured: NTFS fails both as an
    /// invalid name where the directory exists, and a missing path where it does not).
    fn native_base(&self, name: &[u16], root: HANDLE) -> NativeBase {
        let placed = if name.contains(&NUL) {
            Cow::Owned(
                name.iter()
                    .map(|&unit| if unit == NUL { INVALID_IN_NAME } else { unit })
                    .collect(),
            )
        } else {
            Cow::Borrowed(name)
        };
        if root.is_null() {
            return full_path(&placed, &WindowsDirectories::new())
                .map_or(NativeBase::Windows, NativeBase::Full);
        }
        match self.table.lookup(root) {
            Some(lease) => NativeBase::Handle(lease),
            None => self
                .place_real(root, &placed, false)
                .map_or(NativeBase::Windows, NativeBase::Full),
        }
    }

    /// `root` is the request's `RootDirectory`, or null to resolve the name like a Win32
    /// path. `NtOpenFile` passes `FILE_OPEN` as the disposition.
    #[must_use]
    pub(crate) fn create_nt(
        &self,
        name: &[u16],
        root: HANDLE,
        desired_access: u32,
        share_access: u32,
        create_disposition: u32,
        create_options: u32,
    ) -> Outcome<Answer<Open>, NtStatus> {
        let request = || {
            OpenRequest::new(
                desired_access,
                share_access,
                create_disposition,
                create_options,
            )
            .map_err(Error::nt_status)
        };
        let lease = match self.native_base(name, root) {
            NativeBase::Windows => return Outcome::PassThrough,
            NativeBase::Handle(lease) => lease,
            NativeBase::Full(full) => {
                let resolution = self.vfs.resolve_full(&full);
                if matches!(resolution, Resolution::Decided(Verdict::PassThrough)) {
                    return Outcome::PassThrough;
                }
                let request = match request() {
                    Ok(request) => request,
                    Err(status) => return Outcome::Fail(status),
                };
                return match self.decide_creating(resolution, request.disposition().creates()) {
                    Err(error) => Outcome::Fail(error.nt_status()),
                    Ok(Verdict::PassThrough) => Outcome::PassThrough,
                    Ok(Verdict::Fail(error)) => Outcome::Fail(error.nt_status()),
                    Ok(Verdict::Package(target)) => self
                        .open_target(
                            target,
                            &request,
                            &self.spelled_root(&full),
                            DiskPath::Full(&full),
                        )
                        .map(Answer::Package)
                        .map_fail(|error| error.nt_status()),
                };
            }
        };
        let object = lease.object();
        let (base, base_path) = object.relative_base();
        let request = match request() {
            Ok(request) => request,
            Err(status) => return Outcome::Fail(status),
        };
        let verdict = match self.vfs.open_relative(base, name, &request) {
            Resolution::Decided(verdict) => verdict,
            missed @ Resolution::Missed(_) => {
                match self.decide_creating(missed, request.disposition().creates()) {
                    Ok(verdict) => verdict,
                    Err(error) => return Outcome::Fail(error.nt_status()),
                }
            }
        };
        let opened = match verdict {
            Verdict::PassThrough => return self.on_disk(base, name).map(Answer::Disk),
            Verdict::Fail(error) => return Outcome::Fail(error.nt_status()),
            Verdict::Package(opened) => opened,
        };
        // A package directory handle names no real directory, though a request may have made
        // the directory one since.
        let package_path = base_path
            .is_none()
            .then(|| object.entry().map(|entry| self.disk_path(&entry)))
            .flatten();
        let Some(base_path) = base_path.or(package_path.as_deref()) else {
            return Outcome::Fail(FileError::Internal.nt_status());
        };
        let disk_path = DiskPath::Child {
            base: base_path,
            name,
        };
        match self.publish(opened, &request, object.root(), disk_path) {
            Outcome::PassThrough => self.on_disk(base, name).map(Answer::Disk),
            Outcome::Done(Open::Merged(mut merged)) if matches!(base, Base::PackageOnly(_)) => {
                merged.disk_name = merged
                    .directory
                    .entry()
                    .map(|entry| DiskName(self.nt_path(&entry)));
                Outcome::Done(Answer::Package(Open::Merged(merged)))
            }
            Outcome::Done(open) => Outcome::Done(Answer::Package(open)),
            Outcome::Fail(error) => Outcome::Fail(error.nt_status()),
        }
    }

    /// The metadata a native path query (`NtQueryAttributesFile` and the like) reports for the
    /// package entry `name` designates, resolved as [`Self::create_nt`] resolves it.
    #[must_use]
    pub(crate) fn query_native(
        &self,
        name: &[u16],
        root: HANDLE,
    ) -> Outcome<Answer<EntryInfo>, NtStatus> {
        let info = match self.native_base(name, root) {
            NativeBase::Windows => return Outcome::PassThrough,
            NativeBase::Full(full) => self
                .decide(self.vfs.resolve_full(&full))
                .and_then(|target| self.path_info(target)),
            NativeBase::Handle(lease) => {
                let (base, _) = lease.object().relative_base();
                match self
                    .decide(self.vfs.resolve_relative(base, name))
                    .and_then(|target| self.path_info(target))
                {
                    Verdict::PassThrough => return self.on_disk(base, name).map(Answer::Disk),
                    info => info,
                }
            }
        };
        match info {
            Verdict::PassThrough => Outcome::PassThrough,
            Verdict::Package(info) => Outcome::Done(Answer::Package(info)),
            Verdict::Fail(error) => Outcome::Fail(error.nt_status()),
        }
    }

    /// Who answers a native request relative to `base` for a name the disk has: Windows
    /// through the real handle of a merged directory, or by the absolute name for a package
    /// directory handle.
    fn on_disk(&self, base: Base<'static>, name: &[u16]) -> Outcome<DiskName, NtStatus> {
        match base {
            Base::PackageOnly(directory) => match directory.entry() {
                Some(entry) => {
                    let directory = self.nt_path(&entry);
                    Outcome::Done(DiskName([&directory, &[BACKSLASH][..], name].concat()))
                }
                None => Outcome::PassThrough,
            },
            // A file has no names the disk answers.
            Base::Merged(_) | Base::File(_) => Outcome::PassThrough,
        }
    }

    /// `SetCurrentDirectory` (`RtlSetCurrentDirectory_U`) of a package path. The process
    /// current directory is a real directory handle that ntdll resolves relative paths with
    /// and child processes inherit by path, so a package directory becomes a directory on
    /// disk first, merged from then on; anything else fails as opening it as a directory
    /// fails.
    ///
    /// # Errors
    ///
    /// The status the setter fails with; `Ok` means Windows sets the directory.
    pub(crate) fn set_current_directory(&self, path: &[u16]) -> Result<(), NtStatus> {
        let resolution = self.vfs.resolve(path, &WindowsDirectories::new());
        let target = match self.decide(resolution) {
            Verdict::PassThrough => return Ok(()),
            Verdict::Fail(error) => return Err(error.nt_status()),
            Verdict::Package(target) => target,
        };
        // What `RtlSetCurrentDirectory_U` opens the directory with.
        let request = OpenRequest::new(
            access::FILE_EXECUTE | access::SYNCHRONIZE,
            share::READ | share::WRITE,
            FILE_OPEN,
            options::DIRECTORY_FILE | options::SYNCHRONOUS_IO_NONALERT,
        );
        match request.and_then(|request| self.vfs.open(target, &request)) {
            Err(error) => Err(error.nt_status()),
            Ok(Opened::Directory(candidate)) => self
                .materialize(candidate.entry())
                .map_err(|error| error.nt_status()),
            // The root is real; a directory open never opens a file.
            Ok(Opened::Root(_) | Opened::File(_)) => Ok(()),
        }
    }

    /// Queries the virtual root by name, as `NtQueryInformationByName` does: it is a real
    /// directory on the package's volume, so Windows gives the volume's answers for it.
    ///
    /// # Safety
    ///
    /// `T` must be the plain-data structure `class` returns.
    pub(crate) unsafe fn query_root_by_name<T: Default>(&self, class: i32) -> Result<T, NtStatus> {
        let name = counted_string(&self.root_name)?;
        let attributes = object_attributes(&name);
        let mut block = IO_STATUS_BLOCK::default();
        let mut information = T::default();
        // SAFETY: the attributes name a counted string that outlives the call, and the
        // caller's `T` is the structure of `class`, which the call writes in full.
        let status = unsafe {
            NtQueryInformationByName::call(
                &raw const attributes,
                &raw mut block,
                (&raw mut information).cast(),
                size_of_u32::<T>(),
                class,
            )
        };
        if status < 0 {
            return Err(status.into());
        }
        Ok(information)
    }

    /// The virtual root as `full`, a path inside it, spells it, in the object manager's
    /// namespace. A spelling that differs in case only shares the root's own name.
    fn spelled_root(&self, full: &FullPath) -> Arc<[u16]> {
        match self.vfs.root().place(full) {
            Placement::Inside(relative) if relative.uses_alias() => {
                Arc::from(nt_name(&relative.spelled_root()))
            }
            _ => Arc::clone(&self.root_name),
        }
    }

    /// The virtual root as Windows names an object no path spelled, one opened by its identifier:
    /// by the long name of each component (measured on build 26300).
    fn long_root_name(&self) -> &Arc<[u16]> {
        self.long_root_name.get_or_init(|| {
            let mut directory = self.vfs.root().directory().to_extended_length();
            directory.push(0);
            system_path(|buffer, capacity| {
                // SAFETY: `directory` is a NUL-terminated path; the buffer is null or holds
                // `capacity` units.
                sys::scoped(|| unsafe { GetLongPathNameW(directory.as_ptr(), buffer, capacity) })
            })
            .ok()
            .and_then(|long| full_path(&long, &WindowsDirectories::new()).ok())
            .map_or_else(
                || Arc::clone(&self.root_name),
                |long| Arc::from(nt_name(&long)),
            )
        })
    }

    /// Runs `query` on the virtual root, opened with `rights`: a package entry lives on the
    /// root's volume, so Windows' answers for the root are the volume's answers for the entry
    /// (measured equal for files and directories), access checks included.
    pub(crate) fn on_root_volume<T>(
        &self,
        rights: u32,
        query: impl FnOnce(HANDLE) -> T,
    ) -> Result<T, NtStatus> {
        on_directory(&self.root_name, rights, query)
    }

    /// The caller must close `handle` if this fails.
    pub(crate) fn attach_merged(
        &self,
        handle: HANDLE,
        merged: MergedDirectory,
    ) -> Result<(), FileError> {
        self.table
            .publish_merged(handle, merged.directory, merged.path, merged.root)
            .map_err(FileError::from)
    }

    /// Reads a package file at `offset` for the copy functions, as `ReadFile` with an
    /// `OVERLAPPED` offset does: a read at the end fails with `ERROR_HANDLE_EOF`.
    pub(crate) fn read_file(
        &self,
        lease: &Lease,
        buffer: &mut [u8],
        offset: u64,
    ) -> Result<u32, FileError> {
        let file = Self::readable(lease)?;
        let read = sys::scoped(|| self.reader.read_file(file, buffer, Some(offset)))?;
        Ok(u32::try_from(read).unwrap_or(u32::MAX))
    }

    /// `NtReadFile` on a package object, which checks the handle's access and the offset
    /// first: `None` reads at the file position, and `key` is the byte-range lock key.
    pub(crate) fn read_native(
        &self,
        lease: &Lease,
        buffer: &mut [u8],
        offset: Option<ReadOffset>,
        key: u32,
    ) -> Result<u32, FileError> {
        let file = Self::readable(lease)?;
        let offset = offset.unwrap_or(ReadOffset::Current);
        let read = sys::scoped(|| self.reader.read_native(file, buffer, offset, key))?;
        Ok(u32::try_from(read).unwrap_or(u32::MAX))
    }

    /// The file to read, after the handle's access: NTFS completes a read of a directory with
    /// `STATUS_INVALID_DEVICE_REQUEST` (measured).
    fn readable(lease: &Lease) -> Result<&FileObject<'static>, FileError> {
        if lease.rights() & access::FILE_READ_DATA == 0 {
            return Err(FileError::Vfs(Error::AccessDenied));
        }
        lease
            .object()
            .file()
            .ok_or(FileError::Vfs(Error::InvalidDeviceRequest))
    }

    /// `NtLockFile` on a package object whose handle may lock. NTFS refuses locks of
    /// directories with `STATUS_INVALID_PARAMETER` (measured).
    pub(crate) fn lock(
        lease: &Lease,
        range: LockRange,
        key: u32,
        exclusive: bool,
        wait: bool,
    ) -> Result<(), NtStatus> {
        let file = lease.object().file().ok_or(NtStatus::INVALID_PARAMETER)?;
        file.lock(range, key, exclusive, wait)
            .map_err(Error::nt_status)
    }

    /// `NtUnlockFile`, as [`Self::lock`].
    pub(crate) fn unlock(lease: &Lease, range: LockRange, key: u32) -> Result<(), NtStatus> {
        let file = lease.object().file().ok_or(NtStatus::INVALID_PARAMETER)?;
        file.unlock(range, key).map_err(Error::nt_status)
    }

    pub(crate) fn position(lease: &Lease) -> u64 {
        let object = lease.object();
        object
            .file()
            .map(FileObject::position)
            .or_else(|| object.directory().map(PackageDirectory::position))
            .unwrap_or(0)
    }

    /// `NtSetInformationFile(FilePositionInformation)` on a package object.
    pub(crate) fn set_position(&self, lease: &Lease, position: i64) -> Result<(), NtStatus> {
        self.check_unbuffered_position(lease, position)?;
        let object = lease.object();
        let set = match (object.file(), object.directory()) {
            (Some(file), _) => file.set_position(position),
            (None, Some(directory)) => directory.set_position(position),
            (None, None) => return Err(FileError::Internal.nt_status()),
        };
        set.map_err(Error::nt_status)
    }

    /// `GetFileType` of a package file or package-only directory; `None` for any other handle,
    /// a merged directory's included, whose type is Windows' to tell.
    #[must_use]
    pub(crate) fn file_type(&self, handle: HANDLE) -> Option<u32> {
        let lease = self.table.lookup(handle)?;
        lease.object().merged().is_none().then_some(FILE_TYPE_DISK)
    }

    /// `CloseHandle` of a package or mapping handle.
    #[must_use]
    pub(crate) fn close(&self, handle: HANDLE) -> Outcome<(), Win32Error> {
        self.close_with(handle, |handle| {
            // SAFETY: the table proved `handle` is the application's live handle, which the
            // application asked to close.
            if unsafe { CloseHandle::call(handle) } == 0 {
                Err(Win32Error(last_error()))
            } else {
                Ok(())
            }
        })
    }

    /// `NtClose` of a package or mapping handle: the last close of a package object releases
    /// its share registration and byte-range locks, as NTFS does at the cleanup of the file
    /// object.
    #[must_use]
    pub(crate) fn close_native(&self, handle: HANDLE) -> Outcome<(), NtStatus> {
        self.close_with(handle, |handle| {
            // SAFETY: as for `close`.
            let status = unsafe { NtClose::call(handle) };
            if status < 0 {
                Err(status.into())
            } else {
                Ok(())
            }
        })
    }

    fn close_with<E>(
        &self,
        handle: HANDLE,
        close: impl Copy + Fn(HANDLE) -> Result<(), E>,
    ) -> Outcome<(), E> {
        match self.table.close(handle, close) {
            Outcome::PassThrough => self.sections.close(handle, close),
            closed => closed,
        }
    }

    /// `NtDuplicateObject` of a package or mapping handle of this process: the status and the
    /// new handle (null when there is none), or `None` for any other handle. A mapping handle
    /// is refused: sharing the map is unsupported.
    #[must_use]
    pub(crate) fn duplicate(&self, request: DuplicateRequest) -> Option<(NtStatus, HANDLE)> {
        if self.sections.owns(request.source) && same_process(request.source_process) {
            // Windows closes the source of a failed duplication that asked for it.
            if request.options & DUPLICATE_CLOSE_SOURCE != 0 {
                let _ = self.close_native(request.source);
            }
            return Some((NtStatus::NOT_SUPPORTED, ptr::null_mut()));
        }
        self.table.duplicate(request)
    }

    /// `root` is the virtual root as the request spelled it.
    fn open_target(
        &self,
        target: Target<'static>,
        request: &OpenRequest,
        root: &Arc<[u16]>,
        disk_path: DiskPath<'_>,
    ) -> Outcome<Open, FileError> {
        match self.vfs.open(target, request) {
            Ok(opened) => self.publish(opened, request, root, disk_path),
            Err(error) => Outcome::Fail(FileError::Vfs(error)),
        }
    }

    /// `disk_path` is where the opened object is on disk.
    fn publish(
        &self,
        opened: Opened<'static>,
        request: &OpenRequest,
        root: &Arc<[u16]>,
        disk_path: DiskPath<'_>,
    ) -> Outcome<Open, FileError> {
        match opened {
            Opened::File(file) => {
                let rights = file.granted_access();
                self.table
                    .publish_file(file, rights, Arc::clone(root))
                    .map(Open::Handle)
                    .map_err(FileError::from)
                    .into()
            }
            Opened::Root(directory) => Outcome::Done(Open::Merged(MergedDirectory::new(
                directory,
                Arc::from(disk_path.units()),
                Arc::clone(root),
            ))),
            Opened::Directory(candidate) => {
                self.open_directory(candidate, request, root, disk_path)
            }
        }
    }

    fn open_directory(
        &self,
        candidate: DirectoryCandidate<'static>,
        request: &OpenRequest,
        root: &Arc<[u16]>,
        disk_path: DiskPath<'_>,
    ) -> Outcome<Open, FileError> {
        let path = Arc::from(disk_path.units());
        match disk_directory(&path) {
            DiskState::Directory(_) => {}
            // Windows watches a directory, and lists one asynchronously, only on disk: a request
            // for asynchronous I/O, as directory watchers make, makes it a directory on disk.
            DiskState::Absent if !request.is_synchronous() => {
                if let Err(error) = self.materialize(candidate.entry()) {
                    return Outcome::Fail(error);
                }
            }
            DiskState::Absent => return self.package_only(candidate, request, root),
            DiskState::Error => return Outcome::PassThrough,
        }
        Outcome::Done(Open::Merged(MergedDirectory::new(
            candidate.merged(),
            path,
            Arc::clone(root),
        )))
    }

    fn package_only(
        &self,
        candidate: DirectoryCandidate<'static>,
        request: &OpenRequest,
        root: &Arc<[u16]>,
    ) -> Outcome<Open, FileError> {
        let rights = access::map_generic(request.access());
        candidate
            .package_only()
            .map_err(FileError::Vfs)
            .and_then(|directory| {
                self.table
                    .publish_directory(directory, rights, Arc::clone(root))
                    .map_err(FileError::from)
            })
            .map(Open::Handle)
            .into()
    }
}

/// Adds the names Windows has for the root's components besides the written ones (8.3 short
/// names, or the long names of a root written short), so that a path Windows shortened, such as
/// a `GetShortPathNameW` result, still places inside the root.
fn with_system_spellings(mut root: VirtualRoot) -> VirtualRoot {
    let mut directory = root.directory().to_extended_length();
    directory.push(0);
    let spellings = [
        system_path(|buffer, capacity| {
            // SAFETY: `directory` is a NUL-terminated path; the buffer is null or holds
            // `capacity` units.
            unsafe { GetShortPathNameW::call(directory.as_ptr(), buffer, capacity) }
        }),
        system_path(|buffer, capacity| {
            // SAFETY: as above.
            sys::scoped(|| unsafe { GetLongPathNameW(directory.as_ptr(), buffer, capacity) })
        }),
    ];
    let dirs = WindowsDirectories::new();
    for spelling in spellings.into_iter().flatten() {
        if let Ok(alias) = full_path(&spelling, &dirs) {
            // Windows spelled this very directory, so the root accepts the alias.
            let _ = root.add_alias(&alias);
        }
    }
    root
}

/// Runs a Win32 path query that fills a buffer of a capacity in units and returns the length
/// written, the size needed with the terminator, or zero on failure with the last error set.
/// A path that grows between the calls is queried again at the size reported, up to
/// [`PATH_QUERIES`] calls; one that outgrows each fails as `ERROR_INSUFFICIENT_BUFFER`, the error
/// Windows reports for `STATUS_BUFFER_TOO_SMALL`.
pub(crate) fn system_path(
    mut query: impl FnMut(*mut u16, u32) -> u32,
) -> Result<Vec<u16>, Win32Error> {
    let mut buffer = Vec::new();
    let mut needed = 0;
    for _ in 0..PATH_QUERIES {
        buffer.resize(needed as usize, 0);
        let target = if buffer.is_empty() {
            ptr::null_mut()
        } else {
            buffer.as_mut_ptr()
        };
        let written = query(target, needed);
        if written == 0 {
            return Err(Win32Error(last_error()));
        }
        if written < needed {
            buffer.truncate(written as usize);
            return Ok(buffer);
        }
        needed = written;
    }
    Err(Win32Error(ERROR_INSUFFICIENT_BUFFER))
}

/// The calls [`system_path`] makes: the size query, then fills at each size reported.
const PATH_QUERIES: usize = 4;

/// A counted string over `name` for calls that only read it, as an object name is.
pub(crate) fn counted_string(name: &[u16]) -> Result<UNICODE_STRING, NtStatus> {
    let bytes =
        u16::try_from(size_of_val(name)).map_err(|_| NtStatus::from(STATUS_NAME_TOO_LONG))?;
    Ok(UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: name.as_ptr().cast_mut(),
    })
}

/// `path` in the object manager's namespace: the extended-length `\\?\` (`\\.\` in a device
/// form) becomes `\??\`.
fn nt_name(path: &FullPath) -> Vec<u16> {
    let mut name = path.to_extended_length();
    if let Some(prefix) = name.get_mut(..NT_PREFIX.len()) {
        prefix.copy_from_slice(&NT_PREFIX);
    }
    name
}

/// Runs `query` on the directory `name` names in the object manager's namespace, opened with
/// `rights`.
fn on_directory<T>(
    name: &[u16],
    rights: u32,
    query: impl FnOnce(HANDLE) -> T,
) -> Result<T, NtStatus> {
    let name = counted_string(name)?;
    let attributes = object_attributes(&name);
    let mut block = IO_STATUS_BLOCK::default();
    let mut directory = ptr::null_mut();
    // SAFETY: the attributes name a counted string that outlives the call, and the handle and
    // status block are writable.
    let status = unsafe {
        NtOpenFile::call(
            &raw mut directory,
            rights | access::SYNCHRONIZE,
            &raw const attributes,
            &raw mut block,
            share::READ | share::WRITE | share::DELETE,
            options::DIRECTORY_FILE | options::SYNCHRONOUS_IO_NONALERT,
        )
    };
    if status < 0 {
        return Err(status.into());
    }
    let answer = query(directory);
    // SAFETY: the open above returned the handle, and nothing else has it.
    let _ = unsafe { NtClose::call(directory) };
    Ok(answer)
}

/// `NtQueryInformationFile` or `NtQueryVolumeInformationFile`.
type Query = unsafe fn(HANDLE, *mut IO_STATUS_BLOCK, *mut c_void, u32, i32) -> NTSTATUS;

/// The structure `query` reports for `class`.
///
/// # Safety
///
/// `handle` must be open, and `T` the structure of `class`.
unsafe fn query_information<T: Default>(
    query: Query,
    handle: HANDLE,
    class: i32,
) -> Result<T, NtStatus> {
    let mut block = IO_STATUS_BLOCK::default();
    let mut information = T::default();
    // SAFETY: the caller's guarantee; the status block and the structure are writable.
    let status = unsafe {
        query(
            handle,
            &raw mut block,
            (&raw mut information).cast(),
            size_of_u32::<T>(),
            class,
        )
    };
    if status < 0 {
        return Err(status.into());
    }
    Ok(information)
}

fn size_of_u32<T>() -> u32 {
    u32::try_from(size_of::<T>()).unwrap_or(u32::MAX)
}

fn object_attributes(name: &UNICODE_STRING) -> OBJECT_ATTRIBUTES {
    OBJECT_ATTRIBUTES {
        Length: size_of_u32::<OBJECT_ATTRIBUTES>(),
        ObjectName: name,
        Attributes: OBJ_CASE_INSENSITIVE,
        ..Default::default()
    }
}

fn create_file_failure(error: FileError) -> Win32Error {
    match error {
        FileError::Vfs(error) => create_file_error(error),
        other => other.win32(),
    }
}

/// What a native name starts from; see [`FileService::native_base`].
enum NativeBase {
    /// Windows answers as asked: the package has nothing there.
    Windows,
    Full(FullPath),
    Handle(Lease),
}

#[derive(Clone, Copy)]
enum DiskPath<'p> {
    Full(&'p FullPath),
    Child { base: &'p [u16], name: &'p [u16] },
}

impl DiskPath<'_> {
    fn units(&self) -> Vec<u16> {
        match self {
            Self::Full(full) => full.to_extended_length(),
            Self::Child { base, name } => join(base, name),
        }
    }
}

pub(crate) struct WindowsDirectories {
    process: Vec<u16>,
}

impl WindowsDirectories {
    pub(crate) fn new() -> Self {
        use std::os::windows::ffi::OsStrExt;

        let process = std::env::current_dir()
            .ok()
            .map_or_default(|path| path.as_os_str().encode_wide().collect());
        Self { process }
    }
}

impl CurrentDirectories for WindowsDirectories {
    fn process(&self) -> &[u16] {
        &self.process
    }

    fn drive(&self, drive: u16) -> Option<Cow<'_, [u16]>> {
        let spec = [drive, u16::from(b':'), 0];
        system_path(|buffer, capacity| {
            // SAFETY: the spec is a NUL-terminated drive name; the buffer is null or holds
            // `capacity` units.
            unsafe { GetFullPathNameW(spec.as_ptr(), capacity, buffer, ptr::null_mut()) }
        })
        .ok()
        .map(Cow::Owned)
    }
}

#[derive(Debug)]
pub enum MountError {
    AlreadyMounted,
    Load(LoadError),
}

impl fmt::Display for MountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyMounted => f.write_str("this process already mounted a package"),
            Self::Load(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for MountError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AlreadyMounted => None,
            Self::Load(error) => Some(error),
        }
    }
}

impl fmt::Debug for FileService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileService")
            .field("handles", &self.table)
            .field("sections", &self.sections)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::slice;

    use velamen_testkit::utf16;
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;

    use super::*;
    use crate::win::hook::abi::set_last_error;

    /// A path query whose path is `paths[n]` at its `n`th call, as one that changes between
    /// calls is, reporting what `GetShortPathNameW` reports.
    fn query<'a>(paths: &'a [&'a str], calls: &'a mut usize) -> impl FnMut(*mut u16, u32) -> u32 {
        move |buffer, capacity| {
            let path: Vec<u16> = paths[(*calls).min(paths.len() - 1)]
                .encode_utf16()
                .collect();
            *calls += 1;
            let length = u32::try_from(path.len()).unwrap();
            if length >= capacity {
                return length + 1;
            }
            // SAFETY: the buffer holds `capacity` units, more than the path and its terminator.
            let target = unsafe { slice::from_raw_parts_mut(buffer, capacity as usize) };
            target[..path.len()].copy_from_slice(&path);
            target[path.len()] = 0;
            length
        }
    }

    #[test]
    fn a_path_is_queried_again_while_it_grows() {
        let cases: [(&[&str], _, usize); 3] = [
            (&[r"C:\A"], Ok(utf16(r"C:\A")), 2),
            (&[r"C:\A", r"C:\ABCD"], Ok(utf16(r"C:\ABCD")), 3),
            (
                &[r"C:\A", r"C:\AB", r"C:\ABC", r"C:\ABCD", r"C:\ABCDE"],
                Err(Win32Error(ERROR_INSUFFICIENT_BUFFER)),
                PATH_QUERIES,
            ),
        ];
        for (paths, expected, expected_calls) in cases {
            let mut calls = 0;
            // Not the error of a path that outgrows every buffer, which no call sets.
            set_last_error(0);
            assert_eq!(system_path(query(paths, &mut calls)), expected, "{paths:?}");
            assert_eq!(calls, expected_calls, "{paths:?}");
        }
    }

    #[test]
    fn a_failed_call_reports_its_last_error() {
        for failing in 0..3 {
            let mut calls = 0;
            let mut path = query(&[r"C:\A", r"C:\ABCD"], &mut calls);
            let mut call = 0;
            let result = system_path(|buffer, capacity| {
                call += 1;
                if call > failing {
                    set_last_error(ERROR_FILE_NOT_FOUND);
                    return 0;
                }
                path(buffer, capacity)
            });
            assert_eq!(
                result,
                Err(Win32Error(ERROR_FILE_NOT_FOUND)),
                "call {failing}"
            );
        }
    }
}
