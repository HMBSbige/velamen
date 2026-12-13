//! Directory listings of package and merged directories: the native query engine every
//! directory query of a handle runs through, and the `FindFirstFile` searches.
//!
//! A merged directory adds the names Windows returns for the real directory; the package entry
//! wins a name. The disk listing is read through the originals, so a query of the merged handle
//! never re-enters a hook: once per start or restart, and again when a call asks for another
//! information class, so that a disk entry reports what Windows reports for it in that class.

use std::collections::HashMap;
use std::mem;
use std::ptr;
use std::sync::{Mutex, MutexGuard, PoisonError};

use velamen_format::{Directory, Entry};
use velamen_path::MAX_COMPONENT_UNITS;
use velamen_path::units::{DOT, STAR};
use velamen_status::NtStatus;
use velamen_vfs::{DiskEntry, Enumeration, Error, Item, ItemName, Search, SearchDirectory, View};
use windows_sys::Wdk::Storage::FileSystem::NtCreateEvent;
use windows_sys::Wdk::System::SystemServices::{
    SL_NO_CURSOR_UPDATE, SL_RESTART_SCAN, SL_RETURN_ON_DISK_ENTRIES_ONLY, SL_RETURN_SINGLE_ENTRY,
};
use windows_sys::Wdk::System::Threading::NtWaitForSingleObject;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_FILES, ERROR_NOT_ENOUGH_MEMORY, ERROR_PATH_NOT_FOUND,
    HANDLE, INVALID_HANDLE_VALUE, STATUS_BUFFER_OVERFLOW, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_PENDING, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FIND_FIRST_EX_ON_DISK_ENTRIES_ONLY, FINDEX_INFO_LEVELS,
    FindExInfoBasic, FindExSearchNameMatch, WIN32_FIND_DATAW,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::Kernel::NotificationEvent;
use windows_sys::Win32::System::Threading::EVENT_ALL_ACCESS;

use super::dir_info::{self, Fixed, Layout, Writer};
use super::hook::abi::last_error;
use super::sys::files::{
    FindClose, FindFirstFileExW, FindNextFileW, NtClose, NtQueryDirectoryFile,
};
use super::wide::terminated;

const DISK_BUFFER_LEN: usize = 64 * 1024;
/// The filter of a disk read without one: a restart without a filter would keep the one the
/// handle's last read used.
const ANY: [u16; 1] = [STAR];

/// A record of the real directory as Windows wrote it: the fixed part of the class it was
/// read in, then the name.
pub(crate) struct DiskRecord {
    units: Box<[u16]>,
    /// Where the name starts.
    name: usize,
    directory: bool,
}

impl DiskEntry for DiskRecord {
    fn name(&self) -> &[u16] {
        self.units.get(self.name..).unwrap_or_default()
    }

    fn is_directory(&self) -> bool {
        self.directory
    }
}

impl DiskRecord {
    fn new(record: &dir_info::Raw<'_>, layout: &Layout) -> Result<Self, NtStatus> {
        let mut units = Vec::new();
        units
            .try_reserve_exact(record.fixed.len() / 2 + record.name.len())
            .map_err(|_| NtStatus::from(STATUS_INSUFFICIENT_RESOURCES))?;
        // Every class's fixed part has an even length.
        units.extend(
            record
                .fixed
                .as_chunks()
                .0
                .iter()
                .chain(record.name)
                .map(|unit| u16::from_le_bytes(*unit)),
        );
        Ok(Self {
            name: record.fixed.len() / 2,
            units: units.into_boxed_slice(),
            directory: layout
                .attributes(record.fixed)
                .is_some_and(|attributes| attributes & FILE_ATTRIBUTE_DIRECTORY != 0),
        })
    }

    fn fixed(&self) -> &[u16] {
        self.units.get(..self.name).unwrap_or_default()
    }
}

/// What one directory query asks for; `SL_INDEX_SPECIFIED`, which the user-mode ABI gives no
/// index for, and unknown flags change nothing, as on NTFS.
pub(crate) struct DirectoryQuery<'a> {
    layout: &'static Layout,
    filter: Option<&'a [u16]>,
    restart: bool,
    single: bool,
    view: View,
    /// `SL_NO_CURSOR_UPDATE`: the call lists from the start with its own filter, in a scan of
    /// its own.
    detached: bool,
}

impl<'a> DirectoryQuery<'a> {
    /// `flags` are the `QueryFlags` of `NtQueryDirectoryFileEx`.
    pub(crate) fn new(layout: &'static Layout, filter: Option<&'a [u16]>, flags: u32) -> Self {
        Self {
            layout,
            filter,
            restart: flags & SL_RESTART_SCAN != 0,
            single: flags & SL_RETURN_SINGLE_ENTRY != 0,
            view: if flags & SL_RETURN_ON_DISK_ENTRIES_ONLY == 0 {
                View::Merged
            } else {
                View::OnDisk
            },
            detached: flags & SL_NO_CURSOR_UPDATE != 0,
        }
    }

    pub(crate) fn detached(&self) -> bool {
        self.detached
    }
}

/// A real directory handle the runtime opened, closed with the state that reads through it.
pub(crate) struct DiskDirectory(HANDLE);

// SAFETY: kernel handles have no thread affinity, and `Drop` closes this one exactly once.
unsafe impl Send for DiskDirectory {}

impl DiskDirectory {
    /// # Safety
    ///
    /// `handle` must be an open directory handle that nothing else closes.
    pub(crate) unsafe fn new(handle: HANDLE) -> Self {
        Self(handle)
    }
}

impl Drop for DiskDirectory {
    fn drop(&mut self) {
        // SAFETY: the value owns its handle and closes it once, here.
        let _ = unsafe { NtClose::call(self.0) };
    }
}

/// The scan of one open directory, shared by every handle duplicated from it.
pub(crate) struct DirectoryState {
    enumeration: Enumeration<'static, DiskRecord>,
    filter: Option<Vec<u16>>,
    started: bool,
    /// The class the disk listing was read in; `None` until a merged directory has one.
    class: Option<i32>,
    merged: bool,
    /// What a package directory handle reads the disk through once a request made the
    /// directory a directory on disk.
    disk: Option<DiskDirectory>,
}

impl DirectoryState {
    pub(crate) fn merged(directory: Directory<'static>) -> Self {
        Self::new(Enumeration::merged(directory), true)
    }

    pub(crate) fn package_only(entry: Entry<'static>) -> Option<Self> {
        Enumeration::package_only(entry).map(|enumeration| Self::new(enumeration, false))
    }

    fn new(enumeration: Enumeration<'static, DiskRecord>, merged: bool) -> Self {
        Self {
            enumeration,
            filter: None,
            started: false,
            class: None,
            merged,
            disk: None,
        }
    }

    /// Whether `query` starts a package-only listing, which can then adopt the disk.
    pub(crate) fn starts_package_only(&self, query: &DirectoryQuery<'_>) -> bool {
        !self.merged && (!self.started || query.restart)
    }

    /// Merges the disk listing that `directory` reads from the call that starts the listing,
    /// as it would for a handle opened now.
    pub(crate) fn adopt_disk(&mut self, directory: DiskDirectory) {
        self.enumeration.adopt_disk();
        self.merged = true;
        self.disk = Some(directory);
    }

    /// Answers one query call with records of its class and returns the status and the
    /// `IoStatusBlock.Information` value. `handle` is the application's handle, through which
    /// a merged directory reads its disk listing unless the state has a handle of its own.
    pub(crate) fn query(
        &mut self,
        handle: HANDLE,
        query: &DirectoryQuery<'_>,
        buffer: &mut [u8],
    ) -> Result<(NtStatus, usize), NtStatus> {
        // Before the filter is read: Windows refuses the buffer without starting the listing,
        // so the next call still sets the filter and is still the first query.
        let mut records =
            Writer::new(buffer, query.layout).ok_or(NtStatus::INFO_LENGTH_MISMATCH)?;
        let handle = self.disk.as_ref().map_or(handle, |disk| disk.0);
        self.begin(handle, query)?;
        let mut name_buffer = [0_u16; MAX_COMPONENT_UNITS];
        while (!query.single || records.is_empty())
            && let Some(item) = self.enumeration.peek()
        {
            let (fixed, name): (Fixed, &[u16]) = match item {
                Item::Package(item) => (
                    query.layout.package_record(&item.info),
                    package_name(item.name, &mut name_buffer),
                ),
                Item::Disk(record) => (query.layout.disk_record(record.fixed()), record.name()),
            };
            if !records.push(&fixed, name) {
                if records.is_empty() {
                    let information = records.partial(&fixed, name);
                    return Ok((STATUS_BUFFER_OVERFLOW.into(), information));
                }
                break;
            }
            self.enumeration.advance();
        }
        if records.is_empty() {
            return Err(self.enumeration.exhausted().nt_status());
        }
        Ok((NtStatus::SUCCESS, records.finish()))
    }

    /// A restart or the first call re-reads the disk listing with the filter in force, and a
    /// call in another class reads it again in that class; other calls continue the
    /// snapshot. A failed read is not kept: the next call reads again.
    fn begin(&mut self, handle: HANDLE, query: &DirectoryQuery<'_>) -> Result<(), NtStatus> {
        let selected = query.filter.filter(|filter| !filter.is_empty());
        let initial_or_restart = !self.started || query.restart;
        let needs_disk = self
            .enumeration
            .begin(query.filter, query.restart, query.view)
            .map_err(Error::nt_status)?;
        if initial_or_restart && let Some(selected) = selected {
            self.filter = Some(selected.to_vec());
        }
        self.started = true;
        let class = query.layout.class();
        if needs_disk {
            let records = read_disk_directory(handle, self.pattern(), query.layout)?;
            self.enumeration.set_disk(records);
            self.class = Some(class);
        } else if self.class.is_some_and(|read| read != class) {
            let records = read_disk_directory(handle, self.pattern(), query.layout)?;
            self.enumeration.replace_disk(records);
            self.class = Some(class);
        }
        Ok(())
    }

    fn pattern(&self) -> &[u16] {
        self.filter.as_deref().unwrap_or(&ANY)
    }
}

fn package_name<'a>(name: ItemName<'_>, buffer: &'a mut [u16; MAX_COMPONENT_UNITS]) -> &'a [u16] {
    match name {
        ItemName::Dot => &[DOT],
        ItemName::DotDot => &[DOT, DOT],
        ItemName::Entry(name) => {
            let units = buffer.get_mut(..name.len()).unwrap_or_default();
            for (slot, unit) in units.iter_mut().zip(name.units()) {
                *slot = unit;
            }
            units
        }
    }
}

/// An entry of the real directory as the original `FindFirstFileExW` or `FindNextFileW`
/// returned it.
pub(crate) struct FindRecord(WIN32_FIND_DATAW);

impl DiskEntry for FindRecord {
    fn name(&self) -> &[u16] {
        units_before_nul(&self.0.cFileName)
    }

    fn is_directory(&self) -> bool {
        self.0.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0
    }
}

pub(crate) fn units_before_nul(buffer: &[u16]) -> &[u16] {
    buffer.split(|&unit| unit == 0).next().unwrap_or_default()
}

/// What `WIN32_FIND_DATA` reports for one item. Times are `FILETIME` values.
#[derive(Debug)]
pub(crate) struct Meta<'a> {
    pub(crate) name: &'a [u16],
    pub(crate) attributes: u32,
    pub(crate) creation_time: u64,
    pub(crate) last_access_time: u64,
    pub(crate) last_write_time: u64,
    pub(crate) size: u64,
    pub(crate) short_name: &'a [u16],
    pub(crate) reparse_tag: u32,
}

fn join_halves(low: u32, high: u32) -> u64 {
    u64::from(low) | (u64::from(high) << 32)
}

pub(crate) fn meta<'e>(
    item: &Item<'e, '_, FindRecord>,
    name_buffer: &'e mut [u16; MAX_COMPONENT_UNITS],
) -> Meta<'e> {
    match item {
        Item::Package(item) => {
            let info = item.info;
            Meta {
                name: package_name(item.name, name_buffer),
                attributes: info.attributes,
                creation_time: info.creation_time,
                last_access_time: info.last_access_time,
                last_write_time: info.last_write_time,
                size: info.size,
                short_name: &[],
                reparse_tag: 0,
            }
        }
        Item::Disk(FindRecord(data)) => Meta {
            name: units_before_nul(&data.cFileName),
            attributes: data.dwFileAttributes,
            creation_time: join_halves(
                data.ftCreationTime.dwLowDateTime,
                data.ftCreationTime.dwHighDateTime,
            ),
            last_access_time: join_halves(
                data.ftLastAccessTime.dwLowDateTime,
                data.ftLastAccessTime.dwHighDateTime,
            ),
            last_write_time: join_halves(
                data.ftLastWriteTime.dwLowDateTime,
                data.ftLastWriteTime.dwHighDateTime,
            ),
            size: join_halves(data.nFileSizeLow, data.nFileSizeHigh),
            short_name: units_before_nul(&data.cAlternateFileName),
            reparse_tag: data.dwReserved0,
        },
    }
}

pub(crate) struct FindSearch {
    enumeration: Enumeration<'static, FindRecord>,
    basic: bool,
}

impl FindSearch {
    /// `on_disk` tells whether the searched directory exists on disk; `level` and `flags`
    /// are the caller's, and the disk listing is read with them.
    pub(crate) fn new(
        search: Search<'static>,
        on_disk: bool,
        path: &[u16],
        level: FINDEX_INFO_LEVELS,
        flags: u32,
    ) -> Result<Self, u32> {
        let mut enumeration = match search.directory {
            SearchDirectory::Root(directory) => Enumeration::merged(directory),
            SearchDirectory::Directory(entry) if on_disk => entry
                .as_directory()
                .map(Enumeration::merged)
                .ok_or(ERROR_PATH_NOT_FOUND)?,
            SearchDirectory::Directory(entry) => {
                Enumeration::package_only(entry).ok_or(ERROR_FILE_NOT_FOUND)?
            }
        };
        let view = if flags & FIND_FIRST_EX_ON_DISK_ENTRIES_ONLY == 0 {
            View::Merged
        } else {
            View::OnDisk
        };
        if enumeration.begin_with(Some(search.expression), true, view) {
            let records = read_disk_find(path, level, flags)?;
            enumeration.set_disk(records);
        }
        Ok(Self {
            enumeration,
            basic: level == FindExInfoBasic,
        })
    }

    pub(crate) fn basic(&self) -> bool {
        self.basic
    }

    pub(crate) fn peek(&mut self) -> Option<Item<'_, 'static, FindRecord>> {
        self.enumeration.peek()
    }

    pub(crate) fn advance(&mut self) {
        self.enumeration.advance();
    }
}

/// User-mode addresses and kernel handle values have this bit clear on every supported
/// target, so a stale token stays recognisable instead of reaching the original `FindClose`.
const FIND_TOKEN_TAG: usize = 1 << (usize::BITS - 1);

pub(crate) fn is_find_token(value: usize) -> bool {
    value & FIND_TOKEN_TAG != 0
}

/// A token is never a kernel handle, so `CloseHandle` and `FindClose` stay distinct.
#[derive(Default)]
pub(crate) struct FindTable {
    entries: Mutex<HashMap<usize, Box<FindSearch>>>,
}

impl FindTable {
    /// Fails only when the table cannot grow.
    pub(crate) fn insert(&self, search: FindSearch) -> Result<usize, ()> {
        let entry = Box::new(search);
        let token = (&raw const *entry).addr() | FIND_TOKEN_TAG;
        let mut entries = self.lock();
        if entries.try_reserve(1).is_err() {
            return Err(());
        }
        entries.insert(token, entry);
        Ok(token)
    }

    pub(crate) fn with<T>(
        &self,
        token: usize,
        run: impl FnOnce(&mut FindSearch) -> T,
    ) -> Option<T> {
        let mut entries = self.lock();
        let search = entries.get_mut(&token)?;
        Some(run(search))
    }

    pub(crate) fn close(&self, token: usize) -> bool {
        // The search is dropped after the lock.
        let removed = self.lock().remove(&token);
        removed.is_some()
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<usize, Box<FindSearch>>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct CompletionEvent(HANDLE);

impl CompletionEvent {
    fn new() -> Result<Self, NtStatus> {
        let mut handle = ptr::null_mut();
        // SAFETY: the out pointer is writable, and null attributes create a nameless event.
        let status = unsafe {
            NtCreateEvent(
                &raw mut handle,
                EVENT_ALL_ACCESS,
                ptr::null(),
                NotificationEvent,
                0,
            )
        };
        if status < 0 {
            return Err(status.into());
        }
        Ok(Self(handle))
    }

    /// Fails only when the handle no longer names the event.
    fn wait(&self) -> Result<(), NtStatus> {
        // SAFETY: the event is open; a null timeout waits until it is signaled.
        let status = unsafe { NtWaitForSingleObject(self.0, 0, ptr::null_mut()) };
        match NtStatus::from(status) {
            NtStatus::SUCCESS => Ok(()),
            failure => Err(failure),
        }
    }
}

impl Drop for CompletionEvent {
    fn drop(&mut self) {
        // SAFETY: the event owns its handle and closes it once, here.
        let _ = unsafe { NtClose::call(self.0) };
    }
}

/// The entries of the real directory that match `filter`, in the class of `layout`. Windows
/// ends a listing without a match with `STATUS_NO_SUCH_FILE` when it is the first query of the
/// handle and with `STATUS_NO_MORE_FILES` when it is a later one; neither is a failure here,
/// because the package may still have matching names and the merged listing decides what its
/// caller is told. The read restarts the handle's scan, which only the runtime's reads use:
/// every query of the application through the handle reaches the hook.
///
/// The handle is the application's and may be open for asynchronous I/O: NTFS pends the first
/// query of such a handle once it is bound to a completion port (measured), and the request
/// then completes into the buffer and the status block later, so a pending query is waited
/// for. Without an APC context Windows queues no packet to that port (measured), so the
/// application's port sees nothing of this listing.
fn read_disk_directory(
    handle: HANDLE,
    filter: &[u16],
    layout: &'static Layout,
) -> Result<Vec<DiskRecord>, NtStatus> {
    let bytes = filter
        .len()
        .checked_mul(2)
        .and_then(|bytes| u16::try_from(bytes).ok())
        .ok_or(NtStatus::INVALID_PARAMETER)?;
    let unicode = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        Buffer: filter.as_ptr().cast_mut(),
    };
    let event = CompletionEvent::new()?;
    // On the heap, so a request whose completion cannot be waited for can keep it.
    let mut status_block = Box::new(IO_STATUS_BLOCK::default());
    let mut buffer = vec![0u8; DISK_BUFFER_LEN];
    let mut records = Vec::new();
    let mut restart = true;
    loop {
        *status_block = IO_STATUS_BLOCK::default();
        // SAFETY: the handle is a live directory handle the service was given, the filter
        // outlives the call, the buffer and status block are writable for the length passed,
        // and a pending request is waited for before either is touched or released.
        let status = unsafe {
            NtQueryDirectoryFile::call(
                handle,
                event.0,
                None,
                ptr::null(),
                &raw mut *status_block,
                buffer.as_mut_ptr().cast(),
                u32::try_from(buffer.len()).unwrap_or(u32::MAX),
                layout.class(),
                0,
                &raw const unicode,
                u8::from(restart),
            )
        };
        restart = false;
        let status = if status == STATUS_PENDING {
            if let Err(failure) = event.wait() {
                // The request may still write them, so they are never released.
                mem::forget(buffer);
                mem::forget(status_block);
                return Err(failure);
            }
            // SAFETY: the completed request wrote its status.
            NtStatus::from(unsafe { status_block.Anonymous.Status })
        } else {
            NtStatus::from(status)
        };
        let information = status_block.Information.min(buffer.len());
        if matches!(status, NtStatus::NO_MORE_FILES | NtStatus::NO_SUCH_FILE) {
            break;
        }
        let failed = status.0 & 0x8000_0000 != 0;
        if failed && status != STATUS_BUFFER_OVERFLOW.into() {
            return Err(status);
        }
        for record in dir_info::records(buffer.get(..information).unwrap_or(&buffer), layout) {
            let record = DiskRecord::new(&record?, layout)?;
            if records.try_reserve(1).is_err() {
                return Err(STATUS_INSUFFICIENT_RESOURCES.into());
            }
            records.push(record);
        }
        if status == STATUS_BUFFER_OVERFLOW.into() || information == 0 {
            break;
        }
    }
    Ok(records)
}

/// Uses the original `FindFirstFileExW` with the caller's level and flags, so Windows applies
/// the same filter, 8.3 names included, and reports what it reports for that level.
fn read_disk_find(
    path: &[u16],
    level: FINDEX_INFO_LEVELS,
    flags: u32,
) -> Result<Vec<FindRecord>, u32> {
    let path = terminated(path);
    let mut data = WIN32_FIND_DATAW::default();
    // SAFETY: the path is NUL-terminated and `data` is writable for the call.
    let handle = unsafe {
        FindFirstFileExW::call(
            path.as_ptr(),
            level,
            (&raw mut data).cast(),
            FindExSearchNameMatch,
            ptr::null(),
            flags,
        )
    };
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        let code = last_error();
        return match code {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(Vec::new()),
            _ => Err(code),
        };
    }
    let mut records = Vec::new();
    loop {
        if records.try_reserve(1).is_err() {
            // SAFETY: `handle` is a live search the original FindFirstFileExW returned.
            let _ = unsafe { FindClose::call(handle) };
            return Err(ERROR_NOT_ENOUGH_MEMORY);
        }
        records.push(FindRecord(data));
        // SAFETY: `handle` is a live search and `data` is writable.
        let more = unsafe { FindNextFileW::call(handle, &raw mut data) };
        if more == 0 {
            let code = last_error();
            // SAFETY: as above; closing a live search.
            let _ = unsafe { FindClose::call(handle) };
            return if code == ERROR_NO_MORE_FILES {
                Ok(records)
            } else {
                Err(code)
            };
        }
    }
}
