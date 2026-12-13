//! The process-local table of package handles.
//!
//! A package handle is a restricted duplicate of a nameless event, so the application holds a
//! real kernel handle. The table keeps another handle to the same object as an anchor and checks
//! it with `CompareObjectHandles` on every lookup, so a closed and reused value is never mistaken
//! for a package object. A merged directory keeps the real handle Windows opened; the anchor is
//! a duplicate of it.
//!
//! Duplicating a handle within the process (`NtDuplicateObject`, which `DuplicateHandle` calls)
//! adds a binding to the same [`OpenObject`], so duplicates share its file position, mode,
//! byte-range locks and directory state. The close that removes the last binding waits, outside
//! the table lock, for in-flight leases before dropping the object, so the VFS share registration
//! and locks are released before the close returns, as at the last close of a file object.
//!
//! No other process can read a package object, so a package file or package-only directory
//! handle never reaches one: its kernel handle is never inheritable, duplicating it into another
//! process is refused with `STATUS_NOT_SUPPORTED`, and a copy in the process asked to be
//! inheritable is made without inheritance, as an inheritable open is (the UCRT's `_dup` asks
//! for one).
//!
//! Every close and every device control in the process consults the table (`NtClose` and
//! `NtDeviceIoControlFile`, which Winsock calls for every socket request, are intercepted), so a
//! handle that is not the package's must cost little: a count of the bound handles by value,
//! read without the lock, rules out most of them before the shared lock, whose count every
//! thread would otherwise write.

use std::collections::HashMap;
use std::collections::TryReserveError;
use std::fmt;
use std::io;
use std::ops::Deref;
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{
    Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard,
};

use velamen_format::{Directory, Entry};
use velamen_status::NtStatus;
use velamen_vfs::{Base, FileObject, HandleState, PackageDirectory, access};
use windows_sys::Wdk::System::SystemServices::EVENT_QUERY_STATE;
use windows_sys::Win32::Foundation::{
    CompareObjectHandles, DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS, HANDLE,
    INVALID_HANDLE_VALUE, OBJ_INHERIT, STATUS_NO_MEMORY,
};
use windows_sys::Win32::System::Threading::CreateEventW;

use super::outcome::Outcome;
use super::query::DirectoryState;
use super::sys::files::{CloseHandle, NtDuplicateObject};

const APPLICATION_EVENT_ACCESS: u32 = access::SYNCHRONIZE | EVENT_QUERY_STATE;

/// `NtCurrentProcess()`.
const CURRENT_PROCESS: HANDLE = -1_isize as HANDLE;

pub(crate) fn same_process(process: HANDLE) -> bool {
    if process == CURRENT_PROCESS {
        return true;
    }
    if process.is_null() {
        return false;
    }
    // SAFETY: both values are process handles in this process; the call only reads identity.
    unsafe { CompareObjectHandles(process, CURRENT_PROCESS) != 0 }
}

/// The original `NtDuplicateObject` from this process.
fn duplicate_object(
    source: HANDLE,
    target_process: HANDLE,
    target: *mut HANDLE,
    access: u32,
    attributes: u32,
    options: u32,
) -> NtStatus {
    // SAFETY: `source` is open in this process, and `target` is null or writable; the kernel
    // validates the rest.
    unsafe {
        NtDuplicateObject::call(
            CURRENT_PROCESS,
            source,
            target_process,
            target,
            access,
            attributes,
            options,
        )
    }
    .into()
}

fn duplicate_here(source: HANDLE, access: u32, options: u32) -> io::Result<HANDLE> {
    let mut duplicate = ptr::null_mut();
    let status = duplicate_object(
        source,
        CURRENT_PROCESS,
        &raw mut duplicate,
        access,
        0,
        options,
    );
    if status.is_error() {
        return Err(io::Error::other(format!(
            "duplicating a handle failed with {:#010x}",
            status.0
        )));
    }
    Ok(duplicate)
}

pub(crate) struct Identity {
    anchor: Arc<Anchor>,
}

impl Identity {
    pub(crate) fn create() -> io::Result<(HANDLE, Self)> {
        let anchor = Arc::new(Anchor::event()?);
        let handle = anchor.application_handle()?;
        Ok((handle, Self { anchor }))
    }

    pub(crate) fn is_live(&self, handle: HANDLE) -> bool {
        self.anchor.is_live(handle)
    }
}

/// Closed through the original `CloseHandle`: in a product this image's import is patched.
struct Anchor(HANDLE);

// SAFETY: kernel handles have no thread affinity, and `Drop` closes this one exactly once.
unsafe impl Send for Anchor {}

// SAFETY: shared access only compares or duplicates the handle.
unsafe impl Sync for Anchor {}

impl Drop for Anchor {
    fn drop(&mut self) {
        // SAFETY: the anchor owns its handle and closes it once, here.
        let _ = unsafe { CloseHandle::call(self.0) };
    }
}

impl Anchor {
    fn event() -> io::Result<Self> {
        // SAFETY: null name and attributes are valid and create a nameless event.
        let handle = unsafe { CreateEventW(ptr::null(), 1, 1, ptr::null()) };
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }

    fn duplicate_of(handle: HANDLE) -> io::Result<Self> {
        duplicate_here(handle, 0, DUPLICATE_SAME_ACCESS).map(Self)
    }

    fn is_live(&self, handle: HANDLE) -> bool {
        // SAFETY: both values are handles in this process; the call only reads identity.
        unsafe { CompareObjectHandles(self.0, handle) != 0 }
    }

    fn application_handle(&self) -> io::Result<HANDLE> {
        duplicate_here(self.0, APPLICATION_EVENT_ACCESS, 0)
    }
}

enum ObjectKind {
    File(FileObject<'static>),
    Directory(PackageDirectory<'static>),
    Merged {
        directory: Directory<'static>,
        path: Arc<[u16]>,
    },
}

/// One logical open shared by every handle duplicated from it.
pub(crate) struct OpenObject {
    kind: ObjectKind,
    /// The virtual root in the object manager's namespace as the open spelled it: the names of
    /// the object start with the root, and an opened name keeps an 8.3 alias of a component.
    root: Arc<[u16]>,
    control: Mutex<Control>,
    released: Condvar,
    /// Shared by every duplicated directory handle.
    enumeration: Mutex<Option<DirectoryState>>,
}

#[derive(Default)]
struct Control {
    bindings: usize,
    leases: usize,
    closing: bool,
}

impl OpenObject {
    fn new(kind: ObjectKind, root: Arc<[u16]>) -> Self {
        Self {
            kind,
            root,
            control: Mutex::new(Control::default()),
            released: Condvar::new(),
            enumeration: Mutex::new(None),
        }
    }

    #[must_use]
    pub(crate) fn file(&self) -> Option<&FileObject<'static>> {
        match &self.kind {
            ObjectKind::File(file) => Some(file),
            ObjectKind::Directory(_) | ObjectKind::Merged { .. } => None,
        }
    }

    #[must_use]
    pub(crate) fn directory(&self) -> Option<&PackageDirectory<'static>> {
        match &self.kind {
            ObjectKind::Directory(directory) => Some(directory),
            ObjectKind::File(_) | ObjectKind::Merged { .. } => None,
        }
    }

    /// For a real merged directory: its package directory and resolved disk path.
    #[must_use]
    pub(crate) fn merged(&self) -> Option<(&Directory<'static>, &[u16])> {
        match &self.kind {
            ObjectKind::Merged { directory, path } => Some((directory, path)),
            ObjectKind::File(_) | ObjectKind::Directory(_) => None,
        }
    }

    #[must_use]
    pub(crate) fn entry(&self) -> Option<Entry<'static>> {
        match &self.kind {
            ObjectKind::File(file) => Some(file.entry()),
            ObjectKind::Directory(directory) => Some(directory.entry()),
            ObjectKind::Merged { .. } => None,
        }
    }

    #[must_use]
    pub(crate) fn state(&self) -> Option<&HandleState> {
        match &self.kind {
            ObjectKind::File(file) => Some(file.state()),
            ObjectKind::Directory(directory) => Some(directory.state()),
            ObjectKind::Merged { .. } => None,
        }
    }

    #[must_use]
    pub(crate) fn root(&self) -> &Arc<[u16]> {
        &self.root
    }

    /// What a native request relative to this object starts from, and the disk path of a
    /// merged directory.
    pub(crate) fn relative_base(&self) -> (Base<'static>, Option<&[u16]>) {
        match &self.kind {
            ObjectKind::File(file) => (Base::File(file.entry()), None),
            ObjectKind::Directory(directory) => (directory.base(), None),
            ObjectKind::Merged { directory, path } => (Base::Merged(*directory), Some(path)),
        }
    }

    pub(crate) fn directory_state(&self) -> Option<&Mutex<Option<DirectoryState>>> {
        match &self.kind {
            ObjectKind::File(_) => None,
            ObjectKind::Directory(_) | ObjectKind::Merged { .. } => Some(&self.enumeration),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Control> {
        self.control.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn add_binding(&self) {
        self.lock().bindings += 1;
    }

    /// Returns whether this was the last binding, which also marks the object closing so no
    /// new lease can start.
    fn remove_binding(&self) -> bool {
        let mut control = self.lock();
        control.bindings = control.bindings.saturating_sub(1);
        if control.bindings == 0 {
            control.closing = true;
            true
        } else {
            false
        }
    }

    fn acquire(self: &Arc<Self>, rights: u32) -> Option<Lease> {
        let mut control = self.lock();
        if control.closing {
            return None;
        }
        control.leases += 1;
        Some(Lease {
            object: Arc::clone(self),
            rights,
        })
    }

    fn wait_for_leases(&self) {
        drop(
            self.released
                .wait_while(self.lock(), |control| control.leases != 0)
                .unwrap_or_else(PoisonError::into_inner),
        );
    }
}

impl fmt::Debug for OpenObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let control = self.lock();
        let kind = match &self.kind {
            ObjectKind::File(file) => format_args!("file({})", file.entry().id()),
            ObjectKind::Directory(directory) => {
                format_args!("directory({})", directory.entry().id())
            }
            ObjectKind::Merged { directory, .. } => {
                format_args!(
                    "merged({})",
                    directory.entry().map_or(0, |entry| entry.id())
                )
            }
        };
        f.debug_struct("OpenObject")
            .field("kind", &kind)
            .field("bindings", &control.bindings)
            .field("leases", &control.leases)
            .field("closing", &control.closing)
            .finish_non_exhaustive()
    }
}

/// One operation's use of an open object; the last close waits until every lease is dropped.
pub(crate) struct Lease {
    object: Arc<OpenObject>,
    rights: u32,
}

impl Lease {
    /// The rights of the handle that produced this lease.
    #[must_use]
    pub(crate) fn rights(&self) -> u32 {
        self.rights
    }

    #[must_use]
    pub(crate) fn object(&self) -> &OpenObject {
        &self.object
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut control = self.object.lock();
        control.leases = control.leases.saturating_sub(1);
        if control.closing && control.leases == 0 {
            self.object.released.notify_all();
        }
    }
}

impl fmt::Debug for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Lease")
            .field("object", &self.object)
            .field("rights", &format_args!("{:#x}", self.rights))
            .finish()
    }
}

struct Binding {
    anchor: Arc<Anchor>,
    object: Arc<OpenObject>,
    rights: u32,
}

#[derive(Debug)]
pub enum PublishError {
    Io(io::Error),
    OutOfMemory,
}

impl fmt::Display for PublishError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "creating the package handle anchor failed: {error}"),
            Self::OutOfMemory => f.write_str("not enough memory for a package handle"),
        }
    }
}

impl std::error::Error for PublishError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::OutOfMemory => None,
        }
    }
}

/// The arguments of `NtDuplicateObject`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DuplicateRequest {
    pub source_process: HANDLE,
    pub source: HANDLE,
    pub target_process: HANDLE,
    /// Whether the caller passed an out pointer for the new handle.
    pub target_present: bool,
    pub desired_access: u32,
    /// `OBJ_*` attributes of the new handle.
    pub attributes: u32,
    pub options: u32,
}

/// Slots of [`Bound`], a power of two.
const BOUND_SLOTS: usize = 1024;

/// How many bound handle values fall in each slot. A handle whose slot counts none is not
/// bound. Counts change under the table's write lock and are read without it: a handle reaches
/// another thread after its binding, by whatever the application synchronizes with, so that
/// thread sees the count that includes it.
struct Bound([AtomicU32; BOUND_SLOTS]);

impl Bound {
    /// Handle values are multiples of four; the mask keeps the index in bounds.
    fn slot(&self, key: usize) -> Option<&AtomicU32> {
        self.0.get((key >> 2) & (BOUND_SLOTS - 1))
    }

    fn may_contain(&self, key: usize) -> bool {
        self.slot(key)
            .is_none_or(|count| count.load(Ordering::Relaxed) != 0)
    }
}

impl Default for Bound {
    fn default() -> Self {
        Self(std::array::from_fn(|_| AtomicU32::new(0)))
    }
}

/// The bindings under the write lock, keeping [`Bound`] in step.
struct Entries<'a> {
    map: RwLockWriteGuard<'a, HashMap<usize, Binding>>,
    bound: &'a Bound,
}

impl Entries<'_> {
    fn insert(&mut self, key: usize, binding: Binding) -> Option<Binding> {
        let replaced = self.map.insert(key, binding);
        if replaced.is_none()
            && let Some(count) = self.bound.slot(key)
        {
            count.fetch_add(1, Ordering::Relaxed);
        }
        replaced
    }

    fn remove(&mut self, key: usize) -> Option<Binding> {
        let removed = self.map.remove(&key);
        if removed.is_some()
            && let Some(count) = self.bound.slot(key)
        {
            count.fetch_sub(1, Ordering::Relaxed);
        }
        removed
    }

    fn try_reserve(&mut self, additional: usize) -> Result<(), TryReserveError> {
        self.map.try_reserve(additional)
    }
}

impl Deref for Entries<'_> {
    type Target = HashMap<usize, Binding>;

    fn deref(&self) -> &Self::Target {
        &self.map
    }
}

#[derive(Default)]
pub(crate) struct HandleTable {
    entries: RwLock<HashMap<usize, Binding>>,
    bound: Bound,
}

impl HandleTable {
    /// `root` is the virtual root as the open spelled it, in the object manager's namespace.
    pub(crate) fn publish_file(
        &self,
        file: FileObject<'static>,
        rights: u32,
        root: Arc<[u16]>,
    ) -> Result<HANDLE, PublishError> {
        self.publish(ObjectKind::File(file), rights, root)
    }

    /// `root` as for [`Self::publish_file`].
    pub(crate) fn publish_directory(
        &self,
        directory: PackageDirectory<'static>,
        rights: u32,
        root: Arc<[u16]>,
    ) -> Result<HANDLE, PublishError> {
        self.publish(ObjectKind::Directory(directory), rights, root)
    }

    fn publish(
        &self,
        kind: ObjectKind,
        rights: u32,
        root: Arc<[u16]>,
    ) -> Result<HANDLE, PublishError> {
        let anchor = Arc::new(Anchor::event().map_err(PublishError::Io)?);
        let application = anchor.application_handle().map_err(PublishError::Io)?;
        let object = Arc::new(OpenObject::new(kind, root));
        let binding = Binding {
            anchor,
            object,
            rights,
        };
        self.bind(application, binding).inspect_err(|_| {
            // SAFETY: the table created `application` above and nothing else has it yet.
            let _ = unsafe { CloseHandle::call(application) };
        })?;
        Ok(application)
    }

    /// `handle` stays the application's; the table anchors a duplicate of it. `root` as for
    /// [`Self::publish_file`].
    pub(crate) fn publish_merged(
        &self,
        handle: HANDLE,
        directory: Directory<'static>,
        path: Arc<[u16]>,
        root: Arc<[u16]>,
    ) -> Result<(), PublishError> {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(PublishError::Io(io::Error::from(
                io::ErrorKind::InvalidInput,
            )));
        }
        let anchor = Arc::new(Anchor::duplicate_of(handle).map_err(PublishError::Io)?);
        let object = Arc::new(OpenObject::new(
            ObjectKind::Merged { directory, path },
            root,
        ));
        let binding = Binding {
            anchor,
            object,
            rights: 0,
        };
        self.bind(handle, binding)
    }

    fn bind(&self, handle: HANDLE, binding: Binding) -> Result<(), PublishError> {
        binding.object.add_binding();
        let mut entries = self.write();
        if entries.try_reserve(1).is_err() {
            return Err(PublishError::OutOfMemory);
        }
        let replaced = entries.insert(handle as usize, binding);
        retire_unlocked(entries, replaced);
        Ok(())
    }

    /// `None` unless `handle` is one of this table's live handles.
    #[must_use]
    pub(crate) fn lookup(&self, handle: HANDLE) -> Option<Lease> {
        let key = live_key(handle).filter(|&key| self.bound.may_contain(key))?;
        let entries = self.read();
        let binding = entries.get(&key)?;
        if binding.anchor.is_live(handle) {
            return binding.object.acquire(binding.rights);
        }
        drop(entries);
        self.remove_stale(key, handle);
        None
    }

    fn remove_stale(&self, key: usize, handle: HANDLE) {
        let mut entries = self.write();
        let stale = entries
            .get(&key)
            .is_some_and(|binding| !binding.anchor.is_live(handle));
        let stale = stale.then(|| entries.remove(key)).flatten();
        retire_unlocked(entries, stale);
    }

    fn is_bound(&self, key: usize) -> bool {
        self.bound.may_contain(key) && self.read().contains_key(&key)
    }

    /// Closes a package handle with `close`, the original `CloseHandle` or `NtClose` the
    /// application called, whose refusal fails the close: the handle stays the package's.
    #[must_use]
    pub(crate) fn close<E>(
        &self,
        handle: HANDLE,
        close: impl FnOnce(HANDLE) -> Result<(), E>,
    ) -> Outcome<(), E> {
        let Some(key) = live_key(handle).filter(|&key| self.is_bound(key)) else {
            return Outcome::PassThrough;
        };
        let mut entries = self.write();
        let Some(binding) = entries.get(&key) else {
            return Outcome::PassThrough;
        };
        if !binding.anchor.is_live(handle) {
            let stale = entries.remove(key);
            retire_unlocked(entries, stale);
            return Outcome::PassThrough;
        }
        // Closing under the lock means a concurrent duplicate never sees a binding whose real
        // handle is gone.
        if let Err(error) = close(handle) {
            return Outcome::Fail(error);
        }
        let removed = entries.remove(key);
        retire_unlocked(entries, removed);
        Outcome::Done(())
    }

    /// `NtDuplicateObject` of a handle of this process the table binds. A copy in this process
    /// shares the open. Windows duplicates the kernel handle, which validates the rest of the
    /// request as for any object and closes the source when `DUPLICATE_CLOSE_SOURCE` asks to,
    /// also when the duplication fails. A merged directory is a real directory, which Windows
    /// also duplicates into another process.
    ///
    /// The status of the duplication and the new handle for the caller's out pointer, null
    /// when there is none, as Windows writes it on a failure; `None` for a handle that is not a
    /// package handle of this process, which the caller duplicates with the original API.
    #[must_use]
    pub(crate) fn duplicate(&self, request: DuplicateRequest) -> Option<(NtStatus, HANDLE)> {
        let DuplicateRequest {
            source,
            target_process,
            options,
            ..
        } = request;
        let key = live_key(source).filter(|&key| self.is_bound(key))?;
        // The value names another object in another process.
        if !same_process(request.source_process) {
            return None;
        }
        let mut entries = self.write();
        let binding = entries.get(&key)?;
        if !binding.anchor.is_live(source) {
            let stale = entries.remove(key);
            retire_unlocked(entries, stale);
            return None;
        }
        let anchor = Arc::clone(&binding.anchor);
        let object = Arc::clone(&binding.object);
        let merged = object.merged().is_some();
        let here = same_process(target_process);
        let rights = copy_rights(merged, binding.rights, &request).and_then(|rights| {
            entries
                .try_reserve(1)
                .map(|()| rights)
                .map_err(|_| NtStatus::from(STATUS_NO_MEMORY))
        });
        let mut replaced = None;
        let (status, copy) = match rights {
            Err(status) => {
                if options & DUPLICATE_CLOSE_SOURCE != 0 {
                    // SAFETY: `source` is the application's live handle, which
                    // `DUPLICATE_CLOSE_SOURCE` asked to close.
                    let _ = unsafe { CloseHandle::call(source) };
                }
                (status, ptr::null_mut())
            }
            Ok(rights) => {
                let (kernel_access, kernel_attributes, kernel_options) = if merged {
                    (request.desired_access, request.attributes, options)
                } else {
                    (
                        APPLICATION_EVENT_ACCESS,
                        request.attributes & !OBJ_INHERIT,
                        options & !DUPLICATE_SAME_ACCESS,
                    )
                };
                // A copy made without an out pointer stays open, as Windows keeps it, so the
                // table needs its value.
                let mut copy = ptr::null_mut();
                let out = if request.target_present || !target_process.is_null() {
                    &raw mut copy
                } else {
                    ptr::null_mut()
                };
                let status = duplicate_object(
                    source,
                    target_process,
                    out,
                    kernel_access,
                    kernel_attributes,
                    kernel_options,
                );
                if !status.is_error() && here && !copy.is_null() {
                    object.add_binding();
                    replaced = entries.insert(
                        copy as usize,
                        Binding {
                            anchor,
                            object,
                            rights,
                        },
                    );
                }
                (
                    status,
                    if status.is_error() {
                        ptr::null_mut()
                    } else {
                        copy
                    },
                )
            }
        };
        let closed = entries
            .get(&key)
            .is_some_and(|binding| !binding.anchor.is_live(source));
        let removed = closed.then(|| entries.remove(key)).flatten();
        retire_unlocked(entries, removed.into_iter().chain(replaced));
        Some((status, copy))
    }

    fn read(&self) -> RwLockReadGuard<'_, HashMap<usize, Binding>> {
        self.entries.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> Entries<'_> {
        Entries {
            map: self.entries.write().unwrap_or_else(PoisonError::into_inner),
            bound: &self.bound,
        }
    }
}

/// The rights of a copy of a handle with `source` rights, or why it is refused: a package object
/// does not leave the process, so a copy in another process is not supported. Windows checks the
/// copy of a merged directory, which is a real one.
fn copy_rights(merged: bool, source: u32, request: &DuplicateRequest) -> Result<u32, NtStatus> {
    if merged {
        return Ok(0);
    }
    let target = request.target_process;
    if !target.is_null() && !same_process(target) {
        return Err(NtStatus::NOT_SUPPORTED);
    }
    duplicate_rights(source, request.desired_access, request.options)
}

/// The rights of an in-process copy of a package handle with `source` rights (measured with
/// `DuplicateHandle` and `NtDuplicateObject` on NTFS files): the same with
/// `DUPLICATE_SAME_ACCESS`, otherwise the requested rights, which must be among the source's;
/// `MAXIMUM_ALLOWED` adds none.
fn duplicate_rights(source: u32, desired: u32, options: u32) -> Result<u32, NtStatus> {
    if options & DUPLICATE_SAME_ACCESS != 0 {
        return Ok(source);
    }
    let requested = access::map_generic(desired & !access::MAXIMUM_ALLOWED);
    if requested & !source != 0 {
        return Err(NtStatus::ACCESS_DENIED);
    }
    Ok(requested)
}

pub(crate) fn live_key(handle: HANDLE) -> Option<usize> {
    (!handle.is_null() && handle != INVALID_HANDLE_VALUE).then_some(handle as usize)
}

/// Releases the table lock, then drops `bindings`: the last binding of an object waits for its
/// leases.
fn retire_unlocked(entries: Entries<'_>, bindings: impl IntoIterator<Item = Binding>) {
    drop(entries);
    for binding in bindings {
        if binding.object.remove_binding() {
            binding.object.wait_for_leases();
        }
    }
}

impl fmt::Debug for HandleTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bindings = self.read().len();
        f.debug_struct("HandleTable")
            .field("bindings", &bindings)
            .finish()
    }
}
