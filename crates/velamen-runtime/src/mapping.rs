use std::ffi::c_void;
use std::fmt;
use std::fs::File;
use std::io;
use std::mem::ManuallyDrop;
use std::os::windows::io::{
    AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, HandleOrInvalid, OwnedHandle,
};
use std::ptr::{self, NonNull};
use std::sync::Arc;

use velamen_format::DATA_ALIGNMENT;
use velamen_status::NtStatus;
use velamen_vfs::{Error, FileObject, Section};
use windows_sys::Wdk::Storage::FileSystem::NtCreateSection;
use windows_sys::Wdk::System::Memory::NtMapViewOfSection;
use windows_sys::Win32::Foundation::{GENERIC_READ, RtlNtStatusToDosError};
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ, ReOpenFile};
use windows_sys::Win32::System::Memory::{
    FILE_MAP_READ, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile, MapViewOfFileEx, PAGE_READONLY,
    SEC_COMMIT, SECTION_ALL_ACCESS, UnmapViewOfFile,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use crate::package::PackageReader;
use crate::win::hook::memory;
use crate::win::sys::files::NtMapViewOfSectionEx;

// Only for `File`: an arbitrary `Backing + AsHandle` need not read from the handle it exposes.
impl PackageReader<'_, File> {
    /// `CreateFileMapping` on a package file; the VFS validates the arguments
    /// ([`FileObject::create_section`]). `file` must come from a VFS over [`Self::index`]
    /// (checked by identity). The section keeps neither `file`, the reader nor the backing.
    ///
    /// # Errors
    ///
    /// [`MapError::Io`] with `ERROR_SHARING_VIOLATION` while another handle or a writable view
    /// can write to the product.
    pub fn create_section(
        &self,
        file: &FileObject<'_>,
        protect: u32,
        maximum_size: u64,
    ) -> Result<DataSection, MapError> {
        let entry = file.entry();
        if !self.index().owns(&entry) {
            return Err(MapError::ForeignEntry);
        }
        let section = file.create_section(protect, maximum_size)?;
        let data = entry.data_range().ok_or(MapError::ForeignEntry)?;
        let covered = section.range();
        if covered.start != data.start || covered.end > data.end {
            return Err(MapError::ForeignEntry);
        }
        let package = self.package();
        let seal = Arc::new(seal(package.backing().as_handle())?);
        // `load` keeps the package, and so the section, below 4 GiB in the backing.
        let handle = create_mapping(seal.as_handle(), package.offset() + covered.end)?;
        Ok(DataSection {
            handle,
            seal,
            section,
            package_offset: package.offset(),
        })
    }
}

/// A read-only Windows section for one package entry. Its handle stays private because
/// Windows sections start at offset zero of the product, not at the entry.
///
/// The package and its data slots start on [`DATA_ALIGNMENT`] boundaries, so rounding a view
/// to whole pages can expose padding or more of the same file, never the next entry. Views are
/// `FILE_MAP_READ` even when `PAGE_EXECUTE_READ` was requested.
///
/// The section and its views hold a reopened handle without write sharing, which keeps writers
/// (writable mappings included) out even after the backing is closed, on filesystems that
/// enforce sharing.
pub struct DataSection {
    /// Spans from the start of the product to the end of `section`.
    handle: OwnedHandle,
    seal: Arc<OwnedHandle>,
    section: Section,
    package_offset: u64,
}

impl DataSection {
    /// `MapViewOfFile`; the VFS validates the arguments ([`Section::map_view`]). The view
    /// outlives the section.
    ///
    /// # Errors
    ///
    /// [`MapError::Vfs`] with [`Error::NotSupported`] when the page size does not divide
    /// [`DATA_ALIGNMENT`].
    pub fn map_view(
        &self,
        desired_access: u32,
        offset: u64,
        length: u64,
    ) -> Result<DataView, MapError> {
        self.map_view_at(desired_access, offset, length, None)
    }

    /// [`Self::map_view`] at `base` as `MapViewOfFileEx` takes it, or where Windows chooses.
    pub fn map_view_at(
        &self,
        desired_access: u32,
        offset: u64,
        length: u64,
        base: Option<NonNull<c_void>>,
    ) -> Result<DataView, MapError> {
        let view = self
            .section
            .map_view(desired_access, offset, length, granularity()?)?;
        let covered = self.section.range();
        if view.start < covered.start || view.end > covered.end {
            return Err(MapError::ForeignEntry);
        }
        let len = isize::try_from(view.end - view.start)
            .map_err(|_| Error::InvalidViewSize)?
            .cast_unsigned();
        let (high, low) = halves(self.package_offset + view.start);
        let address = match base {
            // SAFETY: `handle` is a `PAGE_READONLY` section this value owns, and the VFS placed
            // the view inside it at an allocation-granular offset. Mapping touches no existing
            // memory; `base` is only read as an address.
            Some(base) => unsafe {
                MapViewOfFileEx(
                    self.handle.as_raw_handle(),
                    FILE_MAP_READ,
                    high,
                    low,
                    len,
                    base.as_ptr(),
                )
            },
            // SAFETY: as above.
            None => unsafe {
                MapViewOfFile(self.handle.as_raw_handle(), FILE_MAP_READ, high, low, len)
            },
        };
        let address =
            NonNull::new(address.Value.cast::<u8>()).ok_or_else(io::Error::last_os_error)?;
        Ok(DataView {
            bytes: NonNull::slice_from_raw_parts(address, len),
            seal: Arc::clone(&self.seal),
        })
    }

    /// `NtMapViewOfSection[Ex]` of the section into this process with the caller's arguments,
    /// which Windows checks as it checks them for a file's data section: the product section
    /// ends where this section ends, so Windows refuses a view past the end and sizes one that
    /// runs to it, and it fits a view into a placeholder the caller reserved. The view's size is
    /// the one Windows reports, in whole pages.
    ///
    /// # Errors
    ///
    /// [`MapError::Vfs`] with [`Error::MappedAlignment`] for an offset Windows would refuse as
    /// not allocation-granular, checked here so that no view can start before the entry;
    /// [`MapError::Status`] with the status Windows refuses the view with.
    pub fn map_view_native(&self, view: &NativeView) -> Result<DataView, MapError> {
        if !view.offset.is_multiple_of(granularity()?) {
            return Err(Error::MappedAlignment.into());
        }
        let mut offset = self
            .package_offset
            .checked_add(self.section.range().start)
            .and_then(|start| start.checked_add(view.offset))
            .and_then(|offset| i64::try_from(offset).ok())
            .ok_or(MapError::Status(NtStatus::INVALID_VIEW_SIZE))?;
        let mut base = view.base;
        let mut size = view.size;
        // SAFETY: GetCurrentProcess has no preconditions.
        let process = unsafe { GetCurrentProcess() };
        let section = self.handle.as_raw_handle();
        let status = match view.call {
            ViewCall::Section {
                zero_bits,
                commit_size,
                inherit_disposition,
            } =>
            // SAFETY: `section` is a `PAGE_READONLY` section this value owns and the outputs are
            // locals; Windows checks the placement, which touches no existing memory.
            unsafe {
                NtMapViewOfSection(
                    section,
                    process,
                    &raw mut base,
                    zero_bits,
                    commit_size,
                    &raw mut offset,
                    &raw mut size,
                    inherit_disposition,
                    view.allocation_type,
                    view.protection,
                )
            },
            // SAFETY: as above; a placeholder Windows replaces is the caller's own.
            ViewCall::SectionEx => unsafe {
                NtMapViewOfSectionEx::call(
                    section,
                    process,
                    &raw mut base,
                    &raw mut offset,
                    &raw mut size,
                    view.allocation_type,
                    view.protection,
                    ptr::null_mut(),
                    0,
                )
            },
        };
        if status < 0 {
            return Err(MapError::Status(status.into()));
        }
        // A mapped view is never at address zero.
        let address = NonNull::new(base.cast::<u8>())
            .ok_or_else(|| MapError::Io(io::ErrorKind::InvalidData.into()))?;
        Ok(DataView {
            bytes: NonNull::slice_from_raw_parts(address, size),
            seal: Arc::clone(&self.seal),
        })
    }

    /// Whether the section was created with `PAGE_EXECUTE_READ`.
    #[must_use]
    pub fn is_executable(&self) -> bool {
        self.section.is_executable()
    }

    /// The section size in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.section.size()
    }
}

/// What `NtMapViewOfSection[Ex]` takes besides the section and the process; `offset` counts
/// from the start of the section.
#[derive(Debug, Clone, Copy)]
pub struct NativeView {
    /// `*BaseAddress`: the address to map at, or null for one Windows chooses.
    pub base: *mut c_void,
    /// `*SectionOffset`, zero for none.
    pub offset: u64,
    /// `*ViewSize`: zero maps to the end of the section.
    pub size: usize,
    /// `AllocationType`.
    pub allocation_type: u32,
    /// `Win32Protect`, or `PageProtection` of the `Ex` function.
    pub protection: u32,
    /// The function that maps the view.
    pub call: ViewCall,
}

/// The native function that maps a [`NativeView`], with the arguments only it takes.
#[derive(Debug, Clone, Copy)]
pub enum ViewCall {
    /// `NtMapViewOfSection`.
    Section {
        /// `ZeroBits`.
        zero_bits: usize,
        /// `CommitSize`.
        commit_size: usize,
        /// `InheritDisposition`.
        inherit_disposition: i32,
    },
    /// `NtMapViewOfSectionEx` without extended parameters, which can replace a placeholder.
    SectionEx,
}

impl fmt::Debug for DataSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataSection")
            .field("package_offset", &self.package_offset)
            .field("range", &self.section.range())
            .finish_non_exhaustive()
    }
}

/// A mapped read-only view of a package file; dropping it unmaps it.
pub struct DataView {
    bytes: NonNull<[u8]>,
    /// Keeps writers out of the product while the view is mapped.
    seal: Arc<OwnedHandle>,
}

impl DataView {
    /// The view's base address. The last page can include bytes past the view's logical end
    /// (see [`DataSection`]); only dropping the view may unmap it.
    #[must_use]
    pub fn as_ptr(&self) -> *const u8 {
        self.bytes.cast::<u8>().as_ptr()
    }

    /// Valid until the view is dropped. A Rust reference would also require that the bytes do
    /// not change, which share modes cannot guarantee (e.g. writes made on a remote server);
    /// [`PackageReader::read_at`] copies instead.
    #[must_use]
    pub fn as_raw_slice(&self) -> *const [u8] {
        self.bytes.as_ptr()
    }

    /// The length of [`Self::as_raw_slice`]: the requested length for a view mapped with
    /// [`DataSection::map_view_at`], whole pages for one mapped with
    /// [`DataSection::map_view_native`].
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Whether the view is empty, which a mapped view never is.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Releases a view its owner unmapped another way, as the application's own unmap call
    /// does; only the hold on the product is dropped.
    pub fn release_unmapped(self) {
        let view = ManuallyDrop::new(self);
        // SAFETY: `view` is never dropped, so its seal is moved out exactly once.
        drop(unsafe { ptr::read(&raw const view.seal) });
    }
}

impl Drop for DataView {
    fn drop(&mut self) {
        let view = MEMORY_MAPPED_VIEW_ADDRESS {
            Value: self.bytes.cast().as_ptr(),
        };
        // SAFETY: this value owns the view at its original base address.
        unsafe { UnmapViewOfFile(view) };
    }
}

// SAFETY: views can be used and unmapped on any thread; only the owner unmaps, and the methods
// hand out raw pointers, not references into the file.
unsafe impl Send for DataView {}

// SAFETY: shared access only reads the pointer and length, not the underlying file.
unsafe impl Sync for DataView {}

impl fmt::Debug for DataView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataView")
            .field("address", &self.as_ptr())
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// [`PackageReader::create_section`] or [`DataSection::map_view`] failed; nothing was
/// created or mapped.
#[derive(Debug)]
pub enum MapError {
    /// The file object belongs to another package, or the VFS answered with bytes outside
    /// the section.
    ForeignEntry,
    /// Refused by the VFS; [`Error::win32`] gives the Windows error code.
    Vfs(Error),
    /// Windows failed to reopen the product, create the section or map the view.
    Io(io::Error),
    /// Windows refused a native view with this status.
    Status(NtStatus),
}

impl fmt::Display for MapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForeignEntry => f.write_str("the file object belongs to another package"),
            Self::Vfs(error) => error.fmt(f),
            Self::Io(error) => write!(f, "mapping the package failed: {error}"),
            Self::Status(status) => write!(f, "mapping the package failed with {:#010x}", status.0),
        }
    }
}

impl std::error::Error for MapError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ForeignEntry | Self::Status(_) => None,
            Self::Vfs(error) => Some(error),
            Self::Io(error) => Some(error),
        }
    }
}

impl From<Error> for MapError {
    fn from(error: Error) -> Self {
        Self::Vfs(error)
    }
}

impl From<io::Error> for MapError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

fn seal(backing: BorrowedHandle<'_>) -> io::Result<OwnedHandle> {
    // SAFETY: `backing` is open for the duration of the call; ReOpenFile neither keeps
    // nor closes it.
    let reopened = unsafe {
        ReOpenFile(
            backing.as_raw_handle(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE,
            0,
        )
    };
    // SAFETY: ReOpenFile returns a new handle that nothing else owns, or
    // INVALID_HANDLE_VALUE, which `HandleOrInvalid` stands for.
    let reopened = unsafe { HandleOrInvalid::from_raw_handle(reopened) };
    OwnedHandle::try_from(reopened).map_err(|_| io::Error::last_os_error())
}

/// A section with every right, so that Windows refuses a view by the section's protection, as
/// for a file section the caller's handle grants every right of, not by the handle's.
fn create_mapping(file: BorrowedHandle<'_>, size: u64) -> io::Result<OwnedHandle> {
    let size = i64::try_from(size).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut section = ptr::null_mut();
    // SAFETY: `file` is open with read access for the call, the section takes its own reference
    // to it, and the outputs are locals.
    let status = unsafe {
        NtCreateSection(
            &raw mut section,
            SECTION_ALL_ACCESS,
            ptr::null(),
            &raw const size,
            PAGE_READONLY,
            SEC_COMMIT,
            file.as_raw_handle(),
        )
    };
    if status < 0 {
        // SAFETY: the function only translates the value.
        let error = unsafe { RtlNtStatusToDosError(status) };
        return Err(io::Error::from_raw_os_error(error.cast_signed()));
    }
    // SAFETY: a successful NtCreateSection returns a new handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(section) })
}

/// The allocation granularity, where the page size divides [`DATA_ALIGNMENT`].
fn granularity() -> Result<u64, MapError> {
    let info = memory::system_info();
    if !DATA_ALIGNMENT.is_multiple_of(u64::from(info.dwPageSize)) {
        return Err(Error::NotSupported.into());
    }
    Ok(u64::from(info.dwAllocationGranularity))
}

/// `(high, low)`.
fn halves(value: u64) -> (u32, u32) {
    ((value >> 32) as u32, (value & 0xFFFF_FFFF) as u32)
}
