//! Sections and views of package files, for `CreateFileMapping` and `MapViewOfFile` and for the
//! native calls apphelp and kernelbase's other mapping functions make. A package section is a
//! data section: `SEC_IMAGE` has no file object to read the image from, so it is refused.
//!
//! What a native section answers was measured against an NTFS file's on build 26300: a view
//! needs the section rights its protection names, and Windows itself checks the view's
//! placement, protection and size against the product section, which ends where the package
//! section ends.

use std::ffi::c_void;
use std::ptr::NonNull;

use velamen_status::NtStatus;
use velamen_vfs::Error;
use windows_sys::Win32::Foundation::{
    GENERIC_ALL, GENERIC_EXECUTE, GENERIC_READ, GENERIC_WRITE, HANDLE,
    STATUS_INVALID_PAGE_PROTECTION, STATUS_INVALID_PARAMETER_6,
};
use windows_sys::Win32::Storage::FileSystem::{READ_CONTROL, STANDARD_RIGHTS_REQUIRED};
use windows_sys::Win32::System::Memory::{
    PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_NOACCESS,
    PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, SEC_COMMIT, SEC_IMAGE, SEC_LARGE_PAGES,
    SEC_RESERVE, SECTION_ALL_ACCESS, SECTION_MAP_EXECUTE, SECTION_MAP_READ, SECTION_MAP_WRITE,
    SECTION_QUERY,
};
use windows_sys::Win32::System::SystemServices::MAXIMUM_ALLOWED;

use super::{FileError, FileService};
use crate::mapping::{DataView, NativeView};
use crate::win::handle::{Lease, same_process};
use crate::win::outcome::Outcome;
use crate::win::section::PackageSection;
use crate::win::sys;

/// The rights `CreateFileMapping` asks for its section (measured).
const MAPPING_RIGHTS: u32 = STANDARD_RIGHTS_REQUIRED | SECTION_QUERY | SECTION_MAP_READ;

/// What `NtCreateSection` asks of a package file.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SectionRequest {
    pub(crate) desired_access: u32,
    /// Zero for the file size.
    pub(crate) maximum_size: u64,
    pub(crate) page_protection: u32,
    pub(crate) allocation_attributes: u32,
    /// The object attributes give the section a name.
    pub(crate) named: bool,
    pub(crate) inheritable: bool,
    /// `NtCreateSectionEx` passes extended parameters.
    pub(crate) extended: bool,
}

/// What `NtQuerySection` reports of a package section.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SectionInfo {
    pub(crate) rights: u32,
    pub(crate) size: u64,
}

impl FileService {
    /// `CreateFileMapping`. The section is kept behind an identity handle because the Windows
    /// section starts at the product, before the package.
    #[must_use]
    pub(crate) fn create_mapping(
        &self,
        handle: HANDLE,
        protect: u32,
        maximum_size: u64,
    ) -> Outcome<HANDLE, FileError> {
        let Some(lease) = self.package_object(handle) else {
            return Outcome::PassThrough;
        };
        let rights = if protect & 0xFF == PAGE_EXECUTE_READ {
            MAPPING_RIGHTS | SECTION_MAP_EXECUTE
        } else {
            MAPPING_RIGHTS
        };
        self.create_section(&lease, protect, maximum_size, rights)
    }

    /// `NtCreateSection`, which names the page protection and the section attributes apart and
    /// checks them as for a file's data section before the package's own rules apply.
    #[must_use]
    pub(crate) fn create_section_native(
        &self,
        handle: HANDLE,
        request: &SectionRequest,
    ) -> Outcome<HANDLE, NtStatus> {
        let Some(lease) = self.package_object(handle) else {
            return Outcome::PassThrough;
        };
        let attributes = request.allocation_attributes;
        if attributes & SEC_IMAGE != 0 || request.named || request.inheritable || request.extended {
            return Outcome::Fail(NtStatus::NOT_SUPPORTED);
        }
        let protection = request.page_protection;
        if !matches!(
            protection,
            PAGE_READONLY
                | PAGE_READWRITE
                | PAGE_WRITECOPY
                | PAGE_EXECUTE
                | PAGE_EXECUTE_READ
                | PAGE_EXECUTE_READWRITE
                | PAGE_EXECUTE_WRITECOPY
        ) {
            return Outcome::Fail(STATUS_INVALID_PAGE_PROTECTION.into());
        }
        let kind = attributes & (SEC_COMMIT | SEC_RESERVE);
        if kind == 0 || kind == SEC_COMMIT | SEC_RESERVE || attributes & SEC_LARGE_PAGES != 0 {
            return Outcome::Fail(STATUS_INVALID_PARAMETER_6.into());
        }
        let rights = section_rights(request.desired_access);
        self.create_section(
            &lease,
            protection | attributes,
            request.maximum_size,
            rights,
        )
        .map_fail(|error| error.nt_status())
    }

    fn create_section(
        &self,
        lease: &Lease,
        protect: u32,
        maximum_size: u64,
        rights: u32,
    ) -> Outcome<HANDLE, FileError> {
        let Some(file) = lease.object().file() else {
            return Outcome::Fail(FileError::Vfs(Error::NotSupported));
        };
        sys::scoped(|| self.reader.create_section(file, protect, maximum_size))
            .map_err(FileError::from)
            .and_then(|section| {
                self.sections
                    .publish(section, rights)
                    .map_err(FileError::from)
            })
            .into()
    }

    /// `MapViewOfFile[Ex]`; `base` is the address `MapViewOfFileEx` chose, or `None` for
    /// `MapViewOfFile`.
    #[must_use]
    pub(crate) fn map_view(
        &self,
        handle: HANDLE,
        desired_access: u32,
        offset: u64,
        length: u64,
        base: Option<NonNull<c_void>>,
    ) -> Outcome<NonNull<c_void>, FileError> {
        let Some(PackageSection { section, rights }) = self.sections.section(handle) else {
            return Outcome::PassThrough;
        };
        // Every view a package section supports is read.
        if rights & SECTION_MAP_READ == 0 {
            return Outcome::Fail(FileError::Vfs(Error::AccessDenied));
        }
        match sys::scoped(|| section.map_view_at(desired_access, offset, length, base)) {
            Ok(view) => match self.record_view(view) {
                Some(address) => Outcome::Done(address),
                None => Outcome::Fail(FileError::OutOfMemory),
            },
            Err(error) => Outcome::Fail(FileError::from(error)),
        }
    }

    /// `NtMapViewOfSection[Ex]` into `process`: the view's base and size. Views are read-only,
    /// as those of `MapViewOfFile`: a copy-on-write or executable view the section would allow
    /// is not supported, and neither is a view in another process or one with the extended
    /// parameters `NtMapViewOfSectionEx` may pass.
    #[must_use]
    pub(crate) fn map_view_native(
        &self,
        handle: HANDLE,
        process: HANDLE,
        view: &NativeView,
        extended: bool,
    ) -> Outcome<(NonNull<c_void>, usize), NtStatus> {
        let Some(PackageSection { section, rights }) = self.sections.section(handle) else {
            return Outcome::PassThrough;
        };
        if !same_process(process) || extended {
            return Outcome::Fail(NtStatus::NOT_SUPPORTED);
        }
        let protection = view.protection & 0xFF;
        // Windows refuses an invalid protection before it checks the rights.
        if let Some(needed) = view_rights(protection)
            && rights & needed != needed
        {
            return Outcome::Fail(NtStatus::ACCESS_DENIED);
        }
        let executable = matches!(
            protection,
            PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
        );
        // Windows refuses the other protections the product's read-only section lacks, as it
        // refuses them for a read-only file section.
        if protection == PAGE_WRITECOPY || (executable && section.is_executable()) {
            return Outcome::Fail(NtStatus::NOT_SUPPORTED);
        }
        match sys::scoped(|| section.map_view_native(view)) {
            Ok(view) => {
                let size = view.len();
                match self.record_view(view) {
                    Some(address) => Outcome::Done((address, size)),
                    None => Outcome::Fail(FileError::OutOfMemory.nt_status()),
                }
            }
            Err(error) => Outcome::Fail(FileError::from(error).nt_status()),
        }
    }

    /// `None` when the table cannot grow, after the view is unmapped.
    fn record_view(&self, view: DataView) -> Option<NonNull<c_void>> {
        let address = NonNull::new(view.as_ptr().cast_mut().cast());
        self.sections.insert_view(view).ok().and(address)
    }

    /// Runs `unmap`, the application's call that unmaps `address` in `process`, and forgets the
    /// package view it unmapped, once `unmapped` says it did. Windows checks the arguments.
    pub(crate) fn unmap_view<T>(
        &self,
        process: HANDLE,
        address: *const c_void,
        unmap: impl FnOnce() -> T,
        unmapped: impl FnOnce(&T) -> bool,
    ) -> T {
        if !same_process(process) {
            return unmap();
        }
        self.sections.unmap(address, unmap, unmapped)
    }

    #[must_use]
    pub(crate) fn section_info(&self, handle: HANDLE) -> Option<SectionInfo> {
        self.sections
            .section(handle)
            .map(|PackageSection { section, rights }| SectionInfo {
                rights,
                size: section.size(),
            })
    }
}

/// The section rights `access` asks for, with generic rights mapped as Windows maps them for
/// sections (measured).
fn section_rights(access: u32) -> u32 {
    let mut rights = access & !(GENERIC_READ | GENERIC_WRITE | GENERIC_EXECUTE | GENERIC_ALL);
    if access & GENERIC_READ != 0 {
        rights |= READ_CONTROL | SECTION_QUERY | SECTION_MAP_READ;
    }
    if access & GENERIC_WRITE != 0 {
        rights |= READ_CONTROL | SECTION_MAP_WRITE;
    }
    if access & GENERIC_EXECUTE != 0 {
        rights |= READ_CONTROL | SECTION_MAP_EXECUTE;
    }
    if access & (GENERIC_ALL | MAXIMUM_ALLOWED) != 0 {
        rights |= SECTION_ALL_ACCESS;
    }
    rights & !MAXIMUM_ALLOWED
}

/// The section rights a view of this protection needs (measured); `None` for an invalid one.
fn view_rights(protection: u32) -> Option<u32> {
    match protection {
        PAGE_NOACCESS | PAGE_READONLY | PAGE_WRITECOPY => Some(SECTION_MAP_READ),
        PAGE_READWRITE => Some(SECTION_MAP_WRITE),
        PAGE_EXECUTE => Some(SECTION_MAP_EXECUTE),
        PAGE_EXECUTE_READ | PAGE_EXECUTE_WRITECOPY => Some(SECTION_MAP_READ | SECTION_MAP_EXECUTE),
        PAGE_EXECUTE_READWRITE => Some(SECTION_MAP_WRITE | SECTION_MAP_EXECUTE),
        _ => None,
    }
}
