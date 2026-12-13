//! The real section behind a package file starts at the product, before the package, so it is
//! never handed out: `CreateFileMapping` and `NtCreateSection` return an identity handle that
//! views are mapped by. Only unnamed, non-inheritable, read-only data sections exist, and views
//! are never executable. The native entries serve apphelp, which maps a file it examines
//! through `ZwCreateSection`, and kernelbase's mapping functions this module does not replace,
//! `CreateFileMapping2` and `MapViewOfFile3` among them.

use std::ffi::c_void;
use std::ptr::{self, NonNull};

use velamen_status::Win32Error;
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Win32::Foundation::{
    HANDLE, OBJ_INHERIT, STATUS_ACCESS_DENIED, STATUS_INFO_LENGTH_MISMATCH,
    STATUS_INVALID_INFO_CLASS, STATUS_SECTION_NOT_IMAGE, STATUS_SUCCESS,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Memory::{SEC_FILE, SECTION_QUERY};
use windows_sys::Win32::System::Threading::GetCurrentProcess;
use windows_sys::core::{BOOL, NTSTATUS};

use super::entry::entry;
use super::out::Out;
use super::query::join;
use crate::mapping::{NativeView, ViewCall};
use crate::win::file_service::{FileService, SectionRequest};
use crate::win::hook::abi::set_last_error;
use crate::win::outcome::Outcome;
use crate::win::sys::files::{
    CreateFileMappingA, CreateFileMappingW, MapViewOfFile, MapViewOfFileEx, NtCreateSection,
    NtCreateSectionEx, NtMapViewOfSection, NtMapViewOfSectionEx, NtQuerySection,
    NtUnmapViewOfSection, NtUnmapViewOfSectionEx, UnmapViewOfFile,
};
use crate::win::sys::{Call, Function};

/// # Safety
///
/// `attributes` is null or points to a readable `SECURITY_ATTRIBUTES`.
unsafe fn inheritable(attributes: *const SECURITY_ATTRIBUTES) -> bool {
    // SAFETY: the ABI passes a readable structure when the pointer is not null.
    unsafe { attributes.as_ref() }.is_some_and(|attributes| attributes.bInheritHandle != 0)
}

/// # Safety
///
/// `attributes` is null or points to a readable `SECURITY_ATTRIBUTES`.
unsafe fn create_file_mapping<F: Function<Output = HANDLE, Error = Win32Error>>(
    service: &FileService,
    file: HANDLE,
    attributes: *const SECURITY_ATTRIBUTES,
    protect: u32,
    maximum_size: u64,
    named: bool,
    call: Call<F>,
) -> HANDLE {
    if !service.is_package_object(file) {
        return call.pass();
    }
    // SAFETY: the caller passes readable attributes when the pointer is not null.
    if named || unsafe { inheritable(attributes) } {
        return call.fail(Win32Error::NOT_SUPPORTED);
    }
    match service.create_mapping(file, protect, maximum_size) {
        Outcome::PassThrough => call.pass(),
        // kernelbase clears the last error for a new section (measured), so that a stale
        // `ERROR_ALREADY_EXISTS` does not read as a mapping that existed.
        Outcome::Done(handle) => {
            set_last_error(0);
            handle
        }
        Outcome::Fail(error) => call.fail(error.win32()),
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CreateFileMappingW` defines.
pub unsafe extern "system" fn create_file_mapping_w(
    file: HANDLE,
    attributes: *const SECURITY_ATTRIBUTES,
    protect: u32,
    maximum_size_high: u32,
    maximum_size_low: u32,
    name: *const u16,
) -> HANDLE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        CreateFileMappingW::intercepted(
            file,
            attributes,
            protect,
            maximum_size_high,
            maximum_size_low,
            name,
        )
    };
    entry(call, |service: &FileService, call| {
        let maximum_size = join(maximum_size_low, maximum_size_high);
        // SAFETY: the ABI passes readable attributes when the pointer is not null.
        unsafe {
            create_file_mapping(
                service,
                file,
                attributes,
                protect,
                maximum_size,
                !name.is_null(),
                call,
            )
        }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CreateFileMappingA` defines.
pub unsafe extern "system" fn create_file_mapping_a(
    file: HANDLE,
    attributes: *const SECURITY_ATTRIBUTES,
    protect: u32,
    maximum_size_high: u32,
    maximum_size_low: u32,
    name: *const u8,
) -> HANDLE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        CreateFileMappingA::intercepted(
            file,
            attributes,
            protect,
            maximum_size_high,
            maximum_size_low,
            name,
        )
    };
    entry(call, |service: &FileService, call| {
        let maximum_size = join(maximum_size_low, maximum_size_high);
        // SAFETY: the ABI passes readable attributes when the pointer is not null.
        unsafe {
            create_file_mapping(
                service,
                file,
                attributes,
                protect,
                maximum_size,
                !name.is_null(),
                call,
            )
        }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `MapViewOfFile` defines.
pub unsafe extern "system" fn map_view_of_file(
    mapping: HANDLE,
    desired_access: u32,
    offset_high: u32,
    offset_low: u32,
    bytes: usize,
) -> *mut c_void {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        MapViewOfFile::intercepted(mapping, desired_access, offset_high, offset_low, bytes)
    };
    entry(call, |service: &FileService, call| {
        let offset = join(offset_low, offset_high);
        let length = u64::try_from(bytes).unwrap_or(u64::MAX);
        match service.map_view(mapping, desired_access, offset, length, None) {
            Outcome::PassThrough => call.pass(),
            Outcome::Done(address) => call.done(address.as_ptr()),
            Outcome::Fail(error) => call.fail(error.win32()),
        }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `MapViewOfFileEx` defines.
pub unsafe extern "system" fn map_view_of_file_ex(
    mapping: HANDLE,
    desired_access: u32,
    offset_high: u32,
    offset_low: u32,
    bytes: usize,
    base: *const c_void,
) -> *mut c_void {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        MapViewOfFileEx::intercepted(
            mapping,
            desired_access,
            offset_high,
            offset_low,
            bytes,
            base,
        )
    };
    entry(call, |service: &FileService, call| {
        let offset = join(offset_low, offset_high);
        let length = u64::try_from(bytes).unwrap_or(u64::MAX);
        let base = NonNull::new(base.cast_mut());
        match service.map_view(mapping, desired_access, offset, length, base) {
            Outcome::PassThrough => call.pass(),
            Outcome::Done(address) => call.done(address.as_ptr()),
            Outcome::Fail(error) => call.fail(error.win32()),
        }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `UnmapViewOfFile` defines.
#[must_use]
pub unsafe extern "system" fn unmap_view_of_file(base: *const c_void) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { UnmapViewOfFile::intercepted(base) };
    entry(call, |service: &FileService, call| {
        // SAFETY: GetCurrentProcess has no preconditions.
        let process = unsafe { GetCurrentProcess() };
        service.unmap_view(process, base, || call.pass(), |unmapped| *unmapped != 0)
    })
}

struct NativeSection {
    section_handle: *mut HANDLE,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    maximum_size: *const i64,
    page_protection: u32,
    allocation_attributes: u32,
    file_handle: HANDLE,
    extended: bool,
}

/// # Safety
///
/// The pointers of `section` must be what the native ABI defines for them.
unsafe fn create_section<F: Function<Output = NTSTATUS>>(
    service: &FileService,
    section: &NativeSection,
    call: Call<F>,
) -> NTSTATUS {
    // SAFETY: the caller's guarantee of null or readable attributes, whose name is null or
    // readable.
    let (named, inheritable) =
        unsafe { section.object_attributes.as_ref() }.map_or((false, false), |attributes| {
            // SAFETY: as above.
            let name = unsafe { attributes.ObjectName.as_ref() };
            (
                name.is_some_and(|name| name.Length != 0),
                attributes.Attributes & OBJ_INHERIT != 0,
            )
        });
    let request = SectionRequest {
        desired_access: section.desired_access,
        // SAFETY: the caller's guarantee of null or a readable size; a negative one is too big.
        maximum_size: unsafe { section.maximum_size.as_ref() }
            .map_or(0, |size| size.cast_unsigned()),
        page_protection: section.page_protection,
        allocation_attributes: section.allocation_attributes,
        named,
        inheritable,
        extended: section.extended,
    };
    match service.create_section_native(section.file_handle, &request) {
        Outcome::PassThrough => call.pass(),
        Outcome::Done(handle) => {
            // SAFETY: the caller's guarantee of a writable handle.
            unsafe { Out::new(section.section_handle) }.set(handle);
            call.done(STATUS_SUCCESS)
        }
        Outcome::Fail(status) => call.done(status.into()),
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtCreateSection` defines.
pub unsafe extern "system" fn nt_create_section(
    section_handle: *mut HANDLE,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    maximum_size: *const i64,
    page_protection: u32,
    allocation_attributes: u32,
    file_handle: HANDLE,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtCreateSection::intercepted(
            section_handle,
            desired_access,
            object_attributes,
            maximum_size,
            page_protection,
            allocation_attributes,
            file_handle,
        )
    };
    let section = NativeSection {
        section_handle,
        desired_access,
        object_attributes,
        maximum_size,
        page_protection,
        allocation_attributes,
        file_handle,
        extended: false,
    };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes the pointers the call defines.
        unsafe { create_section(service, &section, call) }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtCreateSectionEx` defines.
///
/// Extended parameters of a package file's section are not supported.
pub unsafe extern "system" fn nt_create_section_ex(
    section_handle: *mut HANDLE,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    maximum_size: *const i64,
    page_protection: u32,
    allocation_attributes: u32,
    file_handle: HANDLE,
    extended_parameters: *mut c_void,
    extended_parameter_count: u32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtCreateSectionEx::intercepted(
            section_handle,
            desired_access,
            object_attributes,
            maximum_size,
            page_protection,
            allocation_attributes,
            file_handle,
            extended_parameters,
            extended_parameter_count,
        )
    };
    let section = NativeSection {
        section_handle,
        desired_access,
        object_attributes,
        maximum_size,
        page_protection,
        allocation_attributes,
        file_handle,
        extended: extended_parameter_count != 0,
    };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes the pointers the call defines.
        unsafe { create_section(service, &section, call) }
    })
}

struct ViewPointers {
    base: Out<*mut c_void>,
    offset: Out<i64>,
    size: Out<usize>,
}

impl ViewPointers {
    /// # Safety
    ///
    /// `base` and `size` must be null or readable and writable, and `offset` null or readable
    /// and writable, as the native ABI defines them.
    unsafe fn new(base: *mut *mut c_void, offset: *mut i64, size: *mut usize) -> Self {
        Self {
            // SAFETY: the caller's guarantee.
            base: unsafe { Out::new(base) },
            // SAFETY: as above.
            offset: unsafe { Out::new(offset) },
            // SAFETY: as above.
            size: unsafe { Out::new(size) },
        }
    }

    fn map<F: Function<Output = NTSTATUS>>(
        &self,
        service: &FileService,
        section: HANDLE,
        process: HANDLE,
        extended: bool,
        request: impl FnOnce(*mut c_void, u64, usize) -> NativeView,
        call: Call<F>,
    ) -> NTSTATUS {
        // A missing base or size is the kernel's access violation.
        // SAFETY: an `Out` that is not null is readable.
        let (Some(base), Some(size)) = (unsafe { self.base.written() }, unsafe {
            self.size.written()
        }) else {
            return call.pass();
        };
        // SAFETY: as above.
        let offset = unsafe { self.offset.written() }.map_or(0, i64::cast_unsigned);
        let view = request(base, offset, size);
        match service.map_view_native(section, process, &view, extended) {
            Outcome::PassThrough => call.pass(),
            Outcome::Done((address, mapped)) => {
                self.base.set(address.as_ptr());
                self.size.set(mapped);
                call.done(STATUS_SUCCESS)
            }
            Outcome::Fail(status) => call.done(status.into()),
        }
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtMapViewOfSection` defines.
pub unsafe extern "system" fn nt_map_view_of_section(
    section_handle: HANDLE,
    process_handle: HANDLE,
    base_address: *mut *mut c_void,
    zero_bits: usize,
    commit_size: usize,
    section_offset: *mut i64,
    view_size: *mut usize,
    inherit_disposition: i32,
    allocation_type: u32,
    page_protection: u32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtMapViewOfSection::intercepted(
            section_handle,
            process_handle,
            base_address,
            zero_bits,
            commit_size,
            section_offset,
            view_size,
            inherit_disposition,
            allocation_type,
            page_protection,
        )
    };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes a readable and writable base and size and a null or readable
        // and writable offset.
        let pointers = unsafe { ViewPointers::new(base_address, section_offset, view_size) };
        let request = |base, offset, size| NativeView {
            base,
            offset,
            size,
            allocation_type,
            protection: page_protection,
            call: ViewCall::Section {
                zero_bits,
                commit_size,
                inherit_disposition,
            },
        };
        pointers.map(
            service,
            section_handle,
            process_handle,
            false,
            request,
            call,
        )
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtMapViewOfSectionEx` defines.
///
/// A view of a package section may replace a memory placeholder: Windows maps it from the
/// product section, which it checks against the memory placeholder as it checks a file's
/// section. Extended parameters are not supported.
pub unsafe extern "system" fn nt_map_view_of_section_ex(
    section_handle: HANDLE,
    process_handle: HANDLE,
    base_address: *mut *mut c_void,
    section_offset: *mut i64,
    view_size: *mut usize,
    allocation_type: u32,
    page_protection: u32,
    extended_parameters: *mut c_void,
    extended_parameter_count: u32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtMapViewOfSectionEx::intercepted(
            section_handle,
            process_handle,
            base_address,
            section_offset,
            view_size,
            allocation_type,
            page_protection,
            extended_parameters,
            extended_parameter_count,
        )
    };
    entry(call, |service: &FileService, call| {
        // SAFETY: as for `NtMapViewOfSection`.
        let pointers = unsafe { ViewPointers::new(base_address, section_offset, view_size) };
        let request = |base, offset, size| NativeView {
            base,
            offset,
            size,
            allocation_type,
            protection: page_protection,
            call: ViewCall::SectionEx,
        };
        let extended = extended_parameter_count != 0;
        pointers.map(
            service,
            section_handle,
            process_handle,
            extended,
            request,
            call,
        )
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtUnmapViewOfSection` defines.
pub unsafe extern "system" fn nt_unmap_view_of_section(
    process_handle: HANDLE,
    base_address: *const c_void,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { NtUnmapViewOfSection::intercepted(process_handle, base_address) };
    entry(call, |service: &FileService, call| {
        service.unmap_view(
            process_handle,
            base_address,
            || call.pass(),
            |status| *status >= 0,
        )
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtUnmapViewOfSectionEx` defines.
pub unsafe extern "system" fn nt_unmap_view_of_section_ex(
    process_handle: HANDLE,
    base_address: *const c_void,
    flags: u32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { NtUnmapViewOfSectionEx::intercepted(process_handle, base_address, flags) };
    entry(call, |service: &FileService, call| {
        service.unmap_view(
            process_handle,
            base_address,
            || call.pass(),
            |status| *status >= 0,
        )
    })
}

/// `SECTION_BASIC_INFORMATION`.
#[repr(C)]
struct SectionBasicInformation {
    base_address: *mut c_void,
    allocation_attributes: u32,
    maximum_size: i64,
}

/// `SECTION_IMAGE_INFORMATION` is 64 bytes on 64-bit Windows; a package section has none.
const SECTION_IMAGE_INFORMATION_SIZE: usize = 0x40;

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtQuerySection` defines.
pub unsafe extern "system" fn nt_query_section(
    section_handle: HANDLE,
    class: i32,
    information: *mut c_void,
    length: usize,
    return_length: *mut usize,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtQuerySection::intercepted(section_handle, class, information, length, return_length)
    };
    entry(call, |service: &FileService, call| {
        let Some(section) = service.section_info(section_handle) else {
            return call.pass();
        };
        // Windows checks the class, the length, then the handle's rights (measured).
        let needed = match class {
            0 => size_of::<SectionBasicInformation>(),
            1 => SECTION_IMAGE_INFORMATION_SIZE,
            2 | 3 => size_of::<usize>(),
            _ => return call.done(STATUS_INVALID_INFO_CLASS),
        };
        if length < needed {
            return call.done(STATUS_INFO_LENGTH_MISMATCH);
        }
        if section.rights & SECTION_QUERY == 0 {
            return call.done(STATUS_ACCESS_DENIED);
        }
        if class != 0 {
            return call.done(STATUS_SECTION_NOT_IMAGE);
        }
        let basic = SectionBasicInformation {
            base_address: ptr::null_mut(),
            // What Windows reports for every data section of a file.
            allocation_attributes: SEC_FILE,
            maximum_size: i64::try_from(section.size).unwrap_or(i64::MAX),
        };
        // SAFETY: the ABI passes a buffer writable for `length` bytes, which hold the structure.
        unsafe { Out::new(information.cast::<SectionBasicInformation>()) }.set(basic);
        // SAFETY: the ABI passes a null or writable returned length.
        unsafe { Out::new(return_length) }.set(needed);
        call.done(STATUS_SUCCESS)
    })
}
