use std::ffi::c_void;
use std::ptr;

use velamen_status::{NtStatus, Win32Error};
use velamen_vfs::{ReadOffset, access, create_file_success, options};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::FILE_OPEN;
use windows_sys::Win32::Foundation::{
    HANDLE, INVALID_HANDLE_VALUE, STATUS_SUCCESS, TRUE, UNICODE_STRING,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::CREATEFILE2_EXTENDED_PARAMETERS;
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, OVERLAPPED, PIO_APC_ROUTINE};
use windows_sys::core::{BOOL, NTSTATUS};

use super::completion::{Completion, Notify, Overlapped, start_overlapped, win32_error};
use super::entry::entry;
use super::out::{self, Out};
use super::text::{Char, counted_units};
use crate::win::file_service::{
    Answer, ById, DiskName, FILE_OPENED, FileService, MergedDirectory, Open, counted_string,
};
use crate::win::handle::{DuplicateRequest, Lease};
use crate::win::hook::abi::{last_error, set_last_error};
use crate::win::outcome::Outcome;
use crate::win::sys::files::{
    CloseHandle, CreateFile2, CreateFile2FromAppW, CreateFile3, CreateFileA, CreateFileFromAppW,
    CreateFileW, GetFileType, NtClose, NtCreateFile, NtDuplicateObject, NtOpenFile, NtReadFile,
    NtSetInformationObject, ReadFile, RtlSetCurrentDirectory_U,
};
use crate::win::sys::{Call, Function};

struct ReadRequest {
    /// Null only for an empty read.
    buffer: *mut u8,
    length: u32,
    /// `None` for a null pointer: the read starts at the file position.
    offset: Option<i64>,
    key: u32,
}

/// `NtReadFile` on a package object, the I/O manager's checks first: the handle's access, an
/// unbuffered open's requirements, the event, then the offset. NTFS completes a read that
/// fails once it runs, such as one at the end of the file, into bytes another open locked or of
/// a directory (measured).
///
/// # Safety
///
/// The request's buffer must be null or writable for its length.
unsafe fn read(
    service: &FileService,
    lease: &Lease,
    notify: &Notify,
    request: &ReadRequest,
) -> Completion {
    if lease.rights() & access::FILE_READ_DATA == 0 {
        return Completion::Refused(NtStatus::ACCESS_DENIED);
    }
    let unbuffered =
        service.check_unbuffered_read(lease, request.buffer.addr(), request.length, request.offset);
    if let Err(status) = unbuffered.and_then(|()| notify.begin(service)) {
        return Completion::Refused(status);
    }
    let offset = match request.offset.map(ReadOffset::from_native).transpose() {
        Ok(offset) => offset,
        Err(error) => return Completion::Refused(error.nt_status()),
    };
    let length = usize::try_from(request.length).unwrap_or(usize::MAX);
    // SAFETY: the caller's guarantee.
    let buffer = unsafe { out::buffer(request.buffer, length) }.unwrap_or_default();
    match service.read_native(lease, buffer, offset, request.key) {
        Ok(read) => Completion::success(usize::try_from(read).unwrap_or(usize::MAX)),
        Err(error) => Completion::Completed(error.nt_status(), 0),
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CreateFileW` defines.
pub unsafe extern "system" fn create_file_w(
    file_name: *const u16,
    desired_access: u32,
    share_mode: u32,
    security_attributes: *const SECURITY_ATTRIBUTES,
    creation_disposition: u32,
    flags_and_attributes: u32,
    template_file: HANDLE,
) -> HANDLE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        CreateFileW::intercepted(
            file_name,
            desired_access,
            share_mode,
            security_attributes,
            creation_disposition,
            flags_and_attributes,
            template_file,
        )
    };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        unsafe {
            create_file(
                service,
                file_name,
                desired_access,
                share_mode,
                creation_disposition,
                flags_and_attributes,
                call,
            )
        }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CreateFileA` defines.
pub unsafe extern "system" fn create_file_a(
    file_name: *const u8,
    desired_access: u32,
    share_mode: u32,
    security_attributes: *const SECURITY_ATTRIBUTES,
    creation_disposition: u32,
    flags_and_attributes: u32,
    template_file: HANDLE,
) -> HANDLE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        CreateFileA::intercepted(
            file_name,
            desired_access,
            share_mode,
            security_attributes,
            creation_disposition,
            flags_and_attributes,
            template_file,
        )
    };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a NUL-terminated path.
        unsafe {
            create_file(
                service,
                file_name,
                desired_access,
                share_mode,
                creation_disposition,
                flags_and_attributes,
                call,
            )
        }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CreateFile2` defines.
#[must_use]
pub unsafe extern "system" fn create_file_2(
    file_name: *const u16,
    desired_access: u32,
    share_mode: u32,
    creation_disposition: u32,
    parameters: *const CREATEFILE2_EXTENDED_PARAMETERS,
) -> HANDLE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        CreateFile2::intercepted(
            file_name,
            desired_access,
            share_mode,
            creation_disposition,
            parameters,
        )
    };
    // SAFETY: the ABI passes null or a NUL-terminated path.
    entry(call, |service: &FileService, call| unsafe {
        open_natively(service, file_name, call)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CreateFile3` defines.
#[must_use]
pub unsafe extern "system" fn create_file_3(
    file_name: *const u16,
    desired_access: u32,
    share_mode: u32,
    creation_disposition: u32,
    parameters: *const c_void,
) -> HANDLE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        CreateFile3::intercepted(
            file_name,
            desired_access,
            share_mode,
            creation_disposition,
            parameters,
        )
    };
    // SAFETY: the ABI passes null or a NUL-terminated path.
    entry(call, |service: &FileService, call| unsafe {
        open_natively(service, file_name, call)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CreateFileFromAppW` defines.
pub unsafe extern "system" fn create_file_from_app_w(
    file_name: *const u16,
    desired_access: u32,
    share_mode: u32,
    security_attributes: *const SECURITY_ATTRIBUTES,
    creation_disposition: u32,
    flags_and_attributes: u32,
    template_file: HANDLE,
) -> HANDLE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        CreateFileFromAppW::intercepted(
            file_name,
            desired_access,
            share_mode,
            security_attributes,
            creation_disposition,
            flags_and_attributes,
            template_file,
        )
    };
    // SAFETY: the ABI passes null or a NUL-terminated path.
    entry(call, |service: &FileService, call| unsafe {
        open_natively(service, file_name, call)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CreateFile2FromAppW` defines.
#[must_use]
pub unsafe extern "system" fn create_file_2_from_app_w(
    file_name: *const u16,
    desired_access: u32,
    share_mode: u32,
    creation_disposition: u32,
    parameters: *const CREATEFILE2_EXTENDED_PARAMETERS,
) -> HANDLE {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        CreateFile2FromAppW::intercepted(
            file_name,
            desired_access,
            share_mode,
            creation_disposition,
            parameters,
        )
    };
    // SAFETY: the ABI passes null or a NUL-terminated path.
    entry(call, |service: &FileService, call| unsafe {
        open_natively(service, file_name, call)
    })
}

/// An open that Windows performs through `NtCreateFile`, whose hook answers for the package:
/// only a DOS device name needs a package directory made a directory on disk first, as ntdll
/// looks for it there.
///
/// # Safety
///
/// `file_name` must be null or a NUL-terminated path.
unsafe fn open_natively<F: Function<Output = HANDLE>>(
    service: &FileService,
    file_name: *const u16,
    call: Call<F>,
) -> HANDLE {
    // SAFETY: the caller's guarantee.
    if let Some(name) = unsafe { Char::decode(file_name) } {
        service.prepare_device_name(&name);
    }
    call.pass()
}

/// # Safety
///
/// `file_name` must be null or a NUL-terminated path.
unsafe fn create_file<C: Char, F: Function<Output = HANDLE, Error = Win32Error>>(
    service: &FileService,
    file_name: *const C,
    desired_access: u32,
    share_mode: u32,
    creation_disposition: u32,
    flags_and_attributes: u32,
    call: Call<F>,
) -> HANDLE {
    // SAFETY: the caller's guarantee.
    let Some(name) = (unsafe { C::decode(file_name) }) else {
        return call.pass();
    };
    match service.create_file(
        &name,
        desired_access,
        share_mode,
        creation_disposition,
        flags_and_attributes,
    ) {
        Outcome::PassThrough => call.pass(),
        Outcome::Done(Open::Handle(handle)) => {
            set_last_error(create_file_success(creation_disposition).0);
            handle
        }
        Outcome::Done(Open::Merged(merged)) => attach_merged(service, merged, call),
        Outcome::Fail(error) => call.fail(error),
    }
}

fn attach_merged<F: Function<Output = HANDLE, Error = Win32Error>>(
    service: &FileService,
    merged: MergedDirectory,
    call: Call<F>,
) -> HANDLE {
    let handle = call.pass();
    if handle == INVALID_HANDLE_VALUE {
        return handle;
    }
    let saved = last_error();
    match service.attach_merged(handle, merged) {
        Ok(()) => {
            set_last_error(saved);
            handle
        }
        Err(error) => {
            // SAFETY: the original open just returned the handle, and nothing else owns it.
            let _ = unsafe { CloseHandle::call(handle) };
            F::fail(error.win32())
        }
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `ReadFile` defines.
pub unsafe extern "system" fn read_file(
    file: HANDLE,
    buffer: *mut u8,
    number_of_bytes_to_read: u32,
    number_of_bytes_read: *mut u32,
    overlapped: *mut OVERLAPPED,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        ReadFile::intercepted(
            file,
            buffer,
            number_of_bytes_to_read,
            number_of_bytes_read,
            overlapped,
        )
    };
    entry(call, |service: &FileService, call| {
        let Some(lease) = service.package_object(file) else {
            return call.pass();
        };
        // SAFETY: the ABI passes null or a writable count.
        let read_count = unsafe { Out::new(number_of_bytes_read) };
        // KernelBase clears the count before anything can fail.
        read_count.set(0);
        if buffer.is_null() && number_of_bytes_to_read != 0 {
            return call.fail(Win32Error::INVALID_PARAMETER);
        }
        let mut request = ReadRequest {
            buffer,
            length: number_of_bytes_to_read,
            offset: None,
            key: 0,
        };
        // KernelBase reads natively, with the event and offset of an OVERLAPPED.
        if overlapped.is_null() {
            if read_count.is_null() {
                return call.fail(Win32Error::INVALID_PARAMETER);
            }
            // SAFETY: the ABI passes a buffer writable for the requested size.
            return match unsafe { read(service, &lease, &Notify::NONE, &request) } {
                Completion::Completed(status, read) if !status.is_error() => {
                    read_count.set(u32::try_from(read).unwrap_or(u32::MAX));
                    call.done(TRUE)
                }
                // Without an OVERLAPPED the end of the file is no error.
                Completion::Completed(NtStatus::END_OF_FILE, _) => call.done(TRUE),
                Completion::Completed(status, _) | Completion::Refused(status) => {
                    call.fail(win32_error(status))
                }
            };
        }
        // SAFETY: the ABI passes an OVERLAPPED the call reads and writes.
        let Overlapped { notify, offset } = unsafe { start_overlapped(overlapped) };
        request.offset = Some(offset.cast_signed());
        // SAFETY: the OVERLAPPED begins with the status block layout and is writable.
        let block = unsafe { Out::new(overlapped.cast::<IO_STATUS_BLOCK>()) };
        // SAFETY: as above.
        let completion = unsafe { read(service, &lease, &notify, &request) };
        let status = notify.deliver(block, completion);
        if status.is_error() {
            return call.fail(win32_error(status));
        }
        // SAFETY: `deliver` wrote the status block, as it does for any status but an error.
        let read = unsafe { block.written() }.map_or(0, |block| block.Information);
        read_count.set(u32::try_from(read).unwrap_or(u32::MAX));
        call.done(TRUE)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtCreateFile` defines.
pub unsafe extern "system" fn nt_create_file(
    file_handle: *mut HANDLE,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    io_status_block: *mut IO_STATUS_BLOCK,
    allocation_size: *const i64,
    file_attributes: u32,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
    ea_buffer: *const c_void,
    ea_length: u32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtCreateFile::intercepted(
            file_handle,
            desired_access,
            object_attributes,
            io_status_block,
            allocation_size,
            file_attributes,
            share_access,
            create_disposition,
            create_options,
            ea_buffer,
            ea_length,
        )
    };
    entry(call, |service: &FileService, call| {
        let open = NtOpen {
            // SAFETY: the ABI passes null or a writable handle.
            file_handle: unsafe { Out::new(file_handle) },
            object_attributes,
            // SAFETY: the ABI passes null or a writable status block.
            io_status_block: unsafe { Out::new(io_status_block) },
            desired_access,
            share_access,
            disposition: create_disposition,
            options: create_options,
        };
        // SAFETY: the ABI supplies the arguments NtCreateFile expects.
        unsafe { nt_open(service, open, call) }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtOpenFile` defines.
pub unsafe extern "system" fn nt_open_file(
    file_handle: *mut HANDLE,
    desired_access: u32,
    object_attributes: *const OBJECT_ATTRIBUTES,
    io_status_block: *mut IO_STATUS_BLOCK,
    share_access: u32,
    open_options: u32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtOpenFile::intercepted(
            file_handle,
            desired_access,
            object_attributes,
            io_status_block,
            share_access,
            open_options,
        )
    };
    entry(call, |service: &FileService, call| {
        let open = NtOpen {
            // SAFETY: the ABI passes null or a writable handle.
            file_handle: unsafe { Out::new(file_handle) },
            object_attributes,
            // SAFETY: the ABI passes null or a writable status block.
            io_status_block: unsafe { Out::new(io_status_block) },
            desired_access,
            share_access,
            disposition: FILE_OPEN,
            options: open_options,
        };
        // SAFETY: the ABI supplies the arguments NtOpenFile expects.
        unsafe { nt_open(service, open, call) }
    })
}

#[derive(Clone, Copy)]
struct NtOpen {
    file_handle: Out<HANDLE>,
    object_attributes: *const OBJECT_ATTRIBUTES,
    io_status_block: Out<IO_STATUS_BLOCK>,
    desired_access: u32,
    share_access: u32,
    disposition: u32,
    options: u32,
}

/// # Safety
///
/// The pointers of `open` must be what the native ABI defines for the open.
unsafe fn nt_open<F: NamedObject>(service: &FileService, open: NtOpen, call: Call<F>) -> NTSTATUS {
    if open.file_handle.is_null() || open.io_status_block.is_null() {
        return call.pass();
    }
    // SAFETY: the caller supplies the object attributes the open expects.
    let Some(name) = (unsafe { nt_name(open.object_attributes) }) else {
        return call.pass();
    };
    if open.options & options::OPEN_BY_FILE_ID != 0 {
        // SAFETY: as above.
        return unsafe { open_by_id(service, &name, open, call) };
    }
    match service.create_nt(
        name.units,
        name.root,
        open.desired_access,
        open.share_access,
        open.disposition,
        open.options,
    ) {
        Outcome::PassThrough => call.pass(),
        Outcome::Done(Answer::Package(Open::Handle(handle))) => {
            open.file_handle.set(handle);
            Notify::NONE.finish(call, open.io_status_block, Completion::success(FILE_OPENED))
        }
        // SAFETY: the caller's guarantee.
        Outcome::Done(Answer::Package(Open::Merged(merged))) => unsafe {
            attach_native(service, merged, open, call)
        },
        // SAFETY: the caller's object attributes are the call's.
        Outcome::Done(Answer::Disk(name)) => unsafe { on_disk(call, open.object_attributes, name) },
        Outcome::Fail(status) => call.done(status.into()),
    }
}

/// An open by file identifier, which names the identifier relative to `name.root`.
///
/// # Safety
///
/// The pointers of `open` must be what the native ABI defines for the open.
unsafe fn open_by_id<F: NamedObject>(
    service: &FileService,
    name: &NtName<'_>,
    open: NtOpen,
    call: Call<F>,
) -> NTSTATUS {
    match service.open_by_id(
        name.units,
        name.root,
        open.desired_access,
        open.share_access,
        open.disposition,
        open.options,
    ) {
        Outcome::PassThrough => call.pass(),
        Outcome::Done(ById::Package(handle)) => {
            open.file_handle.set(handle);
            Notify::NONE.finish(call, open.io_status_block, Completion::success(FILE_OPENED))
        }
        // SAFETY: the caller's object attributes are the call's.
        Outcome::Done(ById::Volume) => unsafe { on_volume(service, call, open.object_attributes) },
        Outcome::Fail(status) => call.done(status.into()),
    }
}

/// Has Windows open the identifier the call names relative to the virtual root, a real
/// directory on its volume, in place of the caller's root directory.
///
/// # Safety
///
/// `attributes` must be the readable object attributes the caller passed to `call`.
unsafe fn on_volume<F: NamedObject>(
    service: &FileService,
    call: Call<F>,
    attributes: *const OBJECT_ATTRIBUTES,
) -> NTSTATUS {
    // SAFETY: the caller's guarantee.
    let caller = unsafe { attributes.read() };
    service
        .on_root_volume(0, |root| {
            let relative = OBJECT_ATTRIBUTES {
                RootDirectory: root,
                ..caller
            };
            // SAFETY: the attributes keep the caller's name, flags, security descriptor and
            // quality of service, with a root that stays open for the call.
            unsafe { call.pass_with(|args| *F::object_attributes(args) = &raw const relative) }
        })
        .unwrap_or_else(NTSTATUS::from)
}

pub(super) trait NamedObject: Function<Output = NTSTATUS, Error = NTSTATUS> {
    fn object_attributes(args: &mut Self::Args) -> &mut *const OBJECT_ATTRIBUTES;
}

impl NamedObject for NtCreateFile {
    fn object_attributes(args: &mut Self::Args) -> &mut *const OBJECT_ATTRIBUTES {
        &mut args.2
    }
}

impl NamedObject for NtOpenFile {
    fn object_attributes(args: &mut Self::Args) -> &mut *const OBJECT_ATTRIBUTES {
        &mut args.2
    }
}

/// Has Windows answer the call by `name`, an absolute native name, in place of the caller's
/// name and root directory.
///
/// # Safety
///
/// `attributes` must be the readable object attributes the caller passed to `call`.
pub(super) unsafe fn on_disk<F: NamedObject>(
    call: Call<F>,
    attributes: *const OBJECT_ATTRIBUTES,
    name: DiskName,
) -> NTSTATUS {
    let units = name.into_units();
    let name = match counted_string(&units) {
        Ok(name) => name,
        Err(status) => return call.fail(status.into()),
    };
    // SAFETY: the caller's guarantee.
    let caller = unsafe { attributes.read() };
    let renamed = OBJECT_ATTRIBUTES {
        RootDirectory: ptr::null_mut(),
        ObjectName: &raw const name,
        ..caller
    };
    // SAFETY: the attributes keep the caller's flags, security descriptor and quality of
    // service, and name a counted string that outlives the call.
    unsafe { call.pass_with(|args| *F::object_attributes(args) = &raw const renamed) }
}

/// # Safety
///
/// The pointers of `open` must be what the native ABI defines for the open.
unsafe fn attach_native<F: NamedObject>(
    service: &FileService,
    mut merged: MergedDirectory,
    open: NtOpen,
    call: Call<F>,
) -> NTSTATUS {
    let status = match merged.take_disk_name() {
        // SAFETY: the caller's object attributes are the call's.
        Some(name) => unsafe { on_disk(call, open.object_attributes, name) },
        None => call.pass(),
    };
    if status != 0 {
        return status;
    }
    // SAFETY: the original open succeeded, so it wrote the handle.
    let Some(handle) = (unsafe { open.file_handle.written() }) else {
        return status;
    };
    let saved = last_error();
    match service.attach_merged(handle, merged) {
        Ok(()) => {
            set_last_error(saved);
            status
        }
        Err(error) => {
            // SAFETY: the original open just wrote the handle, and nothing else owns it.
            let _ = unsafe { CloseHandle::call(handle) };
            let failure = NTSTATUS::from(error.nt_status());
            open.io_status_block.report(failure, 0);
            set_last_error(saved);
            failure
        }
    }
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtReadFile` defines.
pub unsafe extern "system" fn nt_read_file(
    file_handle: HANDLE,
    event: HANDLE,
    apc_routine: PIO_APC_ROUTINE,
    apc_context: *const c_void,
    io_status_block: *mut IO_STATUS_BLOCK,
    buffer: *mut c_void,
    length: u32,
    byte_offset: *const i64,
    key: *const u32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtReadFile::intercepted(
            file_handle,
            event,
            apc_routine,
            apc_context,
            io_status_block,
            buffer,
            length,
            byte_offset,
            key,
        )
    };
    entry(call, |service: &FileService, call| {
        let Some(lease) = service.package_object(file_handle) else {
            return call.pass();
        };
        // SAFETY: the ABI passes null or a writable status block.
        let block = unsafe { Out::new(io_status_block) };
        if block.is_null() || buffer.is_null() && length != 0 {
            return call.done(NtStatus::INVALID_PARAMETER.into());
        }
        let request = ReadRequest {
            buffer: buffer.cast(),
            length,
            // SAFETY: the ABI supplies null or a readable LARGE_INTEGER for the offset.
            offset: unsafe { byte_offset.as_ref() }.copied(),
            // A key selects the byte-range locks the read may pass; it is no asynchrony.
            // SAFETY: the ABI supplies null or a readable key.
            key: unsafe { key.as_ref() }.copied().unwrap_or(0),
        };
        let notify = Notify::new(event, apc_routine, apc_context);
        // SAFETY: the ABI passes a buffer writable for the requested size.
        let completion = unsafe { read(service, &lease, &notify, &request) };
        notify.finish(call, block, completion)
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtClose` defines.
///
/// Every `NtClose` in the process passes here: kernel32's profile functions, for one, close
/// package handles natively, and only the last close of an open may release its share
/// registration and byte-range locks. A handle that is not the package's costs one lookup under
/// a shared lock, next to a system call.
pub unsafe extern "system" fn nt_close(handle: HANDLE) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { NtClose::intercepted(handle) };
    entry(call, |service: &FileService, call| {
        match service.close_native(handle) {
            Outcome::PassThrough => call.pass(),
            Outcome::Done(()) => call.done(STATUS_SUCCESS),
            Outcome::Fail(status) => call.done(status.into()),
        }
    })
}

pub(super) struct NtName<'a> {
    pub(super) units: &'a [u16],
    pub(super) root: HANDLE,
}

/// # Safety
///
/// `attributes`, when non-null, must point to a readable `OBJECT_ATTRIBUTES` whose
/// `ObjectName`, when non-null, points to a readable `UNICODE_STRING` whose buffer holds
/// `Length` readable bytes.
pub(super) unsafe fn nt_name<'a>(attributes: *const OBJECT_ATTRIBUTES) -> Option<NtName<'a>> {
    // SAFETY: the caller guarantees null or a readable OBJECT_ATTRIBUTES.
    let attributes = unsafe { attributes.as_ref() }?;
    // SAFETY: the caller guarantees null or a readable UNICODE_STRING with `Length` readable
    // bytes at its buffer.
    let units = unsafe { counted_units(attributes.ObjectName) }?;
    Some(NtName {
        units,
        root: attributes.RootDirectory,
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `RtlSetCurrentDirectory_U` defines.
#[must_use]
pub unsafe extern "system" fn rtl_set_current_directory_u(path: *const UNICODE_STRING) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { RtlSetCurrentDirectory_U::intercepted(path) };
    entry(call, |service: &FileService, call| {
        // SAFETY: the ABI passes null or a readable counted string.
        let Some(units) = (unsafe { counted_units(path) }) else {
            return call.pass();
        };
        match service.set_current_directory(units) {
            Ok(()) => call.pass(),
            Err(status) => call.done(status.into()),
        }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `GetFileType` defines.
pub unsafe extern "system" fn get_file_type(file: HANDLE) -> u32 {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { GetFileType::intercepted(file) };
    entry(call, |service: &FileService, call| {
        if !service.owns(file) {
            return call.pass();
        }
        match service.file_type(file) {
            Some(kind) => call.done(kind),
            None => call.pass(),
        }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `CloseHandle` defines.
pub unsafe extern "system" fn close_handle(handle: HANDLE) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { CloseHandle::intercepted(handle) };
    entry(call, |service: &FileService, call| {
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return call.pass();
        }
        match service.close(handle) {
            Outcome::PassThrough => call.pass(),
            Outcome::Done(()) => call.done(TRUE),
            Outcome::Fail(error) => call.fail(error),
        }
    })
}

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtDuplicateObject` defines.
pub unsafe extern "system" fn nt_duplicate_object(
    source_process: HANDLE,
    source: HANDLE,
    target_process: HANDLE,
    target: *mut HANDLE,
    desired_access: u32,
    attributes: u32,
    options: u32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        NtDuplicateObject::intercepted(
            source_process,
            source,
            target_process,
            target,
            desired_access,
            attributes,
            options,
        )
    };
    entry(call, |service: &FileService, call| {
        let request = DuplicateRequest {
            source_process,
            source,
            target_process,
            target_present: !target.is_null(),
            desired_access,
            attributes,
            options,
        };
        let Some((status, handle)) = service.duplicate(request) else {
            return call.pass();
        };
        // SAFETY: the ABI passes null or a writable handle.
        unsafe { Out::new(target) }.set(handle);
        call.done(status.into())
    })
}

/// `ObjectHandleFlagInformation`: `OBJECT_HANDLE_FLAG_INFORMATION`, whose first byte asks for
/// an inheritable handle.
const OBJECT_HANDLE_FLAG_INFORMATION: i32 = 4;

/// # Safety
///
/// Called through the Windows ABI with the arguments `NtSetInformationObject` defines.
///
/// A package handle never becomes inheritable (`SetHandleInformation` reaches here): another
/// process cannot read what it names.
pub unsafe extern "system" fn nt_set_information_object(
    handle: HANDLE,
    class: i32,
    information: *const c_void,
    length: u32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { NtSetInformationObject::intercepted(handle, class, information, length) };
    entry(call, |service: &FileService, call| {
        // `Inherit` and `ProtectFromClose`, one byte each.
        if class != OBJECT_HANDLE_FLAG_INFORMATION || length < 2 || information.is_null() {
            return call.pass();
        }
        // SAFETY: the ABI passes `length` readable bytes.
        let inherit = unsafe { information.cast::<u8>().read() } != 0;
        if inherit && service.is_process_local(handle) {
            return call.done(NtStatus::NOT_SUPPORTED.into());
        }
        call.pass()
    })
}
