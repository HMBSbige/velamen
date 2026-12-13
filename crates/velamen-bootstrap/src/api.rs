//! kernel32 is found in the loader's module list without the loader lock: the bootstrap runs
//! before the entry point, and kernel32 is never unloaded.

use core::ffi::{CStr, c_void};
use core::{mem, ptr, slice};

use crate::error::BootstrapError;
use crate::nt::{
    CloseHandleFn, CreateDirectoryWFn, CreateFileWFn, CreateMutexWFn, DeleteFileWFn,
    FlushInstructionCacheFn, FreeLibraryFn, GetCurrentProcessFn, GetCurrentProcessIdFn,
    GetCurrentThreadIdFn, GetLastErrorFn, GetModuleHandleWFn, GetProcAddressFn, GetProcessIdFn,
    GetProcessMitigationPolicyFn, GetShortPathNameWFn, GetTempPathFn, GetTickCount64Fn,
    LdrRegisterDllNotificationFn, LdrUnregisterDllNotificationFn, LoadLibraryExWFn, Module,
    NtMapViewOfSectionFn, NtQueryVirtualMemoryFn, ReleaseMutexFn, RemoveDirectoryWFn,
    RtlCaptureContextFn, SetLastErrorFn, SetProcessValidCallTargetsFn, UnmapViewOfFileFn,
    VirtualAllocFn, VirtualFreeFn, VirtualProtectFn, VirtualQueryFn, WaitForSingleObjectFn,
    WriteFileFn,
};
use crate::pe::{
    DIRECTORY_EXPORT, DIRECTORY_LEN, DOS_HEADER_LEN, E_LFANEW, NT_HEADERS_FIXED_LEN, NT_SIGNATURE,
    OPTIONAL_HEADER_MIN, PE_SIGNATURE_LEN, PE32_PLUS_MAGIC, export_directory, optional_header,
    to_usize,
};
use crate::view::ImageView;
use crate::wide;

#[derive(Debug, Clone, Copy)]
pub(crate) struct CoreApis {
    pub(crate) get_module_handle: GetModuleHandleWFn,
    pub(crate) get_proc_address: GetProcAddressFn,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Api {
    pub(crate) get_proc_address: GetProcAddressFn,
    pub(crate) get_temp_path: GetTempPathFn,
    pub(crate) get_short_path_name: GetShortPathNameWFn,
    pub(crate) create_directory: CreateDirectoryWFn,
    pub(crate) create_file: CreateFileWFn,
    pub(crate) create_mutex: CreateMutexWFn,
    pub(crate) write_file: WriteFileFn,
    pub(crate) close_handle: CloseHandleFn,
    pub(crate) delete_file: DeleteFileWFn,
    pub(crate) remove_directory: RemoveDirectoryWFn,
    pub(crate) release_mutex: ReleaseMutexFn,
    pub(crate) virtual_alloc: VirtualAllocFn,
    pub(crate) virtual_free: VirtualFreeFn,
    pub(crate) virtual_protect: VirtualProtectFn,
    pub(crate) virtual_query: VirtualQueryFn,
    pub(crate) flush_instruction_cache: FlushInstructionCacheFn,
    pub(crate) load_library_ex: LoadLibraryExWFn,
    pub(crate) free_library: FreeLibraryFn,
    pub(crate) unmap_view_of_file: UnmapViewOfFileFn,
    pub(crate) set_valid_call_targets: SetProcessValidCallTargetsFn,
    pub(crate) get_process_mitigation_policy: GetProcessMitigationPolicyFn,
    pub(crate) get_current_process: GetCurrentProcessFn,
    pub(crate) get_current_process_id: GetCurrentProcessIdFn,
    pub(crate) get_current_thread_id: GetCurrentThreadIdFn,
    pub(crate) get_process_id: GetProcessIdFn,
    pub(crate) get_tick_count64: GetTickCount64Fn,
    pub(crate) get_last_error: GetLastErrorFn,
    pub(crate) set_last_error: SetLastErrorFn,
    pub(crate) wait_for_single_object: WaitForSingleObjectFn,
    pub(crate) nt_map_view_of_section: NtMapViewOfSectionFn,
    pub(crate) loader: LoaderApis,
}

/// What tells which file a module was mapped from and reports the modules a load maps.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LoaderApis {
    pub(crate) nt_query_virtual_memory: NtQueryVirtualMemoryFn,
    pub(crate) ldr_register_dll_notification: LdrRegisterDllNotificationFn,
    pub(crate) ldr_unregister_dll_notification: LdrUnregisterDllNotificationFn,
}

impl LoaderApis {
    fn resolve(core: &CoreApis, ntdll: *mut c_void) -> Result<Self, BootstrapError> {
        Ok(Self {
            nt_query_virtual_memory: export(core, ntdll, c"NtQueryVirtualMemory")?,
            ldr_register_dll_notification: export(core, ntdll, c"LdrRegisterDllNotification")?,
            ldr_unregister_dll_notification: export(core, ntdll, c"LdrUnregisterDllNotification")?,
        })
    }
}

/// `PEB.Ldr`.
const PEB_LDR: usize = 0x18;
/// `PEB_LDR_DATA.InMemoryOrderModuleList`.
const LDR_IN_MEMORY_ORDER: usize = 0x20;
/// `LDR_DATA_TABLE_ENTRY.DllBase`, from the entry's `InMemoryOrderLinks`.
const ENTRY_DLL_BASE: usize = 0x20;
/// `LDR_DATA_TABLE_ENTRY.FullDllName`, a `UNICODE_STRING`, from `InMemoryOrderLinks`.
const ENTRY_FULL_DLL_NAME: usize = 0x38;
/// More loaded modules than any process has; bounds a walk over a corrupted list.
const MODULE_LIMIT: usize = 1 << 16;

pub(crate) fn core() -> Result<CoreApis, BootstrapError> {
    let kernel32 = kernel32()
        .and_then(loaded_image)
        .ok_or(BootstrapError::Kernel32)?;
    let get_module_handle =
        export_address(&kernel32, b"GetModuleHandleW").ok_or(BootstrapError::Kernel32)?;
    let get_proc_address =
        export_address(&kernel32, b"GetProcAddress").ok_or(BootstrapError::Kernel32)?;
    Ok(CoreApis {
        // SAFETY: the export is kernel32's `GetModuleHandleW`, which has this ABI.
        get_module_handle: unsafe {
            mem::transmute::<usize, GetModuleHandleWFn>(get_module_handle)
        },
        // SAFETY: the export is kernel32's `GetProcAddress`, which has this ABI.
        get_proc_address: unsafe { mem::transmute::<usize, GetProcAddressFn>(get_proc_address) },
    })
}

fn kernel32() -> Option<usize> {
    let ldr = read_usize(crate::run::peb()?.checked_add(PEB_LDR)?)?;
    let head = ldr.checked_add(LDR_IN_MEMORY_ORDER)?;
    let mut link = read_usize(head)?;
    for _ in 0..MODULE_LIMIT {
        if link == head {
            return None;
        }
        let name = link.checked_add(ENTRY_FULL_DLL_NAME)?;
        let length = usize::from(read_u16(name));
        let buffer = read_usize(name.checked_add(8)?)?;
        if ends_with_kernel32(buffer, length / 2) {
            return read_usize(link.checked_add(ENTRY_DLL_BASE)?);
        }
        link = read_usize(link)?;
    }
    None
}

fn ends_with_kernel32(buffer: usize, units: usize) -> bool {
    const NAME: &[u8] = b"\\kernel32.dll";
    if buffer == 0 || units < NAME.len() {
        return false;
    }
    // SAFETY: a loader entry's `FullDllName.Buffer` holds `Length` bytes of UTF-16.
    let name = unsafe { slice::from_raw_parts(ptr::with_exposed_provenance::<u16>(buffer), units) };
    name.get(units - NAME.len()..).is_some_and(|tail| {
        tail.iter().zip(NAME).all(|(&unit, &byte)| {
            u8::try_from(unit).is_ok_and(|unit| unit.to_ascii_lowercase() == byte)
        })
    })
}

fn loaded_image(base: usize) -> Option<ImageView> {
    let header = ImageView::new(base, DOS_HEADER_LEN)?;
    let nt = to_usize(header.u32(E_LFANEW)?);
    let optional = nt.checked_add(NT_HEADERS_FIXED_LEN)?;
    let headers = ImageView::new(base, optional.checked_add(OPTIONAL_HEADER_MIN)?)?;
    if headers.bytes(nt, PE_SIGNATURE_LEN) != Some(NT_SIGNATURE.as_slice())
        || headers.u16(optional + optional_header::MAGIC) != Some(PE32_PLUS_MAGIC)
    {
        return None;
    }
    let size = headers.u32(optional + optional_header::SIZE_OF_IMAGE)?;
    ImageView::new(base, to_usize(size))
}

/// `None` for a forwarder.
fn export_address(image: &ImageView, name: &[u8]) -> Option<usize> {
    let nt = to_usize(image.u32(E_LFANEW)?);
    let directory = nt.checked_add(
        NT_HEADERS_FIXED_LEN + optional_header::DATA_DIRECTORIES + DIRECTORY_EXPORT * DIRECTORY_LEN,
    )?;
    let start = to_usize(image.u32(directory)?);
    let end = start.checked_add(to_usize(image.u32(directory.checked_add(4)?)?))?;
    let field = |offset: usize| Some(to_usize(image.u32(start.checked_add(offset)?)?));
    let (count, functions, names, ordinals) = (
        field(export_directory::NUMBER_OF_NAMES)?,
        field(export_directory::ADDRESS_OF_FUNCTIONS)?,
        field(export_directory::ADDRESS_OF_NAMES)?,
        field(export_directory::ADDRESS_OF_NAME_ORDINALS)?,
    );
    for index in 0..count {
        let name_rva = image.u32(names.checked_add(index.checked_mul(4)?)?)?;
        if !image.ascii_is(to_usize(name_rva), name) {
            continue;
        }
        let ordinal = usize::from(image.u16(ordinals.checked_add(index.checked_mul(2)?)?)?);
        let target = to_usize(image.u32(functions.checked_add(ordinal.checked_mul(4)?)?)?);
        if (start..end).contains(&target) {
            return None;
        }
        return image.address(target);
    }
    None
}

fn read_usize(address: usize) -> Option<usize> {
    // SAFETY: the address is in the PEB or a loader structure, mapped for the process's life.
    let value = unsafe { ptr::with_exposed_provenance::<usize>(address).read_unaligned() };
    (value != 0).then_some(value)
}

fn read_u16(address: usize) -> u16 {
    // SAFETY: as for `read_usize`.
    unsafe { ptr::with_exposed_provenance::<u16>(address).read_unaligned() }
}

pub(crate) fn resolve(core: &CoreApis) -> Result<Api, BootstrapError> {
    let kernel32 = module(core, b"kernel32.dll").ok_or(BootstrapError::MissingSystemFunction)?;
    let ntdll;
    let api = Api {
        get_proc_address: core.get_proc_address,
        get_temp_path: temp_path(core, kernel32)?,
        get_short_path_name: export(core, kernel32, c"GetShortPathNameW")?,
        create_directory: export(core, kernel32, c"CreateDirectoryW")?,
        create_file: export(core, kernel32, c"CreateFileW")?,
        create_mutex: export(core, kernel32, c"CreateMutexW")?,
        write_file: export(core, kernel32, c"WriteFile")?,
        close_handle: export(core, kernel32, c"CloseHandle")?,
        delete_file: export(core, kernel32, c"DeleteFileW")?,
        remove_directory: export(core, kernel32, c"RemoveDirectoryW")?,
        release_mutex: export(core, kernel32, c"ReleaseMutex")?,
        virtual_alloc: export(core, kernel32, c"VirtualAlloc")?,
        virtual_free: export(core, kernel32, c"VirtualFree")?,
        virtual_protect: export(core, kernel32, c"VirtualProtect")?,
        virtual_query: export(core, kernel32, c"VirtualQuery")?,
        flush_instruction_cache: export(core, kernel32, c"FlushInstructionCache")?,
        load_library_ex: export(core, kernel32, c"LoadLibraryExW")?,
        free_library: export(core, kernel32, c"FreeLibrary")?,
        unmap_view_of_file: export(core, kernel32, c"UnmapViewOfFile")?,
        // kernel32 forwards it only on some builds.
        set_valid_call_targets: function(lookup(core, kernel32, c"SetProcessValidCallTargets"))
            .or_else(|| {
                module(core, b"kernelbase.dll").and_then(|module| {
                    function(lookup(core, module, c"SetProcessValidCallTargets"))
                })
            })
            .ok_or(BootstrapError::MissingSystemFunction)?,
        get_process_mitigation_policy: export(core, kernel32, c"GetProcessMitigationPolicy")?,
        get_current_process: export(core, kernel32, c"GetCurrentProcess")?,
        get_current_process_id: export(core, kernel32, c"GetCurrentProcessId")?,
        get_current_thread_id: export(core, kernel32, c"GetCurrentThreadId")?,
        get_process_id: export(core, kernel32, c"GetProcessId")?,
        get_tick_count64: export(core, kernel32, c"GetTickCount64")?,
        get_last_error: export(core, kernel32, c"GetLastError")?,
        set_last_error: export(core, kernel32, c"SetLastError")?,
        wait_for_single_object: export(core, kernel32, c"WaitForSingleObject")?,
        nt_map_view_of_section: {
            // Looked for after kernel32's functions, whose absence is the error to report first.
            ntdll = module(core, b"ntdll.dll").ok_or(BootstrapError::HookNotFound)?;
            function(lookup(core, ntdll, c"NtMapViewOfSection"))
                .ok_or(BootstrapError::HookNotFound)?
        },
        loader: LoaderApis::resolve(core, ntdll)?,
    };
    let rtl_capture_context: RtlCaptureContextFn =
        function(lookup(core, kernel32, c"RtlCaptureContext"))
            .or_else(|| function(lookup(core, ntdll, c"RtlCaptureContext")))
            .ok_or(BootstrapError::MissingSystemFunction)?;

    // Proves the pointer is callable before the hook depends on it.
    let mut context = crate::nt::ContextBuffer::new();
    // SAFETY: `context` is a writable, 16-byte-aligned CONTEXT-sized buffer.
    unsafe { rtl_capture_context(&raw mut context) };
    if context.flags() == 0 {
        return Err(BootstrapError::MissingSystemFunction);
    }
    Ok(api)
}

pub(crate) fn module(core: &CoreApis, name: &[u8]) -> Option<Module> {
    let mut buffer = [0u16; 32];
    let name = wide_ascii(&mut buffer, name)?;
    // SAFETY: `name` is a NUL-terminated UTF-16 string; the call only reads it.
    let module = unsafe { (core.get_module_handle)(name.as_ptr()) };
    (!module.is_null()).then_some(module)
}

pub(crate) fn lookup(core: &CoreApis, module: *mut c_void, name: &CStr) -> *mut c_void {
    // SAFETY: `name` is NUL-terminated and outlives the call.
    unsafe { (core.get_proc_address)(module, name.as_ptr().cast()) }
}

/// `GetTempPath2W`, or `GetTempPathW` where kernel32 does not export it, as `std::env::temp_dir`
/// chooses: the runtime sweeps the placeholders that outlive their process only from there. The two
/// differ for SYSTEM.
fn temp_path(core: &CoreApis, kernel32: *mut c_void) -> Result<GetTempPathFn, BootstrapError> {
    function(lookup(core, kernel32, c"GetTempPath2W"))
        .map_or_else(|| export(core, kernel32, c"GetTempPathW"), Ok)
}

fn export<F: Copy>(core: &CoreApis, module: *mut c_void, name: &CStr) -> Result<F, BootstrapError> {
    function(lookup(core, module, name)).ok_or(BootstrapError::MissingSystemFunction)
}

pub(crate) fn function<F: Copy>(pointer: *mut c_void) -> Option<F> {
    const { assert!(size_of::<F>() == size_of::<*mut c_void>()) };
    if pointer.is_null() {
        return None;
    }
    // SAFETY: the caller picked `F` as the ABI of the export; the sizes are equal.
    Some(unsafe { mem::transmute_copy(&pointer) })
}

/// `name` in the zeroed `buffer`, whose last unit stays the terminator.
pub(crate) fn wide_ascii<'a>(buffer: &'a mut [u16; 32], name: &[u8]) -> Option<&'a [u16; 32]> {
    let (_, text) = buffer.split_last_mut()?;
    wide::ascii(text, 0, name)?;
    Some(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "system" fn temp_path2(_: u32, _: *mut u16) -> u32 {
        2
    }

    unsafe extern "system" fn temp_path1(_: u32, _: *mut u16) -> u32 {
        1
    }

    unsafe extern "system" fn no_module(_: *const u16) -> *mut c_void {
        ptr::null_mut()
    }

    /// A kernel32 that exports both functions, or only `GetTempPathW` when `NEW` is false.
    unsafe extern "system" fn kernel32<const NEW: bool>(
        _: *mut c_void,
        name: *const u8,
    ) -> *mut c_void {
        // SAFETY: `lookup` passes a NUL-terminated name.
        let name = unsafe { CStr::from_ptr(name.cast()) };
        match name.to_bytes() {
            b"GetTempPath2W" if NEW => temp_path2 as GetTempPathFn as *mut c_void,
            b"GetTempPathW" => temp_path1 as GetTempPathFn as *mut c_void,
            _ => ptr::null_mut(),
        }
    }

    fn selected(get_proc_address: GetProcAddressFn) -> u32 {
        let core = CoreApis {
            get_module_handle: no_module,
            get_proc_address,
        };
        let function = temp_path(&core, ptr::null_mut()).unwrap();
        // SAFETY: the fakes ignore their arguments.
        unsafe { function(0, ptr::null_mut()) }
    }

    #[test]
    fn the_temporary_directory_comes_from_get_temp_path2_where_it_exists() {
        assert_eq!(selected(kernel32::<true>), 2);
        assert_eq!(selected(kernel32::<false>), 1);
    }
}
