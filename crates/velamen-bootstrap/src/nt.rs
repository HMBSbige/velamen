//! Win32 and NT declarations, by hand so that the cdylib needs no import library or CRT.

use core::ffi::c_void;

pub(crate) type Handle = *mut c_void;
pub(crate) type Module = *mut c_void;
pub(crate) type Bool = i32;
pub(crate) type Status = i32;

/// `SECURITY_ATTRIBUTES`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct SecurityAttributes {
    pub(crate) length: u32,
    pub(crate) descriptor: *mut c_void,
    pub(crate) inherit: Bool,
}

const _: () = assert!(size_of::<SecurityAttributes>() == 24);

impl SecurityAttributes {
    pub(crate) const NON_INHERITABLE: Self = Self {
        length: 24,
        descriptor: core::ptr::null_mut(),
        inherit: 0,
    };
}

/// `UNICODE_STRING`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct UnicodeString {
    pub(crate) length: u16,
    pub(crate) maximum_length: u16,
    pub(crate) buffer: *const u16,
}

/// `MEMORY_BASIC_INFORMATION`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct MemoryBasicInformation {
    pub(crate) base_address: *mut c_void,
    pub(crate) allocation_base: *mut c_void,
    pub(crate) allocation_protect: u32,
    pub(crate) partition_id: u16,
    pub(crate) region_size: usize,
    pub(crate) state: u32,
    pub(crate) protect: u32,
    pub(crate) kind: u32,
}

const _: () = assert!(size_of::<MemoryBasicInformation>() == 48);

impl MemoryBasicInformation {
    pub(crate) const EMPTY: Self = Self {
        base_address: core::ptr::null_mut(),
        allocation_base: core::ptr::null_mut(),
        allocation_protect: 0,
        partition_id: 0,
        region_size: 0,
        state: 0,
        protect: 0,
        kind: 0,
    };
}

/// `CFG_CALL_TARGET_INFO`.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(crate) struct CfgCallTargetInfo {
    pub(crate) offset: usize,
    pub(crate) flags: usize,
}

const _: () = assert!(size_of::<CfgCallTargetInfo>() == 16);

impl CfgCallTargetInfo {
    pub(crate) const EMPTY: Self = Self {
        offset: 0,
        flags: 0,
    };
}

/// A buffer large enough for an x64 `CONTEXT` captured by `RtlCaptureContext`.
#[repr(C, align(16))]
#[derive(Debug, Clone, Copy)]
pub(crate) struct ContextBuffer {
    words: [u64; CONTEXT_WORDS],
}

const CONTEXT_WORDS: usize = 0x4D0 / 8;
const CONTEXT_FLAGS_OFFSET: usize = 0x30;

const _: () = assert!(size_of::<ContextBuffer>() == 0x4D0);

impl ContextBuffer {
    pub(crate) const fn new() -> Self {
        Self {
            words: [0; CONTEXT_WORDS],
        }
    }

    /// `ContextFlags`, which `RtlCaptureContext` always fills.
    pub(crate) fn flags(&self) -> u32 {
        let index = CONTEXT_FLAGS_OFFSET / 8;
        let word = self.words.get(index).copied().unwrap_or(0);
        u32::try_from(word & u64::from(u32::MAX)).unwrap_or(0)
    }
}

pub(crate) type GetModuleHandleWFn = unsafe extern "system" fn(*const u16) -> Module;
pub(crate) type GetProcAddressFn = unsafe extern "system" fn(Module, *const u8) -> *mut c_void;
pub(crate) type GetTempPathFn = unsafe extern "system" fn(u32, *mut u16) -> u32;
pub(crate) type GetShortPathNameWFn = unsafe extern "system" fn(*const u16, *mut u16, u32) -> u32;
pub(crate) type CreateDirectoryWFn =
    unsafe extern "system" fn(*const u16, *const SecurityAttributes) -> Bool;
pub(crate) type CreateMutexWFn =
    unsafe extern "system" fn(*const SecurityAttributes, Bool, *const u16) -> Handle;
pub(crate) type CreateFileWFn = unsafe extern "system" fn(
    *const u16,
    u32,
    u32,
    *const SecurityAttributes,
    u32,
    u32,
    Handle,
) -> Handle;
pub(crate) type WriteFileFn =
    unsafe extern "system" fn(Handle, *const u8, u32, *mut u32, *mut c_void) -> Bool;
pub(crate) type CloseHandleFn = unsafe extern "system" fn(Handle) -> Bool;
pub(crate) type DeleteFileWFn = unsafe extern "system" fn(*const u16) -> Bool;
pub(crate) type ReleaseMutexFn = unsafe extern "system" fn(Handle) -> Bool;
pub(crate) type WaitForSingleObjectFn = unsafe extern "system" fn(Handle, u32) -> u32;
pub(crate) type RemoveDirectoryWFn = unsafe extern "system" fn(*const u16) -> Bool;
pub(crate) type VirtualAllocFn =
    unsafe extern "system" fn(*mut c_void, usize, u32, u32) -> *mut c_void;
pub(crate) type VirtualFreeFn = unsafe extern "system" fn(*mut c_void, usize, u32) -> Bool;
pub(crate) type VirtualProtectFn =
    unsafe extern "system" fn(*mut c_void, usize, u32, *mut u32) -> Bool;
pub(crate) type VirtualQueryFn =
    unsafe extern "system" fn(*const c_void, *mut MemoryBasicInformation, usize) -> usize;
pub(crate) type FlushInstructionCacheFn =
    unsafe extern "system" fn(Handle, *const c_void, usize) -> Bool;
pub(crate) type LoadLibraryExWFn = unsafe extern "system" fn(*const u16, Handle, u32) -> Module;
pub(crate) type FreeLibraryFn = unsafe extern "system" fn(Module) -> Bool;
pub(crate) type UnmapViewOfFileFn = unsafe extern "system" fn(*const c_void) -> Bool;
pub(crate) type SetProcessValidCallTargetsFn =
    unsafe extern "system" fn(Handle, *const c_void, usize, u32, *mut CfgCallTargetInfo) -> Bool;
pub(crate) type RtlCaptureContextFn = unsafe extern "system" fn(*mut ContextBuffer);
pub(crate) type GetProcessMitigationPolicyFn =
    unsafe extern "system" fn(Handle, u32, *mut c_void, usize) -> Bool;
pub(crate) type GetCurrentProcessFn = unsafe extern "system" fn() -> Handle;
pub(crate) type GetCurrentProcessIdFn = unsafe extern "system" fn() -> u32;
pub(crate) type GetCurrentThreadIdFn = unsafe extern "system" fn() -> u32;
pub(crate) type GetProcessIdFn = unsafe extern "system" fn(Handle) -> u32;
pub(crate) type GetTickCount64Fn = unsafe extern "system" fn() -> u64;
pub(crate) type GetLastErrorFn = unsafe extern "system" fn() -> u32;
pub(crate) type SetLastErrorFn = unsafe extern "system" fn(u32);

pub(crate) type NtQueryVirtualMemoryFn =
    unsafe extern "system" fn(Handle, *const c_void, u32, *mut c_void, usize, *mut usize) -> Status;
pub(crate) type DllNotificationFn = unsafe extern "system" fn(u32, *const c_void, *mut c_void);
pub(crate) type LdrRegisterDllNotificationFn =
    unsafe extern "system" fn(u32, DllNotificationFn, *mut c_void, *mut *mut c_void) -> Status;
pub(crate) type LdrUnregisterDllNotificationFn = unsafe extern "system" fn(*mut c_void) -> Status;

pub(crate) type NtMapViewOfSectionFn = unsafe extern "system" fn(
    section: Handle,
    process: Handle,
    base_address: *mut *mut c_void,
    zero_bits: usize,
    commit_size: usize,
    section_offset: *mut i64,
    view_size: *mut usize,
    inherit_disposition: u32,
    allocation_type: u32,
    win32_protect: u32,
) -> Status;

pub(crate) const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub(crate) const IMAGE_FILE_DLL: u16 = 0x2000;
pub(crate) const IMAGE_FILE_RELOCS_STRIPPED: u16 = 0x0001;
pub(crate) const IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA: u16 = 0x0020;
pub(crate) const IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE: u16 = 0x0040;
pub(crate) const IMAGE_DLLCHARACTERISTICS_GUARD_CF: u16 = 0x4000;

pub(crate) const PAGE_SIZE: usize = 0x1000;
pub(crate) const PAGE_NOACCESS: u32 = 0x01;
pub(crate) const PAGE_READONLY: u32 = 0x02;
pub(crate) const PAGE_READWRITE: u32 = 0x04;
pub(crate) const PAGE_WRITECOPY: u32 = 0x08;
pub(crate) const PAGE_EXECUTE: u32 = 0x10;
pub(crate) const PAGE_EXECUTE_READ: u32 = 0x20;
pub(crate) const PAGE_EXECUTE_READWRITE: u32 = 0x40;
pub(crate) const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
pub(crate) const PAGE_GUARD: u32 = 0x100;

pub(crate) const MEM_COMMIT: u32 = 0x1000;
pub(crate) const MEM_RESERVE: u32 = 0x2000;
pub(crate) const MEM_RELEASE: u32 = 0x8000;
pub(crate) const MEM_IMAGE: u32 = 0x0100_0000;

pub(crate) const GENERIC_WRITE: u32 = 0x4000_0000;
pub(crate) const ERROR_ALREADY_EXISTS: u32 = 183;
pub(crate) const ERROR_BAD_EXE_FORMAT: u32 = 193;
pub(crate) const INFINITE: u32 = u32::MAX;
pub(crate) const WAIT_OBJECT_0: u32 = 0;
pub(crate) const WAIT_ABANDONED: u32 = 0x80;
pub(crate) const CREATE_NEW: u32 = 1;
pub(crate) const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;

pub(crate) const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x0000_0100;
pub(crate) const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

pub(crate) const PROCESS_CONTROL_FLOW_GUARD_POLICY: u32 = 7;
/// The bit of `PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY` that enables CFG.
pub(crate) const CFG_POLICY_ENABLED: u32 = 1;

pub(crate) const CFG_CALL_TARGET_VALID: usize = 1;
pub(crate) const CFG_CALL_TARGET_PROCESSED: usize = 2;

pub(crate) const STATUS_INVALID_IMAGE_FORMAT: Status = 0xC000_007B_u32.cast_signed();

pub(crate) const IMAGE_SCN_MEM_SHARED: u32 = 0x1000_0000;
pub(crate) const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub(crate) const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub(crate) const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
