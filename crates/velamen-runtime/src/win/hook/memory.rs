use std::ffi::c_void;
use std::io;
use std::ptr::NonNull;

use windows_sys::Wdk::System::SystemServices::PAGE_SIZE;
#[cfg(target_arch = "x86_64")]
use windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache;
use windows_sys::Win32::System::Memory::{
    CFG_CALL_TARGET_INFO, MEM_COMMIT, MEM_IMAGE, MEM_RELEASE, MEMORY_BASIC_INFORMATION,
    PAGE_PROTECTION_FLAGS, PAGE_READWRITE, SetProcessValidCallTargets, VirtualFree, VirtualProtect,
    VirtualQuery,
};
#[cfg(target_arch = "x86_64")]
use windows_sys::Win32::System::Memory::{MEM_FREE, MEM_RESERVE, PAGE_EXECUTE_READ, VirtualAlloc};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
#[cfg(target_arch = "x86_64")]
use windows_sys::Win32::System::SystemServices::CFG_CALL_TARGET_VALID;
use windows_sys::Win32::System::SystemServices::PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY;
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessMitigationPolicy, ProcessControlFlowGuardPolicy,
};

/// [`PAGE_SIZE`] as the memory functions take it.
pub(crate) const PAGE_LEN: usize = PAGE_SIZE as usize;

/// Just under `i32::MAX`, so both a 32-bit RVA and a rel32 branch from the module reach a thunk.
#[cfg(target_arch = "x86_64")]
const REACH: usize = 0x7FFF_0000;

#[cfg(target_arch = "x86_64")]
const MAX_PROBES: usize = 16_384;

pub(super) struct Writable {
    address: *mut c_void,
    len: usize,
    previous: PAGE_PROTECTION_FLAGS,
}

impl Writable {
    pub(super) fn new(address: *mut c_void, len: usize) -> io::Result<Self> {
        let mut previous = 0;
        // SAFETY: the caller passes an address inside a mapped region; `previous` is writable.
        let changed = unsafe { VirtualProtect(address, len, PAGE_READWRITE, &raw mut previous) };
        if changed == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            address,
            len,
            previous,
        })
    }
}

impl Drop for Writable {
    fn drop(&mut self) {
        let mut ignored = 0;
        // SAFETY: restores the protection `new` replaced on the same region.
        unsafe { VirtualProtect(self.address, self.len, self.previous, &raw mut ignored) };
    }
}

/// Writes the aligned slot of an image whatever its page protection, which it restores.
pub(super) fn write_slot<T: Copy>(slot: *mut T, value: T) -> io::Result<()> {
    let _writable = Writable::new(slot.cast(), size_of::<T>())?;
    // SAFETY: `slot` points at one writable `T` while `_writable` lives.
    unsafe { slot.write_volatile(value) };
    Ok(())
}

/// Volatile and without a reference: the loader or another thread may write the slot meanwhile.
pub(super) fn read_slot<T: Copy>(slot: *const T) -> T {
    // SAFETY: `slot` points at one readable `T` inside a loaded image.
    unsafe { slot.read_volatile() }
}

/// Queries the mapping too: a slot of an unloaded module is refused even if its range was reused.
pub(super) fn image_contains(base: usize, size: usize, address: usize, len: usize) -> bool {
    let Some(end) = address.checked_add(len) else {
        return false;
    };
    let Some(image_end) = base.checked_add(size) else {
        return false;
    };
    if address < base || end > image_end {
        return false;
    }
    let mut info = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: `info` is a writable structure and `address` is an address we may query.
    let written = unsafe {
        VirtualQuery(
            address as *const c_void,
            &raw mut info,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    written != 0
        && info.State == MEM_COMMIT
        && info.Type == MEM_IMAGE
        && info.AllocationBase == base as *mut c_void
}

pub(crate) fn system_info() -> SYSTEM_INFO {
    let mut info = SYSTEM_INFO::default();
    // SAFETY: GetSystemInfo only writes through the valid pointer to a SYSTEM_INFO.
    unsafe { GetSystemInfo(&raw mut info) };
    info
}

/// Prefers addresses above `anchor` so that a module RVA can name the page.
#[cfg(target_arch = "x86_64")]
pub(crate) fn allocate_near(anchor: usize, size: usize) -> io::Result<NonNull<u8>> {
    let info = system_info();
    let minimum = info.lpMinimumApplicationAddress as usize;
    let maximum = info.lpMaximumApplicationAddress as usize;
    let alignment = info.dwAllocationGranularity as usize;

    let above_end = anchor.saturating_add(REACH).min(maximum);
    if let Some(page) = scan(anchor, above_end, size, alignment) {
        return Ok(page);
    }
    let below_start = anchor.saturating_sub(REACH).max(minimum);
    if let Some(page) = scan(below_start, anchor, size, alignment) {
        return Ok(page);
    }
    Err(io::Error::other(
        "no free page within two gigabytes of the module",
    ))
}

#[cfg(target_arch = "x86_64")]
fn scan(mut address: usize, end: usize, size: usize, alignment: usize) -> Option<NonNull<u8>> {
    let mut probes = 0;
    while address < end && probes < MAX_PROBES {
        probes += 1;
        let mut info = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: `info` is writable and `address` is inside the process's address space.
        let written = unsafe {
            VirtualQuery(
                address as *const c_void,
                &raw mut info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if written == 0 {
            return None;
        }
        let region_start = info.BaseAddress as usize;
        let region_end = region_start.saturating_add(info.RegionSize);
        if info.State == MEM_FREE {
            let candidate = address
                .max(region_start)
                .checked_next_multiple_of(alignment)?;
            let candidate_end = candidate.checked_add(size)?;
            if candidate_end <= region_end && candidate_end <= end {
                // SAFETY: the range is free according to VirtualQuery; a result at another
                // address is released below.
                let page = unsafe {
                    VirtualAlloc(
                        candidate as *const c_void,
                        size,
                        MEM_RESERVE | MEM_COMMIT,
                        PAGE_READWRITE,
                    )
                };
                if !page.is_null() {
                    if page as usize == candidate {
                        return NonNull::new(page.cast::<u8>());
                    }
                    // SAFETY: the region was just allocated here and nothing refers to it.
                    unsafe { VirtualFree(page, 0, MEM_RELEASE) };
                }
            }
        }
        let next = region_end.max(address.saturating_add(alignment));
        address = next.checked_next_multiple_of(alignment)?;
    }
    None
}

pub(crate) fn release(page: NonNull<u8>) {
    // SAFETY: the page came from `allocate_near` as one reservation and nothing else owns it.
    unsafe { VirtualFree(page.as_ptr().cast(), 0, MEM_RELEASE) };
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn protect(
    address: *mut u8,
    len: usize,
    protection: PAGE_PROTECTION_FLAGS,
) -> io::Result<PAGE_PROTECTION_FLAGS> {
    let mut previous = 0;
    // SAFETY: the caller passes an address inside a mapped region.
    let changed = unsafe { VirtualProtect(address.cast(), len, protection, &raw mut previous) };
    if changed == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(previous)
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn flush_instruction_cache(address: *const u8, len: usize) -> io::Result<()> {
    // SAFETY: the current process pseudo handle is always valid and needs no closing.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: flushing only reads the address range of our own process.
    let flushed = unsafe { FlushInstructionCache(process, address.cast(), len) };
    if flushed == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn cfg_enabled() -> io::Result<bool> {
    let mut policy = PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY::default();
    // SAFETY: the current process pseudo handle is always valid and needs no closing.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: `policy` is a writable structure of the size passed, for this process.
    let read = unsafe {
        GetProcessMitigationPolicy(
            process,
            ProcessControlFlowGuardPolicy,
            (&raw mut policy).cast(),
            size_of::<PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY>(),
        )
    };
    if read == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: GetProcessMitigationPolicy initialized the union.
    let flags = unsafe { policy.Anonymous.Anonymous._bitfield };
    Ok(flags & 1 != 0)
}

#[cfg(target_arch = "x86_64")]
pub(super) fn mark_call_target(page: *const u8, page_size: usize) -> io::Result<()> {
    let mut entry = CFG_CALL_TARGET_INFO {
        Offset: 0,
        Flags: CFG_CALL_TARGET_VALID as usize,
    };
    // SAFETY: the current process pseudo handle is always valid and needs no closing.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: `page` is the page-aligned base of our own executable allocation,
    // `page_size` is its length, and `entry` is one writable descriptor.
    let marked =
        unsafe { SetProcessValidCallTargets(process, page.cast(), page_size, 1, &raw mut entry) };
    if marked == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn clear_call_target(page: *const u8, page_size: usize) {
    let mut entry = CFG_CALL_TARGET_INFO {
        Offset: 0,
        Flags: 0,
    };
    // SAFETY: the current process pseudo handle is always valid and needs no closing.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: the page is still ours until the caller frees it.
    let _ =
        unsafe { SetProcessValidCallTargets(process, page.cast(), page_size, 1, &raw mut entry) };
}

#[cfg(target_arch = "x86_64")]
pub(crate) const EXECUTABLE: PAGE_PROTECTION_FLAGS = PAGE_EXECUTE_READ;
