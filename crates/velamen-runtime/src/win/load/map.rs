//! Inline hook on `ntdll!NtMapViewOfSection` that fills mapped placeholders before the loader
//! reads their headers. A syscall stub of an unrecognized shape is refused, not patched.

use std::cell::Cell;
use std::ffi::c_void;
use std::fmt;
use std::io;
use std::mem;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use velamen_bootstrap::protocol::{PROLOGUE_LEN, is_supported_prologue};
use windows_sys::Win32::Foundation::{HANDLE, NTSTATUS, STATUS_INVALID_IMAGE_FORMAT};
use windows_sys::Win32::System::Memory::{
    MEMORY_BASIC_INFORMATION, MEMORY_MAPPED_VIEW_ADDRESS, PAGE_EXECUTE_READWRITE, UnmapViewOfFile,
    VirtualQuery,
};

use super::{cfg, fill, foreign, placeholder};
use crate::win::handle::same_process;
use crate::win::hook::abi::{last_error, set_last_error};
use crate::win::hook::memory::{self, PAGE_LEN};
use crate::win::hook::{DllNotifications, NotificationError, thread_storage};
use crate::win::sys::modules::{GetModuleHandleW, GetProcAddress};

const RELAY_OFFSET: usize = 0x100;

type NtMapViewOfSectionFn = unsafe extern "system" fn(
    section: HANDLE,
    process: HANDLE,
    base_address: *mut *mut c_void,
    zero_bits: usize,
    commit_size: usize,
    section_offset: *mut i64,
    view_size: *mut usize,
    inherit_disposition: u32,
    allocation_type: u32,
    win32_protect: u32,
) -> NTSTATUS;

static ORIGINAL: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static FILLING: Cell<bool> = const { Cell::new(false) };
}

/// `FILLING` keeps a nested map on the same thread from deadlocking on this lock.
static FILL_LOCK: Mutex<()> = Mutex::new(());
static HOOK: Mutex<bool> = Mutex::new(false);

/// Installs the hook for the life of the process; later calls do nothing.
pub fn install() -> Result<(), MapError> {
    let mut hook = HOOK.lock().unwrap_or_else(PoisonError::into_inner);
    if *hook {
        return Ok(());
    }
    let target = find_target()?;
    let prologue = read_prologue(target);
    if !is_supported_prologue(&prologue) {
        return Err(MapError::UnsupportedPrologue {
            address: target as usize,
        });
    }
    // Before any placeholder can be loaded; dropped, it unregisters, should the hook fail.
    let notifications =
        DllNotifications::register(foreign::check).map_err(MapError::Notifications)?;
    let relay = memory::allocate_near(target as usize, PAGE_LEN).map_err(MapError::Allocate)?;
    install_at(target, relay.as_ptr(), &prologue).inspect_err(|_| memory::release(relay))?;
    mem::forget(notifications);
    foreign::runtime_loaded();
    *hook = true;
    Ok(())
}

fn find_target() -> Result<*const u8, MapError> {
    // SAFETY: the literal is NUL-terminated; GetModuleHandleW only reads it.
    let module = unsafe { GetModuleHandleW::call(windows_sys::w!("ntdll.dll")) };
    if module.is_null() {
        return Err(MapError::NoNtdll);
    }
    // SAFETY: the module is loaded and the name is a NUL-terminated byte string.
    let address = unsafe { GetProcAddress::call(module, c"NtMapViewOfSection".as_ptr().cast()) };
    if address.is_null() {
        return Err(MapError::NoExport);
    }
    Ok(address.cast())
}

fn read_prologue(target: *const u8) -> [u8; PROLOGUE_LEN] {
    // SAFETY: the export is a syscall stub at least `PROLOGUE_LEN` bytes long.
    unsafe { target.cast::<[u8; PROLOGUE_LEN]>().read() }
}

fn install_at(
    target: *const u8,
    relay: *mut u8,
    prologue: &[u8; PROLOGUE_LEN],
) -> Result<(), MapError> {
    let trampoline = relay;
    // The copy runs as it is: the accepted prologue's only relative instruction is the
    // `jne rel8` at offset 16, whose target, offset 21, lies inside the copy.
    // SAFETY: `relay` is a private page of `PAGE_LEN` bytes; the prologue fits at offset 0.
    unsafe { ptr::copy_nonoverlapping(prologue.as_ptr(), trampoline, PROLOGUE_LEN) };

    let back = trampoline.wrapping_add(PROLOGUE_LEN);
    // `jmp rax` back to the rest of the original stub.
    let jump = mov_rax_then(target.addr() as u64 + PROLOGUE_LEN as u64, [0xFF, 0xE0]);
    // SAFETY: the 12-byte jump follows the copied prologue inside the same private page.
    unsafe { back.cast::<[u8; 12]>().write(jump) };

    let entry = relay.wrapping_add(RELAY_OFFSET);
    // `push rax; ret` into the hook.
    let call = mov_rax_then(hook_map as *const () as usize as u64, [0x50, 0xC3]);
    // SAFETY: the relay entry is inside the same private page.
    unsafe { entry.cast::<[u8; 12]>().write(call) };
    memory::flush_instruction_cache(relay, PAGE_LEN).map_err(MapError::Patch)?;
    memory::protect(relay, PAGE_LEN, memory::EXECUTABLE).map_err(MapError::Patch)?;

    let displacement = entry as isize - (target as isize + 5);
    let displacement = i32::try_from(displacement).map_err(|_| MapError::RelayOutOfRange {
        relay: entry as usize,
        target: target as usize,
    })?;

    let previous = memory::protect(target.cast_mut(), PROLOGUE_LEN, PAGE_EXECUTE_READWRITE)
        .map_err(MapError::Patch)?;

    ORIGINAL.store(trampoline as usize, Ordering::Release);
    // Write the displacement first, then the opcode, so a thread already executing the old
    // prologue still sees a complete instruction stream until the final byte changes.
    // SAFETY: both writes are inside the 24 bytes made writable above.
    unsafe { ptr::write_unaligned(target.wrapping_add(1) as *mut i32, displacement) };
    // SAFETY: the opcode store is the last change and is a single byte.
    unsafe { ptr::write_volatile(target.cast_mut(), 0xE9) };
    let _ = memory::flush_instruction_cache(target, PROLOGUE_LEN);
    let _ = memory::protect(target.cast_mut(), PROLOGUE_LEN, previous);
    Ok(())
}

/// `mov rax, value` followed by the two-byte instruction `then`.
fn mov_rax_then(value: u64, then: [u8; 2]) -> [u8; 12] {
    let [v0, v1, v2, v3, v4, v5, v6, v7] = value.to_le_bytes();
    let [t0, t1] = then;
    [0x48, 0xB8, v0, v1, v2, v3, v4, v5, v6, v7, t0, t1]
}

/// # Safety
///
/// Entered only through the relay, in place of `NtMapViewOfSection`, with its arguments.
unsafe extern "system" fn hook_map(
    section: HANDLE,
    process: HANDLE,
    base_address: *mut *mut c_void,
    zero_bits: usize,
    commit_size: usize,
    section_offset: *mut i64,
    view_size: *mut usize,
    inherit_disposition: u32,
    allocation_type: u32,
    win32_protect: u32,
) -> NTSTATUS {
    // Dropped last, after the thread storage too; the last error is a TEB field and needs none.
    let _last_error = KeptLastError(last_error());
    let _storage = thread_storage::ensure();
    let original = ORIGINAL.load(Ordering::Acquire);
    if original == 0 {
        return STATUS_INVALID_IMAGE_FORMAT;
    }
    // SAFETY: installation published a complete trampoline before setting ORIGINAL.
    let original: NtMapViewOfSectionFn = unsafe { mem::transmute(original) };
    // SAFETY: the caller supplied these arguments for this ABI; they are forwarded as is.
    let status = unsafe {
        original(
            section,
            process,
            base_address,
            zero_bits,
            commit_size,
            section_offset,
            view_size,
            inherit_disposition,
            allocation_type,
            win32_protect,
        )
    };
    if status < 0 || !same_process(process) || base_address.is_null() {
        return status;
    }
    // SAFETY: a successful NtMapViewOfSection wrote the view base through this pointer.
    let base = unsafe { *base_address };
    if base.is_null() {
        return status;
    }
    // SAFETY: a successful NtMapViewOfSection wrote the view size through this pointer.
    let reported = unsafe { view_size.as_ref() }.copied().unwrap_or(0);
    let available = if reported == 0 {
        region_size(base.cast_const())
    } else {
        reported
    };
    let result = catch_unwind(AssertUnwindSafe(|| after_map(base.cast::<u8>(), available)));
    if let Ok(Ok(())) = result {
        return status;
    }
    unmap(base);
    // SAFETY: `base_address` is the caller's output for a successful map and is still valid.
    unsafe { *base_address = ptr::null_mut() };
    if !view_size.is_null() {
        // SAFETY: `view_size` is the caller's output for a successful map and is still valid.
        unsafe { *view_size = 0 };
    }
    STATUS_INVALID_IMAGE_FORMAT
}

/// Fills a placeholder; passes any other view through. `Err` for a placeholder that failed to
/// fill, or an image in a placeholder directory that is no placeholder.
fn after_map(base: *mut u8, view_size: usize) -> Result<(), ()> {
    if view_size < PAGE_LEN {
        return Ok(());
    }
    if !FILLING.with(Cell::get) {
        let _lock = FILL_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        FILLING.with(|filling| filling.set(true));
        let _guard = FillGuard;
        if let Some(registered) = placeholder::recognize(base, view_size) {
            // SAFETY: the view is committed for `view_size` bytes and no other thread can
            // execute from it while the loader still holds it.
            unsafe { fill::fill(base, view_size, &registered.real) }.map_err(|_| ())?;
            if registered.cfg.is_some() {
                cfg::record(base as usize, &registered);
            }
            return Ok(());
        }
    }
    if foreign::in_placeholder_directory(base) {
        return Err(());
    }
    Ok(())
}

struct FillGuard;

impl Drop for FillGuard {
    fn drop(&mut self) {
        FILLING.with(|filling| filling.set(false));
    }
}

/// Gives the thread back its last error when dropped: `NtMapViewOfSection` reports through its
/// status alone, and the calls of this hook may set it (`CompareObjectHandles` does for another
/// process, measured on build 26300).
struct KeptLastError(u32);

impl Drop for KeptLastError {
    fn drop(&mut self) {
        set_last_error(self.0);
    }
}

fn region_size(address: *const c_void) -> usize {
    let mut info = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: `info` is writable for the size passed, and `address` is a mapped view.
    let written = unsafe {
        VirtualQuery(
            address,
            &raw mut info,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if written == 0 { 0 } else { info.RegionSize }
}

fn unmap(base: *mut c_void) {
    // SAFETY: `base` is a view this hook received from a successful map, and it is not
    // referenced by the loader yet.
    let _ = unsafe { UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: base }) };
}

/// Why the `NtMapViewOfSection` hook could not be installed.
#[derive(Debug)]
pub enum MapError {
    /// `ntdll.dll` is not loaded.
    NoNtdll,
    /// `ntdll!NtMapViewOfSection` is not exported.
    NoExport,
    /// The syscall stub has a shape this module does not copy.
    UnsupportedPrologue {
        /// Address of the export.
        address: usize,
    },
    /// A private page near ntdll could not be allocated.
    Allocate(io::Error),
    /// Writing or protecting the relay or the patch failed.
    Patch(io::Error),
    /// The loader notification that disables foreign modules could not be registered.
    Notifications(NotificationError),
    /// The relay lies outside the `rel32` range of the patched export.
    RelayOutOfRange {
        /// Relay entry address.
        relay: usize,
        /// Export address.
        target: usize,
    },
}

impl fmt::Display for MapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoNtdll => f.write_str("ntdll.dll is not loaded"),
            Self::NoExport => f.write_str("ntdll!NtMapViewOfSection is not exported"),
            Self::UnsupportedPrologue { address } => write!(
                f,
                "ntdll!NtMapViewOfSection at {address:#x} has an unrecognized syscall stub"
            ),
            Self::Allocate(error) => write!(f, "allocating the relay page failed: {error}"),
            Self::Patch(error) => {
                write!(f, "installing the NtMapViewOfSection hook failed: {error}")
            }
            Self::Notifications(error) => {
                write!(f, "registering the loader notification failed: {error}")
            }
            Self::RelayOutOfRange { relay, target } => write!(
                f,
                "the relay at {relay:#x} cannot reach the export at {target:#x} with rel32"
            ),
        }
    }
}

impl std::error::Error for MapError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Allocate(error) | Self::Patch(error) => Some(error),
            _ => None,
        }
    }
}
