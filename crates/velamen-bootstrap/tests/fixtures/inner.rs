//! The bootstrap tests' inner module: it checks the loader state the bootstrap is responsible
//! for.

#![cfg(windows)]

use std::cell::Cell;
use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::thread;

/// The argument block the bootstrap passes to `velamen_runtime_main`.
#[derive(Debug)]
#[repr(C)]
pub struct BootstrapArgs {
    size: u32,
    flags: u32,
    main_image_base: usize,
    inner_bytes: *const u8,
    inner_length: usize,
    logical_name: *const u16,
    logical_name_len: usize,
    inner_base_out: *mut usize,
    last_error_out: *mut u32,
    first_tls_slot: *mut *const usize,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn TlsAlloc() -> u32;
    fn TlsSetValue(index: u32, value: *mut c_void) -> i32;
    fn TlsGetValue(index: u32) -> *mut c_void;
    fn TlsFree(index: u32) -> i32;
    fn GetModuleHandleExW(flags: u32, address: *const c_void, module: *mut *mut c_void) -> i32;
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
}

thread_local! {
    static STATIC_TLS: Cell<u32> = const { Cell::new(7) };
}

const TLS_OUT_OF_INDEXES: u32 = u32::MAX;
const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x0000_0004;
const BIT_ARGS: u32 = 1;
const BIT_STATIC_TLS: u32 = 2;
const BIT_DYNAMIC_TLS: u32 = 4;
const BIT_PANIC: u32 = 8;
const BIT_THREAD_TLS: u32 = 16;
const BIT_IDENTITY: u32 = 32;
/// `velamen_bootstrap::FLAG_TEST_FIXED_RETURN`, which this module cannot import.
const FLAG_TEST_FIXED_RETURN: u32 = 1 << 30;

/// # Safety
///
/// `args` must point to a readable `BootstrapArgs`, as the export documents.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn velamen_runtime_main(args: *const BootstrapArgs) -> u32 {
    // SAFETY: the bootstrap passes the same block the entry stub built, or null.
    let Some(args) = (unsafe { args.as_ref() }) else {
        return u32::MAX;
    };
    if usize::try_from(args.size).ok() != Some(size_of::<BootstrapArgs>()) {
        return u32::MAX - 1;
    }
    if args.flags & FLAG_TEST_FIXED_RETURN != 0 {
        return 0x5A5A_1234;
    }
    let mut result = 0u32;
    if args_are_valid(args) {
        result |= BIT_ARGS;
    }
    if STATIC_TLS.with(Cell::get) == 7 {
        result |= BIT_STATIC_TLS;
    }
    if dynamic_tls_works() {
        result |= BIT_DYNAMIC_TLS;
    }
    if unwinding_works() {
        result |= BIT_PANIC;
    }
    let thread_value = thread::spawn(|| (STATIC_TLS.with(Cell::get), dynamic_tls_works()))
        .join()
        .unwrap_or((0, false));
    if thread_value == (7, true) {
        result |= BIT_THREAD_TLS;
    }
    if module_identity_holds() {
        result |= BIT_IDENTITY;
    }
    (!result) & 0x3F
}

fn args_are_valid(args: &BootstrapArgs) -> bool {
    // SAFETY: a null name asks for the process's main image.
    let main = unsafe { GetModuleHandleW(ptr::null()) };
    args.main_image_base == main.addr()
        && !args.inner_bytes.is_null()
        && args.inner_length != 0
        && args.logical_name_len != 0
        && !args.logical_name.is_null()
}

#[expect(
    clippy::panic,
    reason = "the test checks that a panic unwinds and is caught inside the inner module"
)]
fn unwinding_works() -> bool {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let panicked = catch_unwind(AssertUnwindSafe(|| panic!("velamen-bootstrap-test"))).is_err();
    std::panic::set_hook(previous);
    panicked
}

fn dynamic_tls_works() -> bool {
    // SAFETY: allocating a TLS slot has no preconditions.
    let index = unsafe { TlsAlloc() };
    if index == TLS_OUT_OF_INDEXES {
        return false;
    }
    // SAFETY: `index` was allocated above and is only used by this thread.
    let set = unsafe { TlsSetValue(index, ptr::without_provenance_mut(11)) };
    // SAFETY: the same slot.
    let read = unsafe { TlsGetValue(index) }.addr();
    // SAFETY: the slot is freed once, after its last use.
    let _ = unsafe { TlsFree(index) };
    set != 0 && read == 11
}

fn module_identity_holds() -> bool {
    let address = (velamen_runtime_main as *const ()).cast::<c_void>();
    let mut module: *mut c_void = ptr::null_mut();
    // SAFETY: `module` is writable and the address names this module.
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            address,
            &raw mut module,
        )
    };
    if ok == 0 || module.is_null() {
        return false;
    }
    // The fill patches ImageBase to the mapped base, so this proves the loader saw the filled
    // header.
    // SAFETY: `module` is this module's mapped base.
    let image_base = unsafe { read_image_base(module.cast_const().cast()) };
    image_base == Some(module as u64)
}

/// # Safety
///
/// `base` must be the base of a mapped PE32+ image.
unsafe fn read_image_base(base: *const u8) -> Option<u64> {
    // SAFETY: `e_lfanew` is inside the DOS header.
    let nt = unsafe { base.wrapping_add(0x3C).cast::<u32>().read_unaligned() };
    let nt = usize::try_from(nt).ok()?;
    // SAFETY: `ImageBase` is inside the optional header.
    Some(unsafe {
        base.wrapping_add(nt + 24 + 24)
            .cast::<u64>()
            .read_unaligned()
    })
}
