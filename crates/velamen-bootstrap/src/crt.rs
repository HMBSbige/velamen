//! Symbols a `/NODEFAULTLIB` cdylib must define itself. The `mem*` loops use volatile accesses
//! so the compiler cannot turn them back into calls to themselves.

use core::ffi::c_void;
use core::ptr;

use crate::report::trap;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    trap()
}

/// # Safety
///
/// `destination` must be valid for writes of `count` bytes.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn memset(
    destination: *mut c_void,
    value: i32,
    count: usize,
) -> *mut c_void {
    let byte = u8::try_from(value & 0xFF).unwrap_or(0);
    let base = destination.cast::<u8>();
    for index in 0..count {
        // SAFETY: the caller guarantees `count` writable bytes; `index < count`.
        unsafe { ptr::write_volatile(base.wrapping_add(index), byte) };
    }
    destination
}

/// # Safety
///
/// Both ranges must be valid for `count` bytes and must not overlap.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn memcpy(
    destination: *mut c_void,
    source: *const c_void,
    count: usize,
) -> *mut c_void {
    let to = destination.cast::<u8>();
    let from = source.cast::<u8>();
    for index in 0..count {
        // SAFETY: the caller guarantees both ranges are valid for `count` bytes; `index < count`.
        unsafe { copy_byte(to.wrapping_add(index), from.wrapping_add(index)) };
    }
    destination
}

/// # Safety
///
/// Both ranges must be valid for `count` bytes.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn memmove(
    destination: *mut c_void,
    source: *const c_void,
    count: usize,
) -> *mut c_void {
    let to = destination.cast::<u8>();
    let from = source.cast::<u8>();
    if to.addr() < from.addr() {
        for index in 0..count {
            // SAFETY: the caller guarantees both ranges are valid for `count` bytes.
            unsafe { copy_byte(to.wrapping_add(index), from.wrapping_add(index)) };
        }
    } else {
        for index in (0..count).rev() {
            // SAFETY: the caller guarantees both ranges are valid for `count` bytes.
            unsafe { copy_byte(to.wrapping_add(index), from.wrapping_add(index)) };
        }
    }
    destination
}

/// # Safety
///
/// `from` must be readable and `to` writable for one byte.
unsafe fn copy_byte(to: *mut u8, from: *const u8) {
    // SAFETY: the caller guarantees a readable byte.
    let byte = unsafe { ptr::read_volatile(from) };
    // SAFETY: the caller guarantees a writable byte.
    unsafe { ptr::write_volatile(to, byte) };
}

/// # Safety
///
/// Both ranges must be valid for reads of `count` bytes.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn memcmp(
    left: *const c_void,
    right: *const c_void,
    count: usize,
) -> i32 {
    let a = left.cast::<u8>();
    let b = right.cast::<u8>();
    for index in 0..count {
        // SAFETY: both ranges are valid for `count` bytes; `index < count`.
        let x = unsafe { ptr::read_volatile(a.wrapping_add(index)) };
        // SAFETY: both ranges are valid for `count` bytes; `index < count`.
        let y = unsafe { ptr::read_volatile(b.wrapping_add(index)) };
        if x != y {
            return i32::from(x) - i32::from(y);
        }
    }
    0
}

/// The MSVC linker expects this marker whenever floating-point code is linked.
#[unsafe(no_mangle)]
pub(crate) static _fltused: i32 = 0;

/// The MSVC C++ frame handler that `core`'s unwind tables name even with `panic=abort`;
/// reaching it is a bug.
///
/// # Safety
///
/// Only linked, never called.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn __CxxFrameHandler3(
    _: *mut c_void,
    _: *mut c_void,
    _: *mut c_void,
    _: *mut c_void,
) -> i32 {
    trap()
}
