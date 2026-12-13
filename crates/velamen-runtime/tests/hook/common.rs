use std::ffi::CStr;
use std::io;
use std::mem;
use std::ptr;

use velamen_runtime::hook::Module;

use crate::loader::proc;

pub(super) fn get_proc(module: &Module, name: &CStr) -> *const () {
    let address = proc(module.base().cast(), name).cast::<()>();
    assert!(
        !address.is_null(),
        "GetProcAddress({}, {name:?}) failed: {}",
        module.base_address(),
        io::Error::last_os_error()
    );
    address
}

pub(super) fn call_version_size(thunk: *const ()) -> u32 {
    // SAFETY: the caller passes a thunk for the patched export's signature.
    let function = unsafe {
        mem::transmute::<*const (), extern "system" fn(*const u16, *mut u32) -> u32>(thunk)
    };
    function(ptr::null(), ptr::null_mut())
}

pub(super) fn call_language_name(thunk: *const ()) -> i32 {
    // SAFETY: the caller passes a thunk for this signature.
    let function =
        unsafe { mem::transmute::<*const (), extern "system" fn(u32, *mut u8, u32) -> i32>(thunk) };
    let mut buffer = [0u8; 64];
    function(
        0x0409,
        buffer.as_mut_ptr(),
        u32::try_from(buffer.len()).unwrap(),
    )
}

pub(super) fn call_sleep(slot: *const ()) {
    // SAFETY: the slot holds an address with Sleep's ABI.
    let function = unsafe { mem::transmute::<*const (), extern "system" fn(u32)>(slot) };
    function(0);
}

pub(super) fn call_tick_count(slot: *const ()) -> u64 {
    // SAFETY: the slot holds an address with GetTickCount64's ABI.
    let function = unsafe { mem::transmute::<*const (), extern "system" fn() -> u64>(slot) };
    function()
}
