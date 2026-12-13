//! The CRT of a DLL takes a reference to the image before its thread entry and releases it
//! with `FreeLibraryAndExitThread`. If that release dropped only a registry reference, the
//! loader reference would reach zero and unmap the image under the process's other references.

use std::ffi::c_void;
use std::mem::transmute;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};

use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::last_error;
use velamen_testkit::package::{dir, module, write_package};
use velamen_testkit::{Scratch, wide_z};
use windows_sys::Win32::Foundation::{CloseHandle, TRUE, WAIT_OBJECT_0};
use windows_sys::Win32::System::LibraryLoader::{
    FreeLibraryAndExitThread, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
    GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, GetModuleHandleExW,
};
use windows_sys::Win32::System::Threading::{CreateThread, INFINITE, WaitForSingleObject};

use crate::common::{Samples, samples};
use crate::loader::{call, free, load, module_handle, proc};
use crate::service::service;

fn call_i32_i32(function: *const c_void, argument: i32) -> i32 {
    // SAFETY: the caller names an export with this signature.
    let function: extern "system" fn(i32) -> i32 = unsafe { transmute(function) };
    function(argument)
}

/// The module the thread found by address.
static FOUND: AtomicUsize = AtomicUsize::new(0);

/// Mirrors the UCRT's thread entry.
unsafe extern "system" fn take_and_exit_with_module(context: *mut c_void) -> u32 {
    let mut module = ptr::null_mut();
    // SAFETY: `context` is an address inside the loaded plugin and `module` is a valid
    // output.
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            context.cast(),
            &raw mut module,
        )
    };
    if ok == 0 {
        return 1;
    }
    FOUND.store(module as usize, Ordering::SeqCst);
    // SAFETY: `module` is the reference this thread just acquired; the function ends the
    // calling thread and never returns.
    unsafe { FreeLibraryAndExitThread(module, 0) }
}

fn package(samples: &Samples, name: &str) -> (Scratch, RuntimeHooks, PathBuf) {
    let scratch = Scratch::new(name);
    let product = scratch.path("lifetime.pkg");
    write_package(
        &product,
        &[
            dir("sub"),
            module("sub\\plugin.dll", &samples.plugin),
            module("sub\\plugin_core.dll", &samples.core),
            module("plugin_core.dll", &samples.core),
        ],
    );
    let service = service(&product, &scratch);
    let hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let plugin = scratch.path("sub\\plugin.dll");
    (scratch, hooks, plugin)
}

pub(crate) fn exit_thread_keeps_the_remaining_reference() {
    let samples = &samples();
    let (_scratch, mut hooks, plugin_path) = package(samples, "exit-thread");
    let path = wide_z(plugin_path.to_str().unwrap());
    let plugin = load(&path);
    let version = proc(plugin, c"plugin_version");
    assert!(!version.is_null());
    assert_eq!(call(version), 0x0001_0000);

    // `CreateThread`, not a Rust thread: Rust's join expects the closure to return, and this
    // one must not.
    FOUND.store(0, Ordering::SeqCst);
    // SAFETY: `take_and_exit_with_module` is a valid thread start routine and `version`
    // is an address inside the loaded image passed as its context.
    let thread = unsafe {
        CreateThread(
            ptr::null_mut(),
            0,
            Some(take_and_exit_with_module),
            version.cast(),
            0,
            ptr::null_mut(),
        )
    };
    assert!(!thread.is_null(), "CreateThread failed: {}", last_error());
    // SAFETY: `thread` is a valid thread handle.
    let waited = unsafe { WaitForSingleObject(thread, INFINITE) };
    assert_eq!(waited, WAIT_OBJECT_0, "the thread did not finish");
    // SAFETY: `thread` came from CreateThread and is closed once here.
    unsafe { CloseHandle(thread) };
    assert_eq!(
        FOUND.load(Ordering::SeqCst),
        plugin as usize,
        "the thread found no image or a different one"
    );

    assert_eq!(
        call(version),
        0x0001_0000,
        "the remaining reference must keep the image mapped"
    );
    assert_eq!(module_handle("plugin"), plugin);
    free(plugin);
    assert!(
        module_handle("plugin").is_null(),
        "the last reference unmaps"
    );
    assert!(module_handle("plugin_core").is_null());

    let reloaded = load(&path);
    assert_eq!(call(proc(reloaded, c"plugin_next_core_id")), 1);
    free(reloaded);
    hooks.restore().expect("restoring the hooks failed");
}

/// `GetModuleHandleEx` from an address adds a real reference unless
/// `UNCHANGED_REFCOUNT` is set.
pub(crate) fn from_address_references() {
    let samples = &samples();
    let (_scratch, mut hooks, plugin_path) = package(samples, "from-address");
    let path = wide_z(plugin_path.to_str().unwrap());

    let plugin = load(&path);
    let version = proc(plugin, c"plugin_version");
    let mut found = ptr::null_mut();
    // SAFETY: `version` is an address in the loaded image and `found` is a valid output.
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            version.cast::<u16>(),
            &raw mut found,
        )
    };
    assert_eq!(ok, TRUE);
    assert_eq!(found, plugin);
    free(plugin);
    assert_eq!(
        module_handle("plugin"),
        plugin,
        "the added reference keeps the image"
    );
    free(found);
    assert!(
        module_handle("plugin").is_null(),
        "the added reference drops"
    );

    let plugin = load(&path);
    let version = proc(plugin, c"plugin_version");
    let mut found = ptr::null_mut();
    // SAFETY: `version` is an address in the loaded image and `found` is a valid output.
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            version.cast::<u16>(),
            &raw mut found,
        )
    };
    assert_eq!(ok, TRUE);
    assert_eq!(found, plugin);
    free(plugin);
    assert!(
        module_handle("plugin").is_null(),
        "UNCHANGED_REFCOUNT must not add a reference"
    );

    hooks.restore().expect("restoring the hooks failed");
}

pub(crate) fn tls_threads_keep_the_image() {
    let samples = &samples();
    let (_scratch, mut hooks, plugin_path) = package(samples, "tls-threads");
    let path = wide_z(plugin_path.to_str().unwrap());
    let plugin = load(&path);
    let test = proc(plugin, c"plugin_tls_test");
    assert!(!test.is_null());
    assert_eq!(call_i32_i32(test, 0), 0);
    assert_eq!(call_i32_i32(test, 1), 1, "one thread saw its own TLS");
    assert_eq!(call_i32_i32(test, 8), 8, "eight threads saw their own TLS");
    assert_eq!(
        module_handle("plugin"),
        plugin,
        "the CRT's thread exits kept the image"
    );
    assert_eq!(call(proc(plugin, c"plugin_version")), 0x0001_0000);
    free(plugin);
    assert!(module_handle("plugin").is_null());

    hooks.restore().expect("restoring the hooks failed");
}
