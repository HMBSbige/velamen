//! System modules that load or reference a module on the application's behalf, bound before the
//! hooks exist: `ole32!CoLoadLibrary` loads by path, and the dynamic UCRT's `_beginthreadex`
//! holds the module of its thread entry until the thread ends. A package module behaves as the
//! same DLL from disk does, also in a multi-file .NET package, which bundles `coreclr.dll`.

use std::ffi::c_void;
use std::mem::transmute;
use std::path::Path;
use std::ptr;

use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{file, module, write_package};
use velamen_testkit::{Scratch, last_error, wide_z};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, HMODULE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForSingleObject,
};

use crate::common::build_dll;
use crate::loader::{free, load, module_file_name, module_handle, proc};
use crate::service::service;

const SOURCE: &str = r#"
use std::ffi::c_void;
use std::sync::atomic::{AtomicI32, Ordering};

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
}

static ATTACHED: AtomicI32 = AtomicI32::new(0);

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {
    if reason == 1 {
        ATTACHED.store(1, Ordering::Relaxed);
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn attached() -> i32 {
    ATTACHED.load(Ordering::Relaxed)
}

#[unsafe(no_mangle)]
pub extern "system" fn wait(event: *mut c_void) -> u32 {
    // SAFETY: the caller passes an event handle that outlives the thread.
    unsafe { WaitForSingleObject(event, u32::MAX) }
}
"#;

type CoLoadLibrary = unsafe extern "system" fn(*const u16, i32) -> HMODULE;
type BeginThreadEx = unsafe extern "C" fn(
    *const c_void,
    u32,
    unsafe extern "system" fn(*mut c_void) -> u32,
    *mut c_void,
    u32,
    *mut u32,
) -> usize;

struct System {
    co_load_library: CoLoadLibrary,
    begin_thread_ex: BeginThreadEx,
}

impl System {
    fn resolve() -> Self {
        // Kept loaded, so it is bound before the hooks exist.
        let ole32 = load(&wide_z("ole32.dll"));
        let ucrt = module_handle("ucrtbase.dll");
        assert!(!ucrt.is_null(), "the test runs on the dynamic UCRT");
        let co_load_library = proc(ole32, c"CoLoadLibrary");
        let begin_thread_ex = proc(ucrt, c"_beginthreadex");
        assert!(!co_load_library.is_null() && !begin_thread_ex.is_null());
        Self {
            // SAFETY: the export has this signature.
            co_load_library: unsafe { transmute::<*const c_void, CoLoadLibrary>(co_load_library) },
            // SAFETY: as above.
            begin_thread_ex: unsafe { transmute::<*const c_void, BeginThreadEx>(begin_thread_ex) },
        }
    }

    fn co_load(&self, path: &Path, name: &str) -> HMODULE {
        let path = path.to_str().expect("a Unicode path");
        let wide = wide_z(path);
        // SAFETY: `wide` is NUL-terminated.
        let module = unsafe { (self.co_load_library)(wide.as_ptr(), 1) };
        assert!(
            !module.is_null(),
            "CoLoadLibrary({path}) failed: {}",
            last_error()
        );
        assert_eq!(module_handle(name), module);
        assert_eq!(module_file_name(module), path);
        let attached = proc(module, c"attached");
        assert!(
            !attached.is_null(),
            "GetProcAddress failed: {}",
            last_error()
        );
        // SAFETY: the fixture exports this signature.
        let attached: extern "system" fn() -> i32 = unsafe { transmute(attached) };
        assert_eq!(attached(), 1, "{name} did not attach");
        module
    }

    /// The UCRT holds `module` while a thread it started there runs, so it outlives the
    /// application's reference until the thread ends.
    fn thread_holds(&self, module: HMODULE, name: &str, path: &Path) {
        // SAFETY: no name or security attributes; a manual-reset event, initially unset.
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        assert!(!event.is_null(), "CreateEventW failed: {}", last_error());
        let entry = proc(module, c"wait");
        assert!(!entry.is_null(), "GetProcAddress failed: {}", last_error());
        // SAFETY: the fixture's `wait` is a thread entry of this signature.
        let entry: unsafe extern "system" fn(*mut c_void) -> u32 = unsafe { transmute(entry) };
        // SAFETY: the entry and the event stay valid until the thread is waited for below.
        let thread =
            unsafe { (self.begin_thread_ex)(ptr::null(), 0, entry, event, 0, ptr::null_mut()) }
                as HANDLE;
        assert!(!thread.is_null(), "_beginthreadex failed: {}", last_error());

        free(module);
        assert_eq!(module_handle(name), module, "{name} went with the thread");
        assert_eq!(
            module_file_name(module),
            path.to_str().expect("a Unicode path")
        );

        // SAFETY: `event` is the event created above.
        assert_ne!(unsafe { SetEvent(event) }, 0);
        // SAFETY: `thread` is the handle `_beginthreadex` returned.
        let waited = unsafe { WaitForSingleObject(thread, INFINITE) };
        assert_eq!(waited, WAIT_OBJECT_0);
        assert!(module_handle(name).is_null(), "{name} outlived the thread");
        for handle in [thread, event] {
            // SAFETY: both handles were created above and are closed once.
            unsafe { CloseHandle(handle) };
        }
    }
}

/// `coreclr.dll` in the package marks a multi-file .NET application.
pub(crate) fn run(multi_file_net: bool) {
    let system = System::resolve();
    let fixture = build_dll("system_callers", SOURCE);

    let disk = Scratch::new("system-callers-disk");
    let path = disk.write("on_disk.dll", &fixture);
    let loaded = system.co_load(&path, "on_disk.dll");
    system.thread_holds(loaded, "on_disk.dll", &path);

    let scratch = Scratch::new("system-callers");
    let product = scratch.path("system_callers.pkg");
    let mut items = vec![module("packaged.dll", &fixture)];
    if multi_file_net {
        items.push(file("coreclr.dll", b"not loaded"));
    }
    write_package(&product, &items);
    let mut hooks =
        RuntimeHooks::install(service(&product, &scratch)).expect("installing the hooks failed");
    let path = scratch.path("packaged.dll");
    let loaded = system.co_load(&path, "packaged.dll");
    system.thread_holds(loaded, "packaged.dll", &path);
    hooks.restore().expect("restoring the hooks failed");
}
