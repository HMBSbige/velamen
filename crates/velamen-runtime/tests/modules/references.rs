//! References added to a package module by `LdrAddRefDll` and `GetModuleHandleEx`, released by
//! `LdrUnloadDll` and `FreeLibrary`, and the names `GetModuleHandle` finds it by. Expectations
//! reproduce a DLL loaded from disk on Windows 11 build 26300.

use std::ffi::CStr;
use std::mem::transmute;
use std::path::PathBuf;
use std::ptr;

use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{module, write_package};
use velamen_testkit::{Scratch, last_error, wide_z};
use windows_sys::Win32::Foundation::{
    HMODULE, NTSTATUS, STATUS_DLL_NOT_FOUND, STATUS_INVALID_PARAMETER, STATUS_SUCCESS, TRUE,
};
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_PIN,
    GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, GetModuleHandleExW, GetModuleHandleW,
    GetProcAddress, LOAD_LIBRARY_AS_DATAFILE,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEMORY_BASIC_INFORMATION, VirtualQuery,
};

use crate::common::{UNTOUCHED, build_dll, export, reset_last_error};
use crate::loader::{free, load_ex, module_file_name, module_handle, proc};
use crate::service::service;

/// `LDR_ADDREF_DLL_PIN`.
const ADDREF_PIN: u32 = 1;

type LdrAddRefDll = unsafe extern "system" fn(u32, HMODULE) -> NTSTATUS;
type LdrUnloadDll = unsafe extern "system" fn(HMODULE) -> NTSTATUS;

fn ntdll_export(name: &CStr) -> unsafe extern "system" fn() -> isize {
    // SAFETY: ntdll is loaded and the name is NUL-terminated.
    unsafe { GetProcAddress(module_handle("ntdll"), name.as_ptr().cast()) }
        .expect("ntdll exports the function")
}

fn ldr_add_ref_dll() -> LdrAddRefDll {
    // SAFETY: the export has this signature.
    unsafe { transmute(ntdll_export(c"LdrAddRefDll")) }
}

fn unload_dll(module: HMODULE) -> NTSTATUS {
    // SAFETY: the export has this signature.
    let unload: LdrUnloadDll = unsafe { transmute(ntdll_export(c"LdrUnloadDll")) };
    reset_last_error();
    // SAFETY: the loader looks the handle up; one that is no module's fails.
    let status = unsafe { unload(module) };
    assert_eq!(last_error(), UNTOUCHED, "LdrUnloadDll set the last error");
    status
}

fn get_module_handle_ex(flags: u32, name: *const u16) -> HMODULE {
    let mut module = ptr::null_mut();
    // SAFETY: `name` is an address in a loaded module or a NUL-terminated name, and `module`
    // is a valid output.
    let ok = unsafe { GetModuleHandleExW(flags, name, &raw mut module) };
    assert_eq!(ok, TRUE, "GetModuleHandleExW failed: {}", last_error());
    module
}

/// Whether Windows still maps an image at `module`; the hooks answer the other questions from
/// the registry.
fn mapped(module: HMODULE) -> bool {
    let mut info = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: `info` is writable for its size, and the address is only queried.
    let written = unsafe {
        VirtualQuery(
            module.cast_const(),
            &raw mut info,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    written != 0 && info.State == MEM_COMMIT && info.Type == MEM_IMAGE
}

fn assert_unloaded(name: &str, module: HMODULE) {
    assert!(module_handle(name).is_null(), "{name} is still loaded");
    assert!(!mapped(module), "Windows still maps {name}");
}

struct Package {
    hooks: RuntimeHooks,
    scratch: Scratch,
}

impl Package {
    fn install(name: &str, files: &[&'static str]) -> Self {
        let image = build_dll(name, &export("f", "1"));
        let scratch = Scratch::new(name);
        let product = scratch.path(format!("{name}.pkg"));
        let items: Vec<_> = files.iter().map(|file| module(file, &image)).collect();
        write_package(&product, &items);
        let service = service(&product, &scratch);
        let hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
        Self { hooks, scratch }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.scratch.path(format!("{name}.dll"))
    }

    fn load(&self, name: &str) -> HMODULE {
        self.load_ex(name, 0)
    }

    fn load_ex(&self, name: &str, flags: u32) -> HMODULE {
        load_ex(
            &wide_z(self.path(name).to_str().expect("a Unicode path")),
            flags,
        )
    }

    fn assert_loaded(&self, name: &str, module: HMODULE) {
        assert_eq!(module_handle(name), module, "{name} was unloaded");
        assert_eq!(
            module_file_name(module),
            self.path(name).to_str().expect("a Unicode path"),
            "the package forgot {name}"
        );
        assert!(mapped(module), "Windows unmapped {name}");
    }

    fn restore(mut self) {
        self.hooks.restore().expect("restoring the hooks failed");
    }
}

/// `GetModuleHandle` drops trailing dots from a name, but not spaces.
pub(crate) fn names() {
    let package = Package::install("names", &["named.dll"]);
    let named = package.load("named");
    for (name, found) in [
        ("NAMED", true),
        ("named.dll..", true),
        ("named.dll ", false),
        ("named.dll .", false),
        ("named.dll. ", false),
    ] {
        assert_eq!(module_handle(name) == named, found, "{name}");
    }
    free(named);
    package.restore();
}

pub(crate) fn run() {
    let package = Package::install(
        "references",
        &[
            "pin.dll",
            "ex_pin.dll",
            "add.dll",
            "invalid.dll",
            "ex.dll",
            "ex_address.dll",
        ],
    );
    let add_ref = ldr_add_ref_dll();

    // The pinned modules load before any module goes: restoring the hooks fails on another
    // image at the base of an unloaded one.
    let pin = package.load("pin");
    // SAFETY: `pin` is loaded.
    assert_eq!(unsafe { add_ref(ADDREF_PIN, pin) }, STATUS_SUCCESS);
    let ex_pin = package.load("ex_pin");
    assert_eq!(
        get_module_handle_ex(GET_MODULE_HANDLE_EX_FLAG_PIN, wide_z("ex_pin").as_ptr()),
        ex_pin
    );
    for (name, module) in [("pin", pin), ("ex_pin", ex_pin)] {
        for _ in 0..3 {
            free(module);
        }
        package.assert_loaded(name, module);
    }

    // An ordinary reference goes with one `FreeLibrary`.
    let add = package.load("add");
    // SAFETY: `add` is loaded.
    assert_eq!(unsafe { add_ref(0, add) }, STATUS_SUCCESS);
    free(add);
    package.assert_loaded("add", add);
    free(add);
    assert_unloaded("add", add);

    let invalid = package.load("invalid");
    for flags in [2, 3, 4, u32::MAX] {
        // SAFETY: `invalid` is loaded.
        let status = unsafe { add_ref(flags, invalid) };
        assert_eq!(status, STATUS_INVALID_PARAMETER, "flags {flags:#x}");
    }
    free(invalid);
    assert_unloaded("invalid", invalid);

    // `GetModuleHandleEx` reaches `LdrAddRefDll` itself, and still adds one reference.
    let ex = package.load("ex");
    assert_eq!(get_module_handle_ex(0, wide_z("ex").as_ptr()), ex);
    free(ex);
    package.assert_loaded("ex", ex);
    free(ex);
    assert_unloaded("ex", ex);
    let ex_address = package.load("ex_address");
    let address = proc(ex_address, c"f").cast::<u16>();
    assert!(!address.is_null(), "the fixture exports f");
    assert_eq!(
        get_module_handle_ex(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, address),
        ex_address
    );
    free(ex_address);
    package.assert_loaded("ex_address", ex_address);
    free(ex_address);
    assert_unloaded("ex_address", ex_address);
    let ex = package.load("ex");
    assert_eq!(
        get_module_handle_ex(
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            wide_z("ex").as_ptr()
        ),
        ex
    );
    free(ex);
    assert_unloaded("ex", ex);

    package.restore();
}

pub(crate) fn unload() {
    let package = Package::install(
        "unload",
        &[
            "pin.dll",
            "ex_pin.dll",
            "once.dll",
            "twice.dll",
            "freed.dll",
            "view.dll",
        ],
    );

    let pin = package.load("pin");
    let add_ref = ldr_add_ref_dll();
    // SAFETY: `pin` is loaded.
    assert_eq!(unsafe { add_ref(ADDREF_PIN, pin) }, STATUS_SUCCESS);
    let ex_pin = package.load("ex_pin");
    assert_eq!(
        get_module_handle_ex(GET_MODULE_HANDLE_EX_FLAG_PIN, wide_z("ex_pin").as_ptr()),
        ex_pin
    );
    for (name, module) in [("pin", pin), ("ex_pin", ex_pin)] {
        for _ in 0..3 {
            assert_eq!(unload_dll(module), STATUS_SUCCESS, "{name}");
        }
        package.assert_loaded(name, module);
    }

    let once = package.load("once");
    assert_eq!(unload_dll(once), STATUS_SUCCESS);
    assert_unloaded("once", once);
    assert_eq!(unload_dll(once), STATUS_DLL_NOT_FOUND);
    let once = package.load("once");
    package.assert_loaded("once", once);
    free(once);
    assert_unloaded("once", once);

    let twice = package.load("twice");
    assert_eq!(package.load("twice"), twice);
    assert_eq!(unload_dll(twice), STATUS_SUCCESS);
    package.assert_loaded("twice", twice);
    free(twice);
    assert_unloaded("twice", twice);

    // `FreeLibrary` reaches `LdrUnloadDll` itself, and still releases one reference.
    let freed = package.load("freed");
    assert_eq!(package.load("freed"), freed);
    free(freed);
    package.assert_loaded("freed", freed);
    free(freed);
    assert_unloaded("freed", freed);

    // A data file is no module of the loader's; `FreeLibrary` still releases it.
    let view = package.load_ex("view", LOAD_LIBRARY_AS_DATAFILE);
    assert_eq!(unload_dll(view), STATUS_DLL_NOT_FOUND);
    free(view);

    // SAFETY: a null name asks for the EXE.
    let exe = unsafe { GetModuleHandleW(ptr::null()) };
    assert_eq!(unload_dll(exe), STATUS_SUCCESS);
    assert!(mapped(exe));

    package.restore();
}
