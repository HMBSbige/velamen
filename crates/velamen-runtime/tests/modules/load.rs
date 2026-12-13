use std::ffi::c_void;
use std::mem::transmute;
use std::path::PathBuf;
use std::ptr;

use velamen_runtime::hook::reentry;
use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::last_error;
use velamen_testkit::package::{dir, module, write_package};
use velamen_testkit::{Scratch, ascii_z, wide_z};
use windows_sys::Win32::Foundation::{
    ERROR_BAD_EXE_FORMAT, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_ORDINAL,
    ERROR_INVALID_PARAMETER, ERROR_PROC_NOT_FOUND, HMODULE, TRUE, UNICODE_STRING,
};
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_PIN,
    GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, GetModuleFileNameA, GetModuleFileNameW,
    GetModuleHandleA, GetModuleHandleExW, GetProcAddress, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LOAD_WITH_ALTERED_SEARCH_PATH,
    LoadLibraryA,
};

use crate::common::{Samples, samples, system_directory};
use crate::events::{clear_events, events};
use crate::loader::{
    self, call, free, load_library, load_library_ex, module_file_name, module_handle, proc,
};
use crate::service::service;

fn load_a(narrow: &[u8]) -> HMODULE {
    // SAFETY: `narrow` is NUL-terminated.
    unsafe { LoadLibraryA(narrow.as_ptr()) }
}

fn proc_ordinal(module: HMODULE, ordinal: u16) -> *const c_void {
    // SAFETY: the ordinal form of GetProcAddress takes the value in the pointer.
    unsafe { GetProcAddress(module, ptr::without_provenance(ordinal.into())) }
        .map_or(ptr::null(), |function| function as *const c_void)
}

fn call_i32_i32_i32(function: *const c_void, a: i32, b: i32) -> i32 {
    // SAFETY: the caller names an export with this signature.
    let function: extern "system" fn(i32, i32) -> i32 = unsafe { transmute(function) };
    function(a, b)
}

fn module_file_name_a(module: HMODULE) -> String {
    let mut buffer = [0u8; 1024];
    // SAFETY: `buffer` is writable for its length.
    let length = unsafe {
        GetModuleFileNameA(
            module,
            buffer.as_mut_ptr(),
            u32::try_from(buffer.len()).unwrap(),
        )
    };
    assert!(
        length > 0,
        "GetModuleFileNameA failed with {}",
        last_error()
    );
    String::from_utf8_lossy(&buffer[..usize::try_from(length).unwrap()]).into_owned()
}

fn product(scratch: &Scratch, samples: &Samples) -> PathBuf {
    let product = scratch.path("load.pkg");
    write_package(
        &product,
        &[
            module("plugin_core.dll", &samples.core),
            dir("sub"),
            module("sub\\plugin.dll", &samples.plugin),
            module("sub\\plugin_core.dll", &samples.core),
        ],
    );
    product
}

#[expect(
    clippy::too_many_lines,
    reason = "one ordered scenario keeps every reference count visible"
)]
pub(crate) fn load() {
    let samples = samples();
    let scratch = Scratch::new("load");
    let product = product(&scratch, &samples);
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");

    let path = scratch.path("sub\\plugin.dll");
    let path = path.to_str().expect("a Unicode path");
    clear_events();
    // The first request is relative and names the subdirectory: `GetModuleFileName` must
    // keep this deployment spelling.
    let plugin = loader::load(&wide_z("sub\\plugin.dll"));

    let core = module_handle("plugin_core");
    assert!(!core.is_null(), "the dependency is not loaded");

    let mut references = 1;
    assert_eq!(load_library(&wide_z("sub\\plugin.dll")), plugin);
    references += 1;
    assert_eq!(
        load_library(&wide_z("plugin")),
        plugin,
        "a bare, extensionless name"
    );
    references += 1;
    assert_eq!(
        load_library(&wide_z("PLUGIN.DLL")),
        plugin,
        "a differently cased name"
    );
    references += 1;
    assert_eq!(
        load_a(&ascii_z("PLUGIN")),
        plugin,
        "an ANSI extensionless name"
    );
    references += 1;
    assert_eq!(load_library(&wide_z(path)), plugin, "the full path");
    references += 1;
    assert_eq!(module_handle("plugin"), plugin);
    assert_eq!(module_handle("PLUGIN.DLL"), plugin);
    assert_eq!(
        // SAFETY: the name is NUL-terminated.
        unsafe { GetModuleHandleA(ascii_z("PLUGIN").as_ptr()) },
        plugin
    );

    let deployed = module_file_name(plugin);
    assert_eq!(
        deployed, path,
        "GetModuleFileNameW keeps the request spelling"
    );
    assert_eq!(module_file_name_a(plugin), path, "GetModuleFileNameA");

    let mut truncated = [0xFFu16; 5];
    // SAFETY: `truncated` has five units and `size` is five.
    let returned = unsafe { GetModuleFileNameW(plugin, truncated.as_mut_ptr(), 5) };
    assert_eq!(returned, 5);
    assert_eq!(last_error(), ERROR_INSUFFICIENT_BUFFER);
    let prefix: Vec<u16> = path.encode_utf16().take(4).collect();
    assert_eq!(truncated[..4], prefix[..], "the truncated prefix");
    assert_eq!(truncated[4], 0);
    // SAFETY: the buffer may be null when the size is zero.
    assert_eq!(unsafe { GetModuleFileNameW(plugin, ptr::null_mut(), 0) }, 0);
    assert_eq!(last_error(), ERROR_INSUFFICIENT_BUFFER);

    let version = proc(plugin, c"plugin_version");
    assert!(!version.is_null());
    assert_eq!(call(version), 0x0001_0000);
    let ordinal = proc_ordinal(plugin, 5);
    assert!(!ordinal.is_null());
    assert_eq!(call(ordinal), 0xC0DE);
    let sum = proc(plugin, c"plugin_sum");
    assert_eq!(call_i32_i32_i32(sum, 2, 3), 5);

    assert!(proc(plugin, c"no_such_export").is_null());
    assert_eq!(last_error(), ERROR_PROC_NOT_FOUND);
    assert!(proc_ordinal(plugin, 9999).is_null());
    assert_eq!(last_error(), ERROR_INVALID_ORDINAL);

    let mut found = ptr::null_mut();
    // SAFETY: `version` is an address in the loaded plugin; `found` is a valid output.
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            version.cast::<u16>(),
            &raw mut found,
        )
    };
    assert_eq!(ok, TRUE);
    assert_eq!(found, plugin);

    let recorded = events();
    let core_attach = recorded
        .find("plugin_core:attach")
        .expect("plugin_core attach event");
    let plugin_attach = recorded.find("plugin:attach").expect("plugin attach event");
    assert!(
        core_attach < plugin_attach,
        "dependency initialized after importer: {recorded}"
    );

    // One shared dependency state.
    let next = proc(plugin, c"plugin_next_core_id");
    let core_next = proc(core, c"core_next_id");
    assert_eq!(call(next), 1);
    assert_eq!(call(core_next), 2);
    assert_eq!(call(next), 3);

    for _ in 0..references {
        free(plugin);
    }
    assert!(module_handle("plugin").is_null());
    assert!(module_handle("plugin_core").is_null());
    let recorded = events();
    let plugin_detach = recorded.find("plugin:detach").expect("plugin detach event");
    let core_detach = recorded
        .find("plugin_core:detach")
        .expect("plugin_core detach event");
    assert!(
        plugin_detach < core_detach,
        "importer detached after dependency: {recorded}"
    );

    let plugin = loader::load(&wide_z(path));
    assert_eq!(call(proc(plugin, c"plugin_next_core_id")), 1);
    free(plugin);

    let first = load_library(&wide_z(path));
    let second = load_library(&wide_z(path));
    assert_eq!(first, second);
    free(first);
    assert_eq!(module_handle("plugin"), first);
    free(second);
    assert!(module_handle("plugin").is_null());

    for flags in [
        LOAD_WITH_ALTERED_SEARCH_PATH,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
    ] {
        free(loader::load_ex(&wide_z(path), flags));
    }

    assert!(
        load_library_ex(
            &wide_z(path),
            LOAD_WITH_ALTERED_SEARCH_PATH | LOAD_LIBRARY_SEARCH_SYSTEM32
        )
        .is_null()
    );
    assert_eq!(last_error(), ERROR_INVALID_PARAMETER);
    assert!(load_library_ex(&wide_z("plugin"), LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR).is_null());
    assert_eq!(last_error(), ERROR_INVALID_PARAMETER);

    system_modules(&scratch);
    ldr_load_dll();
    hooks.restore().expect("restoring the hooks failed");
}

fn system_modules(scratch: &Scratch) {
    let outside = scratch.write("not-a-module.dll", b"not a module");
    let version = loader::load(&wide_z("version.dll"));
    assert!(!proc(version, c"GetFileVersionInfoSizeW").is_null());
    free(version);

    let full = system_directory().join("version.dll");
    free(loader::load(&wide_z(full.to_str().unwrap())));

    let outside = load_library(&wide_z(outside.to_str().unwrap()));
    assert!(outside.is_null());
    assert_eq!(last_error(), ERROR_BAD_EXE_FORMAT);
}

fn ldr_load_dll() {
    let ntdll = module_handle("ntdll.dll");
    assert!(!ntdll.is_null());
    // SAFETY: `ntdll` is loaded and the name is NUL-terminated.
    let function = unsafe { GetProcAddress(ntdll, c"LdrLoadDll".as_ptr().cast()) }
        .expect("ntdll exports LdrLoadDll");
    // SAFETY: the export has the LdrLoadDll ABI.
    let function: unsafe extern "system" fn(
        *const u16,
        *const u32,
        *const UNICODE_STRING,
        *mut HMODULE,
    ) -> i32 = unsafe { transmute(function) };
    let mut name = wide_z("plugin_core.dll");
    let units = name.len() - 1;
    let string = UNICODE_STRING {
        Length: u16::try_from(units * 2).unwrap(),
        MaximumLength: u16::try_from((units + 1) * 2).unwrap(),
        Buffer: name.as_mut_ptr(),
    };
    let mut module = ptr::null_mut();
    // SAFETY: `string` describes `name`, which outlives the call; `module` is a valid output.
    let status = unsafe { function(ptr::null(), ptr::null(), &raw const string, &raw mut module) };
    assert_eq!(status, 0, "LdrLoadDll returned {status:#x}");
    assert!(!module.is_null());
    assert!(
        module_file_name(module)
            .to_ascii_lowercase()
            .ends_with("\\plugin_core.dll")
    );
    free(module);
}

pub(crate) fn pin() {
    let samples = samples();
    let scratch = Scratch::new("pin");
    let product = product(&scratch, &samples);
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let path = scratch.path("sub\\plugin.dll");
    let path = path.to_str().unwrap();
    let plugin = loader::load(&wide_z(path));
    let mut pinned = ptr::null_mut();
    // SAFETY: `pinned` is a valid output.
    let ok = unsafe {
        GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_PIN,
            wide_z("plugin").as_ptr(),
            &raw mut pinned,
        )
    };
    assert_eq!(ok, TRUE);
    assert_eq!(pinned, plugin);
    assert_eq!(call(proc(plugin, c"plugin_next_core_id")), 1);
    free(plugin);
    assert_eq!(module_handle("plugin"), plugin, "a pinned module stays");
    let again = load_library(&wide_z(path));
    assert_eq!(again, plugin);
    assert_eq!(
        call(proc(again, c"plugin_next_core_id")),
        2,
        "the instance was not reloaded"
    );
    assert!(!reentry::is_active());
    hooks.restore().expect("restoring the hooks failed");
}
