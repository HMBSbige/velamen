use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{dir, module, write_package};
use velamen_testkit::{Scratch, last_error, wide_z};
use windows_sys::Win32::Foundation::{ERROR_MOD_NOT_FOUND, MAX_PATH};
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_AS_DATAFILE, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_USER_DIRS,
    SetDefaultDllDirectories,
};

use crate::common::{
    add_dll_directory, build_dll, remove_dll_directory, samples, set_dll_directory,
};
use crate::loader::{free, load_ex, load_library, load_library_ex, module_handle};
use crate::service::service;

pub(crate) fn run() {
    let samples = samples();
    let scratch = Scratch::new("environment");
    let product = scratch.path("env.pkg");
    write_package(
        &product,
        &[
            dir("dllset"),
            module("dllset\\plugin_core.dll", &samples.core),
            dir("sub"),
            module("sub\\plugin.dll", &samples.plugin),
            dir("userdir"),
            module("userdir\\plugin_core.dll", &samples.core),
        ],
    );
    // AddDllDirectory requires a real directory.
    std::fs::create_dir_all(scratch.path("dllset")).unwrap();
    std::fs::create_dir_all(scratch.path("userdir")).unwrap();
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let full = scratch.path("sub\\plugin.dll");
    let full = full.to_str().unwrap();

    set_dll_directory(Some(scratch.path("dllset").to_str().unwrap()));
    let plugin = load_library(&wide_z(full));
    assert!(
        !plugin.is_null(),
        "SetDllDirectory was not observed: {}",
        last_error()
    );
    assert!(!module_handle("plugin_core").is_null());
    free(plugin);
    set_dll_directory(None);

    // AddDllDirectory is searched only by an explicit user-directory search.
    let userdir = scratch.path("userdir");
    let userdir = userdir.to_str().unwrap();
    let cookie = add_dll_directory(userdir);
    let plugin = load_library_ex(&wide_z(full), LOAD_LIBRARY_SEARCH_USER_DIRS);
    assert!(
        !plugin.is_null(),
        "an added directory was not searched: {}",
        last_error()
    );
    free(plugin);
    remove_dll_directory(cookie);
    assert!(load_library_ex(&wide_z(full), LOAD_LIBRARY_SEARCH_USER_DIRS).is_null());
    assert_eq!(last_error(), ERROR_MOD_NOT_FOUND);
    assert!(module_handle("plugin").is_null());

    // SetDefaultDllDirectories applies when the request has no search flags.
    let cookie = add_dll_directory(userdir);
    assert_ne!(
        // SAFETY: the flag value is a documented LOAD_LIBRARY_SEARCH_* combination.
        unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_USER_DIRS) },
        0
    );
    let plugin = load_library_ex(&wide_z(full), 0);
    assert!(
        !plugin.is_null(),
        "the default directories were not observed: {}",
        last_error()
    );
    free(plugin);
    assert_ne!(
        // SAFETY: a documented LOAD_LIBRARY_SEARCH_* combination.
        unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) },
        0
    );
    remove_dll_directory(cookie);

    assert!(load_library(&wide_z("plugin")).is_null());
    hooks.restore().expect("restoring the hooks failed");
}

/// A directory longer than `MAX_PATH` makes `GetDllDirectoryW` report the length it needs
/// instead of copying it. A data load observes the search without a placeholder, whose path
/// would be longer still.
pub(crate) fn long_initial_dll_directory() {
    let fixture = build_dll(
        "longdir",
        r#"#[unsafe(no_mangle)] pub extern "system" fn longdir() -> u32 { 1 }"#,
    );
    let scratch = Scratch::new("long-dll-directory");
    let first: &'static str = "d".repeat(100).leak();
    let second: &'static str = format!("{first}\\{first}").leak();
    let third: &'static str = format!("{second}\\{first}").leak();
    let product = scratch.path("longdir.pkg");
    write_package(
        &product,
        &[
            dir(first),
            dir(second),
            dir(third),
            module(format!("{third}\\longdir.dll").leak(), &fixture),
        ],
    );
    let directory = scratch.path(third);
    let directory = directory.to_str().unwrap();
    assert!(directory.encode_utf16().count() > MAX_PATH as usize);
    std::fs::create_dir_all(directory).unwrap();
    set_dll_directory(Some(directory));
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");

    free(load_ex(&wide_z("longdir.dll"), LOAD_LIBRARY_AS_DATAFILE));
    set_dll_directory(None);
    hooks.restore().expect("restoring the hooks failed");
}
