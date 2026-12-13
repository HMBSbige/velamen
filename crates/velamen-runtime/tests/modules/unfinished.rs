//! Modules of a load that has not finished, as the `DllMain`s of the load see them: Windows
//! maps every module of a load before it initializes any. Expectations reproduce the same DLLs
//! loaded from disk on Windows 11 build 26300.

use std::path::PathBuf;
use std::ptr;

use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{dir, write_package};
use velamen_testkit::{Scratch, last_error, wide_z};
use windows_sys::Win32::Foundation::{ERROR_DLL_INIT_FAILED, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleExW, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
};

use crate::common::{
    CLI_HEADER_SLOT, Fixture, add_dll_directory, assert_loaded, assert_unloaded, build_fixtures,
    export, fixture_items, import, into_mixed_mode,
};
use crate::loader::{
    call, free, load, load_library, load_library_ex, module_file_name, module_handle, proc,
};
use crate::service::service;

const OWN_VARIABLE: &str = "VELAMEN_TEST_OWN_FORWARDER";

const OWN_FORWARDER: &str = r#"
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetProcAddress(module: *mut u8, name: *const u8) -> Option<extern "system" fn() -> i32>;
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(module: *mut u8, reason: u32, _: *mut u8) -> i32 {
    if reason == 1 {
        let g = unsafe { GetProcAddress(module, c"g".as_ptr().cast()) };
        let value = g.map_or(-1, |g| g());
        unsafe { std::env::set_var("VELAMEN_TEST_OWN_FORWARDER", value.to_string()) };
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn own_m_f() -> i32 {
    1
}
"#;

/// A module's `DllMain` looks up its own forwarder into a module that imports it: Windows loads
/// the target during the lookup, and the cycle it closes stays.
pub(crate) fn own_forwarder() {
    let fixtures: [Fixture; 2] = [
        (
            "own_m.dll",
            OWN_FORWARDER.into(),
            &[("g", "own_t.own_target")],
        ),
        (
            "own_t.dll",
            import("own_m", "own_m_f") + &export("own_target", "unsafe { own_m_f() + 41 }"),
            &[],
        ),
    ];
    let images = build_fixtures(&fixtures);
    let scratch = Scratch::new("own-forwarder");
    let product = scratch.path("own.pkg");
    let items: Vec<_> = fixture_items(&fixtures, &images).collect();
    write_package(&product, &items);
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    // SAFETY: no other test thread reads or writes the environment while this child runs.
    unsafe { std::env::remove_var(OWN_VARIABLE) };

    let m = load(&wide_z(
        scratch.path("own_m.dll").to_str().expect("a Unicode path"),
    ));
    assert_eq!(
        std::env::var(OWN_VARIABLE).as_deref(),
        Ok("42"),
        "what g returned in DllMain"
    );
    assert_loaded(&["own_t"]);
    free(m);
    assert_loaded(&["own_m", "own_t"]);
    assert_eq!(call(proc(m, c"g")), 42);

    hooks.restore().expect("restoring the hooks failed");
}

const TAKES_VARIABLE: &str = "VELAMEN_TEST_EARLY_TAKES";
const TOOK_VARIABLE: &str = "VELAMEN_TEST_EARLY_TOOK";
const ATTACHED_VARIABLE: &str = "VELAMEN_TEST_LATE_ATTACHED";
const DETACHED_VARIABLE: &str = "VELAMEN_TEST_LATE_DETACHED";

const EARLY: &str = r#"
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleExA(flags: u32, name: *const u8, module: *mut usize) -> i32;
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {
    if reason == 1 {
        if let Ok(name) = std::env::var("VELAMEN_TEST_EARLY_TAKES") {
            let name = std::ffi::CString::new(name).unwrap();
            let mut module = 0;
            unsafe { GetModuleHandleExA(0, name.as_ptr().cast(), &mut module) };
            unsafe { std::env::set_var("VELAMEN_TEST_EARLY_TOOK", module.to_string()) };
        }
    }
    i32::from(reason != 1)
}

#[unsafe(no_mangle)]
pub extern "system" fn sib_early_f() -> i32 {
    1
}
"#;

const LATE: &str = r#"
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {
    match reason {
        1 => unsafe { std::env::set_var("VELAMEN_TEST_LATE_ATTACHED", "1") },
        0 => unsafe { std::env::set_var("VELAMEN_TEST_LATE_DETACHED", "1") },
        _ => {}
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn sib_late_f() -> i32 {
    2
}
"#;

fn environment(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// `LoadLibrary(sib_root)`, whose first dependency `sib_early` takes a reference to `takes`
/// in its `DllMain`, then fails; returns that reference.
fn load_root(path: &[u16], takes: Option<&str>) -> usize {
    for variable in [TOOK_VARIABLE, ATTACHED_VARIABLE, DETACHED_VARIABLE] {
        // SAFETY: no other test thread reads or writes the environment while this child runs.
        unsafe { std::env::remove_var(variable) };
    }
    match takes {
        // SAFETY: as above.
        Some(name) => unsafe { std::env::set_var(TAKES_VARIABLE, name) },
        // SAFETY: as above.
        None => unsafe { std::env::remove_var(TAKES_VARIABLE) },
    }
    assert!(load_library(path).is_null(), "sib_root loaded");
    assert_eq!(last_error(), ERROR_DLL_INIT_FAILED);
    let took = environment(TOOK_VARIABLE).map_or(0, |took| took.parse().expect("a handle"));
    assert_eq!(
        took != 0,
        takes.is_some(),
        "what GetModuleHandleExA returned"
    );
    took
}

/// `sib_root` imports `sib_early`, then `sib_late`, whose `DllMain` has not run when
/// `sib_early`'s fails.
pub(crate) fn failed_siblings() {
    let fixtures: [Fixture; 3] = [
        (
            "sib_root.dll",
            import("sib_early", "sib_early_f")
                + &import("sib_late", "sib_late_f")
                + &export("sib_root_f", "unsafe { sib_early_f() + sib_late_f() }"),
            &[],
        ),
        ("sib_early.dll", EARLY.into(), &[]),
        ("sib_late.dll", LATE.into(), &[]),
    ];
    let images = build_fixtures(&fixtures);
    let scratch = Scratch::new("failed-siblings");
    let product = scratch.path("siblings.pkg");
    let items: Vec<_> = fixture_items(&fixtures, &images).collect();
    write_package(&product, &items);
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let path = |name: &str| wide_z(scratch.path(name).to_str().expect("a Unicode path"));
    let root_path = path("sib_root.dll");

    // Nothing else holds `sib_late`: it goes with the load.
    load_root(&root_path, None);
    assert_unloaded(&["sib_root", "sib_early", "sib_late"]);
    assert_eq!(environment(ATTACHED_VARIABLE), None);

    // The reference keeps `sib_late`, mapped before any `DllMain` ran, and it never runs its
    // own: not when the reference is taken, not on a later `LoadLibrary`, not on unload.
    // Windows blocks `GetProcAddress` on it for good (measured), so nothing is looked up.
    let late = load_root(&root_path, Some("sib_late.dll"));
    assert_unloaded(&["sib_root", "sib_early"]);
    assert_eq!(module_handle("sib_late") as usize, late);
    let late = module_handle("sib_late");
    assert_eq!(load(&path("sib_late.dll")), late);
    free(late);
    assert_loaded(&["sib_late"]);
    free(late);
    assert_unloaded(&["sib_late"]);
    assert_eq!(environment(ATTACHED_VARIABLE), None, "sib_late attached");
    assert_eq!(environment(DETACHED_VARIABLE), None, "sib_late detached");

    // A reference does not keep `sib_root`, which needs the module that failed, visible by
    // name, but its image stays for the reference, and with it `sib_late`, which its path
    // finds too. Both keep their deployed paths, and a load of `sib_late` gets its image again.
    let root = load_root(&root_path, Some("sib_root.dll")) as HMODULE;
    assert_unloaded(&["sib_root", "sib_early"]);
    assert_loaded(&["sib_late"]);
    let deployed = |name: &str| {
        scratch
            .path(name)
            .to_str()
            .expect("a Unicode path")
            .to_owned()
    };
    assert!(module_handle(&deployed("sib_root.dll")).is_null());
    assert_eq!(module_file_name(root), deployed("sib_root.dll"));
    let late = module_handle("sib_late");
    assert_eq!(module_handle(&deployed("sib_late.dll")), late);
    let mut held = ptr::null_mut();
    // SAFETY: the name is NUL-terminated and `held` is a valid output.
    let found = unsafe { GetModuleHandleExW(0, path("sib_late.dll").as_ptr(), &raw mut held) };
    assert!(
        found != 0 && held == late,
        "GetModuleHandleExW of sib_late's path"
    );
    free(held);
    assert_loaded(&["sib_late"]);
    assert_eq!(module_file_name(late), deployed("sib_late.dll"));
    assert_eq!(load(&path("sib_late.dll")), late);
    assert_eq!(module_file_name(late), deployed("sib_late.dll"));
    free(late);
    free(root);
    assert_unloaded(&["sib_late"]);
    assert_eq!(environment(ATTACHED_VARIABLE), None, "sib_late attached");
    assert_eq!(environment(DETACHED_VARIABLE), None, "sib_late detached");

    hooks.restore().expect("restoring the hooks failed");
}

const FINDS: &str = r#"
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> usize;
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {
    if reason == 1 {
        let name: Vec<u16> = "fnd_found.dll".encode_utf16().chain([0]).collect();
        unsafe { GetModuleHandleW(name.as_ptr()) };
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn fnd_first_f() -> i32 {
    1
}
"#;

/// `fnd_root` imports `fnd_first`, whose `DllMain` finds `fnd_found`, then `fnd_found`, which
/// imports `fnd_leaf` and fails. The load goes with everything it mapped, what the module found
/// keeps until the load is undone included.
pub(crate) fn found_then_failed() {
    let failing = "#[unsafe(no_mangle)]\n#[allow(non_snake_case)]\n\
                   pub extern \"system\" fn DllMain(_: *mut u8, _: u32, _: *mut u8) -> i32 {\n    \
                   0\n}\n";
    let fixtures: [Fixture; 4] = [
        (
            "fnd_root.dll",
            import("fnd_first", "fnd_first_f")
                + &import("fnd_found", "fnd_found_f")
                + &export("fnd_root_f", "unsafe { fnd_first_f() + fnd_found_f() }"),
            &[],
        ),
        ("fnd_first.dll", FINDS.into(), &[]),
        (
            "fnd_found.dll",
            import("fnd_leaf", "fnd_leaf_f")
                + failing
                + &export("fnd_found_f", "unsafe { fnd_leaf_f() }"),
            &[],
        ),
        ("fnd_leaf.dll", export("fnd_leaf_f", "1"), &[]),
    ];
    let images = build_fixtures(&fixtures);
    let scratch = Scratch::new("found-then-failed");
    let product = scratch.path("found.pkg");
    let items: Vec<_> = fixture_items(&fixtures, &images).collect();
    write_package(&product, &items);
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let root = wide_z(scratch.path("fnd_root.dll").to_str().unwrap());
    assert!(load_library(&root).is_null(), "fnd_root loaded");
    assert_eq!(last_error(), ERROR_DLL_INIT_FAILED);
    assert_unloaded(&["fnd_root", "fnd_first", "fnd_found", "fnd_leaf"]);
    hooks.restore().expect("restoring the hooks failed");
}

const LOG_VARIABLE: &str = "VELAMEN_TEST_NESTED_LOG";
const NAME_VARIABLE: &str = "VELAMEN_TEST_NESTED_NAME";
const LOADED_VARIABLE: &str = "VELAMEN_TEST_NESTED_LOADED";
const FAIL_VARIABLE: &str = "VELAMEN_TEST_NESTED_FAIL";

const LOG: &str = r#"
fn log(entry: &str) {
    let log = std::env::var("VELAMEN_TEST_NESTED_LOG").unwrap_or_default();
    unsafe { std::env::set_var("VELAMEN_TEST_NESTED_LOG", log + entry + " ") };
}
"#;

/// Logs `name` when it attaches and `~name` when it detaches.
fn logging_dll_main(name: &str) -> String {
    format!(
        "{LOG}\n#[unsafe(no_mangle)]\n#[allow(non_snake_case)]\n\
         pub extern \"system\" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {{\n    \
         match reason {{\n        1 => log(\"{name}\"),\n        0 => log(\"~{name}\"),\n        \
         _ => {{}}\n    }}\n    1\n}}\n"
    )
}

/// `DllMain` loads the module [`NAME_VARIABLE`] names, logged between `A+` and `A-`, and
/// stores the handle in [`LOADED_VARIABLE`]; then fails if [`FAIL_VARIABLE`] is set.
const LOADING: &str = r#"
#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> usize;
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {
    match reason {
        1 => {
            log("A+");
            let name = std::env::var("VELAMEN_TEST_NESTED_NAME").unwrap();
            let name: Vec<u16> = name.encode_utf16().chain([0]).collect();
            let module = unsafe { LoadLibraryW(name.as_ptr()) };
            unsafe { std::env::set_var("VELAMEN_TEST_NESTED_LOADED", module.to_string()) };
            log("A-");
            i32::from(std::env::var_os("VELAMEN_TEST_NESTED_FAIL").is_none())
        }
        0 => {
            log("~A");
            1
        }
        _ => 1,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn nest_a_f() -> i32 {
    1
}
"#;

/// `nest_root` imports `nest_a`, then `nest_b`; `nest_a`'s `DllMain` loads `nest_b`, mapped
/// for the same load but not initialized yet. Windows initializes it inside that call.
pub(crate) fn sibling_load() {
    nested_load("sibling-load", None, false);
}

/// [`sibling_load`] with `nest_a` in a directory only `AddDllDirectory` adds to the load's
/// search: Windows maps it with the others.
pub(crate) fn sibling_load_across() {
    nested_load("sibling-load-across", Some("alt"), false);
}

/// [`sibling_load_across`] with a mixed-mode `nest_root`, which Windows loads as from disk.
/// The service maps the modules of such a load one at a time, and `nest_b` is not mapped yet
/// when `nest_a`'s `DllMain` loads it.
pub(crate) fn sibling_load_mixed_mode() {
    nested_load("sibling-load-mixed-mode", Some("alt"), true);
}

/// `nest_a` is in `directory` when given, which the load searches as a user directory. Then
/// loads fail after `nest_a`'s `DllMain` has loaded `nest_b`, which the reference it took keeps:
/// `nest_fail` imports `nest_a`, `nest_b` and `nest_c`, whose `DllMain` fails, and `nest_a`'s
/// fails itself.
fn nested_load(scratch: &str, directory: Option<&'static str>, mixed_mode: bool) {
    let scratch = Scratch::new(scratch);
    let product = nested_package(&scratch, directory, mixed_mode);
    // On disk too, where `AddDllDirectory` requires it.
    if let Some(directory) = directory {
        std::fs::create_dir_all(scratch.path(directory)).expect("creating the directory");
    }
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let path = |name: &str| {
        scratch
            .path(name)
            .to_str()
            .expect("a Unicode path")
            .to_owned()
    };
    if let Some(directory) = directory {
        add_dll_directory(&path(directory));
    }
    let load_root = |name: &str| {
        let flags = if directory.is_some() {
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS
        } else {
            0
        };
        load_library_ex(&wide_z(&path(name)), flags)
    };

    for name in ["nest_b.dll".to_owned(), path("nest_b.dll")] {
        start_nested(&name);
        let root = load_root("nest_root.dll");
        assert!(!root.is_null(), "LoadLibraryExW failed: {}", last_error());
        assert_eq!(
            environment(LOG_VARIABLE).as_deref(),
            Some("A+ B A- R "),
            "the DllMain calls when nest_a loads {name}"
        );
        let nest_b = loaded_nest_b();
        free(root);
        assert_unloaded(&["nest_root", "nest_a"]);
        assert_loaded(&["nest_b"]);
        free(nest_b);
        assert_unloaded(&["nest_b"]);
        assert_eq!(
            environment(LOG_VARIABLE).as_deref(),
            Some("A+ B A- R ~R ~A ~B "),
            "the DllMain calls when nest_a loads {name}"
        );
    }

    for (root, a_fails, log) in [
        ("nest_fail", false, "A+ B A- C ~C ~A "),
        ("nest_root", true, "A+ B A- ~A "),
    ] {
        start_nested(&path("nest_b.dll"));
        if a_fails {
            // SAFETY: as in `start_nested`.
            unsafe { std::env::set_var(FAIL_VARIABLE, "1") };
        }
        assert!(load_root(&format!("{root}.dll")).is_null(), "{root} loaded");
        assert_eq!(last_error(), ERROR_DLL_INIT_FAILED);
        // SAFETY: as in `start_nested`.
        unsafe { std::env::remove_var(FAIL_VARIABLE) };
        assert_eq!(environment(LOG_VARIABLE).as_deref(), Some(log), "{root}");
        assert_unloaded(&[root, "nest_a", "nest_c"]);
        free(loaded_nest_b());
        assert_unloaded(&["nest_b"]);
        assert_eq!(
            environment(LOG_VARIABLE).as_deref(),
            Some(format!("{log}~B ").as_str()),
            "{root}"
        );
    }

    hooks.restore().expect("restoring the hooks failed");
}

fn nested_package(scratch: &Scratch, directory: Option<&'static str>, mixed_mode: bool) -> PathBuf {
    let root = |source: String| {
        if mixed_mode {
            source + CLI_HEADER_SLOT
        } else {
            source
        }
    };
    let fixtures: [Fixture; 5] = [
        (
            "nest_root.dll",
            root(
                import("nest_a", "nest_a_f")
                    + &import("nest_b", "nest_b_f")
                    + &logging_dll_main("R")
                    + &export("nest_root_f", "unsafe { nest_a_f() + nest_b_f() }"),
            ),
            &[],
        ),
        (
            if directory.is_some() {
                "alt\\nest_a.dll"
            } else {
                "nest_a.dll"
            },
            LOG.to_owned() + LOADING,
            &[],
        ),
        (
            "nest_b.dll",
            logging_dll_main("B") + &export("nest_b_f", "2"),
            &[],
        ),
        (
            "nest_fail.dll",
            root(
                import("nest_a", "nest_a_f")
                    + &import("nest_b", "nest_b_f")
                    + &import("nest_c", "nest_c_f")
                    + &export(
                        "nest_fail_f",
                        "unsafe { nest_a_f() + nest_b_f() + nest_c_f() }",
                    ),
            ),
            &[],
        ),
        (
            "nest_c.dll",
            format!(
                "{LOG}\n#[unsafe(no_mangle)]\n#[allow(non_snake_case)]\n\
                 pub extern \"system\" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {{\n    \
                 log(if reason == 1 {{ \"C\" }} else {{ \"~C\" }});\n    i32::from(reason != 1)\n}}\n"
            ) + &export("nest_c_f", "4"),
            &[],
        ),
    ];
    let mut images = build_fixtures(&fixtures);
    if mixed_mode {
        for index in [0, 3] {
            images[index] = into_mixed_mode(std::mem::take(&mut images[index]));
        }
    }
    let product = scratch.path("nested.pkg");
    let items: Vec<_> = directory
        .map(dir)
        .into_iter()
        .chain(fixture_items(&fixtures, &images))
        .collect();
    write_package(&product, &items);
    product
}

fn start_nested(name: &str) {
    // SAFETY: no other test thread reads or writes the environment while this child runs.
    unsafe { std::env::set_var(NAME_VARIABLE, name) };
    // SAFETY: as above.
    unsafe { std::env::remove_var(LOG_VARIABLE) };
}

/// `nest_b`, which `nest_a`'s `DllMain` loaded and the reference it took keeps.
fn loaded_nest_b() -> HMODULE {
    let nest_b = module_handle("nest_b");
    let loaded = environment(LOADED_VARIABLE).map_or(0, |loaded| loaded.parse().expect("a handle"));
    assert!(
        !nest_b.is_null() && loaded == nest_b as usize,
        "what LoadLibraryW returned"
    );
    nest_b
}
