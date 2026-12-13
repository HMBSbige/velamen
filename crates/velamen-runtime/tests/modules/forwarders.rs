//! `GetProcAddress` through forwarders into package modules, which Windows cannot find on
//! disk. Expectations reproduce the same DLLs loaded from disk on Windows 11 build 26300.

use std::ffi::CStr;
use std::ptr;

use velamen_pe::PeFile;
use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{dir, module, write_package};
use velamen_testkit::{Scratch, last_error, wide_z};
use windows_sys::Win32::Foundation::{
    ERROR_DLL_INIT_FAILED, ERROR_INVALID_ORDINAL, ERROR_PROC_NOT_FOUND, HMODULE,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LOAD_WITH_ALTERED_SEARCH_PATH,
    SetDefaultDllDirectories,
};

use crate::common::{
    Fixture, assert_loaded, assert_unloaded, build_dll, build_fixtures, build_forwarding_dll,
    export, fixture_items, import,
};
use crate::loader::{call, free, load, load_ex, load_library, module_handle, proc};
use crate::service::service;

const INIT_FAILS: &str = r#"
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {
    i32::from(reason != 1)
}

#[unsafe(no_mangle)]
pub extern "system" fn f() -> i32 {
    1
}
"#;

const FORWARDED_VARIABLE: &str = "VELAMEN_TEST_FORWARDED";

const ATTACH_FAILS: &str = r#"
use std::ffi::c_void;

#[link(name = "fwd_b", kind = "raw-dylib")]
unsafe extern "system" {
    fn target() -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> Option<extern "system" fn() -> i32>;
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {
    if reason == 1 {
        let name: Vec<u16> = "fwd_b\0".encode_utf16().collect();
        let next = unsafe { GetProcAddress(GetModuleHandleW(name.as_ptr()), c"next".as_ptr().cast()) };
        let value = next.map_or(-1, |next| next());
        unsafe { std::env::set_var("VELAMEN_TEST_FORWARDED", value.to_string()) };
    }
    i32::from(reason != 1)
}

#[unsafe(no_mangle)]
pub extern "system" fn imported() -> i32 {
    unsafe { target() }
}
"#;

fn load_failing(path: &[u16], variable: &str, value: &str) {
    // SAFETY: no other test thread reads or writes the environment while this child runs.
    unsafe { std::env::remove_var(variable) };
    assert!(load_library(path).is_null(), "the failing module loaded");
    assert_eq!(last_error(), ERROR_DLL_INIT_FAILED);
    assert_eq!(
        std::env::var(variable).as_deref(),
        Ok(value),
        "what DllMain did"
    );
    // SAFETY: as above.
    unsafe { std::env::remove_var(variable) };
}

pub(crate) fn run() {
    let scratch = Scratch::new("forwarders");
    let product = scratch.path("forwarders.pkg");
    let b_image = build_forwarding_dll(
        "fwd_b",
        &export("target", "42"),
        &[
            ("next", "fwd_c.target"),
            ("outside", "kernel32.NoSuchFunction"),
        ],
    );
    let outside = format!("fwd_b.#{}", ordinal(&b_image, b"outside"));
    let a_image = build_forwarding_dll(
        "fwd_a",
        "",
        &[
            ("forwarded", "fwd_b.target"),
            ("chained", "fwd_b.next"),
            ("missing", "fwd_b.absent"),
            ("missing_ordinal", "fwd_b.#999"),
            ("via_ordinal", &outside),
            ("init_fails", "fwd_init.f"),
        ],
    );
    write_package(
        &product,
        &[
            module("fwd_a.dll", &a_image),
            module("fwd_b.dll", &b_image),
            module("fwd_c.dll", &build_dll("fwd_c", &export("target", "7"))),
            module("fwd_init.dll", &build_dll("fwd_init", INIT_FAILS)),
            module("fwd_attach.dll", &build_dll("fwd_attach", ATTACH_FAILS)),
        ],
    );
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let path = |name: &str| wide_z(scratch.path(name).to_str().expect("a Unicode path"));
    let a_path = path("fwd_a.dll");
    let b_path = path("fwd_b.dll");
    let attach_path = path("fwd_attach.dll");

    // The first lookup loads the target as a dependency of the forwarding module; repeated
    // lookups add no reference that would keep it after that module goes.
    let a = load(&a_path);
    assert_unloaded(&["fwd_b"]);
    let forwarded = proc(a, c"forwarded");
    assert_eq!(call(forwarded), 42);
    let b = module_handle("fwd_b");
    assert!(!b.is_null(), "the lookup did not load fwd_b");
    assert_eq!(forwarded, proc(b, c"target"));
    for _ in 0..3 {
        assert_eq!(proc(a, c"forwarded"), forwarded);
    }
    free(a);
    assert_unloaded(&["fwd_a", "fwd_b"]);

    // Every module a chain of forwarders reaches is a dependency of the module looked up: with
    // `fwd_b` loaded explicitly, `fwd_c` still goes with `fwd_a`.
    let a = load(&a_path);
    let chained = proc(a, c"chained");
    assert_eq!(call(chained), 7);
    assert!(!module_handle("fwd_b").is_null());
    assert_eq!(chained, proc(module_handle("fwd_c"), c"target"));
    free(a);
    assert_unloaded(&["fwd_a", "fwd_b", "fwd_c"]);
    let b = load(&b_path);
    let a = load(&a_path);
    assert_eq!(call(proc(a, c"chained")), 7);
    free(a);
    assert_unloaded(&["fwd_a", "fwd_c"]);
    free(b);
    assert_unloaded(&["fwd_b"]);

    // A target loaded before stays after its own release until the forwarding module goes.
    let b = load(&b_path);
    let a = load(&a_path);
    assert_eq!(proc(a, c"forwarded"), proc(b, c"target"));
    free(b);
    assert_eq!(module_handle("fwd_b"), b);
    free(a);
    assert_unloaded(&["fwd_a", "fwd_b"]);

    // A target that loads stays as a dependency even when it lacks the symbol.
    let a = load(&a_path);
    lookups_fail_as_windows_fails_them(a, &a_image);
    assert!(!module_handle("fwd_b").is_null());
    free(a);
    assert_unloaded(&["fwd_a", "fwd_b"]);

    // A target loaded by a `DllMain` of a failing load goes with the module holding the
    // forwarder, and stays while something else holds that module.
    load_failing(&attach_path, FORWARDED_VARIABLE, "7");
    assert_unloaded(&["fwd_attach", "fwd_b", "fwd_c"]);
    let b = load(&b_path);
    load_failing(&attach_path, FORWARDED_VARIABLE, "7");
    assert_unloaded(&["fwd_attach"]);
    assert!(!module_handle("fwd_c").is_null(), "fwd_c was unloaded");
    free(b);
    assert_unloaded(&["fwd_b", "fwd_c"]);

    hooks.restore().expect("restoring the hooks failed");
}

const FREED_VARIABLE: &str = "VELAMEN_TEST_FREED";
const CYCLE_VARIABLE: &str = "VELAMEN_TEST_CYCLE";
const REFERENCED_VARIABLE: &str = "VELAMEN_TEST_REFERENCED";

const FREEING_TARGET: &str = r#"
#[link(name = "fre_i", kind = "raw-dylib")]
unsafe extern "system" {
    fn fre_i_f() -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut u8;
    fn FreeLibrary(module: *mut u8) -> i32;
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {
    if reason == 1 {
        let name: Vec<u16> = "fre_i\0".encode_utf16().collect();
        let freed = unsafe { FreeLibrary(GetModuleHandleW(name.as_ptr())) };
        unsafe { std::env::set_var("VELAMEN_TEST_FREED", freed.to_string()) };
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn fre_target() -> i32 {
    unsafe { fre_i_f() + 41 }
}
"#;

const CLOSING_THEN_FAILING: &str = r#"
#[link(name = "cfa_b", kind = "raw-dylib")]
unsafe extern "system" {
    fn cfa_b_f() -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut u8;
    fn GetProcAddress(module: *mut u8, name: *const u8) -> Option<extern "system" fn() -> i32>;
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {
    if reason == 1 {
        let name: Vec<u16> = "cfa_b\0".encode_utf16().collect();
        let next = unsafe { GetProcAddress(GetModuleHandleW(name.as_ptr()), c"next".as_ptr().cast()) };
        let value = next.map_or(-1, |next| next());
        unsafe { std::env::set_var("VELAMEN_TEST_CYCLE", value.to_string()) };
    }
    i32::from(reason != 1)
}

#[unsafe(no_mangle)]
pub extern "system" fn cfa_attach_f() -> i32 {
    unsafe { cfa_b_f() }
}
"#;

const REFERENCING_THEN_FAILING: &str = r#"
#[link(name = "ref_b", kind = "raw-dylib")]
unsafe extern "system" {
    fn ref_b_f() -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut u8;
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {
    if reason == 1 {
        let name: Vec<u16> = "ref_b\0".encode_utf16().collect();
        let loaded = unsafe { !LoadLibraryW(name.as_ptr()).is_null() };
        unsafe { std::env::set_var("VELAMEN_TEST_REFERENCED", i32::from(loaded).to_string()) };
    }
    i32::from(reason != 1)
}

#[unsafe(no_mangle)]
pub extern "system" fn ref_attach_f() -> i32 {
    unsafe { ref_b_f() }
}
"#;

/// Import cycles closed by the forwarders `GetProcAddress` follows, which Windows never frees.
pub(crate) fn cycles() {
    let fixtures: [Fixture; 10] = [
        (
            "cyc_i.dll",
            export("cyc_i_f", "1"),
            &[("g", "cyc_t.cyc_target")],
        ),
        (
            "cyc_t.dll",
            import("cyc_i", "cyc_i_f")
                + &import("cyc_d", "cyc_d_f")
                + &export("cyc_target", "unsafe { cyc_i_f() + cyc_d_f() + 40 }"),
            &[],
        ),
        ("cyc_d.dll", export("cyc_d_f", "1"), &[]),
        (
            "fre_i.dll",
            export("fre_i_f", "1"),
            &[("g", "fre_t.fre_target")],
        ),
        ("fre_t.dll", FREEING_TARGET.into(), &[]),
        ("cfa_attach.dll", CLOSING_THEN_FAILING.into(), &[]),
        (
            "cfa_b.dll",
            export("cfa_b_f", "1"),
            &[("next", "cfa_c.cfa_target")],
        ),
        (
            "cfa_c.dll",
            import("cfa_b", "cfa_b_f") + &export("cfa_target", "unsafe { cfa_b_f() + 6 }"),
            &[],
        ),
        ("ref_attach.dll", REFERENCING_THEN_FAILING.into(), &[]),
        ("ref_b.dll", export("ref_b_f", "1"), &[]),
    ];
    let images = build_fixtures(&fixtures);
    let scratch = Scratch::new("forwarder-cycles");
    let product = scratch.path("cycles.pkg");
    let items: Vec<_> = fixture_items(&fixtures, &images).collect();
    write_package(&product, &items);
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let path = |name: &str| wide_z(scratch.path(name).to_str().expect("a Unicode path"));
    // The modules that stay load before any module goes: restoring the hooks fails on another
    // image at the base of an unloaded one.
    // `cyc_i` forwards `g` to `cyc_t`, which imports `cyc_i` and `cyc_d`: after the lookup,
    // nothing unloads, however often either module is freed; references to `cyc_d` still
    // count.
    let i = load(&path("cyc_i.dll"));
    assert_eq!(call(proc(i, c"g")), 42);
    free(i);
    free(i);
    free(module_handle("cyc_t"));
    let d = load(&path("cyc_d.dll"));
    free(d);
    assert_loaded(&["cyc_i", "cyc_t", "cyc_d"]);

    // The same when `fre_t`'s `DllMain` frees `fre_i` during the lookup.
    let i = load(&path("fre_i.dll"));
    assert_eq!(call(proc(i, c"g")), 42);
    assert_eq!(std::env::var(FREED_VARIABLE).as_deref(), Ok("1"));
    free(i);
    assert_loaded(&["fre_i", "fre_t"]);
    // SAFETY: no other test thread reads or writes the environment while this child runs.
    unsafe { std::env::remove_var(FREED_VARIABLE) };

    // A failed load keeps what something else holds: `cfa_b`, in the cycle with `cfa_c` its
    // `DllMain` closed, and `ref_b`, which its `DllMain` loaded, until that reference goes.
    load_failing(&path("cfa_attach.dll"), CYCLE_VARIABLE, "7");
    assert_unloaded(&["cfa_attach"]);
    free(module_handle("cfa_b"));
    assert_loaded(&["cfa_b", "cfa_c"]);
    load_failing(&path("ref_attach.dll"), REFERENCED_VARIABLE, "1");
    assert_unloaded(&["ref_attach"]);
    free(module_handle("ref_b"));
    assert_unloaded(&["ref_b"]);

    hooks.restore().expect("restoring the hooks failed");
}

/// Windows finds every target of a chain with the search context of the module looked up,
/// not of the module holding the forwarder: under altered search paths, `ctx_a.g → ctx_b.h →
/// ctx_c.target` reaches the `ctx_c` next to `ctx_a`, and `ctx_b.h` the one next to `ctx_b`.
pub(crate) fn search_context() {
    let fixtures: [Fixture; 4] = [
        ("a\\ctx_a.dll", String::new(), &[("g", "ctx_b.h")]),
        ("a\\ctx_c.dll", export("target", "11"), &[]),
        ("b\\ctx_b.dll", String::new(), &[("h", "ctx_c.target")]),
        ("b\\ctx_c.dll", export("target", "22"), &[]),
    ];
    let images = build_fixtures(&fixtures);
    let scratch = Scratch::new("forwarder-search");
    let product = scratch.path("search.pkg");
    let modules = fixture_items(&fixtures, &images);
    let items: Vec<_> = [dir("a"), dir("b")].into_iter().chain(modules).collect();
    write_package(&product, &items);
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let load_altered = |name: &str| {
        let path = wide_z(scratch.path(name).to_str().expect("a Unicode path"));
        load_ex(&path, LOAD_WITH_ALTERED_SEARCH_PATH)
    };

    let b = load_altered("b\\ctx_b.dll");
    let a = load_altered("a\\ctx_a.dll");
    assert_unloaded(&["ctx_c"]);
    assert_eq!(call(proc(a, c"g")), 11, "the ctx_c next to ctx_a");
    free(a);
    assert_unloaded(&["ctx_a", "ctx_c"]);
    assert_eq!(call(proc(b, c"h")), 22, "the ctx_c next to ctx_b");
    free(b);
    assert_unloaded(&["ctx_b", "ctx_c"]);

    hooks.restore().expect("restoring the hooks failed");
}

/// Whatever fails along `fwd_a`'s forwarders, a lookup by ordinal fails with
/// `ERROR_INVALID_ORDINAL`, and one by name as the last lookup along them does, or with
/// `ERROR_PROC_NOT_FOUND` where a target does not load.
fn lookups_fail_as_windows_fails_them(a: HMODULE, a_image: &[u8]) {
    let by_ordinal = |name: &[u8]| {
        let ordinal = usize::try_from(ordinal(a_image, name)).expect("an ordinal");
        // SAFETY: `a` is loaded, and the ordinal is passed in the low word of the name.
        let function = unsafe { GetProcAddress(a, ptr::without_provenance(ordinal)) };
        function.map_or_else(|| Err(last_error()), |_| Ok(()))
    };
    let by_name = |name: &CStr| {
        if proc(a, name).is_null() {
            Err(last_error())
        } else {
            Ok(())
        }
    };
    assert_eq!(by_name(c"init_fails"), Err(ERROR_PROC_NOT_FOUND));
    assert_eq!(by_ordinal(b"init_fails"), Err(ERROR_INVALID_ORDINAL));
    assert_unloaded(&["fwd_init"]);
    for (name, by_name_error) in [
        (c"missing", ERROR_PROC_NOT_FOUND),
        (c"missing_ordinal", ERROR_INVALID_ORDINAL),
        (c"via_ordinal", ERROR_PROC_NOT_FOUND),
    ] {
        assert_eq!(by_name(name), Err(by_name_error), "{name:?}");
        assert_eq!(
            by_ordinal(name.to_bytes()),
            Err(ERROR_INVALID_ORDINAL),
            "{name:?}"
        );
    }
}

fn ordinal(image: &[u8], name: &[u8]) -> u32 {
    PeFile::parse(image)
        .expect("a PE image")
        .exports()
        .expect("an export directory")
        .expect("exports")
        .by_name(name)
        .expect("an export directory")
        .expect("the export")
        .ordinal
}

/// Has the linker export these forwarders from the test binary, the process's image.
#[unsafe(link_section = ".drectve")]
#[used]
static EXPORT_DIRECTIVE: [u8; 160] = *b" /EXPORT:velamen_image_forward=img_fwd.target,@1 \
    /EXPORT:velamen_image_forward_too=img_fwd_too.target,@2 \
    /EXPORT:velamen_image_forward_absent=img_fwd.absent,@3 ";

fn image_lookup(image: bool, symbol: *const u8) -> Result<i32, u32> {
    let module = if image {
        // SAFETY: a null name asks for the process's image.
        unsafe { GetModuleHandleW(ptr::null()) }
    } else {
        ptr::null_mut()
    };
    // SAFETY: `symbol` is a NUL-terminated name or an ordinal in the low word.
    let function = unsafe { GetProcAddress(module, symbol) };
    function
        .map(|function| call(function as *const _))
        .ok_or_else(last_error)
}

/// The process's image forwards to `img_fwd.dll` and `img_fwd_too.dll`, which only the package
/// has, in the application directory. As an EXE's forwarders to the same DLLs on disk, a lookup
/// in the image or a null module, on any thread, loads the target, searched for as a load
/// without flags is when it is looked up: once the default directories leave out the
/// application directory, the lookup fails as one of an export the image lacks.
pub(crate) fn image_forwarders() {
    let fixtures: [Fixture; 2] = [
        ("img_fwd.dll", export("target", "42"), &[]),
        ("img_fwd_too.dll", export("target", "42"), &[]),
    ];
    let images = build_fixtures(&fixtures);
    let scratch = Scratch::new("image-forwarders");
    let product = scratch.path("forwarders.pkg");
    let items: Vec<_> = fixture_items(&fixtures, &images).collect();
    write_package(&product, &items);
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");

    let on_a_thread = std::thread::spawn(|| image_lookup(false, ptr::without_provenance(1)));
    assert_eq!(on_a_thread.join().expect("the lookup's thread"), Ok(42));
    assert_loaded(&["img_fwd"]);
    for image in [true, false] {
        assert_eq!(
            image_lookup(image, c"velamen_image_forward".as_ptr().cast()),
            Ok(42)
        );
    }
    // The target loads but lacks the symbol.
    let absent = c"velamen_image_forward_absent".as_ptr().cast();
    assert_eq!(image_lookup(true, absent), Err(ERROR_PROC_NOT_FOUND));
    assert_eq!(
        image_lookup(true, ptr::without_provenance(3)),
        Err(ERROR_INVALID_ORDINAL)
    );

    // SAFETY: the flags are valid.
    let set = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) };
    assert_ne!(set, 0, "SetDefaultDllDirectories failed: {}", last_error());
    assert_eq!(
        image_lookup(true, ptr::without_provenance(2)),
        Err(ERROR_INVALID_ORDINAL)
    );
    assert_eq!(
        image_lookup(true, c"velamen_image_forward_too".as_ptr().cast()),
        Err(ERROR_PROC_NOT_FOUND)
    );
    assert_unloaded(&["img_fwd_too"]);

    hooks.restore().expect("restoring the hooks failed");
}
