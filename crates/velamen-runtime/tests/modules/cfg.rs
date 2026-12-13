//! Control-flow guard of the modules a failed load leaves mapped. Windows registers a guarded
//! DLL's valid call targets when it maps the DLL, so from disk an indirect call to anything
//! else fails fast (`0xC0000409`) whether or not the load that mapped it succeeded. These cases
//! run in a copy of this test binary that requests guard; each also runs with
//! [`ILLEGAL_VARIABLE`] set, to make that call.

use std::mem::transmute;

use velamen_runtime::file_service::FileService;
use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::child::Child;
use velamen_testkit::package::{module, write_package};
use velamen_testkit::{Scratch, last_error, wide_z};
use windows_sys::Win32::Foundation::{ERROR_DLL_INIT_FAILED, HMODULE};

use crate::common::{assert_unloaded, build_each, build_guarded_dll, export, import};
use crate::loader::{free, load_library, module_handle, proc};
use crate::service::service;

const ROOT_TAKES_VARIABLE: &str = "VELAMEN_TEST_GUARD_ROOT_TAKES";
const SIBLING_TAKES_VARIABLE: &str = "VELAMEN_TEST_GUARD_SIBLING_TAKES";
const TOOK_VARIABLE: &str = "VELAMEN_TEST_GUARD_TOOK";
const ILLEGAL_VARIABLE: &str = "VELAMEN_TEST_GUARD_ILLEGAL";
const ILLEGAL_CALL: &str = "calling an invalid target";

const TAKE: &str = r#"
#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleExA(flags: u32, name: *const u8, module: *mut usize) -> i32;
}

fn take(variable: &str) {
    if let Ok(name) = std::env::var(variable) {
        let name = std::ffi::CString::new(name).unwrap();
        let mut module = 0;
        unsafe { GetModuleHandleExA(0, name.as_ptr().cast(), &mut module) };
        unsafe { std::env::set_var("VELAMEN_TEST_GUARD_TOOK", module.to_string()) };
    }
}
"#;

const TARGETS: &str = r#"
#[unsafe(no_mangle)]
pub extern "system" fn cfg_target() -> i32 {
    42
}

#[unsafe(no_mangle)]
pub extern "system" fn cfg_call(target: *const ()) -> i32 {
    let function: extern "system" fn() -> i32 = unsafe { std::mem::transmute(target) };
    function()
}

#[unsafe(no_mangle)]
pub extern "system" fn cfg_data_address() -> *const u8 {
    static DATA: [u8; 16] = [0x90; 16];
    DATA.as_ptr()
}
"#;

fn dll_main(attach: &str, result: &str) -> String {
    format!(
        "#[unsafe(no_mangle)]\n#[allow(non_snake_case)]\n\
         pub extern \"system\" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {{\n    \
         if reason == 1 {{\n        {attach}\n    }}\n    {result}\n}}\n"
    )
}

/// The package `guard_root`, which imports `guard_a` and `guard_b` from its own directory.
/// Each `DllMain` of the first two takes the reference its variable asks for; the root's then
/// fails.
fn package(scratch: &Scratch) -> &'static FileService {
    let sources = [
        (
            "guard_root",
            import("guard_a", "guard_a_f")
                + &import("guard_b", "guard_b_f")
                + TAKE
                + &dll_main(
                    &format!("take(\"{ROOT_TAKES_VARIABLE}\");"),
                    "i32::from(reason != 1)",
                )
                + &export("guard_root_f", "unsafe { guard_a_f() + guard_b_f() }"),
        ),
        (
            "guard_a",
            TAKE.to_owned()
                + &dll_main(&format!("take(\"{SIBLING_TAKES_VARIABLE}\");"), "1")
                + &export("guard_a_f", "1"),
        ),
        ("guard_b", TARGETS.to_owned() + &export("guard_b_f", "2")),
    ];
    let images = build_each(&sources, |(name, source)| build_guarded_dll(name, source));
    let product = scratch.path("guard.pkg");
    let items: Vec<_> = ["guard_root.dll", "guard_a.dll", "guard_b.dll"]
        .into_iter()
        .zip(&images)
        .map(|(file, image)| module(file, image))
        .collect();
    write_package(&product, &items);
    service(&product, scratch)
}

/// Loads `guard_root`, whose `DllMain` fails after those of its dependencies; its own and
/// `guard_a`'s take a reference to the module `root_takes` and `sibling_takes` name.
fn load_failing_root(scratch: &Scratch, root_takes: Option<&str>, sibling_takes: Option<&str>) {
    for (variable, value) in [
        (ROOT_TAKES_VARIABLE, root_takes),
        (SIBLING_TAKES_VARIABLE, sibling_takes),
    ] {
        match value {
            // SAFETY: no other test thread reads or writes the environment while this child
            // runs.
            Some(value) => unsafe { std::env::set_var(variable, value) },
            // SAFETY: as above.
            None => unsafe { std::env::remove_var(variable) },
        }
    }
    let root = load_library(&wide_z(scratch.path("guard_root.dll").to_str().unwrap()));
    assert!(root.is_null(), "guard_root loaded");
    assert_eq!(last_error(), ERROR_DLL_INIT_FAILED);
}

fn took() -> HMODULE {
    let took: usize = std::env::var(TOOK_VARIABLE)
        .expect("a DllMain took no reference")
        .parse()
        .expect("a handle");
    assert_ne!(took, 0, "GetModuleHandleExA failed");
    took as HMODULE
}

fn call_targets(guard_b: HMODULE) {
    let call = proc(guard_b, c"cfg_call");
    let target = proc(guard_b, c"cfg_target");
    let data = proc(guard_b, c"cfg_data_address");
    assert!(
        !call.is_null() && !target.is_null() && !data.is_null(),
        "GetProcAddress failed: {}",
        last_error()
    );
    // SAFETY: the fixture exports these signatures with the Windows x64 ABI.
    let call: extern "system" fn(*const ()) -> i32 = unsafe { transmute(call) };
    assert_eq!(call(target.cast()), 42, "a valid target was rejected");
    if std::env::var_os(ILLEGAL_VARIABLE).is_some() {
        // SAFETY: as above.
        let data: extern "system" fn() -> *const () = unsafe { transmute(data) };
        eprintln!("{ILLEGAL_CALL}");
        let _ = call(data());
        eprintln!("the invalid indirect call returned instead of failing fast");
        std::process::exit(99);
    }
}

/// The root's `DllMain` takes a reference to `guard_b`, which keeps it after the root fails.
pub(crate) fn kept_by_reference() {
    let scratch = Scratch::new("guard-kept");
    let service = package(&scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");

    load_failing_root(&scratch, Some("guard_b.dll"), None);
    let guard_b = took();
    assert_eq!(module_handle("guard_b"), guard_b);
    assert_unloaded(&["guard_root", "guard_a"]);
    call_targets(guard_b);
    free(guard_b);
    assert_unloaded(&["guard_b"]);

    hooks.restore().expect("restoring the hooks failed");
}

/// `guard_a`'s `DllMain` takes a reference to the root: the root's image stays when its own
/// `DllMain` fails, and holds `guard_b`, which no reference of its own keeps.
pub(crate) fn held_through_failed_root() {
    let scratch = Scratch::new("guard-held");
    let service = package(&scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");

    load_failing_root(&scratch, None, Some("guard_root.dll"));
    let root = took();
    assert_unloaded(&["guard_root"]);
    let guard_b = module_handle("guard_b");
    assert!(!guard_b.is_null(), "guard_b was unloaded");
    call_targets(guard_b);
    free(root);
    assert_unloaded(&["guard_a", "guard_b"]);

    hooks.restore().expect("restoring the hooks failed");
}

fn fails_fast(case: &str) {
    let output = Child::with_guard(case, true)
        .env(ILLEGAL_VARIABLE, "1")
        .output();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let report = format!(
        "{}\nstdout:\n{}\nstderr:\n{stderr}",
        output.status,
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(
        stderr.contains(ILLEGAL_CALL),
        "the child failed before the invalid call: {report}"
    );
    assert_eq!(
        output.status.code().map(i32::cast_unsigned),
        Some(0xC000_0409),
        "the invalid indirect call did not fail fast: {report}"
    );
}

#[test]
fn kept_by_reference_fails_fast() {
    fails_fast("cfg_kept_by_reference");
}

#[test]
fn held_through_failed_root_fails_fast() {
    fails_fast("cfg_held_through_failed_root");
}
