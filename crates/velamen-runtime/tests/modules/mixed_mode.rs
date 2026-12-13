//! A load with a mixed-mode (C++/CLI) module, whose imports Windows binds and whose entry point
//! it calls: Windows maps it with the rest of the load and initializes the load in its order.
//! Expectations reproduce the interop sample's host deployment from disk on Windows 11 build
//! 26300.

use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{file, module, write_package};
use velamen_testkit::{Scratch, samples, wide_z};

use crate::common::{Fixture, build_fixtures, fixture_items};
use crate::events::{clear_events, events};
use crate::loader::{load, proc};
use crate::service::service;

const HOST: &str = "x64/interop/net10.0/host";

const EARLY: &str = r#"
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {
    if reason == 1 {
        let events = std::env::var("VELAMEN_SAMPLE_EVENTS").unwrap_or_default();
        unsafe { std::env::set_var("VELAMEN_SAMPLE_EVENTS", events + "mm_early:attach;") };
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn mm_early_f() -> i32 {
    0
}
"#;

/// Imports `mm_early`, then `calc` and `Bridge` as the sample's `Host.exe` does; `Bridge` imports
/// `calc` too. `report` writes what `Bridge`'s managed code observes to the path it is given.
const ROOT: &str = r#"
#[link(name = "mm_early", kind = "raw-dylib")]
unsafe extern "system" {
    fn mm_early_f() -> i32;
}

#[link(name = "calc", kind = "raw-dylib")]
unsafe extern "C" {
    fn calc_next_id() -> i32;
}

#[link(name = "Bridge", kind = "raw-dylib")]
unsafe extern "C" {
    fn bridge_report(path: *const u16, native_id: i32) -> i32;
}

#[unsafe(no_mangle)]
pub extern "system" fn report(path: *const u16) -> i32 {
    unsafe { mm_early_f() + bridge_report(path, calc_next_id()) }
}
"#;

const MODULES: [&str; 7] = [
    "Bridge.dll",
    "calc.dll",
    "Ijwhost.dll",
    "Probe.dll",
    "msvcp140.dll",
    "vcruntime140.dll",
    "vcruntime140_1.dll",
];
const FILES: [&str; 2] = ["Bridge.deps.json", "Bridge.runtimeconfig.json"];

/// The dependencies of `Bridge` initialize in the load's order, not before the modules imported
/// ahead of it, and `Bridge` runs its managed code.
pub(crate) fn dependencies_in_load_order() {
    let fixtures: [Fixture; 2] = [
        ("mm_early.dll", EARLY.into(), &[]),
        ("mm_root.dll", ROOT.into(), &[]),
    ];
    let images = build_fixtures(&fixtures);
    let host: Vec<_> = MODULES
        .iter()
        .chain(&FILES)
        .map(|name| samples::read(format!("{HOST}/{name}")))
        .collect();
    let scratch = Scratch::new("mixed-mode");
    let product = scratch.path("mixed.pkg");
    let items: Vec<_> = fixture_items(&fixtures, &images)
        .chain(
            MODULES
                .iter()
                .zip(&host)
                .map(|(&name, bytes)| module(name, bytes)),
        )
        .chain(
            FILES
                .iter()
                .zip(&host[MODULES.len()..])
                .map(|(&name, bytes)| file(name, bytes)),
        )
        .collect();
    write_package(&product, &items);
    let service = service(&product, &scratch);
    let hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    clear_events();

    let module = load(&wide_z(scratch.path("mm_root.dll").to_str().unwrap()));
    assert_eq!(events(), "mm_early:attach;calc:construct;calc:attach;");
    let report = proc(module, c"report");
    assert!(!report.is_null(), "the fixture exports report");
    // SAFETY: the fixture exports this signature with the Windows x64 ABI.
    let report: extern "system" fn(*const u16) -> i32 = unsafe { std::mem::transmute(report) };
    let path = scratch.path("report.json");
    assert_eq!(
        report(wide_z(path.to_str().expect("a Unicode path")).as_ptr()),
        0,
        "Bridge failed"
    );
    assert!(path.is_file(), "Bridge wrote no report");
    // The case's process ends here; .NET stays loaded with the hooks.
    std::mem::forget(hooks);
}
