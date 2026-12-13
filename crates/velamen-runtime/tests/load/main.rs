//! The parent tests start a copy of this test binary whose `DllCharacteristics` request
//! control-flow guard, so an unregistered target fails there and nowhere else.

#![cfg(all(windows, target_arch = "x86_64"))]

#[cfg(test)]
mod alignment;
#[cfg(test)]
mod cfg;
#[cfg(test)]
mod common;
#[cfg(test)]
mod foreign;
#[cfg(test)]
#[path = "../support/loader.rs"]
#[expect(
    dead_code,
    reason = "the load tests load with the search flags and look exports up"
)]
mod loader;
#[cfg(test)]
mod managed;
#[cfg(test)]
mod placeholders;
#[cfg(test)]
mod protection;
#[cfg(test)]
mod reject;
#[cfg(test)]
#[path = "../support/rustc.rs"]
mod rustc;
#[cfg(test)]
mod shape;
#[cfg(test)]
mod views;

use std::env;
use std::mem::transmute;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

use velamen_runtime::load::{LoadError, PlaceholderSet, install};
use velamen_testkit::child::Child;
use windows_sys::Win32::Foundation::{ERROR_DLL_INIT_FAILED, FreeLibrary, HMODULE};

const CHILD_DLL: &str = "VELAMEN_TEST_LOAD_DLL";
/// The dependency the child adds for the no-CFG case, or the caller for the Skia case.
const CHILD_CORE: &str = "VELAMEN_TEST_LOAD_CORE";

/// Serializes tests that install the process-wide hook and load modules.
pub(crate) fn load_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

#[test]
#[ignore = "the entry of this binary's child processes"]
#[expect(
    clippy::too_many_lines,
    reason = "one dispatcher for every mode of this binary's child processes"
)]
fn child() {
    let Some(mode) = velamen_testkit::child::case() else {
        return;
    };
    if mode == foreign::UNUSABLE {
        foreign::unusable_child();
        return;
    }
    if let Some(case) = mode.strip_prefix(views::PREFIX) {
        views::child(case);
        return;
    }
    let dll = PathBuf::from(env::var(CHILD_DLL).expect("the child has no module"));
    let enabled = velamen_runtime::hook::control_flow_guard_enabled()
        .expect("querying control-flow guard failed");
    assert!(enabled, "the CFG child did not start with CFG enabled");

    let _lock = load_lock();
    install().expect("installing the NtMapViewOfSection hook failed");
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    if let Some(call) = mode.strip_prefix("held_") {
        held(&placeholders, &dll, call);
        return;
    }
    if let Some(case) = mode.strip_prefix("protection_") {
        protection::child(case, &dll, &placeholders);
        return;
    }
    let (module, caller) = match mode.as_str() {
        "valid" | "illegal" => {
            placeholders
                .add(Path::new("cfg.dll"), &dll)
                .expect("creating the CFG placeholder failed");
            let module = placeholders
                .load(Path::new("cfg.dll"))
                .expect("loading the CFG placeholder failed");
            (module, None)
        }
        "skip" => {
            let core = PathBuf::from(env::var(CHILD_CORE).expect("the child has no core module"));
            placeholders
                .add(Path::new("plugin.dll"), &dll)
                .expect("creating the plugin placeholder failed");
            placeholders
                .add(Path::new("plugin_core.dll"), &core)
                .expect("creating the core placeholder failed");
            let module = placeholders
                .load(Path::new("plugin.dll"))
                .expect("loading the plugin placeholder failed");
            (module, None)
        }
        "skia" => {
            let caller = PathBuf::from(env::var(CHILD_CORE).expect("the child has no caller"));
            placeholders
                .add(Path::new("cfg.dll"), &caller)
                .expect("creating the caller placeholder failed");
            placeholders
                .add(Path::new("libSkiaSharp.dll"), &dll)
                .expect("creating the Skia placeholder failed");
            let caller = placeholders
                .load(Path::new("cfg.dll"))
                .expect("loading the caller placeholder failed");
            let module = placeholders
                .load(Path::new("libSkiaSharp.dll"))
                .expect("loading the Skia placeholder failed");
            (module, Some(caller))
        }
        other => panic!("unknown child mode {other}"),
    };

    match mode.as_str() {
        "valid" => {
            let call = loader::proc(module, c"cfg_call");
            let target = loader::proc(module, c"cfg_target");
            assert!(
                !call.is_null() && !target.is_null(),
                "the CFG fixture is incomplete"
            );
            // SAFETY: the fixture exports this signature with the Windows x64 ABI.
            let function: extern "system" fn(*const ()) -> i32 = unsafe { transmute(call) };
            assert_eq!(
                function(target.cast()),
                42,
                "the restored target was rejected"
            );
        }
        "illegal" => {
            let call = loader::proc(module, c"cfg_call");
            let data = loader::proc(module, c"cfg_data_address");
            assert!(
                !call.is_null() && !data.is_null(),
                "the CFG fixture is incomplete"
            );
            // SAFETY: the fixture exports these signatures with the Windows x64 ABI.
            let function: extern "system" fn(*const ()) -> i32 = unsafe { transmute(call) };
            // SAFETY: same ABI; the function only returns the fixture's data address.
            let data_address: extern "system" fn() -> *const u8 = unsafe { transmute(data) };
            let _ = function(data_address().cast());
            eprintln!("the illegal indirect call returned instead of fast-failing");
            std::process::exit(99);
        }
        "skip" => {
            let version = loader::proc(module, c"plugin_version");
            assert!(!version.is_null(), "plugin_version is missing");
            // SAFETY: the fixture exports this signature with the Windows x64 ABI.
            let function: extern "system" fn() -> i32 = unsafe { transmute(version) };
            assert_eq!(function(), 0x0001_0000);
        }
        "skia" => {
            let caller = caller.expect("the Skia child has no caller");
            let call = loader::proc(caller, c"cfg_call");
            let target = loader::proc(module, c"sk_compatpaint_new");
            assert!(
                !call.is_null() && !target.is_null(),
                "the Skia or caller fixture is incomplete"
            );
            // SAFETY: the fixture exports this signature with the Windows x64 ABI; the
            // Skia export takes no arguments and its result is only discarded.
            let function: extern "system" fn(*const ()) -> i32 = unsafe { transmute(call) };
            let _ = function(target.cast());
            // SAFETY: this is the second load reference returned by `PlaceholderSet::load`.
            unsafe { FreeLibrary(caller) };
        }
        _ => {}
    }

    // SAFETY: this is the single load reference returned by `PlaceholderSet::load`.
    unsafe { FreeLibrary(module) };
}

/// Loads `dll`, built by [`common::held_cfg_dll`], whose image stays when its load fails, and
/// calls its `cfg_call` with a `"valid"` or an `"illegal"` target.
#[cfg(test)]
fn held(placeholders: &PlaceholderSet, dll: &Path, call: &str) {
    placeholders
        .add(Path::new("held.dll"), dll)
        .expect("creating the placeholder failed");
    let error = placeholders
        .load(Path::new("held.dll"))
        .expect_err("the DllMain of held.dll fails");
    assert!(
        matches!(&error, LoadError::Load(error)
            if error.raw_os_error() == Some(ERROR_DLL_INIT_FAILED.cast_signed())),
        "{error}"
    );
    let held: Vec<usize> = env::var(common::HELD_VARIABLE)
        .expect("held.dll took no reference")
        .split(' ')
        .map(|address| address.parse().expect("an address"))
        .collect();
    let [module, function, target, data] = held[..] else {
        panic!("held.dll stored {held:?}");
    };
    // SAFETY: `cfg_call` has this signature with the Windows x64 ABI.
    let function: extern "system" fn(*const ()) -> i32 = unsafe { transmute(function) };
    if call == "valid" {
        assert_eq!(
            function(target as *const ()),
            42,
            "the restored target was rejected"
        );
    } else {
        let _ = function(data as *const ());
        eprintln!("the illegal indirect call returned instead of fast-failing");
        std::process::exit(99);
    }
    // SAFETY: this is the reference the DllMain took.
    unsafe { FreeLibrary(module as HMODULE) };
}

#[cfg(test)]
fn cfg_child(mode: &str, dll: &Path, core: Option<&Path>) -> Child {
    let child = Child::with_guard(mode, true).env(CHILD_DLL, dll);
    match core {
        Some(core) => child.env(CHILD_CORE, core),
        None => child,
    }
}
