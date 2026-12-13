use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::last_error;
use velamen_testkit::package::{dir, module, write_package};
use velamen_testkit::{Scratch, wide_z};
use windows_sys::Win32::Foundation::{ERROR_MOD_NOT_FOUND, ERROR_PROC_NOT_FOUND};

use crate::common::samples;
use crate::loader::{load_library, module_handle};
use crate::service::service;

pub(crate) fn missing_dependency() {
    let samples = &samples();
    let scratch = Scratch::new("missing-dependency");
    let product = scratch.path("bad.pkg");
    write_package(
        &product,
        &[dir("sub"), module("sub\\plugin.dll", &samples.plugin)],
    );
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let path = scratch.path("sub\\plugin.dll");
    let path = path.to_str().unwrap();
    let module = load_library(&wide_z(path));
    assert!(module.is_null(), "a missing dependency must fail the load");
    assert_eq!(last_error(), ERROR_MOD_NOT_FOUND);
    assert!(module_handle("plugin").is_null());
    assert!(module_handle("plugin_core").is_null());
    // The registry was cleaned, so the same request fails the same way.
    assert!(load_library(&wide_z(path)).is_null());
    assert_eq!(last_error(), ERROR_MOD_NOT_FOUND);
    hooks.restore().expect("restoring the hooks failed");
}

pub(crate) fn missing_export() {
    let samples = &samples();
    let scratch = Scratch::new("missing-export");
    let product = scratch.path("bad.pkg");
    write_package(
        &product,
        &[
            dir("sub"),
            module("sub\\plugin.dll", &samples.plugin),
            // The plugin imports core_* names this image does not export.
            module("plugin_core.dll", &samples.plugin),
        ],
    );
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let path = scratch.path("sub\\plugin.dll");
    let path = path.to_str().unwrap();
    assert!(
        load_library(&wide_z(path)).is_null(),
        "a missing export must fail the plan"
    );
    assert_eq!(last_error(), ERROR_PROC_NOT_FOUND);
    assert!(module_handle("plugin").is_null());
    assert!(module_handle("plugin_core").is_null());
    hooks.restore().expect("restoring the hooks failed");
}
