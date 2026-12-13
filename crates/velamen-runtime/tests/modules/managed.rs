use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{dir, module, write_package};
use velamen_testkit::{Scratch, last_error, samples, wide_z};
use windows_sys::Win32::Foundation::{ERROR_PROC_NOT_FOUND, HMODULE};

use crate::loader::{free, load, module_file_name, proc};
use crate::service::service;

fn sample(name: &str) -> Vec<u8> {
    samples::read(format!("x64/avalonia/net10.0/multifile-scd/{name}"))
}

fn check_managed(module: HMODULE, logical: &str) {
    let deployed = module_file_name(module);
    assert!(
        deployed.ends_with(logical),
        "GetModuleFileNameW returned {deployed}, not the logical path {logical}"
    );
    assert!(
        proc(module, c"ThisExportDoesNotExist").is_null(),
        "GetProcAddress found an export"
    );
    assert_eq!(
        last_error(),
        ERROR_PROC_NOT_FOUND,
        "GetProcAddress reported the wrong error"
    );
    free(module);
}

pub(crate) fn run() {
    let (base, collections) = (
        sample("Avalonia.Base.dll"),
        sample("System.Collections.dll"),
    );
    let scratch = Scratch::new("managed");
    let product = scratch.path("managed.pkg");
    write_package(
        &product,
        &[
            dir("managed"),
            module("managed\\Avalonia.Base.dll", &base),
            module("managed\\System.Collections.dll", &collections),
        ],
    );
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");

    // `Avalonia.Base.dll` imports mscoree.dll, which the package does not contain: an
    // IL-only image's static imports are not module dependencies.
    let il_only = load(&wide_z("managed\\Avalonia.Base.dll"));
    check_managed(il_only, "managed\\Avalonia.Base.dll");
    let r2r = load(&wide_z("managed\\System.Collections.dll"));
    check_managed(r2r, "managed\\System.Collections.dll");

    hooks.restore().expect("restoring the hooks failed");
}
