use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{module, write_package};
use velamen_testkit::{Scratch, last_error, wide_z};
use windows_sys::Win32::Foundation::ERROR_MOD_NOT_FOUND;

use crate::common::{build_dll, export, set_dll_directory};
use crate::loader::{call, free, load, load_library, module_handle, proc};
use crate::service::service;

/// The shape of a contract, but in no schema.
const UNKNOWN: &str = "api-ms-win-velamen-probe-l1-1-0.dll";
/// A contract KERNELBASE hosts, at a last version the schema does not list.
const KNOWN: &str = "api-ms-win-core-synch-l1-2-99.dll";
/// A contract in the schema of Windows 11 without a host: Windows fails the load without
/// searching, even with a file of that name in the application directory.
const HOSTLESS: &str = "api-ms-win-deprecated-apis-legacy-l1-1-0.dll";

pub(crate) fn run() {
    let fixture = build_dll("api-set", &export("answer", "42"));
    let scratch = Scratch::new("api-sets");
    let product = scratch.path("api-sets.pkg");
    write_package(
        &product,
        &[
            module(UNKNOWN, &fixture),
            module(KNOWN, &fixture),
            module(HOSTLESS, &fixture),
        ],
    );
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    // The files exist only in the package, whose root is the DLL directory.
    set_dll_directory(Some(scratch.str()));

    let unknown = load(&wide_z(UNKNOWN));
    assert_eq!(call(proc(unknown, c"answer")), 42);

    let known = load(&wide_z(KNOWN));
    assert_eq!(
        known,
        module_handle("kernelbase.dll"),
        "{KNOWN} did not resolve to its host"
    );

    assert!(
        load_library(&wide_z(HOSTLESS)).is_null(),
        "{HOSTLESS} loaded"
    );
    assert_eq!(last_error(), ERROR_MOD_NOT_FOUND);

    free(unknown);
    free(known);
    set_dll_directory(None);
    hooks.restore().expect("restoring the hooks failed");
}
