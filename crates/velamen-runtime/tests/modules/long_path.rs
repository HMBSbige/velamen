//! Package modules whose deployed paths exceed `MAX_PATH` load as images, as the same DLLs do
//! from disk in a process that is not long-path aware (Windows 11 build 26300).

use std::fs;

use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{dir, module, write_package};
use velamen_testkit::{Scratch, wide_z};
use windows_sys::Win32::Foundation::MAX_PATH;
use windows_sys::Win32::System::LibraryLoader::LOAD_WITH_ALTERED_SEARCH_PATH;

use crate::common::{build_dll, build_manifested_dll, export, import};
use crate::loader::{call, free, load_ex, module_file_name, module_handle, proc};
use crate::service::service;

/// Each name is near the 255-unit limit of a path component.
fn long_name(prefix: &str) -> String {
    format!("{prefix}-{}", "x".repeat(240))
}

pub(crate) fn run() {
    let scratch = Scratch::new("long_path");
    // The package items take static paths.
    let outer = long_name("outer").leak();
    let inner = format!("{outer}\\{}", long_name("inner")).leak();
    let importer = format!("{inner}\\long_importer.dll").leak();
    let dependency = format!("{inner}\\long_dependency.dll").leak();
    let named = format!("{inner}\\{}.dll", long_name("named")).leak();
    let product = scratch.path("long_path.pkg");
    write_package(
        &product,
        &[
            dir(outer),
            dir(inner),
            module(
                importer,
                &build_dll(
                    "long_importer",
                    &(import("long_dependency", "dependency_value")
                        + &export("answer", "unsafe { dependency_value() * 6 }")),
                ),
            ),
            module(
                dependency,
                &build_dll("long_dependency", &export("dependency_value", "7")),
            ),
            module(named, &build_dll("long_named", &export("answer", "42"))),
        ],
    );
    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let deployed = |logical: &str| {
        scratch
            .path(logical)
            .to_str()
            .expect("a Unicode path")
            .to_owned()
    };
    let importer_path = deployed(importer);
    assert!(importer_path.len() > MAX_PATH as usize);

    // The module's own directory provides its dependency.
    let module = load_ex(&wide_z(&importer_path), LOAD_WITH_ALTERED_SEARCH_PATH);
    assert_eq!(call(proc(module, c"answer")), 42);
    assert_eq!(module_file_name(module), importer_path);
    let dependency_module = module_handle("long_dependency");
    assert!(!dependency_module.is_null(), "the dependency is not loaded");
    assert_eq!(module_file_name(dependency_module), deployed(dependency));
    free(module);
    assert!(module_handle("long_importer").is_null());
    assert!(module_handle("long_dependency").is_null());

    let named_path = deployed(named);
    let module = load_ex(&wide_z(&named_path), LOAD_WITH_ALTERED_SEARCH_PATH);
    assert_eq!(call(proc(module, c"answer")), 42);
    assert_eq!(module_file_name(module), named_path);
    free(module);

    hooks.restore().expect("restoring the hooks failed");
}

/// The hooks install in a process that already holds a module whose path exceeds 255 units, as
/// a product's runtime does where a long `%TMP%` holds the bootstrap's files.
pub(crate) fn loaded_before_the_hooks() {
    let scratch = Scratch::new("long_path_first");
    let path = scratch.write(
        format!("{}\\long_first.dll", long_name("first")),
        &build_dll("long_first", &export("answer", "42")),
    );
    let path = path.to_str().expect("a Unicode path");
    assert!(path.len() > 255);
    let module = load_ex(&wide_z(path), LOAD_WITH_ALTERED_SEARCH_PATH);
    let product = scratch.path("first.pkg");
    write_package(&product, &[]);
    let mut hooks =
        RuntimeHooks::install(service(&product, &scratch)).expect("installing the hooks failed");
    hooks.restore().expect("restoring the hooks failed");
    free(module);
}

/// A package module with a manifest loads where the temporary directory's path is 260 units long,
/// the longest `GetTempPath2W` gives, as from disk: Windows fails to load one from a path
/// longer than 250 units.
pub(crate) fn long_temp() {
    let scratch = Scratch::new("long_temp");
    let product = scratch.path("long_temp.pkg");
    write_package(
        &product,
        &[module(
            "manifested.dll",
            &build_manifested_dll("manifested", &export("answer", "42")),
        )],
    );
    let temp = scratch.path("t".repeat(260 - scratch.str().len() - 1));
    fs::create_dir(&temp).expect("creating the temporary directory");
    // SAFETY: no other thread reads or writes the environment while this child runs.
    unsafe { std::env::set_var("TMP", &temp) };
    let mut hooks =
        RuntimeHooks::install(service(&product, &scratch)).expect("installing the hooks failed");
    let module = load_ex(
        &wide_z(
            scratch
                .path("manifested.dll")
                .to_str()
                .expect("a Unicode path"),
        ),
        LOAD_WITH_ALTERED_SEARCH_PATH,
    );
    assert_eq!(call(proc(module, c"answer")), 42);
    free(module);
    hooks.restore().expect("restoring the hooks failed");
}
