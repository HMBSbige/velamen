//! A package module whose placeholder is under the Windows directory is still the package's:
//! the temporary directory of a `SYSTEM` process is `C:\Windows\SystemTemp`. That one only
//! `SYSTEM` and administrators may write, so the child takes `C:\Windows\Temp`, where users may
//! create directories by default, as its temporary directory instead.

use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use velamen_runtime::abi::query::get_file_attributes_w;
use velamen_runtime::hook::{ImportTarget, Module, iat, reentry};
use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{module, write_package};
use velamen_testkit::{Scratch, last_error, wide_z};
use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;

use crate::common::build_dll;
use crate::loader::{free, load, module_path};
use crate::service::service;

const PROBE: &str = r#"
#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetFileAttributesW(name: *const u16) -> u32;
}

#[unsafe(no_mangle)]
pub extern "system" fn attributes(name: *const u16) -> u32 {
    unsafe { GetFileAttributesW(name) }
}
"#;

fn windows_directory() -> PathBuf {
    let mut buffer = [0u16; 1024];
    // SAFETY: `buffer` is writable for its length.
    let length =
        unsafe { GetWindowsDirectoryW(buffer.as_mut_ptr(), u32::try_from(buffer.len()).unwrap()) };
    assert!(length > 0, "GetWindowsDirectoryW failed: {}", last_error());
    PathBuf::from(OsString::from_wide(
        &buffer[..usize::try_from(length).unwrap()],
    ))
}

/// The path the loader knows, not the deployed one the hooks report.
fn loaded_path(module: &Module) -> PathBuf {
    let _scope = reentry::enter();
    module_path(module.base().cast())
}

fn attributes_slot(module: &Module) -> Option<*const ()> {
    ["kernel32", "api-ms-win-core-file-l1-1-0"]
        .iter()
        .find_map(|name| {
            // SAFETY: the target only locates the slot and is never installed.
            let target = unsafe {
                ImportTarget::new(
                    name,
                    "GetFileAttributesW",
                    get_file_attributes_w as *const (),
                )
            }
            .unwrap();
            iat::locate(module, &target)
        })
        .map(|slot| slot.value())
}

pub(crate) fn run() {
    // Built before the temporary directory changes, so nothing else lands under it.
    let probe = build_dll("windows_temp_probe", PROBE);
    let scratch = Scratch::new("windows_temp");
    let product = scratch.path("windows_temp.pkg");
    write_package(&product, &[module("probe.dll", &probe)]);
    let temp = Scratch::new_in(&windows_directory().join("Temp"), "windows_temp");
    // SAFETY: this child runs one case, and no other thread reads the environment meanwhile.
    unsafe { std::env::set_var("TMP", &*temp) };
    assert_eq!(std::env::temp_dir(), temp.to_path_buf());

    let service = service(&product, &scratch);
    let mut hooks = RuntimeHooks::install(service).expect("installing the hooks failed");
    let probe = load(&wide_z(scratch.path("probe.dll").to_str().unwrap()));
    let module = Module::by_name("probe.dll").expect("the probe is loaded");
    // The placeholder is under the temporary directory's short path where the volume keeps one.
    let loaded = fs::canonicalize(loaded_path(&module)).unwrap();
    let temp_long = fs::canonicalize(&*temp).unwrap();
    assert!(
        loaded.starts_with(&temp_long),
        "the placeholder {} is not in {}",
        loaded.display(),
        temp.display()
    );

    assert_eq!(
        attributes_slot(&module),
        Some(get_file_attributes_w as *const ()),
        "the package module's import was not redirected"
    );

    free(probe);
    hooks.restore().expect("restoring the hooks failed");
}
