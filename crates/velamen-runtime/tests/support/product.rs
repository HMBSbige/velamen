//! A copy of a test binary packed as a layout-only product, and the start of the runtime in it as
//! a product's bootstrap starts it.

use std::fs;
use std::path::PathBuf;
use std::ptr;

use velamen_bootstrap::BootstrapArgs;
use velamen_pack::{PackError, PackMode, pack};
use velamen_runtime::hook::Module;
use velamen_runtime::velamen_runtime_main;
use velamen_testkit::{Scratch, write};

use crate::loader::{module_handle, module_path};

/// `dist\app.exe` in `scratch`: a layout-only product of `image` as its entry, with `files`.
pub(crate) fn product(scratch: &Scratch, image: &[u8], files: &[(String, Vec<u8>)]) -> PathBuf {
    let input = scratch.path("input");
    let entry = input.join("app.exe");
    write(&entry, image);
    // A layout-only product still checks the entry's imports, which include the VC runtime.
    let vcruntime = module_handle("VCRUNTIME140.dll");
    assert!(!vcruntime.is_null(), "VCRUNTIME140.dll is not loaded");
    let vcruntime = module_path(vcruntime);
    fs::copy(vcruntime, input.join("VCRUNTIME140.dll")).unwrap();
    for (path, bytes) in files {
        write(&input.join(path), bytes);
    }
    let files: Vec<&str> = files.iter().map(|(path, _)| path.as_str()).collect();
    let manifest = scratch.path("velamen.toml");
    fs::write(
        &manifest,
        format!(
            "entry = {:?}\nfiles = {:?}\n",
            entry.to_str().unwrap(),
            [&files[..], &["VCRUNTIME140.dll"]].concat()
        ),
    )
    .unwrap();
    let out = scratch.path("dist/app.exe");
    fs::create_dir_all(out.parent().unwrap()).unwrap();
    match pack(&manifest, &out, &PackMode::LayoutOnly, None) {
        Ok(_) => {}
        Err(PackError::Rejected { problems, .. }) => panic!("{problems:#?}"),
        Err(error) => panic!("{error}"),
    }
    out
}

/// What the runtime answers to the arguments a product's bootstrap passes for this image.
pub(crate) fn start() -> u32 {
    let args = args();
    velamen_runtime_main(&raw const args)
}

/// The arguments a product's bootstrap passes for this image.
pub(crate) fn args() -> BootstrapArgs {
    let module = Module::current().expect("this image is loaded");
    BootstrapArgs {
        size: u32::try_from(size_of::<BootstrapArgs>()).unwrap(),
        flags: 0,
        main_image_base: module.base() as usize,
        inner_bytes: ptr::null(),
        inner_length: 0,
        logical_name: ptr::null(),
        logical_name_len: 0,
        inner_base_out: ptr::null_mut(),
        last_error_out: ptr::null_mut(),
        first_tls_slot: ptr::null_mut(),
    }
}
