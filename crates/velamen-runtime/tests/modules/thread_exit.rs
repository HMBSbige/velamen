//! Calls on a thread whose implicit TLS the loader has released, as on a thread that ends the
//! process by exiting during `DLL_PROCESS_DETACH`, with package modules in play: every view
//! passes the `NtMapViewOfSection` hook, and a package module loaded as a data file keeps its
//! resources.

use std::{ptr, slice};

use velamen_pe::resource_type::RCDATA;
use velamen_runtime::hooks::RuntimeHooks;
use velamen_testkit::package::{module, write_package};
use velamen_testkit::pe::AMD64;
use velamen_testkit::pe::resources::Key;
use velamen_testkit::{Scratch, last_error, wide_z};
use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, HANDLE, HMODULE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, OPEN_EXISTING,
};
use windows_sys::Win32::System::LibraryLoader::{
    FindResourceW, LOAD_LIBRARY_AS_DATAFILE, LoadResource, LockResource, SizeofResource,
};
use windows_sys::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_READ, MapViewOfFile, PAGE_READONLY, UnmapViewOfFile,
};

use crate::loader::load_ex;
use crate::service::service;
use crate::tls::without_tls;
use crate::version_info::dll;

const RESOURCE: &[u8] = b"packaged RCDATA";
const ON_DISK: &[u8] = b"outside-data";

struct Context {
    on_disk: HANDLE,
    view: HMODULE,
}

fn use_modules(context: &Context) -> u32 {
    // SAFETY: a read-only file mapping; the view is unmapped below.
    let view = unsafe { MapViewOfFile(context.on_disk, FILE_MAP_READ, 0, 0, 0) };
    if view.Value.is_null() {
        return 1;
    }
    // SAFETY: the file is as long as what is compared.
    let mapped = unsafe { slice::from_raw_parts(view.Value.cast::<u8>(), ON_DISK.len()) };
    let holds = mapped == ON_DISK;
    // SAFETY: the view was mapped above.
    unsafe { UnmapViewOfFile(view) };
    if !holds {
        return 1;
    }
    // SAFETY: integer resource names; the module is a loaded data file.
    let found = unsafe {
        FindResourceW(
            context.view,
            ptr::without_provenance(1),
            ptr::without_provenance(RCDATA.into()),
        )
    };
    if found.is_null() {
        return 2;
    }
    // SAFETY: `found` is a resource of the module.
    let size = unsafe { SizeofResource(context.view, found) };
    // SAFETY: as above.
    let loaded = unsafe { LoadResource(context.view, found) };
    // SAFETY: `loaded` is the module's resource data or null.
    let data = unsafe { LockResource(loaded) };
    if data.is_null() {
        return 3;
    }
    // SAFETY: the resource holds `size` bytes.
    let data = unsafe { slice::from_raw_parts(data.cast::<u8>(), size as usize) };
    if data == RESOURCE { 0 } else { 3 }
}

pub(crate) fn run() {
    let scratch = Scratch::new("thread-exit");
    let resources = vec![(Key::Id(RCDATA), Key::Id(1), 0x409, RESOURCE.to_vec())];
    let product = scratch.path("thread-exit.pkg");
    write_package(&product, &[module("res.dll", &dll(AMD64, resources, &[]))]);
    let outside = scratch.write("outside.txt", ON_DISK);
    let hooks =
        RuntimeHooks::install(service(&product, &scratch)).expect("installing the hooks failed");

    let path = wide_z(scratch.path("res.dll").to_str().expect("a Unicode path"));
    let view = load_ex(&path, LOAD_LIBRARY_AS_DATAFILE);
    let outside = wide_z(outside.to_str().expect("a Unicode path"));
    // SAFETY: the path is NUL-terminated; the case closes the handle.
    let file = unsafe {
        CreateFileW(
            outside.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ,
            ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    assert_ne!(
        file,
        INVALID_HANDLE_VALUE,
        "CreateFileW failed: {}",
        last_error()
    );
    // SAFETY: a read-only, unnamed mapping of the open file; closed below.
    let on_disk =
        unsafe { CreateFileMappingW(file, ptr::null(), PAGE_READONLY, 0, 0, ptr::null()) };
    assert!(
        !on_disk.is_null(),
        "CreateFileMappingW failed: {}",
        last_error()
    );

    let context = Context { on_disk, view };
    assert_eq!(
        without_tls(use_modules, &context),
        0,
        "the step that failed"
    );
    for handle in [on_disk, file] {
        // SAFETY: the case opened each handle.
        unsafe { CloseHandle(handle) };
    }
    // The case's process ends here; the data file stays loaded with the hooks.
    std::mem::forget(hooks);
}
