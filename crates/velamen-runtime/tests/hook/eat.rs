use std::ffi::CString;
use std::mem::transmute;
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};

use velamen_runtime::hook::{ExportError, ExportPatch, Module, ModuleReference, OriginalExport};
use velamen_testkit::Scratch;
use velamen_testkit::pe::{ExportDef, Pe};

use super::common;
use crate::loader::{Library, proc};

static SIZE_CALLS: AtomicU32 = AtomicU32::new(0);
static LANGUAGE_CALLS: AtomicU32 = AtomicU32::new(0);

const SIZE_RESULT: u32 = 0xDEAD_BEEF;
const LANGUAGE_RESULT: i32 = 7;

extern "system" fn fake_version_size(_name: *const u16, _handle: *mut u32) -> u32 {
    SIZE_CALLS.fetch_add(1, Ordering::SeqCst);
    SIZE_RESULT
}

extern "system" fn fake_language_name(_language: u32, _buffer: *mut u8, _length: u32) -> i32 {
    LANGUAGE_CALLS.fetch_add(1, Ordering::SeqCst);
    LANGUAGE_RESULT
}

fn version() -> (Library, Module) {
    let library = Library::load_searching("version.dll");
    let module = Module::by_name("version.dll").expect("version.dll is loaded");
    (library, module)
}

fn reference() -> ModuleReference {
    ModuleReference::by_name("version.dll").expect("version.dll is loaded")
}

pub(super) fn direct_export() {
    let (_library, module) = version();
    let module = &module;
    let before = common::get_proc(module, c"GetFileVersionInfoSizeW");
    // SAFETY: `fake_version_size` has the export's signature.
    let mut patch = unsafe {
        ExportPatch::patch(
            reference(),
            "GetFileVersionInfoSizeW",
            fake_version_size as *const (),
        )
    }
    .expect("patching the direct export failed");

    assert!(matches!(patch.original(), OriginalExport::Address));
    assert_eq!(patch.original_address(), before);
    assert_ne!(patch.thunk(), before);
    assert_eq!(
        common::get_proc(module, c"GetFileVersionInfoSizeW"),
        patch.thunk()
    );

    SIZE_CALLS.store(0, Ordering::SeqCst);
    assert_eq!(common::call_version_size(patch.thunk()), SIZE_RESULT);
    assert_eq!(SIZE_CALLS.load(Ordering::SeqCst), 1);

    patch.restore().expect("restoring the direct export failed");
    assert_eq!(common::get_proc(module, c"GetFileVersionInfoSizeW"), before);

    let empty = [0u16];
    // SAFETY: `before` is GetFileVersionInfoSizeW's address with its documented signature.
    let function: extern "system" fn(*const u16, *mut u32) -> u32 = unsafe { transmute(before) };
    assert_eq!(function(empty.as_ptr(), ptr::null_mut()), 0);
}

pub(super) fn forwarded_export() {
    let (_library, module) = version();
    let module = &module;
    let before = common::get_proc(module, c"VerLanguageNameA");
    // SAFETY: `fake_language_name` has the export's signature.
    let mut patch = unsafe {
        ExportPatch::patch(
            reference(),
            "VerLanguageNameA",
            fake_language_name as *const (),
        )
    }
    .expect("patching the forwarded export failed");

    let forwarder = patch
        .original()
        .forwarder()
        .expect("VerLanguageNameA is not a forwarder");
    assert!(
        forwarder
            .to_string_lossy()
            .to_ascii_lowercase()
            .contains("verlanguagenamea"),
        "unexpected forwarder {forwarder:?}"
    );
    assert_eq!(common::get_proc(module, c"VerLanguageNameA"), patch.thunk());

    LANGUAGE_CALLS.store(0, Ordering::SeqCst);
    assert_eq!(common::call_language_name(patch.thunk()), LANGUAGE_RESULT);
    assert_eq!(LANGUAGE_CALLS.load(Ordering::SeqCst), 1);

    patch
        .restore()
        .expect("restoring the forwarded export failed");
    assert_eq!(common::get_proc(module, c"VerLanguageNameA"), before);
    assert!(
        common::call_language_name(before) > 0,
        "the restored forwarder did not run"
    );
}

extern "system" fn fixture_entry() {}

/// The loader binary-searches the name table, so of `Delta`, `Alpha`, `Bravo` and `Charlie`
/// stored in that order it misses `Delta`; `Alpha` forwards and one export has no name.
#[test]
fn exports_are_patched_where_get_proc_address_finds_them() {
    let scratch = Scratch::new("eat-unsorted");
    let image = Pe::dll()
        .export(ExportDef::Named("Delta"))
        .export(ExportDef::Forward("Alpha", "kernel32.GetTickCount"))
        .export(ExportDef::Unnamed)
        .export(ExportDef::Named("Bravo"))
        .export(ExportDef::Named("Charlie"))
        .unsorted_names()
        .build();
    let library = Library::load_searching(scratch.write("eatunsorted.dll", &image));
    let mut patched = Vec::new();
    for name in ["Alpha", "Bravo", "Charlie", "Delta"] {
        let export = CString::new(name).expect("the export name contains a NUL");
        let resolved = !proc(library.0, &export).is_null();
        let module = ModuleReference::by_name("eatunsorted.dll").expect("the fixture is loaded");
        // SAFETY: the thunk is never called.
        match unsafe { ExportPatch::patch(module, name, fixture_entry as *const ()) } {
            Ok(mut patch) => {
                assert!(
                    resolved,
                    "{name} was patched, but GetProcAddress finds nothing"
                );
                assert_eq!(patch.original().forwarder().is_some(), name == "Alpha");
                patch.restore().expect("restoring the export failed");
                patched.push(name);
            }
            Err(ExportError::NotFound) => assert!(!resolved, "{name} was not patched"),
            Err(error) => panic!("patching {name} failed: {error}"),
        }
    }
    assert_eq!(patched, ["Alpha", "Bravo", "Charlie"]);
}
