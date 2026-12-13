use std::ffi::CStr;
use std::fs;
use std::mem::transmute;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;

use velamen_path::eq_ignore_case;
use velamen_pe::{ImportedSymbol, PeFile};
use velamen_runtime::load::{PlaceholderSet, install};
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};

use super::common;
use crate::loader::{self, Library};

const CONCURRENT_LOADS: usize = 6;

#[test]
fn placeholders_load_a_minimal_module() {
    let (_scratch, dll) = common::minimal_dll();
    let _lock = super::load_lock();
    install().expect("installing the NtMapViewOfSection hook failed");
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let module = placeholders
        .add(Path::new("minimal.dll"), &dll)
        .expect("creating the minimal placeholder failed");
    let library = Library::load_searching(&module);
    assert_eq!(common::call0(library.0, c"answer"), 42);
    drop(library);
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
}

/// The second placeholder path exceeds `MAX_PATH`, and so does the NT path of its mapping.
#[test]
fn placeholders_load_modules_with_long_logical_paths() {
    let (_scratch, dll) = common::minimal_dll();
    let _lock = super::load_lock();
    install().expect("installing the NtMapViewOfSection hook failed");
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let directory = format!(r"{}\{}", "a".repeat(250), "b".repeat(250));
    for logical in [
        format!(r"{directory}\deep.dll"),
        format!(r"{directory}\{}.dll", "n".repeat(250)),
    ] {
        let logical = Path::new(&logical);
        placeholders
            .add(logical, &dll)
            .expect("creating the placeholder failed");
        let module = placeholders
            .load(logical)
            .expect("loading the placeholder failed");
        assert_eq!(common::call0(module, c"answer"), 42);
        // SAFETY: this is the single load reference returned by `PlaceholderSet::load`.
        unsafe { FreeLibrary(module) };
    }
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
}

#[test]
#[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
fn placeholders_load_the_real_plugin_and_its_dependency() {
    let driver = common::driver();
    let _lock = super::load_lock();
    install().expect("installing the NtMapViewOfSection hook failed");
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let plugin_placeholder = placeholders
        .add(Path::new("plugin.dll"), &driver.plugin)
        .expect("creating the plugin placeholder failed");
    let core_placeholder = placeholders
        .add(Path::new("plugin_core.dll"), &driver.core)
        .expect("creating the core placeholder failed");

    // First load the dependency concurrently, so its first mapping is filled while several
    // threads ask for it, then unload it; the plugin below makes the loader map it again.
    // Every reference is released only after all threads have returned, so no thread can
    // unload the module and let a later load map it again at a different base.
    let barrier = Arc::new(Barrier::new(CONCURRENT_LOADS));
    let threads: Vec<_> = (0..CONCURRENT_LOADS)
        .map(|_| {
            let path = core_placeholder.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                (loader::load_searching(&path).expect("concurrent core load failed")) as usize
            })
        })
        .collect();
    let handles: Vec<usize> = threads
        .into_iter()
        .map(|thread| thread.join().expect("a loader thread panicked"))
        .collect();
    let sum = call2(handles[0] as HMODULE, c"core_add", 2, 3);
    for &module in &handles {
        // SAFETY: each handle is one LoadLibraryExW reference; each is released once here.
        unsafe { FreeLibrary(module as HMODULE) };
    }
    assert_eq!(sum, 5);
    assert!(
        handles.windows(2).all(|pair| pair[0] == pair[1]),
        "concurrent loads returned different handles: {handles:?}"
    );

    let plugin = Library::load_searching(&plugin_placeholder);
    let core = loader::module_handle("plugin_core.dll");
    assert!(!core.is_null(), "the dependency was not loaded");
    assert_eq!(common::call0(plugin.0, c"plugin_version"), 0x0001_0000);
    assert_eq!(call2(plugin.0, c"plugin_sum", 20, 22), 42);
    let ordinal = common::proc_address_ordinal(plugin.0, 5);
    assert!(!ordinal.is_null(), "plugin ordinal 5 is missing");
    // SAFETY: ordinal 5 has `int plugin_ordinal_only(void)`'s ABI.
    let ordinal_only: extern "system" fn() -> i32 = unsafe { transmute(ordinal) };
    assert_eq!(ordinal_only(), 0x0000_C0DE);

    assert_eq!(call1(plugin.0, c"plugin_tls_roundtrip", 1234), 7);
    assert_eq!(call1(plugin.0, c"plugin_tls_test", 4), 4);
    assert_eq!(common::call0(plugin.0, c"plugin_exception_test"), 7);

    check_dependency_was_the_placeholder(core, &core_placeholder);
    check_core_iats(plugin.0, core, &driver.plugin);

    let second = Library::load_searching(&plugin_placeholder);
    assert_eq!(
        second.0, plugin.0,
        "a repeated load must return the same module"
    );
    drop(second);
    assert_eq!(common::call0(plugin.0, c"plugin_version"), 0x0001_0000);

    drop(plugin);

    force_plugin_relocation(&plugin_placeholder, preferred_base(&driver.plugin));
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
}

#[test]
fn a_system_module_still_loads_while_the_hook_is_installed() {
    let _lock = super::load_lock();
    install().expect("installing the NtMapViewOfSection hook failed");
    let system = Library::load_searching("winhttp.dll");
    assert!(!loader::proc(system.0, c"WinHttpOpen").is_null());
}

fn force_plugin_relocation(plugin_placeholder: &Path, preferred_base: usize) {
    let Some(reservation) = common::reserve(preferred_base) else {
        eprintln!("skipping forced ASLR: the preferred base is unavailable");
        return;
    };
    let plugin = Library::load_searching(plugin_placeholder);
    assert_ne!(
        plugin.0 as usize, preferred_base,
        "the plugin kept a preferred base that was already reserved"
    );
    assert_eq!(call2(plugin.0, c"plugin_sum", 1, 2), 3);
    drop(plugin);
    drop(reservation);
}

fn check_dependency_was_the_placeholder(core: HMODULE, core_placeholder: &Path) {
    let loaded: Vec<u16> = loader::module_path(core)
        .as_os_str()
        .encode_wide()
        .collect();
    let expected: Vec<u16> = core_placeholder.as_os_str().encode_wide().collect();
    assert!(
        eq_ignore_case(&loaded, &expected),
        "the dependency loaded as {}, not {}",
        String::from_utf16_lossy(&loaded),
        core_placeholder.display()
    );
}

fn check_core_iats(plugin: HMODULE, core: HMODULE, plugin_path: &Path) {
    let bytes = fs::read(plugin_path).expect("reading the real plugin failed");
    let file = PeFile::parse(&bytes).expect("the real plugin is not a PE image");
    let mut checked = 0;
    for descriptor in file.imports().expect("the plugin imports are malformed") {
        let descriptor = descriptor.expect("an import descriptor is malformed");
        if !descriptor
            .name
            .to_bytes()
            .eq_ignore_ascii_case(b"plugin_core.dll")
        {
            continue;
        }
        for import in descriptor
            .entries()
            .expect("the plugin imports are malformed")
        {
            let import = import.expect("an import entry is malformed");
            let expected = match import.symbol {
                ImportedSymbol::Name { name, .. } => loader::proc(core, name).cast(),
                ImportedSymbol::Ordinal(ordinal) => common::proc_address_ordinal(core, ordinal),
            };
            assert!(!expected.is_null(), "the core export is missing");
            let slot = (plugin as *const u8).wrapping_add(import.iat_rva as usize);
            // SAFETY: `iat_rva` names a pointer-sized slot inside the loaded plugin image.
            let actual = unsafe { std::ptr::read_unaligned(slot.cast::<usize>()) };
            assert_eq!(
                actual as *const (), expected,
                "IAT slot at RVA {:#x} was not bound",
                import.iat_rva
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 2,
        "the plugin has fewer core imports than expected"
    );
}

fn call1(module: HMODULE, name: &CStr, value: i32) -> i32 {
    let address = loader::proc(module, name);
    assert!(!address.is_null(), "the export {name:?} is missing");
    // SAFETY: the fixture exports this signature with the Windows x64 ABI.
    let function: extern "system" fn(i32) -> i32 = unsafe { transmute(address) };
    function(value)
}

fn call2(module: HMODULE, name: &CStr, left: i32, right: i32) -> i32 {
    let address = loader::proc(module, name);
    assert!(!address.is_null(), "the export {name:?} is missing");
    // SAFETY: the fixture exports this signature with the Windows x64 ABI.
    let function: extern "system" fn(i32, i32) -> i32 = unsafe { transmute(address) };
    function(left, right)
}

#[test]
#[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
fn a_fill_failure_is_rejected_without_using_the_view() {
    let driver = common::driver();
    let _lock = super::load_lock();
    install().expect("installing the NtMapViewOfSection hook failed");
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");

    // Remove the relocation directory from a copy of the real image. The placeholder is
    // still valid, but filling it at a non-preferred base must fail.
    let mut bytes = fs::read(&driver.plugin).expect("reading the real plugin failed");
    let file = PeFile::parse(&bytes).expect("the real plugin is not a PE image");
    let relocations = file
        .header_offsets()
        .optional_header
        .checked_add(112 + 5 * 8)
        .expect("the optional header offset overflowed");
    bytes
        .get_mut(relocations..relocations + 8)
        .expect("the relocation directory is outside the headers")
        .fill(0);
    let patched = placeholders.root().join("noreloc-real.dll");
    fs::write(&patched, &bytes).expect("writing the patched real image failed");
    let placeholder = placeholders
        .add(Path::new("noreloc.dll"), &patched)
        .expect("creating the placeholder failed");
    let preferred_base = preferred_base(&patched);

    // The placeholder must be relocated.
    let Some(reservation) = common::reserve(preferred_base) else {
        eprintln!("skipping fill failure test: the preferred base is unavailable");
        placeholders
            .remove()
            .expect("removing the placeholder directory failed");
        return;
    };
    let result = loader::load_searching(&placeholder);
    assert!(
        result.is_err(),
        "a placeholder that cannot be relocated must not load"
    );
    drop(reservation);
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
}

fn preferred_base(path: &Path) -> usize {
    let bytes = fs::read(path).expect("reading the image failed");
    let base = PeFile::parse(&bytes)
        .expect("the image is not a PE image")
        .optional_header()
        .image_base;
    usize::try_from(base).expect("the image base does not fit in an address")
}
