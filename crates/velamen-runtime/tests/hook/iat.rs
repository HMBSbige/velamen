use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::mem;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use velamen_runtime::hook::{
    IatError, IatHookSet, ImportTarget, ImportTargets, Module, iat, reentry,
};
use velamen_testkit::Scratch;
use velamen_testkit::pe::{Pe, Sym};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::IO::{IO_STATUS_BLOCK, OVERLAPPED, PIO_APC_ROUTINE};
use windows_sys::Win32::System::LibraryLoader::DONT_RESOLVE_DLL_REFERENCES;
use windows_sys::core::{BOOL, NTSTATUS};

use super::common;
use crate::loader::{Library, load_library_ex, module_handle, proc};

static SLEEP_CALLS: AtomicU32 = AtomicU32::new(0);
static ORIGINAL_SLEEP: AtomicUsize = AtomicUsize::new(0);
static TICK_CALLS: AtomicU32 = AtomicU32::new(0);
static READ_FILE_CALLS: AtomicU32 = AtomicU32::new(0);
static ORIGINAL_READ_FILE: AtomicUsize = AtomicUsize::new(0);
static NT_READ_CALLS: AtomicU32 = AtomicU32::new(0);
static ORIGINAL_NT_READ: AtomicUsize = AtomicUsize::new(0);

const TICK_RESULT: u64 = 0x1234_5678;

/// The API set and the DLLs beneath it, so the test does not depend on one Windows version.
const SLEEP_MODULES: [&str; 4] = [
    "api-ms-win-core-synch-l1-1-0.dll",
    "api-ms-win-core-synch-l1-2-0.dll",
    "kernel32.dll",
    "kernelbase.dll",
];

const READ_FILE_MODULES: [&str; 5] = [
    "kernel32",
    "kernelbase",
    "api-ms-win-core-file-l1-1-0",
    "api-ms-win-core-file-l1-2-0",
    "api-ms-win-core-file-l1-2-1",
];

const TICK_MODULES: [&str; 4] = [
    "api-ms-win-core-sysinfo-l1-1-0.dll",
    "api-ms-win-core-sysinfo-l1-2-0.dll",
    "kernel32.dll",
    "kernelbase.dll",
];

extern "system" fn fake_sleep(milliseconds: u32) {
    let original = ORIGINAL_SLEEP.load(Ordering::SeqCst);
    if original != 0 {
        // SAFETY: the test stored the real Sleep address before patching.
        let sleep: extern "system" fn(u32) =
            unsafe { mem::transmute::<usize, extern "system" fn(u32)>(original) };
        sleep(milliseconds);
    }
    SLEEP_CALLS.fetch_add(1, Ordering::SeqCst);
}

extern "system" fn fake_tick_count() -> u64 {
    TICK_CALLS.fetch_add(1, Ordering::SeqCst);
    TICK_RESULT
}

unsafe extern "system" fn fake_read_file(
    file: HANDLE,
    buffer: *mut u8,
    number_of_bytes_to_read: u32,
    number_of_bytes_read: *mut u32,
    overlapped: *mut OVERLAPPED,
) -> BOOL {
    if !reentry::is_active() {
        READ_FILE_CALLS.fetch_add(1, Ordering::SeqCst);
    }
    let original = ORIGINAL_READ_FILE.load(Ordering::SeqCst);
    assert!(original != 0, "the original ReadFile was not captured");
    // SAFETY: the test stored the address the slot held before patching, which has
    // ReadFile's ABI, and forwards the arguments unchanged.
    let function: unsafe extern "system" fn(
        HANDLE,
        *mut u8,
        u32,
        *mut u32,
        *mut OVERLAPPED,
    ) -> BOOL = unsafe { mem::transmute(original) };
    // SAFETY: the caller of the import supplied these arguments for ReadFile.
    unsafe {
        function(
            file,
            buffer,
            number_of_bytes_to_read,
            number_of_bytes_read,
            overlapped,
        )
    }
}

/// Rust's synchronous `File` reads use `NtReadFile`, as does the runtime's package reader.
unsafe extern "system" fn fake_nt_read_file(
    file_handle: HANDLE,
    event: HANDLE,
    apc_routine: PIO_APC_ROUTINE,
    apc_context: *const c_void,
    io_status_block: *mut IO_STATUS_BLOCK,
    buffer: *mut c_void,
    length: u32,
    byte_offset: *const i64,
    key: *const u32,
) -> NTSTATUS {
    if !reentry::is_active() {
        NT_READ_CALLS.fetch_add(1, Ordering::SeqCst);
    }
    let original = ORIGINAL_NT_READ.load(Ordering::SeqCst);
    assert!(original != 0, "the original NtReadFile was not captured");
    // SAFETY: the test stored the address the slot held before patching, which has
    // NtReadFile's ABI, and forwards the arguments unchanged.
    let function: unsafe extern "system" fn(
        HANDLE,
        HANDLE,
        PIO_APC_ROUTINE,
        *const c_void,
        *mut IO_STATUS_BLOCK,
        *mut c_void,
        u32,
        *const i64,
        *const u32,
    ) -> NTSTATUS = unsafe { mem::transmute(original) };
    // SAFETY: the caller of the import supplied these arguments for NtReadFile.
    unsafe {
        function(
            file_handle,
            event,
            apc_routine,
            apc_context,
            io_status_block,
            buffer,
            length,
            byte_offset,
            key,
        )
    }
}

/// `version.dll` is a system module, loaded before the installation.
pub(super) fn loaded_module() {
    let library = Library::load_searching("version.dll");
    let module = Module::by_name("version.dll").expect("version.dll is loaded");
    // SAFETY: `fake_sleep` has `Sleep`'s signature.
    let candidates = unsafe { targets(&SLEEP_MODULES, "Sleep", fake_sleep as *const ()) };
    let (target, before) = candidates
        .iter()
        .find_map(|target| Some((iat::locate(&module, target)?, target)))
        .map(|(slot, target)| (target.clone(), slot))
        .expect("version.dll does not import Sleep");
    assert_ne!(before.value(), fake_sleep as *const ());
    ORIGINAL_SLEEP.store(before.value() as usize, Ordering::SeqCst);

    let mut hooks = IatHookSet::install(candidates).expect("installing the IAT hooks failed");
    assert!(hooks.patch_count() > 0);

    let after = iat::locate(&module, &target).expect("the patched slot disappeared");
    assert_eq!(after.value(), fake_sleep as *const ());

    SLEEP_CALLS.store(0, Ordering::SeqCst);
    common::call_sleep(after.value());
    assert_eq!(SLEEP_CALLS.load(Ordering::SeqCst), 1);

    hooks.restore().expect("restoring the IAT hooks failed");
    let restored = iat::locate(&module, &target).expect("the restored slot disappeared");
    assert_eq!(restored.value(), before.value());

    drop(library);
}

/// A system module loaded after the installation.
pub(super) fn late_module() {
    let name = unloaded_module();
    // SAFETY: `fake_tick_count` has `GetTickCount64`'s signature.
    let targets = unsafe {
        targets(
            &TICK_MODULES,
            "GetTickCount64",
            fake_tick_count as *const (),
        )
    };
    let mut hooks =
        IatHookSet::install(targets.clone()).expect("installing the late IAT hooks failed");
    let library = Library::load_searching(name);
    let module = Module::by_name(name).expect("the late module is loaded");
    let slot = targets
        .iter()
        .find_map(|target| iat::locate(&module, target))
        .expect("the late module does not import GetTickCount64");
    assert_eq!(slot.value(), fake_tick_count as *const ());

    TICK_CALLS.store(0, Ordering::SeqCst);
    assert_eq!(common::call_tick_count(slot.value()), TICK_RESULT);
    assert_eq!(TICK_CALLS.load(Ordering::SeqCst), 1);

    hooks
        .restore()
        .expect("restoring the late IAT hooks failed");
    drop(library);
}

/// The test binary and the runtime are one image, as in a product: patching this module's
/// `ReadFile` import is what makes a call resolved before installation reach the replacement.
pub(super) fn same_image() {
    let current = Module::current().expect("this module is loaded");
    let target = own_read_file_target();
    let native = own_nt_read_target();
    let before = iat::locate(&current, &target).expect("this image does not import ReadFile");
    let native_before =
        iat::locate(&current, &native).expect("this image does not import NtReadFile");
    ORIGINAL_READ_FILE.store(before.value() as usize, Ordering::SeqCst);
    ORIGINAL_NT_READ.store(native_before.value() as usize, Ordering::SeqCst);
    assert_ne!(before.value(), fake_read_file as *const ());
    assert_ne!(native_before.value(), fake_nt_read_file as *const ());

    let scratch = Scratch::new("hook-same-image");
    let mut file = File::open(scratch.write("same-image.txt", b"same-image")).unwrap();

    let mut hooks = IatHookSet::install(vec![target.clone(), native.clone()])
        .expect("installing the IAT hooks failed");
    let patched = iat::locate(&current, &target).expect("the patched slot disappeared");
    assert_eq!(patched.value(), fake_read_file as *const ());
    let native_patched = iat::locate(&current, &native).expect("the native slot disappeared");
    assert_eq!(native_patched.value(), fake_nt_read_file as *const ());

    let mut buffer = [0u8; 10];
    file.seek(SeekFrom::Start(0)).unwrap();
    READ_FILE_CALLS.store(0, Ordering::SeqCst);
    let mut read = 0u32;
    // SAFETY: the slot holds an address with ReadFile's ABI and the arguments are valid
    // for the handle this test owns.
    let call: unsafe extern "system" fn(HANDLE, *mut u8, u32, *mut u32, *mut OVERLAPPED) -> BOOL =
        unsafe { mem::transmute(patched.value()) };
    // SAFETY: as above.
    let ok = unsafe {
        call(
            file.as_raw_handle(),
            buffer.as_mut_ptr(),
            10,
            &raw mut read,
            ptr::null_mut(),
        )
    };
    assert_ne!(ok, 0, "calling the import slot failed");
    assert_eq!(read, 10);
    assert_eq!(&buffer, b"same-image");
    assert_eq!(
        READ_FILE_CALLS.load(Ordering::SeqCst),
        1,
        "the application's ReadFile call did not enter the replacement"
    );

    file.seek(SeekFrom::Start(0)).unwrap();
    NT_READ_CALLS.store(0, Ordering::SeqCst);
    file.read_exact(&mut buffer).unwrap();
    assert_eq!(&buffer, b"same-image");
    assert_eq!(
        NT_READ_CALLS.load(Ordering::SeqCst),
        1,
        "the std NtReadFile call did not enter the replacement"
    );
    assert!(!reentry::is_active());

    // A pass-through made inside a reentry scope reaches the original directly: the
    // replacements must not run a second time.
    file.seek(SeekFrom::Start(0)).unwrap();
    READ_FILE_CALLS.store(0, Ordering::SeqCst);
    NT_READ_CALLS.store(0, Ordering::SeqCst);
    {
        let _scope = reentry::enter().expect("the thread was already inside a pass-through");
        file.read_exact(&mut buffer).unwrap();
    }
    assert_eq!(
        READ_FILE_CALLS.load(Ordering::SeqCst),
        0,
        "the pass-through entered the ReadFile replacement again"
    );
    assert_eq!(
        NT_READ_CALLS.load(Ordering::SeqCst),
        0,
        "the pass-through entered the NtReadFile replacement again"
    );
    drop(file);

    hooks.restore().expect("restoring the IAT hooks failed");
    let restored = iat::locate(&current, &target).expect("the restored slot disappeared");
    assert_eq!(restored.value(), before.value());
    let native_restored =
        iat::locate(&current, &native).expect("the restored native slot disappeared");
    assert_eq!(native_restored.value(), native_before.value());
}

pub(super) fn concurrent_install() {
    const THREADS: usize = 4;
    let current = Module::current().expect("this module is loaded");
    let target = own_read_file_target();
    let before = iat::locate(&current, &target).expect("this image does not import ReadFile");
    ORIGINAL_READ_FILE.store(before.value() as usize, Ordering::SeqCst);

    let barrier = Arc::new(Barrier::new(THREADS));
    let completed = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(THREADS);
    for _ in 0..THREADS {
        let target = target.clone();
        let barrier = Arc::clone(&barrier);
        let completed = Arc::clone(&completed);
        handles.push(thread::spawn(move || {
            barrier.wait();
            let result = IatHookSet::install(vec![target.clone()]);
            completed.fetch_add(1, Ordering::SeqCst);
            match result {
                Ok(mut set) => {
                    wait_for(
                        || completed.load(Ordering::SeqCst) == THREADS,
                        "the concurrent install attempts",
                    );
                    let current = Module::current().expect("this module is loaded");
                    let patched = iat::locate(&current, &target)
                        .is_some_and(|slot| slot.value() == fake_read_file as *const ());
                    set.restore()
                        .expect("restoring the concurrent hooks failed");
                    patched
                }
                Err(IatError::AlreadyInstalled) => false,
                Err(error) => panic!("unexpected install error: {error}"),
            }
        }));
    }
    let successes = handles
        .into_iter()
        .map(|handle| handle.join().expect("an install thread panicked"))
        .filter(|success| *success)
        .count();
    assert_eq!(successes, 1, "exactly one concurrent install must win");
    let restored = iat::locate(&current, &target).expect("the restored slot disappeared");
    assert_eq!(restored.value(), before.value());
}

pub(super) fn restore_after_unload() {
    let name = unloaded_module();
    let library = Library::load_searching(name);
    let module = Module::by_name(name).expect("the module loaded");
    let late = any_import(&module);
    let current = Module::current().expect("this module is loaded");
    let own = own_read_file_target();
    let before = iat::locate(&current, &own).expect("this image does not import ReadFile");
    ORIGINAL_READ_FILE.store(before.value() as usize, Ordering::SeqCst);

    let mut hooks = IatHookSet::install(vec![own.clone(), late.clone()])
        .expect("installing the IAT hooks over the late module failed");
    let patched = iat::locate(&current, &own).expect("the patched slot disappeared");
    assert_eq!(patched.value(), fake_read_file as *const ());
    assert!(
        iat::locate(&module, &late).is_some_and(|slot| slot.value() == late.replacement()),
        "the late module was not patched"
    );

    drop(library);
    assert!(
        Module::by_name(name).is_err(),
        "{name} stayed loaded after FreeLibrary"
    );
    hooks
        .restore()
        .expect("an unloaded module's patch must not fail the restore");
    let restored = iat::locate(&current, &own).expect("the restored slot disappeared");
    assert_eq!(restored.value(), before.value());
    assert!(hooks.restore().is_ok(), "a second restore must be a no-op");
    assert_eq!(
        hooks
            .patch_loaded()
            .expect("patching after restoring failed"),
        0,
        "a restored set patched a module"
    );
    let unpatched = iat::locate(&current, &own).expect("the restored slot disappeared");
    assert_eq!(unpatched.value(), before.value());
}

/// Measured with the runtime hooks: loading and unloading one DLL four times grew the set by
/// that DLL's patches each time.
pub(super) fn unloaded_modules_leave_the_set() {
    let scratch = Scratch::new("iat-unload");
    scratch.write("iatfix1.dll", &provider());
    let path = scratch.write("iatuser.dll", &importer(&["iatfix1.dll"]));
    // The installation patches the first load, load notifications the others.
    let mut first = Some(Library::load_searching(&path));
    let mut hooks = IatHookSet::install(vec![fixture_target(
        "iatfix1.dll",
        fixture_replacement as *const (),
    )])
    .expect("installing the IAT hooks failed");
    for _ in 0..4 {
        let library = first
            .take()
            .unwrap_or_else(|| Library::load_searching(&path));
        assert_eq!(hooks.patch_count(), 1, "the loaded module was not patched");
        drop(library);
        assert!(
            Module::by_name("iatuser.dll").is_err(),
            "the module stayed loaded"
        );
        assert_eq!(
            hooks.patch_count(),
            0,
            "the unloaded module's patch stayed in the set"
        );
    }
    hooks.restore().expect("restoring the IAT hooks failed");
}

/// Windows maps a DLL where an unloaded one was (measured: three DLLs loaded and unloaded in
/// turn got one base); the fixtures ask for one base to make that certain. In the module mapped
/// there, the first slot holds the replacement the unloaded module's patch wrote, and the
/// second neither value that patch knew.
pub(super) fn restore_spares_a_module_mapped_where_a_patched_one_was() {
    let scratch = Scratch::new("iat-reuse");
    for name in ["iatfix1.dll", "iatfix2.dll", "iatfix3.dll", "iatfix4.dll"] {
        scratch.write(name, &provider());
    }
    let old_path = scratch.write("iatold.dll", &importer(&["iatfix1.dll", "iatfix3.dll"]));
    let new_path = scratch.write("iatnew.dll", &importer(&["iatfix2.dll", "iatfix4.dll"]));
    let bound = Library::load_searching(scratch.path("iatfix2.dll"));
    let replacement = proc(bound.0, c"Func").cast();
    // Loaded throughout, so `iatfix4.dll` cannot be mapped where it is.
    let original = Library::load_searching(scratch.path("iatfix3.dll"));
    let patched = ["iatfix1.dll", "iatfix3.dll"].map(|name| fixture_target(name, replacement));
    let mut hooks = IatHookSet::install(patched.to_vec()).expect("installing the IAT hooks failed");

    let old = Library::load_searching(&old_path);
    let old_module = Module::by_name("iatold.dll").expect("the first module is loaded");
    let old_slots = patched
        .each_ref()
        .map(|target| iat::locate(&old_module, target).expect("the first module lost an import"));
    for slot in old_slots {
        assert_eq!(
            slot.value(),
            replacement,
            "the first module was not patched"
        );
    }
    drop(old);

    let new = Library::load_searching(&new_path);
    let new_module = Module::by_name("iatnew.dll").expect("the second module is loaded");
    assert_eq!(
        new_module.base_address(),
        old_module.base_address(),
        "the second module was not mapped at the first one's base"
    );
    let bound_targets =
        ["iatfix2.dll", "iatfix4.dll"].map(|name| fixture_target(name, replacement));
    let slots = || {
        bound_targets.each_ref().map(|target| {
            iat::locate(&new_module, target).expect("the second module lost an import")
        })
    };
    let before = slots();
    assert_eq!(
        before.map(|slot| slot.address()),
        old_slots.map(|slot| slot.address())
    );
    assert_eq!(before[0].value(), replacement);

    let restored = hooks.restore();
    assert_eq!(
        slots().map(|slot| slot.value()),
        before.map(|slot| slot.value()),
        "restoring wrote into the module mapped where the patched one was"
    );
    restored.expect("restoring the IAT hooks failed");
    drop(new);
    drop(original);
    drop(bound);
}

/// A module loaded with `DONT_RESOLVE_DLL_REFERENCES` keeps lookup entries in its IAT, which
/// neither the installation nor a load notification patches or records.
pub(super) fn unbound_imports_are_left_alone() {
    let scratch = Scratch::new("iat-unbound");
    scratch.write("iatfix1.dll", &provider());
    let image = Pe::dll()
        .import("iatfix1.dll", &[Sym::Name("Func")])
        .build();
    let names = ["iatearly.dll", "iatlate.dll", "iatbound.dll"];
    let [early, late, bound] = names.map(|name| scratch.write(name, &image));
    let target = fixture_target("iatfix1.dll", fixture_replacement as *const ());
    let unbound = |name| {
        let module = Module::by_name(name).expect("the unbound module is loaded");
        assert!(
            iat::locate(&module, &target).is_none(),
            "{name} has a bound or patched import"
        );
    };

    let early = load_unresolved(&early);
    let bound = Library::load_searching(bound);
    let mut hooks =
        IatHookSet::install(vec![target.clone()]).expect("installing the IAT hooks failed");
    let late = load_unresolved(&late);
    unbound("iatearly.dll");
    unbound("iatlate.dll");
    let module = Module::by_name("iatbound.dll").expect("the bound module is loaded");
    assert!(
        iat::locate(&module, &target).is_some_and(|slot| slot.value() == target.replacement()),
        "the bound module was not patched"
    );
    assert_eq!(hooks.patch_count(), 1, "an unbound import was patched");
    hooks.restore().expect("restoring the IAT hooks failed");
    drop((late, bound, early));
}

fn load_unresolved(path: &Path) -> Library {
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let module = load_library_ex(&wide, DONT_RESOLVE_DLL_REFERENCES);
    assert!(
        !module.is_null(),
        "loading {} failed: {}",
        path.display(),
        io::Error::last_os_error()
    );
    Library(module)
}

fn wait_for(mut condition: impl FnMut() -> bool, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(1));
    }
}

fn own_read_file_target() -> ImportTarget {
    let current = Module::current().expect("this module is loaded");
    READ_FILE_MODULES
        .iter()
        .find_map(|module| {
            // SAFETY: `fake_read_file` has `ReadFile`'s signature.
            let target =
                unsafe { ImportTarget::new(module, "ReadFile", fake_read_file as *const ()) }
                    .expect("valid target");
            iat::locate(&current, &target).map(|_| target)
        })
        .expect("the test image does not import ReadFile")
}

fn own_nt_read_target() -> ImportTarget {
    let current = Module::current().expect("this module is loaded");
    // SAFETY: `fake_nt_read_file` has `NtReadFile`'s signature.
    let target =
        unsafe { ImportTarget::new("ntdll", "NtReadFile", fake_nt_read_file as *const ()) }
            .expect("valid target");
    iat::locate(&current, &target).expect("the test image does not import NtReadFile");
    target
}

fn unloaded_module() -> &'static str {
    const CANDIDATES: [&str; 4] = ["dbghelp.dll", "wintrust.dll", "crypt32.dll", "setupapi.dll"];
    CANDIDATES
        .iter()
        .copied()
        .find(|name| module_handle(name).is_null())
        .expect("every candidate for the late module is already loaded")
}

fn any_import(module: &Module) -> ImportTarget {
    let groups: [(&[&str], &str, *const ()); 3] = [
        (SLEEP_MODULES.as_slice(), "Sleep", fake_sleep as *const ()),
        (
            TICK_MODULES.as_slice(),
            "GetTickCount64",
            fake_tick_count as *const (),
        ),
        (
            READ_FILE_MODULES.as_slice(),
            "ReadFile",
            fake_read_file as *const (),
        ),
    ];
    for (modules, symbol, replacement) in groups {
        // SAFETY: each group pairs a symbol with a replacement of its signature.
        for target in unsafe { targets(modules, symbol, replacement) } {
            if iat::locate(module, &target).is_some() {
                return target;
            }
        }
    }
    panic!("the late module imports none of the test symbols");
}

/// Targets for every candidate module, so a match is found whatever the importing image
/// uses.
///
/// # Safety
///
/// `replacement` must have the signature of `symbol`.
unsafe fn targets(modules: &[&str], symbol: &str, replacement: *const ()) -> Vec<ImportTarget> {
    modules
        .iter()
        .map(|module| {
            // SAFETY: the caller passes a replacement with the symbol's signature.
            unsafe { ImportTarget::new(module, symbol, replacement) }.expect("valid target")
        })
        .collect()
}

/// Far above Windows' bottom-up allocations and below its top-down image bases.
const FIXTURE_BASE: u64 = 0x2000_0000_0000;

/// `NX_COMPAT | TERMINAL_SERVER_AWARE` without `DYNAMIC_BASE`: the loader maps the image at its
/// preferred base while that is free.
const FIXED_BASE: u16 = 0x8100;

fn provider() -> Vec<u8> {
    Pe::dll().exports(&["Func"]).build()
}

/// Importers whose provider names have equal lengths have one layout.
fn importer(providers: &[&'static str]) -> Vec<u8> {
    providers
        .iter()
        .fold(Pe::dll(), |pe, &provider| {
            pe.import(provider, &[Sym::Name("Func")])
        })
        .image()
        .base(FIXTURE_BASE)
        .dll_characteristics(FIXED_BASE)
        .build()
}

extern "system" fn fixture_replacement() {}

fn fixture_target(module: &str, replacement: *const ()) -> ImportTarget {
    // SAFETY: the fixtures' `Func` and every replacement take nothing and return nothing.
    unsafe { ImportTarget::new(module, "Func", replacement) }.expect("valid target")
}

/// Stands in for a version hook; it must never be installed in `version.dll`.
unsafe extern "system" fn version_size_replacement(_: *const u16, _: *mut u32) -> u32 {
    0
}

#[test]
fn a_modules_own_version_slots_are_not_patched() {
    // `version.dll` implements the version APIs and imports them from the API sets, so its
    // slots resolve into itself. Patching one would send the hook's pass-through back to
    // the hook: measured as a stack overflow in the D3D11 initialization of a .NET 11 host.
    let _version = Library::load_searching("version.dll");
    let version = Module::by_name("version").expect("version.dll is loaded");
    // SAFETY: `version_size_replacement` has `GetFileVersionInfoSizeW`'s signature.
    let target = unsafe {
        ImportTarget::new(
            "api-ms-win-core-version-l1-1-1",
            "GetFileVersionInfoSizeW",
            version_size_replacement as *const (),
        )
    }
    .expect("a valid target");
    let mut patches = Vec::new();
    let applied = iat::patch_module(&version, &ImportTargets::new(vec![target]), &mut patches)
        .expect("patching");
    assert_eq!(applied, 0, "the module keeps its own implementation");
    assert!(patches.is_empty());
}

/// A module that exports a symbol keeps its import of it wherever its name table stores the
/// name: a binary search misses `Func` stored before `Alpha`, `Zulu` and `Bravo`.
#[test]
fn a_module_keeps_its_import_of_a_symbol_it_exports_in_any_name_order() {
    let scratch = Scratch::new("iat-exporter");
    scratch.write("iatfix1.dll", &provider());
    let module = |name: &str, exports: &[&'static str]| {
        let image = Pe::dll()
            .import("iatfix1.dll", &[Sym::Name("Func")])
            .exports(exports)
            .unsorted_names()
            .build();
        let library = Library::load_searching(scratch.write(name, &image));
        let module = Module::by_name(name).expect("the fixture is loaded");
        (library, module)
    };
    let targets = ImportTargets::new(vec![fixture_target(
        "iatfix1.dll",
        fixture_replacement as *const (),
    )]);
    let mut patches = Vec::new();

    let (exporter, exporting) = module("iatexporter.dll", &["Func", "Alpha", "Zulu", "Bravo"]);
    assert!(proc(exporter.0, c"Func").is_null());
    let applied = iat::patch_module(&exporting, &targets, &mut patches).expect("patching");
    assert_eq!(applied, 0, "the import of an exported symbol was patched");

    let (_importer, importing) = module("iatimporter.dll", &["Alpha", "Zulu", "Bravo"]);
    let applied = iat::patch_module(&importing, &targets, &mut patches).expect("patching");
    assert_eq!(applied, 1, "the import was not patched");
    for mut patch in patches {
        patch.restore().expect("restoring the import failed");
    }
}
