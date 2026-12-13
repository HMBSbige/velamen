//! Default DLL directories set before the runtime starts, as a static import's `DllMain` may set
//! them, and through `LdrSetDefaultDllDirectories` after it: a product whose DLLs are only in its
//! package finds and loads them by bare name as the same deployment on disk does. The image's
//! TLS callback sets them, and may add a user directory first, which exists on disk in both
//! deployments. Directories Windows registers, such as the application directory, do not make
//! defaults without user directories search those only the package has. Under
//! `LOAD_LIBRARY_SAFE_CURRENT_DIRS`, per call or as the default, loads still search the
//! application directory, and the version functions the current directory, which only the
//! package has in the product. Where `LdrAddDllDirectory` takes directories only, as
//! `AddDllDirectory` documents, or `LdrGetDllPath` cannot list a set of flags, the runtime
//! cannot tell the defaults, and loads search no wider than Windows lists.

use std::env;
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::{mem, ptr, slice};

use velamen_runtime::hook::iat::patch_module;
use velamen_runtime::hook::{ImportTarget, ImportTargets, Module};
use velamen_testkit::child::Child;
use velamen_testkit::{Scratch, last_error, wide_z, write};
use windows_sys::Win32::Foundation::{FARPROC, HMODULE, STATUS_INVALID_PARAMETER, UNICODE_STRING};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
};
use windows_sys::Win32::System::Environment::SetCurrentDirectoryW;
use windows_sys::Win32::System::LibraryLoader::{
    AddDllDirectory, LOAD_LIBRARY_SAFE_CURRENT_DIRS, LOAD_LIBRARY_SEARCH_APPLICATION_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32, LOAD_LIBRARY_SEARCH_USER_DIRS, SetDefaultDllDirectories,
};
use windows_sys::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows_sys::core::{PCSTR, PCWSTR, PWSTR};

use crate::common::{add_dll_directory, assert_same_lines, marked_lines, remove_dll_directory};
use crate::loader::{load_library, load_library_ex, module_file_name};
use crate::product::{product, start};
use crate::version_info::{describe, described};

/// Which deployment a child runs in: `disk` or `product`; the driver has none.
const ROLE: &str = "VELAMEN_TEST_EARLY_DEFAULTS";
const DEFAULTS: &str = "VELAMEN_TEST_EARLY_DEFAULTS_FLAGS";
const EARLY: &str = "VELAMEN_TEST_EARLY_DEFAULTS_DIRECTORY";
/// The [`Fault`] the product meets, by name.
const FAULT: &str = "VELAMEN_TEST_EARLY_DEFAULTS_FAULT";
const MARK: &str = "early-defaults ";

type LdrAddDllDirectory = unsafe extern "system" fn(*const UNICODE_STRING, *mut *mut c_void) -> i32;
type GetProcAddress = unsafe extern "system" fn(HMODULE, PCSTR) -> FARPROC;
type LdrGetDllPathFn = unsafe extern "system" fn(PCWSTR, u32, *mut PWSTR, *mut PWSTR) -> i32;

/// What keeps the runtime from telling the defaults in the product.
#[derive(Debug, Clone, Copy)]
enum Fault {
    /// `LdrAddDllDirectory` refuses a file.
    FilesRefused,
    /// `LdrGetDllPath` cannot list `LOAD_LIBRARY_SEARCH_SYSTEM32` for a load of `x`.
    System32Unlisted,
}

static ADD_DLL_DIRECTORY: OnceLock<LdrAddDllDirectory> = OnceLock::new();
static GET_PROC_ADDRESS: OnceLock<GetProcAddress> = OnceLock::new();
static GET_DLL_PATH: OnceLock<LdrGetDllPathFn> = OnceLock::new();

#[link(name = "ntdll.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn LdrSetDefaultDllDirectories(flags: u32) -> i32;
    fn LdrGetDllPath(name: PCWSTR, flags: u32, path: *mut PWSTR, search: *mut PWSTR) -> i32;
    fn RtlReleasePath(path: PWSTR);
}

/// Runs before `main`, so before the runtime's hooks.
#[used]
#[unsafe(link_section = ".CRT$XLV")]
static SET_EARLY: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) = set_early;

unsafe extern "system" fn set_early(_module: *mut c_void, reason: u32, _reserved: *mut c_void) {
    if reason != DLL_PROCESS_ATTACH {
        return;
    }
    if let Ok(directory) = env::var(EARLY) {
        // SAFETY: the path is NUL-terminated. A failure shows as the loads it changes.
        unsafe { AddDllDirectory(wide_z(&directory).as_ptr()) };
    }
    if let Some(flags) = env::var(DEFAULTS).ok().and_then(|flags| flags.parse().ok()) {
        // SAFETY: only sets the process's search flags.
        unsafe { SetDefaultDllDirectories(flags) };
    }
}

pub(crate) fn like_disk() {
    match env::var(ROLE).as_deref() {
        Ok("disk") => report(),
        Ok("product") => {
            match env::var(FAULT).as_deref() {
                Ok("FilesRefused") => refuse_files(),
                Ok("System32Unlisted") => unlist_system32(),
                _ => {}
            }
            assert_eq!(start(), 0);
            report();
        }
        _ => drive(),
    }
}

/// Makes this image's `GetProcAddress` imports, through which the runtime it links finds its
/// originals, give [`directories_only`] for `LdrAddDllDirectory`.
fn refuse_files() {
    let ntdll = Module::by_name("ntdll.dll").unwrap();
    let original = ntdll.export(c"LdrAddDllDirectory").unwrap();
    // SAFETY: the export has this signature.
    let original = unsafe { mem::transmute::<*const (), LdrAddDllDirectory>(original) };
    ADD_DLL_DIRECTORY.set(original).unwrap();
    // SAFETY: the replacement has `GetProcAddress`'s signature and lives as long as the image.
    let target = unsafe {
        ImportTarget::new(
            "kernel32.dll",
            "GetProcAddress",
            get_proc_address as GetProcAddress as *const (),
        )
    }
    .unwrap();
    // SAFETY: the slot held `GetProcAddress`.
    let original = unsafe { mem::transmute::<*const (), GetProcAddress>(replace_import(target)) };
    GET_PROC_ADDRESS.set(original).unwrap();
}

/// Makes this image's `LdrGetDllPath` imports, through which the runtime it links lists
/// directories, fail for the list [`unlisted_system32`] names.
fn unlist_system32() {
    // SAFETY: the replacement has `LdrGetDllPath`'s signature and lives as long as the image.
    let target = unsafe {
        ImportTarget::new(
            "ntdll.dll",
            "LdrGetDllPath",
            unlisted_system32 as LdrGetDllPathFn as *const (),
        )
    }
    .unwrap();
    // SAFETY: the slot held `LdrGetDllPath`.
    let original = unsafe { mem::transmute::<*const (), LdrGetDllPathFn>(replace_import(target)) };
    GET_DLL_PATH.set(original).unwrap();
}

/// Patches this image's imports of `target` until the process ends; the function they held.
fn replace_import(target: ImportTarget) -> *const () {
    let mut patches = Vec::new();
    let targets = ImportTargets::new(vec![target]);
    patch_module(&Module::current().unwrap(), &targets, &mut patches).unwrap();
    let original = patches[0].original();
    mem::forget(patches);
    original
}

/// `LdrGetDllPath`, failing for the `LOAD_LIBRARY_SEARCH_SYSTEM32` list of a load of `x`, the
/// name the runtime compares lists for.
unsafe extern "system" fn unlisted_system32(
    name: PCWSTR,
    flags: u32,
    path: *mut PWSTR,
    search: *mut PWSTR,
) -> i32 {
    // SAFETY: the callers pass a NUL-terminated name.
    let len = unsafe { wcslen(name) };
    // SAFETY: the name holds `len` units before its terminator.
    let units = unsafe { slice::from_raw_parts(name, len) };
    if units == [u16::from(b'x')] && flags == LOAD_LIBRARY_SEARCH_SYSTEM32 {
        return STATUS_INVALID_PARAMETER;
    }
    let original = GET_DLL_PATH.get().unwrap();
    // SAFETY: the arguments are the caller's.
    unsafe { original(name, flags, path, search) }
}

/// `GetProcAddress`, with [`directories_only`] for `LdrAddDllDirectory` while ntdll exports it
/// unpatched: the runtime resolves its originals before it patches exports, and checks that its
/// patch shows.
unsafe extern "system" fn get_proc_address(module: HMODULE, name: PCSTR) -> FARPROC {
    let original = GET_PROC_ADDRESS.get().unwrap();
    // SAFETY: the arguments are the caller's.
    let found = unsafe { original(module, name) }?;
    let add_dll_directory = *ADD_DLL_DIRECTORY.get().unwrap();
    if found as usize != add_dll_directory as usize {
        return Some(found);
    }
    let replacement = directories_only as LdrAddDllDirectory;
    // SAFETY: the callers know the function's signature.
    Some(unsafe {
        mem::transmute::<LdrAddDllDirectory, unsafe extern "system" fn() -> isize>(replacement)
    })
}

unsafe extern "system" fn directories_only(
    directory: *const UNICODE_STRING,
    cookie: *mut *mut c_void,
) -> i32 {
    // SAFETY: the callers pass a readable counted string.
    let directory_ref = unsafe { &*directory };
    // SAFETY: the string holds `Length` bytes.
    let path = unsafe {
        slice::from_raw_parts(directory_ref.Buffer, usize::from(directory_ref.Length / 2))
    };
    let path: Vec<u16> = path.iter().copied().chain([0]).collect();
    // SAFETY: the path is NUL-terminated.
    let attributes = unsafe { GetFileAttributesW(path.as_ptr()) };
    if attributes != INVALID_FILE_ATTRIBUTES && attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let original = ADD_DLL_DIRECTORY.get().unwrap();
    // SAFETY: the arguments are the caller's.
    unsafe { original(directory, cookie) }
}

/// The deployment's files beside `app.exe`: each DLL is found by its own phase.
fn deployment() -> Vec<(String, Vec<u8>)> {
    [
        "bare",
        "bare2",
        "safe",
        "early/early1",
        "sub/sub1",
        "sub/sub2",
        "sub/res",
        "cwd/cwdonly",
    ]
    .into_iter()
    .map(|path| (format!("{path}.dll"), described(&format!("app {path}"))))
    .collect()
}

fn loaded(module: HMODULE, app: &Path) -> String {
    if module.is_null() {
        return format!("error {}", last_error());
    }
    let path = PathBuf::from(module_file_name(module));
    format!("{:?}", path.strip_prefix(app).ok())
}

fn report_names(phase: &str, app: &Path, names: &[&str]) {
    for name in names {
        println!("{MARK}{phase} version {name}: {}", describe(name, None));
    }
    for name in names {
        let module = load_library(&wide_z(&format!("{name}.dll")));
        println!("{MARK}{phase} load {name}: {}", loaded(module, app));
    }
}

/// Whether Windows lists the runtime's probe, ntdll, among its user directories.
fn probe_listed() -> bool {
    let name = wide_z("probe");
    let (mut path, mut search) = (ptr::null_mut(), ptr::null_mut());
    let flags = LOAD_LIBRARY_SEARCH_USER_DIRS | LOAD_LIBRARY_SEARCH_SYSTEM32;
    // SAFETY: the name is NUL-terminated and the outputs are writable.
    let status = unsafe { LdrGetDllPath(name.as_ptr(), flags, &raw mut path, &raw mut search) };
    assert!(status >= 0, "LdrGetDllPath: {status:#x}");
    // SAFETY: a successful call returns a NUL-terminated path.
    let len = unsafe { wcslen(path) };
    // SAFETY: the path holds `len` units before its terminator.
    let listed = String::from_utf16_lossy(unsafe { slice::from_raw_parts(path, len) });
    // SAFETY: the path came from `LdrGetDllPath` and is released once.
    unsafe { RtlReleasePath(path) };
    listed.to_ascii_lowercase().contains("ntdll.dll")
}

/// # Safety
///
/// `text` must be NUL-terminated.
unsafe fn wcslen(text: *const u16) -> usize {
    let mut len = 0;
    // SAFETY: the caller's string has a terminator, which ends the walk.
    while unsafe { text.wrapping_add(len).read() } != 0 {
        len += 1;
    }
    len
}

fn report() {
    let app = env::current_exe().unwrap().parent().unwrap().to_owned();
    println!("{MARK}early probe listed: {}", probe_listed());
    report_names("early", &app, &["bare", "early1"]);
    let module = load_library_ex(&wide_z("safe.dll"), LOAD_LIBRARY_SAFE_CURRENT_DIRS);
    println!("{MARK}early safe load safe: {}", loaded(module, &app));
    // Only the package has the directory in a product, which the runtime registers.
    add_dll_directory(app.join("sub").to_str().unwrap());
    report_names("added", &app, &["sub1"]);
    // Windows registers the application directory, a directory its defaults may name too.
    let cookie = add_dll_directory(app.to_str().unwrap());
    report_names("users", &app, &["res"]);
    remove_dll_directory(cookie);
    // Only the package has the directory in a product, which the runtime then makes one on disk.
    let cwd = wide_z(app.join("cwd").to_str().unwrap());
    // SAFETY: the path is NUL-terminated.
    let ok = unsafe { SetCurrentDirectoryW(cwd.as_ptr()) };
    assert_ne!(ok, 0, "SetCurrentDirectoryW: {}", last_error());
    // SAFETY: only sets the process's search flags.
    let status = unsafe { LdrSetDefaultDllDirectories(LOAD_LIBRARY_SAFE_CURRENT_DIRS) };
    assert!(status >= 0, "LdrSetDefaultDllDirectories: {status:#x}");
    report_names("safe", &app, &["cwdonly"]);
    // SAFETY: only sets the process's search flags.
    let status = unsafe {
        LdrSetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_USER_DIRS | LOAD_LIBRARY_SEARCH_SYSTEM32)
    };
    assert!(status >= 0, "LdrSetDefaultDllDirectories: {status:#x}");
    report_names("set", &app, &["sub2", "bare2"]);
}

/// A run of both deployments: the defaults the image sets, whether it adds `early` first, the
/// fault the product meets, and lines both must report.
struct Case {
    name: &'static str,
    flags: Option<u32>,
    early: bool,
    fault: Option<Fault>,
    found: &'static [(&'static str, &'static str)],
}

const CASES: [Case; 7] = [
    // Without default directories, a load searches the standard order.
    Case {
        name: "none",
        flags: None,
        early: false,
        fault: None,
        found: &[
            ("early load bare", r#"Some("bare.dll")"#),
            ("early safe load safe", r#"Some("safe.dll")"#),
            ("added load sub1", "error 126"),
            ("safe version cwdonly", r#"Some("app cwd/cwdonly")"#),
            ("safe load cwdonly", "error 126"),
            ("set load sub2", r#"Some("sub\\sub2.dll")"#),
        ],
    },
    Case {
        name: "system32",
        flags: Some(LOAD_LIBRARY_SEARCH_SYSTEM32),
        early: false,
        fault: None,
        found: &[
            ("early load bare", "error 126"),
            ("set load bare2", "error 126"),
        ],
    },
    // The runtime cannot tell the defaults, nor that there are none.
    Case {
        name: "system32, files refused",
        flags: Some(LOAD_LIBRARY_SEARCH_SYSTEM32),
        early: false,
        fault: Some(Fault::FilesRefused),
        found: &[
            ("early load bare", "error 126"),
            ("early safe load safe", "error 126"),
            ("users version res", "error 2"),
        ],
    },
    Case {
        name: "system32, list unreadable",
        flags: Some(LOAD_LIBRARY_SEARCH_SYSTEM32),
        early: false,
        fault: Some(Fault::System32Unlisted),
        found: &[
            ("early probe listed", "false"),
            ("early load bare", "error 126"),
            ("early safe load safe", "error 126"),
        ],
    },
    Case {
        name: "none, files refused",
        flags: None,
        early: false,
        fault: Some(Fault::FilesRefused),
        found: &[
            ("early load bare", r#"Some("bare.dll")"#),
            ("early safe load safe", r#"Some("safe.dll")"#),
            ("added load sub1", "error 126"),
        ],
    },
    Case {
        name: "application directory",
        flags: Some(LOAD_LIBRARY_SEARCH_APPLICATION_DIR),
        early: false,
        fault: None,
        found: &[
            ("early load bare", r#"Some("bare.dll")"#),
            ("users version res", "error 2"),
            ("users load res", "error 126"),
        ],
    },
    Case {
        name: "user directories",
        flags: Some(LOAD_LIBRARY_SEARCH_USER_DIRS | LOAD_LIBRARY_SEARCH_SYSTEM32),
        early: true,
        fault: None,
        found: &[
            ("early load bare", "error 126"),
            ("early load early1", r#"Some("early\\early1.dll")"#),
            ("added version sub1", r#"Some("app sub/sub1")"#),
            ("added load sub1", r#"Some("sub\\sub1.dll")"#),
            ("users load res", r#"Some("sub\\res.dll")"#),
        ],
    },
];

fn drive() {
    let scratch = Scratch::new("early-defaults");
    let image = fs::read(env::current_exe().unwrap()).unwrap();
    let files = deployment();
    let disk = scratch.path("disk");
    write(&disk.join("app.exe"), &image);
    for (path, bytes) in &files {
        write(&disk.join(path), bytes);
    }
    let product = product(&scratch, &image, &files);
    // The image adds the directory before the runtime starts, which Windows must find.
    fs::create_dir(product.with_file_name("early")).unwrap();

    for Case {
        name: case,
        flags,
        early,
        fault,
        found,
    } in CASES
    {
        let run = |exe: &Path, role: &str| {
            let mut child = Child::of(exe, "early_defaults").env(ROLE, role);
            if let Some(flags) = flags {
                child = child.env(DEFAULTS, flags.to_string());
            }
            if early {
                child = child.env(EARLY, exe.with_file_name("early"));
            }
            if let Some(fault) = fault {
                child = child.env(FAULT, format!("{fault:?}"));
            }
            child.command().current_dir(scratch.path(""));
            marked_lines(child, MARK)
        };
        let on_disk = run(&disk.join("app.exe"), "disk");
        for (name, expected) in found {
            let start = format!("{MARK}{name}: ");
            assert!(
                on_disk
                    .iter()
                    .any(|line| line.starts_with(&start) && line.ends_with(expected)),
                "{case}, {name}: {on_disk:#?}"
            );
        }
        assert_same_lines(&run(&product, "product"), &on_disk, case);
    }
}
