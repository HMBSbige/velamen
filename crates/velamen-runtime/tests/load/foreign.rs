//! A module Windows would load from a placeholder directory that the runtime did not fill runs
//! no code: what another process puts there between the placeholder's write and its load, or
//! where a link sends the directory, fails the load as a damaged image.

use std::env;
use std::ffi::c_void;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use velamen_runtime::load::{LoadError, PlaceholderSet, install};
use velamen_testkit::Scratch;
use velamen_testkit::child::Child;
use velamen_testkit::pe::move_tls_callbacks;
use windows_sys::Win32::Foundation::{ERROR_BAD_EXE_FORMAT, FreeLibrary};
use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};

use super::common::build_dll;
use crate::loader::Library;

pub(crate) const UNUSABLE: &str = "foreign_unusable";
const REAL_PATH: &str = "VELAMEN_TEST_FOREIGN_REAL";
const FOREIGN_PATH: &str = "VELAMEN_TEST_FOREIGN_MODULE";
const TARGET_PATH: &str = "VELAMEN_TEST_FOREIGN_TARGET";

const RAN: [&str; 4] = [
    "VELAMEN_TEST_FOREIGN_MAIN",
    "VELAMEN_TEST_FOREIGN_TLS",
    "VELAMEN_TEST_FOREIGN_INIT",
    "VELAMEN_TEST_FOREIGN_IMPORTER",
];

const REAL: &str = r#"
#[unsafe(no_mangle)]
pub extern "system" fn answer() -> i32 {
    42
}
"#;

/// Imports a module that neither the package nor Windows has.
const IMPORTER: &str = r#"
#[link(name = "velamen_planted", kind = "raw-dylib")]
unsafe extern "system" {
    fn planted() -> i32;
}

#[unsafe(no_mangle)]
pub extern "system" fn answer() -> i32 {
    unsafe { planted() }
}
"#;

const FOREIGN: &str = r#"
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {
    if reason == 1 {
        unsafe { std::env::set_var("VELAMEN_TEST_FOREIGN_MAIN", "ran") };
    }
    1
}

unsafe extern "system" fn on_tls(_: *mut u8, reason: u32, _: *mut u8) {
    if reason == 1 {
        unsafe { std::env::set_var("VELAMEN_TEST_FOREIGN_TLS", "ran") };
    }
}

#[unsafe(link_section = ".CRT$XLB")]
#[used]
static TLS_CALLBACK: unsafe extern "system" fn(*mut u8, u32, *mut u8) = on_tls;

extern "C" fn initialize() {
    unsafe { std::env::set_var("VELAMEN_TEST_FOREIGN_INIT", "ran") };
}

/// A static initializer, which the CRT runs before `DllMain`.
#[unsafe(link_section = ".CRT$XCU")]
#[used]
static INITIALIZER: extern "C" fn() = initialize;

#[unsafe(no_mangle)]
pub extern "system" fn answer() -> i32 {
    7
}

#[unsafe(no_mangle)]
pub extern "system" fn planted() -> i32 {
    7
}
"#;

const FOREIGN_IMPORTER: &str = r#"
#[link(name = "velamen_planted", kind = "raw-dylib")]
unsafe extern "system" {
    fn planted() -> i32;
}

#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub extern "system" fn DllMain(_: *mut u8, reason: u32, _: *mut u8) -> i32 {
    if reason == 1 {
        unsafe { std::env::set_var("VELAMEN_TEST_FOREIGN_IMPORTER", "ran") };
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn answer() -> i32 {
    unsafe { planted() }
}
"#;

/// Without an entry point or the CRT: nothing of it runs when it loads.
const ENTRYLESS: &str = r#"
#![no_std]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
pub extern "system" fn answer() -> i32 {
    7
}
"#;

#[test]
fn a_file_put_in_place_of_a_placeholder_does_not_run() {
    let (_real_scratch, real) = build_dll("foreign-real", REAL, &[]);
    let (_foreign_scratch, foreign) = build_dll("foreign", FOREIGN, &[]);
    refused(&real, |placeholder| {
        fs::copy(&foreign, placeholder).expect("replacing the placeholder failed");
    });
}

/// The foreign modules run all the code the other tests look for when nothing stops them.
#[test]
fn the_foreign_modules_run_their_code_from_another_directory() {
    let _lock = super::load_lock();
    let (scratch, importer) = foreign_pair();
    drop(Library::load_searching(&importer));
    let ran: Vec<_> = RAN
        .iter()
        .filter(|name| env::var_os(name).is_some())
        .collect();
    for variable in RAN {
        // SAFETY: the load lock keeps the other tests that load modules from running.
        unsafe { env::remove_var(variable) };
    }
    assert_eq!(ran.len(), RAN.len(), "only {ran:?} ran");
    drop(scratch);
}

#[test]
fn a_hard_link_put_in_place_of_a_placeholder_does_not_run() {
    let (_real_scratch, real) = build_dll("foreign-real", REAL, &[]);
    let (_foreign_scratch, foreign) = build_dll("foreign", FOREIGN, &[]);
    refused(&real, |placeholder| {
        fs::remove_file(placeholder).expect("removing the placeholder failed");
        fs::hard_link(&foreign, placeholder).expect("linking the placeholder failed");
    });
}

#[test]
fn a_foreign_module_and_its_dependency_behind_a_junction_do_not_run() {
    let (_real_scratch, real) = build_dll("foreign-real", REAL, &[]);
    let (scratch, importer) = foreign_pair();
    refused(&real, |placeholder| {
        let target = scratch.path("linked");
        junction_to(placeholder, &target, &importer);
        let planted = importer.with_file_name("velamen_planted.dll");
        fs::copy(planted, target.join("velamen_planted.dll")).unwrap();
    });
}

fn foreign_pair() -> (Scratch, PathBuf) {
    let (scratch, importer) = build_dll("foreign-importer", FOREIGN_IMPORTER, &[]);
    let (_foreign_scratch, foreign) = build_dll("foreign", FOREIGN, &[]);
    fs::copy(foreign, importer.with_file_name("velamen_planted.dll")).unwrap();
    (scratch, importer)
}

#[test]
fn a_dependency_put_beside_a_placeholder_does_not_run() {
    let (_real_scratch, real) = build_dll("foreign-importer", IMPORTER, &[]);
    let (_foreign_scratch, foreign) = build_dll("foreign", FOREIGN, &[]);
    refused(&real, |placeholder| {
        let beside = placeholder.with_file_name("velamen_planted.dll");
        fs::copy(&foreign, beside).expect("putting the dependency beside failed");
    });
}

#[test]
fn a_placeholder_directory_a_junction_replaced_does_not_run() {
    let (_real_scratch, real) = build_dll("foreign-real", REAL, &[]);
    let (foreign_scratch, foreign) = build_dll("foreign", FOREIGN, &[]);
    refused(&real, |placeholder| {
        junction_to(placeholder, &foreign_scratch.path("linked"), &foreign);
    });
}

#[test]
fn a_module_without_code_behind_a_junction_does_not_load() {
    let (_real_scratch, real) = build_dll("foreign-real", REAL, &[]);
    let (foreign_scratch, foreign) = build_dll(
        "foreign-entryless",
        ENTRYLESS,
        &[
            "-C",
            "panic=abort",
            "-C",
            "link-arg=/NOENTRY",
            "-C",
            "link-arg=/NODEFAULTLIB",
        ],
    );
    refused(&real, |placeholder| {
        junction_to(placeholder, &foreign_scratch.path("linked"), &foreign);
    });
}

/// A module that a link puts in place of the placeholder directory, whose TLS callbacks are
/// outside it where nothing written inside it empties them, ends the process with the report
/// of a module that failed to load, before Windows calls them.
#[test]
fn a_module_whose_code_cannot_be_disabled_ends_the_start_with_the_report() {
    let (_real_scratch, real) = build_dll("foreign-real", REAL, &[]);
    let (foreign_scratch, foreign) = build_dll("foreign", FOREIGN, &[]);
    let output = Child::new(UNUSABLE)
        .env(REAL_PATH, &real)
        .env(FOREIGN_PATH, &foreign)
        .env(TARGET_PATH, foreign_scratch.path("linked"))
        .output();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(221), "{stderr}");
    assert!(
        stderr.contains("The application cannot start. A packaged DLL failed to load.\n")
            && stderr.contains("a.dll: Windows maps another file than the placeholder"),
        "{stderr}"
    );
}

static CALLBACKS: [Option<unsafe extern "system" fn(*mut c_void, u32, *mut c_void)>; 2] =
    [Some(ran), None];

unsafe extern "system" fn ran(_: *mut c_void, _: u32, _: *mut c_void) {
    // SAFETY: GetCurrentProcess has no preconditions.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: the pseudo handle names this process, which may end itself.
    unsafe { TerminateProcess(process, 77) };
}

pub(crate) fn unusable_child() {
    let path = |name| PathBuf::from(env::var_os(name).unwrap());
    install().expect("installing the NtMapViewOfSection hook failed");
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let placeholder = placeholders
        .add(Path::new("a.dll"), &path(REAL_PATH))
        .expect("creating the placeholder failed");
    let mut image = fs::read(path(FOREIGN_PATH)).unwrap();
    move_tls_callbacks(&mut image, CALLBACKS.as_ptr() as u64);
    let target = path(TARGET_PATH);
    let module = target.with_file_name("unusable.dll");
    fs::write(&module, image).unwrap();
    junction_to(&placeholder, &target, &module);
    let loaded = placeholders.load(Path::new("a.dll"));
    panic!("the process went on: {loaded:?}");
}

/// A directory of the application's own whose name has the form of a placeholder directory of
/// this process is no placeholder directory: its modules load as from any directory.
#[test]
fn a_directory_named_as_a_placeholder_directory_loads_its_modules() {
    let _lock = super::load_lock();
    install().expect("installing the NtMapViewOfSection hook failed");
    let (scratch, real) = build_dll("foreign-named", REAL, &[]);
    let pid = std::process::id();
    for name in [
        format!("velamen-{pid}-0123456789abcdef"),
        format!("VELAMEN-{pid}-FEDCBA9876543210"),
    ] {
        let module = scratch.dir(&name).join("plugin.dll");
        fs::copy(&real, &module).expect("copying the module failed");
        let path: Vec<u16> = module.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: the path is NUL-terminated.
        let loaded = unsafe { LoadLibraryW(path.as_ptr()) };
        assert!(
            !loaded.is_null(),
            "{name}: {}",
            std::io::Error::last_os_error()
        );
        // SAFETY: the load reference is released once.
        unsafe { FreeLibrary(loaded) };
    }
}

fn refused(real: &Path, swap: impl FnOnce(&Path)) {
    let _lock = super::load_lock();
    install().expect("installing the NtMapViewOfSection hook failed");
    for variable in RAN {
        // SAFETY: the load lock keeps the other tests that load modules from running.
        unsafe { env::remove_var(variable) };
    }
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let placeholder = placeholders
        .add(Path::new("a.dll"), real)
        .expect("creating the placeholder failed");
    swap(&placeholder);
    let loaded = placeholders.load(Path::new("a.dll"));
    let ran: Vec<_> = RAN
        .iter()
        .filter(|name| env::var_os(name).is_some())
        .collect();
    if let Ok(module) = loaded {
        // SAFETY: the load reference is released once.
        unsafe { FreeLibrary(module) };
        panic!("the foreign module loaded; code that ran: {ran:?}");
    }
    assert!(ran.is_empty(), "the foreign module ran {ran:?}");
    assert!(
        matches!(&loaded, Err(LoadError::Load(error))
            if error.raw_os_error() == Some(ERROR_BAD_EXE_FORMAT.cast_signed())),
        "{loaded:?}"
    );
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
}

fn junction_to(placeholder: &Path, target: &Path, module: &Path) {
    let directory = placeholder.parent().expect("a placeholder has a directory");
    fs::create_dir(target).expect("creating the junction target failed");
    fs::copy(module, target.join(placeholder.file_name().unwrap())).unwrap();
    fs::rename(directory, directory.with_extension("moved")).expect("moving the directory failed");
    velamen_testkit::link_dir(target, directory);
}
