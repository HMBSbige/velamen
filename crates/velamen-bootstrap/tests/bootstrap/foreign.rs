//! An inner module Windows would load from the placeholder directory that the bootstrap did not
//! fill runs no code: what another process puts there between the placeholder's write and its
//! load, or where a link sends the directory, fails the request as a damaged image.

use std::env;
use std::ffi::{OsString, c_void};
use std::fs;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::process::Command;

use velamen_bootstrap::BootstrapError;
use velamen_testkit::Scratch;
use velamen_testkit::child::Child;
use velamen_testkit::pe::move_tls_callbacks;
use windows_sys::Win32::Foundation::ERROR_BAD_EXE_FORMAT;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};

use crate::common;

pub(crate) const CASE: &str = "foreign";
const FOREIGN: &str = "VELAMEN_TEST_FOREIGN";
/// `file` or `directory`: what the callback puts the foreign module in place of; `callbacks`
/// as `directory`, with the module's TLS callbacks in this binary.
const REPLACED: &str = "VELAMEN_TEST_REPLACED";
const RAN: [&str; 2] = ["VELAMEN_TEST_FOREIGN_MAIN", "VELAMEN_TEST_FOREIGN_TLS"];

const FOREIGN_SOURCE: &str = r#"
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

#[unsafe(no_mangle)]
pub extern "system" fn velamen_runtime_main(_: *const u8) -> u32 {
    7
}
"#;

#[test]
fn a_file_put_in_place_of_the_placeholder_does_not_run() {
    refused("file");
}

#[test]
fn a_placeholder_directory_a_junction_replaced_does_not_run() {
    refused("directory");
}

/// A module whose TLS callbacks are outside it, where nothing written inside it empties them,
/// ends the process with the report of a runtime that cannot start, before Windows calls them.
#[test]
fn a_module_whose_code_cannot_be_disabled_ends_the_start_with_the_report() {
    ends_with_the_report(Child::new(CASE));
}

/// A GUI program gets no error box while Windows loads modules, but the report on its stderr.
#[test]
fn a_gui_program_whose_module_cannot_be_disabled_gets_the_report_on_stderr() {
    ends_with_the_report(Child::gui(CASE));
}

fn ends_with_the_report(child: Child) {
    let (_scratch, child) = configured(child, "callbacks");
    let output = child.output();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(220), "{stderr}");
    let report = format!(
        "Velamen: the product could not start its runtime (0x{:08X})",
        BootstrapError::ForeignImage.code()
    );
    assert!(stderr.contains(&report), "{stderr}");
}

fn refused(replaced: &str) {
    let (_scratch, child) = configured(Child::new(CASE), replaced);
    child.run();
}

fn configured(child: Child, replaced: &str) -> (Scratch, Child) {
    let scratch = Scratch::new(&format!("foreign-{replaced}"));
    let foreign = build_foreign(&scratch);
    let child = common::with_artifacts(child, &scratch.dir("temp"))
        .env(FOREIGN, &foreign)
        .env(REPLACED, replaced);
    (scratch, child)
}

static CALLBACKS: [Option<unsafe extern "system" fn(*mut c_void, u32, *mut c_void)>; 2] =
    [Some(ran), None];

unsafe extern "system" fn ran(_: *mut c_void, _: u32, _: *mut c_void) {
    // SAFETY: GetCurrentProcess has no preconditions.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: the pseudo handle names this process, which may end itself.
    unsafe { TerminateProcess(process, 77) };
}

pub(crate) fn run_in_child() {
    let (function, inner) = common::child_artifacts();
    let on_write: unsafe extern "system" fn(*const u16) = replace;
    // SAFETY: no other thread of this child reads or writes the environment.
    unsafe { env::set_var("VELAMEN_TEST_ON_WRITE", (on_write as usize).to_string()) };
    let outcome = common::invoke(
        function,
        &inner,
        "sub\\inner_rust.dll",
        0,
        common::main_image_base(),
    );
    let ran: Vec<_> = RAN
        .iter()
        .filter(|name| env::var_os(name).is_some())
        .collect();
    assert!(ran.is_empty(), "the foreign module ran {ran:?}");
    assert_eq!(
        (outcome.value, outcome.last_error),
        (BootstrapError::ForeignImage.code(), ERROR_BAD_EXE_FORMAT),
        "got {:#x} (win32 {})",
        outcome.value,
        outcome.last_error
    );
}

/// The bootstrap's callback once it has written the placeholder at `path`.
unsafe extern "system" fn replace(path: *const u16) {
    let length = (0..32_768)
        // SAFETY: the bootstrap passes a NUL-terminated path.
        .take_while(|&index| unsafe { path.wrapping_add(index).read() } != 0)
        .count();
    // SAFETY: the `length` units before the terminator are readable.
    let units = unsafe { std::slice::from_raw_parts(path, length) };
    let placeholder = PathBuf::from(OsString::from_wide(units));
    let foreign = PathBuf::from(env::var_os(FOREIGN).unwrap());
    if env::var(REPLACED).as_deref() == Ok("file") {
        fs::copy(&foreign, &placeholder).expect("replacing the placeholder failed");
        return;
    }
    // `<temp>\velamen-<pid>-<nonce>\sub\inner_rust.dll`
    let directory = placeholder.ancestors().nth(2).unwrap();
    let target = foreign.with_file_name("linked");
    let relative = placeholder.strip_prefix(directory).unwrap();
    fs::create_dir_all(target.join(relative).parent().unwrap()).unwrap();
    let mut image = fs::read(&foreign).unwrap();
    if env::var(REPLACED).as_deref() == Ok("callbacks") {
        move_tls_callbacks(&mut image, CALLBACKS.as_ptr() as u64);
    }
    fs::write(target.join(relative), image).unwrap();
    fs::rename(directory, directory.with_extension("moved")).expect("moving the directory failed");
    velamen_testkit::link_dir(&target, directory);
}

fn build_foreign(scratch: &Scratch) -> PathBuf {
    let source = scratch.write("foreign.rs", FOREIGN_SOURCE.as_bytes());
    let dll = scratch.path("foreign.dll");
    let output = Command::new(common::rustc())
        .args(["--edition", "2024", "--crate-type", "cdylib", "-C"])
        .arg("target-feature=+crt-static")
        .arg("-o")
        .arg(&dll)
        .arg(&source)
        .output()
        .expect("running rustc failed");
    assert!(
        output.status.success(),
        "rustc could not build the foreign module: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    dll
}
