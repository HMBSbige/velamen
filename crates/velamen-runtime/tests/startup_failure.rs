//! The startup failure report seen from outside the process.

#![cfg(windows)]

use std::io::{self, Write};
use std::path::Path;
use std::process::Output;

use velamen_format::FormatError;
use velamen_runtime::{
    PackageFile, Region, StartupFailure, Subsystem, open_backing, report_startup_failure,
};
use velamen_testkit::child::{self, Child};

const BUSINESS: &str = "business code ran";
const DETACH: &str = "a detach callback ran";

/// Says so when a TLS callback of this image runs the thread's destructors, as for
/// `DLL_PROCESS_DETACH`: a failure ends the process without detach callbacks.
struct OnDetach;

impl Drop for OnDetach {
    fn drop(&mut self) {
        let _ = io::stdout().write_all(DETACH.as_bytes());
    }
}

thread_local! {
    static ON_DETACH: OnDetach = const { OnDetach };
}

#[test]
#[ignore = "the entry of this binary's child processes"]
fn child() {
    let Some(case) = child::case() else {
        return;
    };
    ON_DETACH.with(|_| {});
    let failure = match case.as_str() {
        "package" => {
            let not_a_package = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
            PackageFile::load(open_backing(&not_a_package).unwrap(), Region::At(0))
                .err()
                .map(|error| (StartupFailure::PackageCorrupt, error.to_string()))
        }
        "module" => Some((
            StartupFailure::ModuleLoad,
            "engine.dll: the module's initialization failed".to_owned(),
        )),
        "none" => None,
        _ => panic!("unknown case {case}"),
    };
    if let Some((failure, detail)) = failure {
        report_startup_failure(failure, Subsystem::Console, detail);
    }
    println!("{BUSINESS}");
}

#[cfg(test)]
fn run(case: &str, configure: impl FnOnce(&mut Child)) -> Output {
    let mut child = Child::new(case);
    configure(&mut child);
    let output = child.output();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains(BUSINESS), "{case}: the business code ran");
    assert!(!stdout.contains(DETACH), "{case}: {DETACH}");
    output
}

#[cfg(test)]
fn stderr(output: &Output) -> &str {
    str::from_utf8(&output.stderr).unwrap()
}

#[test]
fn a_damaged_package_stops_with_its_exit_code_and_one_message() {
    let output = run("package", |_| {});
    assert_eq!(output.status.code(), Some(220));
    assert_eq!(
        stderr(&output),
        format!(
            "The application cannot start. The package is damaged or failed verification.\n{}\n",
            FormatError::BadMagic
        )
    );
}

#[test]
fn a_module_failure_stops_with_its_own_exit_code() {
    let output = run("module", |_| {});
    assert_eq!(output.status.code(), Some(221));
    assert_eq!(
        stderr(&output),
        "The application cannot start. A packaged DLL failed to load.\n\
         engine.dll: the module's initialization failed\n"
    );
}

#[test]
fn a_broken_stderr_changes_neither_the_exit_code_nor_the_outcome() {
    let (reader, writer) = io::pipe().unwrap();
    drop(reader);
    let output = run("module", |child| {
        child.command().stderr(writer);
    });
    // A panic would exit with 101.
    assert_eq!(output.status.code(), Some(221));
}

#[test]
fn without_a_failure_the_business_code_runs() {
    let output = Child::new("none").output();
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains(BUSINESS));
    // The detach callbacks run, so their absence after a failure means something.
    assert!(stdout.contains(DETACH));
    assert_eq!(stderr(&output), "");
}
