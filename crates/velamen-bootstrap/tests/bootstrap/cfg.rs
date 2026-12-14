use std::path::Path;
use std::process::{Command, Output};

use velamen_bootstrap::{BootstrapError, FLAG_FORCE_REBASE, FLAG_TEST_CFG_FAILURE};
use velamen_testkit::Scratch;

use crate::common;

#[test]
fn a_cfg_process_runs_the_cpp_inner() {
    let artifacts = common::test_artifacts();
    let (Some(inner), Some(host)) = (&artifacts.cpp_inner, &artifacts.cfg_host) else {
        common::skip("the C++ fixtures could not be built");
        return;
    };
    run_host(host, inner, &artifacts.bootstrap, 0);
}

#[test]
fn a_cfg_process_runs_the_rust_inner() {
    let artifacts = common::test_artifacts();
    let Some(host) = &artifacts.cfg_host else {
        common::skip("the CFG host could not be built");
        return;
    };
    run_host(host, &artifacts.rust_inner_path, &artifacts.bootstrap, 0);
}

#[test]
fn a_cfg_process_relocates_the_cpp_inner() {
    let artifacts = common::test_artifacts();
    let (Some(inner), Some(host)) = (&artifacts.cpp_inner, &artifacts.cfg_host) else {
        common::skip("the C++ fixtures could not be built");
        return;
    };
    run_host(host, inner, &artifacts.bootstrap, FLAG_FORCE_REBASE);
}

/// The host's temporary directory goes once it has exited, with the placeholder directory of
/// the module it loaded.
fn host_output(host: &Path, inner: &Path, bootstrap: &Path, flags: u32) -> Output {
    let temp = Scratch::new("cfg-host-temp");
    Command::new(host)
        .arg(inner)
        .arg(bootstrap)
        .arg(flags.to_string())
        .env("TEMP", &*temp)
        .env("TMP", &*temp)
        .output()
        .expect("the CFG host must start")
}

fn run_host(host: &Path, inner: &Path, bootstrap: &Path, flags: u32) {
    let output = host_output(host, inner, bootstrap, flags);
    assert!(
        output.status.success(),
        "CFG host failed with {}:\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("cfg=1"),
        "the host must run with CFG enabled: {stdout}"
    );
}

#[test]
fn a_cfg_failure_rolls_the_partially_marked_module_back() {
    let artifacts = common::test_artifacts();
    let (Some(inner), Some(host)) = (&artifacts.cpp_inner, &artifacts.cfg_host) else {
        common::skip("the C++ fixtures could not be built");
        return;
    };
    let output = host_output(host, inner, &artifacts.bootstrap, FLAG_TEST_CFG_FAILURE);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !output.status.success(),
        "the injected CFG failure must be reported: {stdout}"
    );
    assert!(
        stdout.contains("cfg=1"),
        "the host must run with CFG enabled: {stdout}"
    );
    assert!(
        stdout.contains(&format!("result={}", BootstrapError::CfgFailed.code())),
        "the bootstrap must report the CFG failure: {stdout}"
    );
    assert!(
        stdout.contains("base=0"),
        "the failed module must not be left mapped: {stdout}"
    );
}
