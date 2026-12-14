use velamen_bootstrap::{BootstrapError, FLAG_FORCE_REBASE, FLAG_TEST_FIXED_RETURN};
use velamen_testkit::samples;

use crate::common;

pub(crate) const LOADS: &str = "basic_loads";
pub(crate) const RELOCATES: &str = "basic_relocates";
pub(crate) const LONG_PATH: &str = "basic_long_path";
pub(crate) const RETURNS: &str = "basic_returns";

#[test]
fn the_rust_inner_passes_every_loader_check() {
    common::run_in_child(LOADS);
}

pub(crate) fn loads_child() {
    let (function, inner) = common::child_artifacts();
    let outcome = common::invoke(
        function,
        &inner,
        "inner_rust.dll",
        0,
        common::main_image_base(),
    );
    assert_eq!(
        outcome.value, 0,
        "inner self-check bitmask {:#x}; loaded at {:#x}",
        outcome.value, outcome.inner_base
    );
    assert_ne!(outcome.inner_base, 0);
}

#[test]
fn the_inner_is_relocated_when_its_preferred_base_is_not_used() {
    common::run_in_child(RELOCATES);
}

pub(crate) fn relocates_child() {
    let (function, inner) = common::child_artifacts();
    let preferred = image_base(&inner);
    let outcome = common::invoke(
        function,
        &inner,
        "inner_rust.dll",
        FLAG_FORCE_REBASE,
        common::main_image_base(),
    );
    assert_eq!(
        outcome.value, 0,
        "inner self-check bitmask {:#x}; loaded at {:#x}, preferred {preferred:#x}",
        outcome.value, outcome.inner_base
    );
    assert_ne!(
        u64::try_from(outcome.inner_base).unwrap(),
        preferred,
        "the forced rebase must move the image away from its preferred base"
    );
}

#[test]
fn a_placeholder_path_over_max_path_loads() {
    common::run_in_child(LONG_PATH);
}

pub(crate) fn long_path_child() {
    let (function, inner) = common::child_artifacts();
    let logical = format!("{}\\{}\\file.dll", "a".repeat(200), "b".repeat(200));
    let outcome = common::invoke(function, &inner, &logical, 0, common::main_image_base());
    assert_eq!(
        outcome.value, 0,
        "inner self-check bitmask {:#x} (win32 {})",
        outcome.value, outcome.last_error
    );
}

#[test]
#[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
fn the_real_driver_sample_is_filled_and_then_reports_the_missing_export() {
    let sample = samples::read("x64/driver/net10.0/plugin.dll");
    assert!(
        common::preload(&samples::require("x64/driver/net10.0/plugin_core.dll")),
        "preloading the driver sample's plugin_core.dll failed"
    );
    let outcome = common::call(&sample, "plugin.dll", 0);
    assert_eq!(
        outcome.value,
        BootstrapError::ExportMissing.code(),
        "the sample must load and fill, then fail only at the missing export; got {:#x} (win32 {})",
        outcome.value,
        outcome.last_error
    );
}

fn image_base(bytes: &[u8]) -> u64 {
    common::u64_at(bytes, common::nt_offset(bytes) + 24 + 24)
}

#[test]
fn the_inner_return_value_is_forwarded() {
    common::run_in_child(RETURNS);
}

pub(crate) fn returns_child() {
    let (function, inner) = common::child_artifacts();
    let outcome = common::invoke(
        function,
        &inner,
        "return.dll",
        FLAG_TEST_FIXED_RETURN,
        common::main_image_base(),
    );
    assert_eq!(
        outcome.value, 0x5A5A_1234,
        "the bootstrap must return the inner module's value unchanged"
    );
}
