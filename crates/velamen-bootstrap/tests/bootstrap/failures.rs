use velamen_bootstrap::{BootstrapError, FLAG_TEST_FIXED_RETURN, FLAG_TEST_SHORT_VIEW};

use crate::common;

pub(crate) const UNKNOWN_MAIN: &str = "failures_unknown_main";

#[test]
fn a_malformed_inner_image_is_rejected_before_loading() {
    let artifacts = common::test_artifacts();
    let outcome = common::call(&artifacts.rust_inner[..64], "bad.dll", 0);
    assert_eq!(outcome.value, BootstrapError::InvalidInnerImage.code());
}

#[test]
fn a_short_view_is_reported_as_a_fill_failure() {
    let artifacts = common::test_artifacts();
    let outcome = common::call(&artifacts.rust_inner, "short.dll", FLAG_TEST_SHORT_VIEW);
    assert_eq!(
        outcome.value,
        BootstrapError::FillViewTooSmall.code(),
        "the truncated view must fail the fill; got {:#x}",
        outcome.value
    );
}

#[test]
fn a_main_image_the_loader_does_not_know_is_accepted() {
    common::run_in_child(UNKNOWN_MAIN);
}

pub(crate) fn unknown_main_child() {
    let (function, inner) = common::child_artifacts();
    let main = common::fake_main_image();
    let outcome = common::invoke(
        function,
        &inner,
        "inner_rust.dll",
        FLAG_TEST_FIXED_RETURN,
        main.as_ptr().addr(),
    );
    assert_eq!(outcome.value, 0x5A5A_1234, "{:#x}", outcome.value);
}

#[test]
fn an_inner_whose_headers_cannot_form_a_placeholder_is_rejected() {
    let artifacts = common::test_artifacts();
    let mut inner = artifacts.rust_inner.clone();
    let file_alignment = common::nt_offset(&inner) + 24 + 36;
    // Larger than the placeholder's one 0x200-byte raw section.
    common::put(&mut inner, file_alignment, &0x1000u32.to_le_bytes());
    let outcome = common::call(&inner, "shape.dll", 0);
    assert_eq!(outcome.value, BootstrapError::PlaceholderShape.code());
}

#[test]
fn a_flag_no_build_honours_is_rejected() {
    let artifacts = common::test_artifacts();
    let outcome = common::call(&artifacts.rust_inner, "flag.dll", 1 << 2);
    assert_eq!(outcome.value, BootstrapError::InvalidArgs.code());
}

#[test]
fn a_logical_name_that_win32_would_change_is_rejected() {
    let artifacts = common::test_artifacts();
    for logical in [
        "inner.dll.",
        "inner.dll ",
        "sub.\\inner.dll",
        "..\\inner.dll",
    ] {
        let outcome = common::call(&artifacts.rust_inner, logical, 0);
        assert_eq!(
            outcome.value,
            BootstrapError::InvalidLogicalName.code(),
            "{logical:?}"
        );
    }
}
