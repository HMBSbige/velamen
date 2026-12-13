//! Each scenario runs twice, each in a child process: in a copy of this test binary whose
//! `DllCharacteristics` request guard, and in one that does not.
//!
//! A default build does not request guard, so the guard copy sets the image bit; that exercises
//! the policy query and `SetProcessValidCallTargets`. Build with
//! `RUSTFLAGS="-C control-flow-guard=yes"` to also run instrumented indirect calls, where an
//! unregistered thunk would fail.

#![cfg(windows)]

#[cfg(test)]
mod common;
#[cfg(test)]
mod eat;
#[cfg(test)]
mod iat;
#[cfg(test)]
#[path = "../support/loader.rs"]
#[expect(
    dead_code,
    reason = "the hook tests hold modules in guards and only look them up"
)]
mod loader;
#[cfg(test)]
mod notify;

#[cfg(test)]
use velamen_runtime::hook::control_flow_guard_enabled;
#[cfg(test)]
use velamen_testkit::child::Child;

#[cfg(test)]
velamen_testkit::child_tests! {
    child = child_process;
    eat_direct_export_with_guard => in_guard_state(true, eat::direct_export);
    eat_direct_export_without_guard => in_guard_state(false, eat::direct_export);
    eat_forwarded_export_with_guard => in_guard_state(true, eat::forwarded_export);
    eat_forwarded_export_without_guard => in_guard_state(false, eat::forwarded_export);
    iat_loaded_module_with_guard => in_guard_state(true, iat::loaded_module);
    iat_loaded_module_without_guard => in_guard_state(false, iat::loaded_module);
    iat_late_module_with_guard => in_guard_state(true, iat::late_module);
    iat_late_module_without_guard => in_guard_state(false, iat::late_module);
    iat_same_image_with_guard => in_guard_state(true, iat::same_image);
    iat_same_image_without_guard => in_guard_state(false, iat::same_image);
    iat_concurrent_install_with_guard => in_guard_state(true, iat::concurrent_install);
    iat_concurrent_install_without_guard => in_guard_state(false, iat::concurrent_install);
    iat_restore_after_unload_with_guard => in_guard_state(true, iat::restore_after_unload);
    iat_restore_after_unload_without_guard => in_guard_state(false, iat::restore_after_unload);
    iat_unloaded_modules_leave_the_set_with_guard =>
        in_guard_state(true, iat::unloaded_modules_leave_the_set);
    iat_unloaded_modules_leave_the_set_without_guard =>
        in_guard_state(false, iat::unloaded_modules_leave_the_set);
    iat_restore_spares_a_module_mapped_where_a_patched_one_was_with_guard =>
        in_guard_state(true, iat::restore_spares_a_module_mapped_where_a_patched_one_was);
    iat_restore_spares_a_module_mapped_where_a_patched_one_was_without_guard =>
        in_guard_state(false, iat::restore_spares_a_module_mapped_where_a_patched_one_was);
    iat_unbound_imports_are_left_alone_with_guard =>
        in_guard_state(true, iat::unbound_imports_are_left_alone);
    iat_unbound_imports_are_left_alone_without_guard =>
        in_guard_state(false, iat::unbound_imports_are_left_alone);
    notify_an_unloading_module_is_still_mapped_with_guard =>
        in_guard_state(true, notify::an_unloading_module_is_still_mapped);
    notify_an_unloading_module_is_still_mapped_without_guard =>
        in_guard_state(false, notify::an_unloading_module_is_still_mapped);
}

#[cfg(test)]
fn child_process(case: &str) -> Child {
    Child::with_guard(case, case.ends_with("_with_guard"))
}

#[cfg(test)]
fn in_guard_state(enabled: bool, scenario: fn()) {
    let observed = control_flow_guard_enabled().expect("querying control-flow guard failed");
    assert_eq!(
        observed, enabled,
        "the child does not have the guard state its case requests"
    );
    scenario();
}
