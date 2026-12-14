//! The bootstrap cdylib loaded in a normal process.

#![cfg(all(windows, target_arch = "x86_64"))]

#[cfg(test)]
mod basic;
#[cfg(test)]
mod cfg;
#[cfg(test)]
mod common;
#[cfg(test)]
mod failures;
#[cfg(test)]
mod foreign;
#[cfg(test)]
mod layout;
#[cfg(test)]
mod temp;
#[cfg(test)]
mod views;

#[test]
#[ignore = "the entry of this binary's child processes"]
fn child() {
    let Some(case) = velamen_testkit::child::case() else {
        return;
    };
    match case.as_str() {
        temp::CASE => temp::run_in_child(),
        foreign::CASE => foreign::run_in_child(),
        views::UNTOUCHED => views::untouched_child(),
        views::LAST_ERROR => views::last_error_child(),
        basic::LOADS => basic::loads_child(),
        basic::RELOCATES => basic::relocates_child(),
        basic::LONG_PATH => basic::long_path_child(),
        basic::RETURNS => basic::returns_child(),
        failures::UNKNOWN_MAIN => failures::unknown_main_child(),
        other => panic!("no child case {other}"),
    }
}
