//! Each case runs a copy of this test binary packed as a layout-only product, so the image
//! calling the entry is the product file the runtime opens. A failed startup exits the process,
//! hence the child.

#![cfg(all(windows, target_arch = "x86_64"))]

use std::fs;

use common::{BUSINESS, product, run, slot, stderr, stdout};
use velamen_format::HEADER_LEN;
use velamen_product::locate;
use velamen_runtime::file_service::FileService;
use velamen_runtime::hook::Module;
use velamen_runtime::velamen_runtime_main;
use velamen_testkit::Scratch;

#[cfg(test)]
mod common;
#[cfg(test)]
#[path = "../support/loader.rs"]
#[expect(dead_code, reason = "the product only looks up the VC runtime")]
mod loader;
#[cfg(test)]
#[path = "../support/product.rs"]
mod product;

#[test]
#[ignore = "the entry of this binary's child processes"]
fn child() {
    let Some(case) = velamen_testkit::child::case() else {
        return;
    };
    let module = Module::current().expect("this image is loaded");
    let before = slot(&module).expect("this image does not import ReadFile");
    let value = if case == "wrong-size" {
        let mut args = product::args();
        args.size += 8;
        velamen_runtime_main(&raw const args)
    } else {
        product::start()
    };
    assert_eq!(value, 0, "{case}");
    assert!(FileService::current().is_some(), "{case}: no file service");
    let after = slot(&module).expect("the patched slot disappeared");
    assert_ne!(after, before, "{case}: the IAT was not patched");
    println!("{BUSINESS}");
}

#[test]
fn a_normal_package_installs_the_hooks_and_returns() {
    let scratch = Scratch::new("normal");
    let product = product(&scratch);
    let output = run(&product, "normal");
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout(&output).contains(BUSINESS));
}

#[test]
fn a_damaged_index_stops_before_the_business_code() {
    let scratch = Scratch::new("index");
    let product = product(&scratch);
    let mut bytes = fs::read(&product).unwrap();
    let at = index_byte(&bytes);
    bytes[at] ^= 0x01;
    fs::write(&product, bytes).unwrap();

    let output = run(&product, "normal");
    assert_eq!(output.status.code(), Some(220));
    assert!(stderr(&output).contains("The package is damaged"));
    assert!(!stdout(&output).contains(BUSINESS));
}

#[test]
fn a_truncated_index_stops_before_the_business_code() {
    let scratch = Scratch::new("truncated");
    let product = product(&scratch);
    let bytes = fs::read(&product).unwrap();
    fs::write(&product, &bytes[..index_byte(&bytes)]).unwrap();

    let output = run(&product, "normal");
    assert_eq!(output.status.code(), Some(220));
    assert!(!stdout(&output).contains(BUSINESS));
}

#[cfg(test)]
fn index_byte(product: &[u8]) -> usize {
    let located = locate(product).unwrap();
    usize::try_from(located.descriptor.package_offset + HEADER_LEN as u64 + 10).unwrap()
}

#[test]
fn an_argument_block_of_another_size_stops_as_a_runtime_failure() {
    let scratch = Scratch::new("size");
    let product = product(&scratch);
    let output = run(&product, "wrong-size");
    let report = stderr(&output);
    assert_eq!(output.status.code(), Some(220), "{report}");
    assert!(report.contains("The runtime could not start."), "{report}");
    assert!(!report.contains("damaged"), "{report}");
    assert!(!stdout(&output).contains(BUSINESS));
}
