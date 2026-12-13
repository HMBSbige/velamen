use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use velamen_runtime::hook::{ImportTarget, Module, iat};
use velamen_testkit::Scratch;
use velamen_testkit::child::Child;

pub(crate) const BUSINESS: &str = "business code ran";

const READ_FILE_MODULES: [&str; 5] = [
    "kernel32",
    "kernelbase",
    "api-ms-win-core-file-l1-1-0",
    "api-ms-win-core-file-l1-2-0",
    "api-ms-win-core-file-l1-2-1",
];

fn noop() {}

/// A product of this test binary with an ordinary data file.
pub(crate) fn product(scratch: &Scratch) -> PathBuf {
    let image = fs::read(std::env::current_exe().unwrap()).unwrap();
    let data = ("data.txt".to_owned(), b"ordinary data".to_vec());
    crate::product::product(scratch, &image, &[data])
}

pub(crate) fn run(product: &Path, case: &str) -> Output {
    let mut child = Child::of(product, case);
    child.command().current_dir(product.parent().unwrap());
    child.output()
}

pub(crate) fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub(crate) fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

pub(crate) fn slot(module: &Module) -> Option<*const ()> {
    READ_FILE_MODULES.iter().find_map(|name| {
        // SAFETY: the target only locates the slot and is never installed.
        let target = unsafe { ImportTarget::new(name, "ReadFile", noop as *const ()) }.ok()?;
        iat::locate(module, &target).map(|slot| slot.value())
    })
}
