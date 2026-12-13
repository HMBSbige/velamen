//! xtask's `samples` commands, run as the built program.

#![cfg(windows)]

use std::ffi::OsStr;
use std::path::Path;
use std::process::{Command, Output};

#[cfg(test)]
mod candidate;
#[cfg(test)]
mod output;

#[cfg(test)]
fn scratch(test: &str) -> velamen_testkit::Scratch {
    velamen_testkit::Scratch::new_in(Path::new(env!("CARGO_TARGET_TMPDIR")), test)
}

#[cfg(test)]
fn xtask(target: &Path, args: &[&OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(args)
        .env("CARGO_TARGET_DIR", target)
        .output()
        .unwrap()
}
