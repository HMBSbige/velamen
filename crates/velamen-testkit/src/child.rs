//! Runs a test case in a child process of the test binary, for cases that change process-wide
//! state or end the process. The binary's `child` entry is `#[ignore]`d so that it never runs
//! in the parent.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use velamen_pe::{DllCharacteristics, PeFile, Subsystem};

use crate::Scratch;

const CASE: &str = "VELAMEN_TEST_CHILD";

/// The case this process runs as a child, or `None` in the parent.
pub fn case() -> Option<String> {
    env::var(CASE).ok()
}

/// A child process that runs one case of a test binary. Its temporary directory is its own and
/// goes with what it leaves there once it has exited: a child that fails fast, or that still
/// holds a module it loaded from there, cannot remove that itself.
#[derive(Debug)]
#[must_use]
pub struct Child {
    case: String,
    command: Command,
    copy: Option<PathBuf>,
    _temp: Scratch,
}

impl Child {
    /// This test binary, running `case`.
    pub fn new(case: &str) -> Self {
        Self::of(&env::current_exe().unwrap(), case)
    }

    /// `exe`, a copy of this test binary or a product packed from it, running `case`.
    pub fn of(exe: &Path, case: &str) -> Self {
        let temp = Scratch::new("child-temp");
        let mut command = Command::new(exe);
        command
            .args(["--ignored", "--exact", "child", "--nocapture"])
            .env(CASE, case)
            .env("TEMP", &*temp)
            .env("TMP", &*temp)
            .stdin(Stdio::null());
        Self {
            case: case.to_owned(),
            command,
            copy: None,
            _temp: temp,
        }
    }

    /// A copy of this test binary that does or does not request control-flow guard, so that
    /// Windows starts the child with that policy, running `case`.
    pub fn with_guard(case: &str, guard: bool) -> Self {
        let label = if guard { "guard" } else { "noguard" };
        Self::patched(case, label, |image, at| {
            let field = image[at..].first_chunk_mut().unwrap();
            let current = u16::from_le_bytes(*field);
            let requested = if guard {
                current | DllCharacteristics::GUARD_CF.0
            } else {
                current & !DllCharacteristics::GUARD_CF.0
            };
            *field = requested.to_le_bytes();
        })
    }

    /// A copy of this test binary for the Windows GUI subsystem, which Windows starts without a
    /// console of its own, running `case`.
    pub fn gui(case: &str) -> Self {
        Self::patched(case, "gui", |image, at| {
            // `Subsystem` precedes `DllCharacteristics`.
            image[at - 2..at].copy_from_slice(&Subsystem::WINDOWS_GUI.0.to_le_bytes());
        })
    }

    /// A copy of this test binary that `patch` changed, given the offset of its
    /// `DllCharacteristics`, running `case`.
    fn patched(case: &str, label: &str, patch: impl FnOnce(&mut Vec<u8>, usize)) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let mut image = fs::read(env::current_exe().unwrap()).unwrap();
        let at = PeFile::parse(&image)
            .unwrap()
            .header_offsets()
            .dll_characteristics();
        patch(&mut image, at);
        let copy = env::temp_dir().join(format!(
            "velamen-child-{label}-{}-{}.exe",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&copy, image).unwrap();
        let mut child = Self::of(&copy, case);
        child.copy = Some(copy);
        child
    }

    /// Sets an environment variable of the child.
    pub fn env(mut self, key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> Self {
        self.command.env(key, value);
        self
    }

    /// The command, for anything else the child needs.
    pub fn command(&mut self) -> &mut Command {
        &mut self.command
    }

    /// Runs the child to its end.
    pub fn output(mut self) -> Output {
        self.command.output().unwrap()
    }

    /// Runs the child and checks that its case ran and passed.
    pub fn run(mut self) -> Output {
        let output = self.command.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        // libtest also succeeds when the filter matched no test.
        assert!(
            output.status.success() && stdout.contains("test result: ok. 1 passed;"),
            "the child running {} failed with {}\nstdout:\n{stdout}\nstderr:\n{}",
            self.case,
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if let Some(copy) = &self.copy {
            let _ = fs::remove_file(copy);
        }
    }
}

/// Declares the `child` test entry of a test binary and, for each `case => expression;`, a
/// test that evaluates `expression` in a child process of its own. Attributes before a case,
/// such as `#[ignore = "…"]`, apply to its test. A leading `child = function;` names the
/// function that makes the [`Child`] for a case's name; it is [`Child::new`] otherwise.
#[macro_export]
macro_rules! child_tests {
    ($($(#[$attribute:meta])* $case:ident => $run:expr;)+) => {
        $crate::child_tests! {
            child = $crate::child::Child::new;
            $($(#[$attribute])* $case => $run;)+
        }
    };
    (child = $child:expr; $($(#[$attribute:meta])* $case:ident => $run:expr;)+) => {
        #[test]
        #[ignore = "the entry of this binary's child processes"]
        fn child() {
            let Some(case) = $crate::child::case() else {
                return;
            };
            match case.as_str() {
                $(stringify!($case) => $run,)+
                other => panic!("no child case {other}"),
            }
        }

        $(
            $(#[$attribute])*
            #[test]
            fn $case() {
                ($child)(stringify!($case)).run();
            }
        )+
    };
}
