//! Reporting a failure that stops the product before its entry point. Library errors stay
//! recoverable values; only the top-level startup code reports one and ends the process.
//!
//! The entry EXE's subsystem picks exactly one channel. One that fails is not replaced by the
//! other, and nothing panics; the exit code still tells the class.

use std::fmt;
use std::io::{self, Write};
use std::process;
use std::ptr;

use crate::win::wide;

/// Why the product cannot start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupFailure {
    /// The package cannot be located, is malformed, or is not the one the product records.
    PackageCorrupt,
    /// The runtime could not start, with no sign of damage.
    RuntimeStart,
    /// A package module the product needs at startup failed to load.
    ModuleLoad,
}

impl StartupFailure {
    /// Distinct from the CLI's 0, 1 and 2, and a byte because some shells keep only the low
    /// 8 bits of an exit code.
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::PackageCorrupt | Self::RuntimeStart => 220,
            Self::ModuleLoad => 221,
        }
    }

    fn summary(self) -> &'static str {
        match self {
            Self::PackageCorrupt => "The package is damaged or failed verification.",
            Self::RuntimeStart => "The runtime could not start.",
            Self::ModuleLoad => "A packaged DLL failed to load.",
        }
    }
}

/// The entry EXE's subsystem, which selects the report's channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subsystem {
    /// `IMAGE_SUBSYSTEM_WINDOWS_CUI`: the report goes to stderr.
    Console,
    /// `IMAGE_SUBSYSTEM_WINDOWS_GUI`: the report is an error box.
    Gui,
}

const TITLE: &str = "The application cannot start";

/// Reports `failure` and ends the process with [`StartupFailure::exit_code`] at once, as the
/// loader does when it cannot start a program: no `DllMain` or TLS callback runs for the
/// detach. The error box blocks until closed, so never call this under the loader lock.
pub fn report_startup_failure(
    failure: StartupFailure,
    subsystem: Subsystem,
    detail: impl fmt::Display,
) -> ! {
    present(failure, subsystem, &detail, &mut System);
    end(failure)
}

/// As [`report_startup_failure`] on a thread where Windows is loading modules, with the report
/// on stderr whatever the subsystem. An error box cannot be shown under the loader lock, where
/// it would load modules inside a load and block every other load until closed; a GUI program
/// whose stderr goes nowhere ends without the report.
#[cfg(target_arch = "x86_64")]
pub(crate) fn report_while_loading(failure: StartupFailure, detail: impl fmt::Display) -> ! {
    present(failure, Subsystem::Console, &detail, &mut System);
    end(failure)
}

fn end(failure: StartupFailure) -> ! {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};

    let code = failure.exit_code();
    // SAFETY: GetCurrentProcess has no preconditions.
    let process = unsafe { GetCurrentProcess() };
    // SAFETY: the pseudo handle names this process, which may end itself.
    unsafe { TerminateProcess(process, u32::from(code)) };
    // Only if the process could not end itself.
    process::exit(i32::from(code))
}

/// A trait so that tests can record reports instead of showing them.
trait Channel {
    fn stderr(&mut self, text: &str);
    fn error_box(&mut self, title: &str, text: &str);
}

fn present(
    failure: StartupFailure,
    subsystem: Subsystem,
    detail: &dyn fmt::Display,
    channel: &mut impl Channel,
) {
    let summary = failure.summary();
    match subsystem {
        Subsystem::Console => channel.stderr(&format!("{TITLE}. {summary}\n{detail}\n")),
        Subsystem::Gui => channel.error_box(TITLE, &format!("{summary}\n\n{detail}")),
    }
}

struct System;

impl Channel for System {
    fn stderr(&mut self, text: &str) {
        // Not `eprint!`, which would panic on a failed write.
        let _ = io::stderr().write_all(text.as_bytes());
    }

    fn error_box(&mut self, title: &str, text: &str) {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            MB_ICONERROR, MB_SETFOREGROUND, MessageBoxW,
        };

        let (title, text) = (wide::from_str(title), wide::from_str(text));
        // SAFETY: `text` and `title` are NUL-terminated and outlive the call; a null owner
        // window is allowed.
        unsafe {
            MessageBoxW(
                ptr::null_mut(),
                text.as_ptr(),
                title.as_ptr(),
                MB_ICONERROR | MB_SETFOREGROUND,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq, Eq)]
    enum Shown {
        Stderr(String),
        ErrorBox { title: String, text: String },
    }

    #[derive(Default)]
    struct Recorder(Vec<Shown>);

    impl Channel for Recorder {
        fn stderr(&mut self, text: &str) {
            self.0.push(Shown::Stderr(text.to_owned()));
        }

        fn error_box(&mut self, title: &str, text: &str) {
            self.0.push(Shown::ErrorBox {
                title: title.to_owned(),
                text: text.to_owned(),
            });
        }
    }

    fn shown(failure: StartupFailure, subsystem: Subsystem) -> Vec<Shown> {
        let mut recorder = Recorder::default();
        present(failure, subsystem, &"engine.dll: cause", &mut recorder);
        recorder.0
    }

    #[test]
    fn a_gui_program_shows_one_titled_error_box() {
        assert_eq!(
            shown(StartupFailure::PackageCorrupt, Subsystem::Gui),
            [Shown::ErrorBox {
                title: "The application cannot start".into(),
                text: "The package is damaged or failed verification.\n\nengine.dll: cause".into(),
            }]
        );
    }
}
