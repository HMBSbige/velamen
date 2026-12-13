//! The in-process runtime embedded in products; empty on non-Windows hosts.
//!
//! Only the bootstrap calls into it (`velamen_runtime_main`); the other public items exist for
//! the integration tests, which run in separate processes because hooks are process-wide.

#[cfg(windows)]
#[doc(hidden)]
mod language;

#[cfg(windows)]
#[doc(hidden)]
mod win;

#[cfg(windows)]
#[doc(hidden)]
mod mapping;

#[cfg(windows)]
#[doc(hidden)]
mod package;

#[cfg(windows)]
#[doc(hidden)]
mod resources;

#[cfg(windows)]
#[doc(hidden)]
mod startup_failure;

#[cfg(all(windows, target_arch = "x86_64"))]
mod startup;

#[cfg(windows)]
pub use language::{LanguageError, LanguageFallback};
#[cfg(windows)]
pub use mapping::{DataSection, DataView, MapError, NativeView, ViewCall};
#[cfg(windows)]
pub use package::{
    Backing, LoadError, PackageFile, PackageReader, ReadError, Region, open_backing,
};
#[cfg(all(windows, target_arch = "x86_64"))]
pub use startup::velamen_runtime_main;
#[cfg(windows)]
pub use startup_failure::{StartupFailure, Subsystem, report_startup_failure};
#[cfg(all(windows, target_arch = "x86_64"))]
pub use win::load;
#[cfg(windows)]
pub use win::{abi, file_service, hook, hooks};
