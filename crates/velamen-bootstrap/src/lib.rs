//! The outer bootstrap of a Velamen product: it maps the inner module by filling a placeholder
//! image's view from a `NtMapViewOfSection` hook, so the loader does the rest as for a file. In
//! a product, the inner module is the runtime DLL.
//!
//! It has no CRT and no imports, and keeps all mutable state per request instead of in a
//! writable section, so the image maps read-only and executable.
//!
//! The loader-facing DLL is built from this crate root by rustc with `-C panic=abort`, because
//! Cargo cannot set `panic=abort` for one package.
#![cfg(all(windows, target_arch = "x86_64"))]
#![no_std]
// The test harness needs its own `main`.
#![cfg_attr(not(test), no_main)]

#[cfg(all(feature = "cdylib-nocrt", not(test)))]
mod crt;

mod api;
mod args;
mod error;
mod fill;
mod foreign;
mod hook;
mod nt;
mod pe;
mod placeholder;
pub mod protocol;
mod report;
mod run;
mod state;
#[cfg(feature = "test-hooks")]
mod test_hooks;
mod view;
mod wide;

pub use args::{
    BootstrapArgs, FLAG_FORCE_REBASE, FLAG_TEST_CFG_FAILURE, FLAG_TEST_FIXED_RETURN,
    FLAG_TEST_SHORT_VIEW, RuntimeMain,
};
pub use error::BootstrapError;

/// The entry the `.vlmn` stub and the preloader call: maps the inner module described by `args`
/// and returns what its `velamen_runtime_main` returns; a failure is reported once and ends the
/// process with the fixed startup code.
///
/// The caller keeps `args` either null or pointing to a readable [`BootstrapArgs`] for the
/// call, and in that block every buffer valid for its stated length, `main_image_base` the
/// loaded main image's base or zero for the process's main image, and `inner_base_out` and
/// `last_error_out` null or writable.
#[cfg_attr(feature = "cdylib-nocrt", unsafe(no_mangle))]
#[must_use]
#[expect(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "the entry stub calls this by address; the pointer contract is documented"
)]
pub extern "system" fn velamen_bootstrap_main(args: *const BootstrapArgs) -> u32 {
    // SAFETY: the caller passes the guarantees documented above.
    match unsafe { run::try_run(args) } {
        Ok(value) => value,
        Err(error) => report::fail(error, args),
    }
}

/// The tests' entry: like [`velamen_bootstrap_main`], with the same requirements on `args`, but
/// a failure returns its [`BootstrapError`] code.
#[cfg(feature = "test-hooks")]
#[cfg_attr(feature = "cdylib-nocrt", unsafe(no_mangle))]
#[must_use]
pub extern "system" fn velamen_bootstrap(args: *const BootstrapArgs) -> u32 {
    run::run(args)
}
