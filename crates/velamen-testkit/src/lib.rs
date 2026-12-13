//! Test infrastructure shared by the workspace's tests; its helpers fail by panicking.
#![forbid(unsafe_code)]
#![expect(
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    clippy::panic,
    clippy::unwrap_used,
    reason = "test helpers fail the test that calls them"
)]
#![expect(
    clippy::must_use_candidate,
    reason = "the tests use what they ask for; builders and scratch directories are must_use"
)]

pub mod child;
mod os;
pub mod pack_temp;
pub mod package;
pub mod pe;
pub mod samples;
mod scratch;
mod text;

pub use os::last_error;
pub use scratch::{Scratch, link_dir, write};
pub use text::{CurrentDirs, ascii_z, utf16, utf16_le_text, virtual_root, wide_z};
