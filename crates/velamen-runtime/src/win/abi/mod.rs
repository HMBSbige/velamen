//! Hook entries: ABI translation only. Whether an object belongs to the package is the
//! service's decision; anything else goes to the original with its original arguments.

pub(crate) mod binary_type;
pub(crate) mod completion;
pub(crate) mod copy;
pub mod directory;
pub(crate) mod entry;
pub mod files;
pub mod find;
pub(crate) mod handle_query;
pub(crate) mod info;
pub(crate) mod lock;
pub mod mapping;
pub mod modify;
#[cfg(target_arch = "x86_64")]
pub(crate) mod modules;
pub(crate) mod mui;
pub(crate) mod out;
pub(crate) mod path_query;
pub mod query;
#[cfg(target_arch = "x86_64")]
pub(crate) mod resources;
pub(crate) mod search;
pub(crate) mod text;
pub(crate) mod version;
pub(crate) mod write;
