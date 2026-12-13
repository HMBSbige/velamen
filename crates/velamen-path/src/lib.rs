//! Win32 path rules shared by the packer and the runtime, on UTF-16 code units that may include
//! unpaired surrogates as Windows file names do.
#![forbid(unsafe_code)]

mod case;
mod components;
mod device;
mod full_path;
mod logical;
mod root;
mod search;
pub mod units;

pub use case::{compare_ignore_case, eq_ignore_case, upcase, upcase_units};
pub use components::{directory_part, file_name, is_under, join};
pub use full_path::{
    CurrentDirectories, FullPath, MAX_PATH_UNITS, Namespace, NoCurrentDirectory, PathError,
    PathKind, full_path,
};
pub use logical::{LogicalNameError, LogicalPath, MAX_COMPONENT_UNITS, validate_component};
pub use root::{Placement, RootError, RootRelative, VirtualRoot};
pub use search::{SearchForm, is_searched};
