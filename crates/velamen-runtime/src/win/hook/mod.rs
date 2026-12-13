//! Process-local hook building blocks.
//!
//! [`IatHookSet`] also patches the caller's own image: the product runtime shares that image's
//! imports with the application. An [`IatPatch`] must be restored before its module is unloaded;
//! a set gives up the patches of a module that unloads.

pub mod abi;
pub mod eat;
pub mod iat;
pub mod module;
pub mod notify;
pub mod reentry;
pub(crate) mod thread_storage;
pub mod thunk;

pub(crate) mod memory;

pub use eat::{ExportError, ExportPatch, ExportSymbol, OriginalExport, export_forwarder};
pub use iat::{IatError, IatHookSet, IatPatch, ImportSlot, ImportTarget, ImportTargets};
pub use module::{Module, ModuleError, ModuleReference};
pub use notify::{DllEvent, DllNotifications, LoadedDll, NotificationError};
pub use thunk::{ThunkError, control_flow_guard_enabled};
