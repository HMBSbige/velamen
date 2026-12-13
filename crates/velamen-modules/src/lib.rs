//! Module rules shared by the packer and the runtime, so a package checked by `pack` behaves
//! the same when it runs. No I/O and no Windows calls; module bytes are untrusted input.
//!
//! The loader ignores the import table of IL-only images, so a managed assembly's imports are
//! not module dependencies (see [`ImageKind::has_native_imports`]).
#![forbid(unsafe_code)]

mod api_set;
mod catalog;
mod error;
mod flags;
mod graph;
mod image;
mod link;
mod locate;
mod name;
mod order;
mod plan;
mod registry;
mod resolve;
mod search;
mod shared;
mod unbound;

pub use api_set::{ApiSetEntry, ApiSetSchema, ApiSetSchemaError};
pub use catalog::{Catalog, CatalogError, ModuleId};
pub use error::{InvalidHandleFlags, LoadError, RequestError};
pub use flags::{DataView, HandleFlags, HandleReference, LoadFlags};
pub use graph::{
    Chain, EntrySource, GraphImport, GraphNode, ImportTarget, ModuleGraph, ModuleSource, Node,
    Problem, ShippedModules, Warning,
};
pub use image::{
    Binding, Export, ImageKind, ImportRef, ImportedModule, ModuleImage, Symbol, SymbolRef,
};
pub use link::{BindError, MAX_FORWARDER_HOPS};
pub use locate::SystemModules;
pub use name::{ImportName, ModuleKey, ModuleName};
pub use registry::{
    Holder, ImageSource, Instance, LoadPlan, LoadStart, PlannedModule, Registry, Release, Rollback,
    TransactionId, UnloadPlan,
};
pub use resolve::{
    Dependency, LoadedModules, Request, Resolution, Resolver, Selection, Target, WindowsDependency,
};
pub use search::{DefaultDirectories, LoadEnvironment, SearchContext, search_path_parts};
pub use shared::{LoaderGuard, Released, SharedRegistry};
pub use unbound::{ImportFailure, Unbound, WindowsImage, WindowsImages};

fn push_unique<T: PartialEq>(items: &mut Vec<T>, item: T) {
    if !items.contains(&item) {
        items.push(item);
    }
}
