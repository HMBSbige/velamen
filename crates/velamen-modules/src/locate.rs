//! A bare name goes through the API set schema, the loaded modules and `KnownDLLs`, in that
//! order, before anything is searched.

use crate::catalog::ModuleId;
use crate::name::{ModuleKey, ModuleName};

/// What Windows resolves by bare name before any search, on the target or in the process.
pub trait SystemModules {
    /// Whether Windows resolves the bare name `name` through its API set schema.
    fn is_api_set(&self, name: &ModuleName<'_>) -> bool;

    /// Whether `name` is a known DLL, always loaded from System32 by bare name.
    fn is_known_dll(&self, name: ModuleKey<'_>) -> bool;
}

/// What differs between locating names statically (packer) and at run time.
pub(crate) trait Locate {
    type Target;
    const API_SET: Self::Target;
    const KNOWN_DLL: Self::Target;

    fn system(&self) -> &impl SystemModules;

    fn loaded(&self, key: ModuleKey<'_>) -> Option<Self::Target>;

    fn search(&self, name: &ModuleName<'_>) -> Self::Target;

    fn package(target: &Self::Target) -> Option<ModuleId>;
}

/// `None` when `name` is searched.
pub(crate) fn preempt<L: Locate>(strategy: &L, name: &ModuleName<'_>) -> Option<L::Target> {
    if !name.is_bare() {
        return None;
    }
    let system = strategy.system();
    if system.is_api_set(name) {
        return Some(L::API_SET);
    }
    let key = name.key();
    strategy
        .loaded(key)
        .or_else(|| system.is_known_dll(key).then_some(L::KNOWN_DLL))
}

pub(crate) fn locate<L: Locate>(strategy: &L, name: &ModuleName<'_>) -> L::Target {
    preempt(strategy, name).unwrap_or_else(|| strategy.search(name))
}
