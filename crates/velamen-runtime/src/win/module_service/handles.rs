//! The `HMODULE` of every package module instance the service has seen, and what it needs to
//! recognize the modules of unfinished loads, which a `DllMain` may ask for by handle or name
//! before the load returns: Windows lists a module as soon as it maps it.

use std::collections::HashMap;
use std::ptr;
use std::sync::Arc;

use velamen_modules::{Instance, SearchContext, TransactionId};
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
};

use super::ModuleService;
use super::loading::{image_size, release};
use crate::win::sys::modules::{GetModuleHandleExW, GetModuleHandleW};

#[derive(Debug, Clone)]
pub(super) struct LiveModule {
    pub(super) handle: usize,
    pub(super) size: usize,
    pub(super) path: Arc<[u16]>,
    pub(super) search: SearchContext,
}

/// A module of an unfinished load whose handle the service does not know yet.
#[derive(Debug)]
pub(super) struct PendingModule {
    pub(super) instance: Instance,
    /// The transaction of the load that maps it.
    pub(super) transaction: TransactionId,
    pub(super) lookup: PendingLookup,
    pub(super) path: Arc<[u16]>,
    pub(super) search: SearchContext,
}

#[derive(Debug, Clone)]
pub(super) struct PendingLookup {
    /// NUL-terminated: the path Windows knows the module by.
    pub(super) placeholder: Arc<[u16]>,
    /// Windows maps the module for the load of another module, which owns its only reference.
    /// The service takes the module's instance reference when it finds it, so that whatever
    /// it then lets the application do with the module holds the image.
    pub(super) referenced_when_found: bool,
}

#[derive(Debug, Default)]
pub(super) struct HandleMap {
    by_instance: HashMap<Instance, LiveModule>,
    by_handle: HashMap<usize, Instance>,
    pending: Vec<PendingModule>,
    /// Modules of unfinished loads that Windows loaded for a `DllMain` before their load reached
    /// them: that Windows load's reference is the instance reference of their own load.
    ahead: Vec<Instance>,
}

impl HandleMap {
    pub(super) fn handle(&self, instance: Instance) -> Option<HMODULE> {
        self.by_instance
            .get(&instance)
            .map(|live| live.handle as HMODULE)
    }

    pub(super) fn instance(&self, handle: HMODULE) -> Option<Instance> {
        self.by_handle.get(&(handle as usize)).copied()
    }

    pub(super) fn live(&self, instance: Instance) -> Option<LiveModule> {
        self.by_instance.get(&instance).cloned()
    }

    pub(super) fn path(&self, instance: Instance) -> Option<Arc<[u16]>> {
        self.by_instance
            .get(&instance)
            .map(|live| Arc::clone(&live.path))
    }

    pub(super) fn remove(&mut self, instance: Instance) -> Option<LiveModule> {
        let live = self.by_instance.remove(&instance)?;
        self.by_handle.remove(&live.handle);
        Some(live)
    }

    pub(super) fn at_address(&self, address: usize) -> Option<Instance> {
        self.by_instance.iter().find_map(|(&instance, live)| {
            let base = live.handle;
            (base..base.saturating_add(live.size))
                .contains(&address)
                .then_some(instance)
        })
    }

    pub(super) fn add_pending(&mut self, pending: PendingModule) {
        self.pending.push(pending);
    }

    /// Forgets `instance` if it is still pending: the load that maps it has ended.
    pub(super) fn forget_pending(&mut self, instance: Instance) {
        self.pending.retain(|pending| pending.instance != instance);
    }

    pub(super) fn found(&mut self, instance: Instance, handle: HMODULE, size: usize) -> bool {
        let Some(index) = self.pending.iter().position(|p| p.instance == instance) else {
            return false;
        };
        let pending = self.pending.swap_remove(index);
        let live = LiveModule {
            handle: handle as usize,
            size,
            path: pending.path,
            search: pending.search,
        };
        self.by_handle.insert(live.handle, instance);
        self.by_instance.insert(instance, live);
        true
    }

    fn lookup(&self, instance: Instance) -> Option<PendingLookup> {
        self.pending
            .iter()
            .find(|pending| pending.instance == instance)
            .map(|pending| pending.lookup.clone())
    }

    pub(super) fn all_pending(&self) -> Vec<(Instance, TransactionId, PendingLookup)> {
        self.pending
            .iter()
            .map(|pending| {
                (
                    pending.instance,
                    pending.transaction,
                    pending.lookup.clone(),
                )
            })
            .collect()
    }

    pub(super) fn add_ahead(&mut self, instance: Instance) {
        self.ahead.push(instance);
    }

    /// Whether Windows loaded `instance` ahead of its load, which now takes over that reference.
    pub(super) fn take_ahead(&mut self, instance: Instance) -> bool {
        let Some(index) = self.ahead.iter().position(|&ahead| ahead == instance) else {
            return false;
        };
        self.ahead.swap_remove(index);
        true
    }
}

impl ModuleService {
    /// The instance whose image `handle` is, a module of an unfinished load included.
    pub(super) fn instance_of(&self, handle: HMODULE) -> Option<Instance> {
        let candidates: Vec<(Instance, PendingLookup)> = {
            let handles = self.handles();
            if let Some(instance) = handles.instance(handle) {
                return Some(instance);
            }
            if handles.pending.is_empty() {
                return None;
            }
            handles
                .pending
                .iter()
                .map(|pending| (pending.instance, pending.lookup.clone()))
                .collect()
        };
        // Spares the handles of other modules a call per pending module.
        if !self
            .placeholders
            .get()
            .is_some_and(|set| set.contains_module(handle))
        {
            return None;
        }
        // Confirmed by the handle Windows has for the path.
        candidates.into_iter().find_map(|(instance, lookup)| {
            // SAFETY: the placeholder path is NUL-terminated.
            let found = unsafe { GetModuleHandleW::call(lookup.placeholder.as_ptr()) };
            (found == handle)
                .then(|| self.found(instance, &lookup, handle))
                .flatten()
        })
    }

    /// The handle of `instance`, which Windows may have mapped for an unfinished load.
    pub(super) fn handle_for(&self, instance: Instance) -> Option<HMODULE> {
        let lookup = {
            let handles = self.handles();
            if let Some(handle) = handles.handle(instance) {
                return Some(handle);
            }
            handles.lookup(instance)?
        };
        // SAFETY: the placeholder path is NUL-terminated.
        let handle = unsafe { GetModuleHandleW::call(lookup.placeholder.as_ptr()) };
        if handle.is_null() {
            return None;
        }
        self.found(instance, &lookup, handle).map(|_| handle)
    }

    pub(super) fn instance_at(&self, address: usize) -> Option<Instance> {
        {
            let handles = self.handles();
            if let Some(instance) = handles.at_address(address) {
                return Some(instance);
            }
            if handles.pending.is_empty() {
                return None;
            }
        }
        let mut handle = ptr::null_mut();
        // SAFETY: with `FROM_ADDRESS` the name is an address, and `handle` is a valid output.
        let found = unsafe {
            GetModuleHandleExW::call(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                    | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                ptr::without_provenance(address),
                &raw mut handle,
            )
        };
        if found == 0 {
            return None;
        }
        self.instance_of(handle)
    }

    /// Records `handle` for the pending `instance`, its instance reference taken first when
    /// it needs one; `None` when its load ended in the meantime.
    fn found(
        &self,
        instance: Instance,
        lookup: &PendingLookup,
        handle: HMODULE,
    ) -> Option<Instance> {
        if lookup.referenced_when_found && !Self::add_loader_reference(handle) {
            return None;
        }
        let size = image_size(handle);
        if self.handles().found(instance, handle, size) {
            return Some(instance);
        }
        // Another thread recorded it first, or its load ended.
        if lookup.referenced_when_found {
            release(handle);
        }
        (self.handles().instance(handle) == Some(instance)).then_some(instance)
    }
}
