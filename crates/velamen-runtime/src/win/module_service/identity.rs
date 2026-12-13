use std::ptr;
use std::sync::Arc;

use velamen_modules::{HandleFlags, HandleReference, Instance, LoadedModules, ModuleName};
use velamen_path::full_path;
use velamen_path::units::is_separator;
use velamen_status::Win32Error;
use windows_sys::Win32::Foundation::HMODULE;

use super::ModuleService;
use super::loading::release;
use crate::win::dll_search;
use crate::win::file_service::WindowsDirectories;
use crate::win::outcome::Outcome;
use crate::win::sys::modules::{GetModuleHandleExW, GetModuleHandleW};
use crate::win::wide;

enum Named {
    /// A module the registry tracks.
    Instance(Instance),
    /// The NUL-terminated placeholder path of a package module named by its deployed path that
    /// the registry does not track. Windows may still map it: a failed load leaves the modules
    /// something outside the load holds, and what only they import, mapped. Windows finds such
    /// a module by its path loaded from disk (measured on build 26300), but knows it only by
    /// its placeholder here.
    Untracked(Vec<u16>),
}

impl ModuleService {
    pub(crate) fn get_module_handle(&self, name: &[u16]) -> Outcome<HMODULE, Win32Error> {
        let handle = match self.named(name) {
            Some(Named::Instance(instance)) => self.handle_for(instance),
            Some(Named::Untracked(placeholder)) => {
                // SAFETY: the placeholder path is NUL-terminated.
                let handle = unsafe { GetModuleHandleW::call(placeholder.as_ptr()) };
                (!handle.is_null()).then_some(handle)
            }
            None => None,
        };
        handle.map_or(Outcome::PassThrough, Outcome::Done)
    }

    pub(crate) fn get_module_handle_ex(
        &self,
        flags: HandleFlags,
        name: Option<&[u16]>,
        address: usize,
    ) -> Outcome<HMODULE, Win32Error> {
        let reference = match flags.reference() {
            Ok(reference) => reference,
            Err(error) => return Outcome::Fail(error.win32()),
        };
        let instance = if flags.0 & HandleFlags::FROM_ADDRESS.0 != 0 {
            if address == 0 {
                return Outcome::PassThrough;
            }
            self.instance_at(address)
        } else {
            match name.and_then(|name| self.named(name)) {
                Some(Named::Instance(instance)) => Some(instance),
                Some(Named::Untracked(placeholder)) => {
                    return Self::untracked_handle(flags, &placeholder);
                }
                None => None,
            }
        };
        let Some((instance, handle)) =
            instance.and_then(|instance| Some((instance, self.handle_for(instance)?)))
        else {
            return Outcome::PassThrough;
        };
        match self.add_image_reference(instance, handle, reference) {
            Ok(()) => Outcome::Done(handle),
            Err(error) => Outcome::Fail(error),
        }
    }

    /// `LdrAddRefDll(flags, handle)` with valid `flags`. `GetModuleHandleEx` calls it too: the
    /// service answers that call for a package module without the original, and passes the
    /// others on inside a pass-through scope, so each request is counted once.
    pub(crate) fn add_ref_dll(
        &self,
        handle: HMODULE,
        reference: HandleReference,
    ) -> Outcome<(), Win32Error> {
        let Some(instance) = self.instance_of(handle) else {
            return Outcome::PassThrough;
        };
        match self.add_image_reference(instance, handle, reference) {
            Ok(()) => Outcome::Done(()),
            Err(error) => Outcome::Fail(error),
        }
    }

    /// The reference `GetModuleHandleEx` and `LdrAddRefDll` add to the image `handle` of
    /// `instance`. A pin stays in the registry: it never releases the instance reference of a
    /// pinned module or of what it imports, which keeps the image as a native pin would,
    /// whereas a native pin could not be undone if the registry then refused the module.
    fn add_image_reference(
        &self,
        instance: Instance,
        handle: HMODULE,
        reference: HandleReference,
    ) -> Result<(), Win32Error> {
        let result = match reference {
            HandleReference::Add => {
                // One loader reference of its own; the registry reference below mirrors it.
                if !Self::add_loader_reference(handle) {
                    return Err(Win32Error::MOD_NOT_FOUND);
                }
                self.shared.add_reference(instance.module).inspect_err(|_| {
                    release(handle);
                })
            }
            HandleReference::Unchanged => return Ok(()),
            HandleReference::Pin => self.shared.pin(instance.module),
        };
        result.map(|_| ()).map_err(|error| error.win32())
    }

    /// `GetModuleHandleEx(flags, placeholder)` for an untracked module: the image is Windows'
    /// alone, so is the reference or pin the flags ask for.
    fn untracked_handle(flags: HandleFlags, placeholder: &[u16]) -> Outcome<HMODULE, Win32Error> {
        let mut handle = ptr::null_mut();
        // SAFETY: the placeholder path is NUL-terminated and `handle` is a valid output.
        let found =
            unsafe { GetModuleHandleExW::call(flags.0, placeholder.as_ptr(), &raw mut handle) };
        if found == 0 {
            return Outcome::PassThrough;
        }
        Outcome::Done(handle)
    }

    /// A path names the module deployed there and nothing else, whatever its base name finds.
    fn named(&self, name: &[u16]) -> Option<Named> {
        let separated = name.iter().any(|&unit| is_separator(unit));
        let name = ModuleName::new(name);
        let state = self.shared.state();
        if separated {
            let dirs = WindowsDirectories::new();
            if let Ok(path) = full_path(name.as_units(), &dirs)
                && let Some(module) = state.resolver().module_at(&path)
            {
                if let Some(instance) = state.instance(module) {
                    return Some(Named::Instance(instance));
                }
                drop(state);
                let logical = self.catalog.path(module)?;
                let placeholder = self.placeholders.get()?.path_units(logical.as_units())?;
                return Some(Named::Untracked(wide::from_path(&placeholder)));
            }
        }
        let module = state.loaded_with_base_name(name.handle_key())?;
        state.instance(module).map(Named::Instance)
    }

    /// The path the module `GetModuleHandle(name)` finds is known by: a package module's
    /// deployed path. `None` when no module is found.
    pub(crate) fn loaded_module_path(&self, name: &[u16]) -> Option<Vec<u16>> {
        let handle = match self.get_module_handle(name) {
            Outcome::Done(handle) => handle,
            Outcome::PassThrough | Outcome::Fail(_) => dll_search::windows_module(name)?,
        };
        match self.module_file_name(handle) {
            Outcome::Done(path) => Some(path.to_vec()),
            Outcome::Fail(_) => None,
            Outcome::PassThrough => dll_search::module_path(handle),
        }
    }

    /// Windows fails with `ERROR_MOD_NOT_FOUND` for a data view's handle (measured).
    pub(crate) fn module_file_name(&self, handle: HMODULE) -> Outcome<Arc<[u16]>, Win32Error> {
        if let Some(instance) = self.instance_of(handle) {
            return self
                .handles()
                .path(instance)
                .map_or(Outcome::PassThrough, Outcome::Done);
        }
        if self.views().view(handle).is_some() {
            return Outcome::Fail(Win32Error::MOD_NOT_FOUND);
        }
        self.untracked_path(handle)
            .map_or(Outcome::PassThrough, Outcome::Done)
    }

    /// The deployed path of a package module Windows has mapped that the registry does not
    /// hold: one a failed load left to a reference from outside the registry, and what only it
    /// imports. Windows knows it by its placeholder; loaded from disk, it keeps the deployed
    /// path (measured).
    fn untracked_path(&self, handle: HMODULE) -> Option<Arc<[u16]>> {
        let logical = self.placeholders.get()?.logical_of_module(handle)?;
        let module = self.catalog.find(&logical)?;
        let path = self.shared.state().resolver().deployed_path(module)?;
        Some(path.as_units().into())
    }
}
