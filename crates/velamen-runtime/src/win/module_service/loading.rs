use std::io;
use std::os::windows::ffi::OsStrExt;
use std::sync::Arc;

use velamen_modules::{
    Holder, ImageSource, Instance, LoadError, LoadFlags, LoadPlan, LoadStart, LoaderGuard,
    ModuleId, ModuleImage, Released, Request, Resolution, Rollback, SearchContext, Selection,
    Target, TransactionId, UnloadPlan,
};
use velamen_path::units::SEMICOLON;
use velamen_path::{Placement, directory_part, eq_ignore_case, full_path};
use velamen_status::Win32Error;
use windows_sys::Win32::Foundation::{HMODULE, STATUS_SUCCESS};
use windows_sys::core::BOOL;

use super::ModuleService;
use super::environment::Environment;
use super::handles::{PendingLookup, PendingModule};
use crate::win::hook::{Module, abi as hook_abi};
use crate::win::load::{self, Dependencies, PlaceholderSet};
use crate::win::outcome::Outcome;
use crate::win::sys::modules::{FreeLibrary, GetModuleHandleW, LdrAddRefDll};
use crate::win::wide;

/// A module of a plan while the plan runs.
struct Member<'s> {
    instance: Instance,
    logical: &'s [u16],
    /// NUL-terminated.
    placeholder: Arc<[u16]>,
    /// What `GetModuleFileName` reports.
    path: Arc<[u16]>,
    /// Windows binds its imports and calls its entry point: native or mixed-mode, not an IL-only
    /// assembly.
    loader_bound: bool,
    /// Windows maps it while it loads the root, as the root's dependency.
    grouped: bool,
    /// Loader references the plan's own loads took on it.
    references: u32,
}

impl Member<'_> {
    /// Whether the service takes the instance reference when it finds the module: Windows maps
    /// it for the root's load, which owns its only reference.
    fn referenced_when_found(&self, root: ModuleId) -> bool {
        self.grouped && self.instance.module != root
    }
}

impl ModuleService {
    /// The guard keeps other threads from creating a set at the same time.
    fn placeholder_set(
        &self,
        _guard: &LoaderGuard<'_>,
    ) -> Result<&PlaceholderSet, load::PlaceholderError> {
        if let Some(set) = self.placeholders.get() {
            return Ok(set);
        }
        let set = PlaceholderSet::new()?;
        Ok(self.placeholders.get_or_init(|| set))
    }

    /// A name that is not a package module fails: the product requires it from the package, so
    /// Windows must not satisfy it from disk.
    pub(crate) fn load_required(&self, name: &[u16]) -> Result<HMODULE, Win32Error> {
        match self.load(name, LoadFlags(0), false) {
            Outcome::Done(handle) => Ok(handle),
            Outcome::PassThrough => Err(Win32Error::MOD_NOT_FOUND),
            Outcome::Fail(error) => Err(error),
        }
    }

    /// Resolves and loads `name` as `LoadLibraryExW(name, hFile, flags)` would.
    pub(crate) fn load(
        &self,
        name: &[u16],
        flags: LoadFlags,
        has_file: bool,
    ) -> Outcome<HMODULE, Win32Error> {
        if has_file {
            return Outcome::PassThrough;
        }
        let env = self.environment();
        let selection = {
            let state = self.shared.state();
            let request = Request { name, flags };
            match state.resolver().resolve(request, &*state, &env) {
                Ok(Resolution::Windows) => return Outcome::PassThrough,
                Ok(Resolution::Package(selection)) => selection,
                Err(error) => return Outcome::Fail(error.win32()),
            }
        };
        match selection.target {
            Target::View(view) => {
                let path = Arc::from(selection.path.as_units());
                self.create_view(selection.module, path, view)
            }
            Target::LoadedImage => self.reference_image(selection.module),
            Target::Image => match self.load_image(&selection, Holder::Reference, &env) {
                Ok(handle) => Outcome::Done(handle),
                Err(error) => Outcome::Fail(error),
            },
        }
    }

    /// Loads the target of a forwarder `GetProcAddress` follows for `importer` as its
    /// dependency.
    pub(super) fn load_forwarded(
        &self,
        importer: ModuleId,
        selection: &Selection,
        env: &Environment<'_>,
    ) -> Result<HMODULE, Win32Error> {
        match self.shared.add_import(importer, selection.module) {
            Ok(instance) => self.loaded_handle(instance),
            Err(LoadError::NotLoaded(module)) if module == selection.module => {
                self.load_image(selection, Holder::Importer(importer), env)
            }
            Err(error) => Err(error.win32()),
        }
    }

    /// Loads `selection` as a dependency of the process's image, which keeps it for the rest of
    /// the process, as the image is never unloaded.
    pub(super) fn load_for_image(
        &self,
        selection: &Selection,
        env: &Environment<'_>,
    ) -> Result<HMODULE, Win32Error> {
        let handle = self.load_image(selection, Holder::Reference, env)?;
        self.shared
            .pin(selection.module)
            .map_err(|error| error.win32())?;
        Ok(handle)
    }

    fn load_image(
        &self,
        selection: &Selection,
        holder: Holder,
        env: &Environment<'_>,
    ) -> Result<HMODULE, Win32Error> {
        let module = selection.module;
        let guard = self.shared.loader();
        loop {
            let mut state = guard.state();
            if holder == Holder::Reference
                && let Some(instance) = state.instance(module)
            {
                // Under the loader lock, a load not finished is this thread's.
                let unfinished = !state.is_ready(module);
                drop(state);
                return self.reference_loaded(&guard, instance, unfinished);
            }
            let start = state.load(module, holder, &selection.search, &self.images, env);
            drop(state);
            match start {
                // A dependency takes no loader reference of its own.
                Ok(LoadStart::Loaded(instance)) if holder != Holder::Reference => {
                    return self.loaded_handle(instance);
                }
                Ok(LoadStart::Loaded(instance)) => {
                    // Unreachable: `state.instance` above covers every loaded module under
                    // the same lock.
                    let _ = self.shared.release(instance.module);
                    return Err(Win32Error::MOD_NOT_FOUND);
                }
                Ok(LoadStart::Plan(plan)) => {
                    return self.run_plan(&guard, &plan, selection, holder, env);
                }
                Err(LoadError::ImageUnavailable(module)) => {
                    if self.images.prepare(module) {
                        continue;
                    }
                    return Err(Win32Error::MOD_NOT_FOUND);
                }
                Err(error) => return Err(error.win32()),
            }
        }
    }

    /// Takes the loader reference `LoadLibrary` takes on the loaded `instance`, then the
    /// registry reference that mirrors it, so a loader failure changes nothing and a registry
    /// failure is undone by one `FreeLibrary`. A module of an `unfinished` load, which a
    /// `DllMain` of that load asks for, gets its loader reference from Windows loading its
    /// placeholder: from disk, that call initializes a module Windows mapped for the load but
    /// has not initialized yet before it returns (measured), which only Windows can do. One
    /// Windows has not mapped yet is loaded ahead of its load first.
    fn reference_loaded(
        &self,
        guard: &LoaderGuard<'_>,
        instance: Instance,
        unfinished: bool,
    ) -> Result<HMODULE, Win32Error> {
        let module = instance.module;
        let handle = if unfinished {
            self.load_ahead(guard, instance)?;
            let logical = self.catalog.path(module).ok_or(Win32Error::MOD_NOT_FOUND)?;
            let placeholders = self.placeholders.get().ok_or(Win32Error::MOD_NOT_FOUND)?;
            placeholders
                .load_units(logical.as_units(), Dependencies::Beside)
                .map_err(|error| Win32Error(load_error_code(&error)))?
        } else {
            let handle = self.loaded_handle(instance)?;
            if !Self::add_loader_reference(handle) {
                return Err(Win32Error::MOD_NOT_FOUND);
            }
            handle
        };
        match self.shared.add_reference(module) {
            Ok(_) => Ok(handle),
            Err(error) => {
                release(handle);
                Err(error.win32())
            }
        }
    }

    /// Has Windows load `instance`, a module of an unfinished load that it has not mapped, after
    /// what it imports of unfinished loads that Windows has not mapped either, as their own loads
    /// would: from disk, Windows maps every module of a load before it initializes any, so a
    /// `DllMain`'s `LoadLibrary` finds each, but a plan with an IL-only assembly maps its
    /// modules one at a time. Each Windows load's reference is the instance reference, which the
    /// module's own load takes over; the caller takes its own. After a failure, what loaded
    /// before stays with those loads.
    fn load_ahead(&self, guard: &LoaderGuard<'_>, instance: Instance) -> Result<(), Win32Error> {
        let unmapped = self.unmapped(guard, instance);
        if unmapped.is_empty() {
            return Ok(());
        }
        let placeholders = self.placeholders.get().ok_or(Win32Error::MOD_NOT_FOUND)?;
        for (instance, transaction, lookup) in unmapped {
            // A `DllMain` of an earlier one may have loaded it.
            if self.handle_for(instance).is_some() {
                continue;
            }
            let logical = self
                .catalog
                .path(instance.module)
                .ok_or(Win32Error::MOD_NOT_FOUND)?;
            let handle = placeholders
                .load_units(logical.as_units(), Dependencies::Beside)
                .map_err(|error| Win32Error(load_error_code(&error)))?;
            let recorded = self.handles().found(instance, handle, image_size(handle));
            if !lookup.referenced_when_found {
                self.handles().add_ahead(instance);
            } else if !recorded {
                // A `DllMain` found it during the load and took the instance reference then.
                release(handle);
            }
            let initialized = guard.state().initialized(transaction, instance.module);
            initialized.map_err(|error| error.win32())?;
        }
        Ok(())
    }

    /// `instance` and what it imports, transitively, of the modules of unfinished loads that
    /// Windows has not mapped, dependencies first, each with its load's transaction and lookup.
    fn unmapped(
        &self,
        guard: &LoaderGuard<'_>,
        instance: Instance,
    ) -> Vec<(Instance, TransactionId, PendingLookup)> {
        let pending = self.handles().all_pending();
        let order = {
            let state = guard.state();
            let pending_module = |module: ModuleId| {
                pending
                    .iter()
                    .position(|&(pending, ..)| Some(pending) == state.instance(module))
            };
            let mut order = Vec::new();
            let mut visited = vec![instance.module];
            let mut stack = vec![(instance.module, 0)];
            while let Some(&(module, next)) = stack.last() {
                let Some(&import) = state.imports(module).get(next) else {
                    order.extend(pending_module(module));
                    stack.pop();
                    continue;
                };
                if let Some(top) = stack.last_mut() {
                    top.1 = next + 1;
                }
                if !visited.contains(&import) && pending_module(import).is_some() {
                    visited.push(import);
                    stack.push((import, 0));
                }
            }
            order
        };
        // Windows maps what a module imports with it.
        order
            .into_iter()
            .filter_map(|index| pending.get(index).cloned())
            .filter(|&(instance, ..)| self.handle_for(instance).is_none())
            .collect()
    }

    fn loaded_handle(&self, instance: Instance) -> Result<HMODULE, Win32Error> {
        self.handle_for(instance).ok_or(Win32Error::MOD_NOT_FOUND)
    }

    fn reference_image(&self, module: ModuleId) -> Outcome<HMODULE, Win32Error> {
        match self.shared.add_reference(module) {
            Ok(instance) => {
                let Some(handle) = self.handle_for(instance) else {
                    let _ = self.shared.release(module);
                    return Outcome::Fail(Win32Error::MOD_NOT_FOUND);
                };
                if !Self::add_loader_reference(handle) {
                    let _ = self.shared.release(module);
                    return Outcome::Fail(Win32Error::MOD_NOT_FOUND);
                }
                Outcome::Done(handle)
            }
            Err(error) => Outcome::Fail(error.win32()),
        }
    }

    /// Windows maps every module of a load before it initializes any, and a `DllMain` may ask
    /// for any of them. A plan of native and mixed-mode modules is Windows' whole: the root's
    /// load maps them all, then initializes them in its order. A plan with an IL-only assembly
    /// leaves Windows only the modules it finds next to the root; the others, and what they
    /// import, are loaded one at a time first, in plan order, for Windows to bind to by name.
    fn run_plan(
        &self,
        guard: &LoaderGuard<'_>,
        plan: &LoadPlan,
        selection: &Selection,
        holder: Holder,
        env: &Environment<'_>,
    ) -> Result<HMODULE, Win32Error> {
        let created = self
            .placeholder_set(guard)
            .map_err(|error| Win32Error(create_error_code(&error)))
            .and_then(|placeholders| {
                Ok((placeholders, self.members(placeholders, plan, selection)?))
            });
        let (placeholders, mut members) = match created {
            Ok(created) => created,
            Err(error) => return Err(self.abort(guard, plan, &[], None, error)),
        };
        let root = plan.root.module;
        let search = self.prepare(guard, placeholders, plan, selection, env, &mut members);
        let mut root_handle = None;
        for index in 0..members.len() {
            let Some(member) = members.get(index) else {
                break;
            };
            let module = member.instance.module;
            if member.referenced_when_found(root) {
                continue;
            }
            if self.handles().take_ahead(member.instance) {
                // Loaded, and initialized, for a `DllMain`.
                if module == root {
                    root_handle = self.handles().handle(member.instance);
                }
                if let Some(member) = members.get_mut(index) {
                    member.references = 1;
                }
                continue;
            }
            // Only the root is loaded when a search path maps the plan.
            let dependencies = search
                .as_deref()
                .map_or(Dependencies::Beside, Dependencies::Path);
            let handle = match placeholders.load_units(member.logical, dependencies) {
                Ok(handle) => handle,
                Err(error) => {
                    let error = Win32Error(load_error_code(&error));
                    return Err(self.abort(guard, plan, &members, Some(index), error));
                }
            };
            // Unless a `DllMain` found it first.
            let size = image_size(handle);
            self.handles().found(member.instance, handle, size);
            // The load's reference is the instance reference.
            if let Some(member) = members.get_mut(index) {
                member.references = 1;
            }
            if module == root {
                root_handle = Some(handle);
                continue;
            }
            // Bound first: a `guard.state()` temporary in the scrutinee would live through the
            // body, and `abort` would deadlock relocking it.
            let initialized = guard.state().initialized(plan.transaction, module);
            if let Err(error) = initialized {
                return Err(self.abort(guard, plan, &members, None, error.win32()));
            }
        }
        for member in members.iter().filter(|m| m.referenced_when_found(root)) {
            // Found when a `DllMain` asked for it, or now.
            let Some(handle) = self.handle_for(member.instance) else {
                // Windows bound an import to another module than the plan's.
                return Err(self.abort(guard, plan, &members, None, Win32Error::MOD_NOT_FOUND));
            };
            if let Err(error) = placeholders.restore_cfg(member.logical, handle) {
                let error = Win32Error(load_error_code(&error));
                return Err(self.abort(guard, plan, &members, None, error));
            }
        }
        let Some(root_handle) = root_handle else {
            return Err(self.abort(guard, plan, &members, None, Win32Error::MOD_NOT_FOUND));
        };
        if holder == Holder::Reference {
            // The committed explicit reference gets its own loader reference; the one the load
            // took stays with the instance.
            if !Self::add_loader_reference(root_handle) {
                return Err(self.abort(guard, plan, &members, None, Win32Error::MOD_NOT_FOUND));
            }
            if let Some(member) = members.last_mut() {
                member.references = 2;
            }
        }
        // Bound first for the same reason.
        let committed = guard.state().commit(plan.transaction);
        if let Err(error) = committed {
            return Err(self.abort(guard, plan, &members, None, error.win32()));
        }
        Ok(root_handle)
    }

    /// Decides which modules of the plan Windows maps for the root's load and records every one
    /// as pending; returns the search path of the root's load when it maps them all.
    fn prepare(
        &self,
        guard: &LoaderGuard<'_>,
        placeholders: &PlaceholderSet,
        plan: &LoadPlan,
        selection: &Selection,
        env: &Environment<'_>,
        members: &mut [Member<'_>],
    ) -> Option<Vec<u16>> {
        let root = plan.root.module;
        // How the CLR takes an IL-only image loaded this way is not validated.
        let search = members
            .iter()
            .all(|member| member.loader_bound)
            .then(|| self.search_path(placeholders, &selection.search, env))
            .flatten();
        if search.is_some() {
            for member in members.iter_mut().filter(|m| m.instance.module != root) {
                member.grouped = true;
            }
        } else {
            Self::group(guard, members);
        }
        let mut handles = self.handles();
        for member in members.iter() {
            handles.add_pending(PendingModule {
                instance: member.instance,
                transaction: plan.transaction,
                lookup: PendingLookup {
                    placeholder: Arc::clone(&member.placeholder),
                    referenced_when_found: member.referenced_when_found(root),
                },
                path: Arc::clone(&member.path),
                search: selection.search.clone(),
            });
        }
        search
    }

    /// Writes the placeholder of every module of `plan` before any is loaded: Windows opens
    /// every file of a load before it initializes any module.
    fn members<'s>(
        &'s self,
        placeholders: &PlaceholderSet,
        plan: &LoadPlan,
        selection: &Selection,
    ) -> Result<Vec<Member<'s>>, Win32Error> {
        plan.modules
            .iter()
            .map(|planned| {
                let module = planned.instance.module;
                let logical = self.catalog.path(module).ok_or(Win32Error::MOD_NOT_FOUND)?;
                let bytes = self
                    .images
                    .shared(module)
                    .ok_or(Win32Error::MOD_NOT_FOUND)?;
                let placeholder = placeholders
                    .add_units(logical.as_units(), bytes)
                    .map_err(|error| Win32Error(create_error_code(&error)))?;
                let path = if module == plan.root.module {
                    Arc::from(selection.path.as_units())
                } else {
                    planned.path.as_ref().map_or_else(
                        || self.deployed_path(module),
                        |path| Arc::from(path.as_units()),
                    )
                };
                let loader_bound = self
                    .images
                    .image(module)
                    .and_then(|bytes| ModuleImage::parse(bytes).ok())
                    .is_some_and(|image| image.kind().has_native_imports());
                Ok(Member {
                    instance: planned.instance,
                    logical: logical.as_units(),
                    placeholder: wide::from_path(&placeholder).into(),
                    path,
                    loader_bound,
                    grouped: false,
                    references: 0,
                })
            })
            .collect()
    }

    /// The search path that has the root's load map every module of a plan Windows binds: the
    /// directories `search` lists, in its order, each after the placeholder directory of the
    /// logical directory it deploys, if any, as the package's modules overlay its files. The
    /// plan resolved every import by name in that one order, and a placeholder directory holds
    /// only modules of its own logical directory, so Windows binds each import as the plan did,
    /// same-named modules of other directories included: to a module of that name it has
    /// loaded, or to the first file of the name in the list. A directory whose path holds a
    /// `;`, which a search path cannot, is left out after its placeholder directory: only a
    /// file on disk that is no package module is not found there. `None` when a placeholder
    /// directory's path holds one.
    fn search_path(
        &self,
        placeholders: &PlaceholderSet,
        search: &SearchContext,
        env: &Environment<'_>,
    ) -> Option<Vec<u16>> {
        let root = self.images.files.root();
        let mut path = Vec::new();
        let mut add = |directory: &[u16]| {
            if directory.contains(&SEMICOLON) {
                return None;
            }
            if !path.is_empty() {
                path.push(SEMICOLON);
            }
            path.extend_from_slice(directory);
            Some(())
        };
        for directory in search.directories(root.directory().as_units(), env) {
            // The loader skips a directory it cannot open.
            let Ok(directory) = full_path(&directory, env) else {
                continue;
            };
            if let Placement::Inside(relative) = root.place(&directory)
                && let Some(overlay) = placeholders.directory_of(relative.as_units())
            {
                let overlay: Vec<u16> = overlay.as_os_str().encode_wide().collect();
                add(&overlay)?;
            }
            if !directory.as_units().contains(&SEMICOLON) {
                add(directory.as_units())?;
            }
        }
        path.push(0);
        Some(path)
    }

    /// Marks the modules the root's load maps in a plan with an IL-only assembly: Windows
    /// searches the root's directory for its dependencies (`LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`),
    /// where the placeholders of its logical directory are. It ignores an IL-only image's
    /// imports, so it would not map one as the dependency it is in the plan.
    fn group(guard: &LoaderGuard<'_>, members: &mut [Member<'_>]) {
        let Some(directory) = members
            .last()
            .and_then(|root| directory_part(placeholder_path(&root.placeholder)))
        else {
            return;
        };
        let mut alone: Vec<bool> = members
            .iter()
            .map(|member| {
                !member.loader_bound
                    || directory_part(placeholder_path(&member.placeholder))
                        .is_none_or(|own| !eq_ignore_case(own, directory))
            })
            .collect();
        let imports: Vec<Vec<usize>> = {
            let state = guard.state();
            members
                .iter()
                .map(|member| {
                    state
                        .imports(member.instance.module)
                        .iter()
                        .filter_map(|&import| {
                            members.iter().position(|m| m.instance.module == import)
                        })
                        .collect()
                })
                .collect()
        };
        // What a module loaded on its own imports is loaded before it.
        let mut stack: Vec<usize> = alone
            .iter()
            .enumerate()
            .filter_map(|(index, &alone)| alone.then_some(index))
            .collect();
        while let Some(index) = stack.pop() {
            for &import in imports.get(index).map_or(&[][..], Vec::as_slice) {
                if let Some(slot) = alone.get_mut(import)
                    && !*slot
                {
                    *slot = true;
                    stack.push(import);
                }
            }
        }
        if alone.last() == Some(&true) {
            return;
        }
        for (member, alone) in members.iter_mut().zip(alone) {
            member.grouped = !alone;
        }
    }

    /// Undoes a failed load after Windows has, and returns the error the load fails with:
    /// `error`, unless restoring the CFG targets of a module Windows keeps failed, which the
    /// load would report had it succeeded. `failed` is the member whose own load failed, which
    /// Windows drops whatever holds it (measured), as it drops the modules that import the
    /// module that failed and those nothing holds. The registry keeps the modules Windows still
    /// has mapped that something outside the load holds, each with one instance reference of
    /// the service's. References the application took stay its own, even on a module that
    /// goes: Windows may keep its image for them.
    fn abort(
        &self,
        guard: &LoaderGuard<'_>,
        plan: &LoadPlan,
        members: &[Member<'_>],
        failed: Option<usize>,
        error: Win32Error,
    ) -> Win32Error {
        let root = plan.root.module;
        // One loaded ahead of the plan holds the reference its own load would have taken.
        let references: Vec<u32> = {
            let mut handles = self.handles();
            members
                .iter()
                .map(|member| {
                    if handles.take_ahead(member.instance) {
                        1
                    } else {
                        member.references
                    }
                })
                .collect()
        };
        // Asked before the handle table is locked.
        let mapped: Vec<Option<HMODULE>> = members
            .iter()
            .enumerate()
            .map(|(index, member)| {
                if Some(index) == failed {
                    return None;
                }
                // SAFETY: the placeholder path is NUL-terminated.
                let handle = unsafe { GetModuleHandleW::call(member.placeholder.as_ptr()) };
                (!handle.is_null()).then_some(handle)
            })
            .collect();
        // Read before a release below unloads one, with what it alone holds.
        let sizes: Vec<usize> = mapped
            .iter()
            .map(|&mapped| mapped.map_or(0, image_size))
            .collect();
        // Before the releases below, whose `DllMain` calls may reach the modules that stay.
        let restored = self.restore_left_mapped(members, &references, &mapped);
        let modules: Vec<ModuleId> = members
            .iter()
            .zip(&mapped)
            .filter(|(_, handle)| handle.is_some())
            .map(|(member, _)| member.instance.module)
            .collect();
        let rollback = guard.state().abort(plan.transaction, &modules);
        // In reverse plan order, so Windows detaches what goes in its order.
        let members = members.iter().zip(mapped).zip(sizes).zip(references);
        for (((member, mapped), size), references) in members.rev() {
            let instance = member.instance;
            let stays = rollback
                .as_ref()
                .is_ok_and(|rollback| !rollback.discard.contains(&instance));
            let known = {
                let mut handles = self.handles();
                let known = handles.handle(instance);
                if stays
                    && known.is_none()
                    && let Some(handle) = mapped
                {
                    handles.found(instance, handle, size);
                }
                handles.forget_pending(instance);
                if !stays {
                    handles.remove(instance);
                }
                known
            };
            let held =
                references + u32::from(known.is_some() && member.referenced_when_found(root));
            if !stays {
                if let Some(handle) = known {
                    for _ in 0..held {
                        release(handle);
                    }
                }
                continue;
            }
            let Some(handle) = known.or(mapped) else {
                continue;
            };
            if held == 0 {
                Self::add_loader_reference(handle);
            }
            for _ in 1..held {
                release(handle);
            }
        }
        // After the plan's modules, which import them. The load already failed, so a failure
        // to release them is not reported.
        if let Ok(Rollback {
            unload: Some(unload),
            ..
        }) = rollback
        {
            let _ = self.unload(guard, &unload);
        }
        restored.err().unwrap_or(error)
    }

    /// Restores the CFG targets of every module of a failed load that Windows still maps,
    /// unless its own load did: Windows keeps the image of a module something outside the load
    /// holds even where the registry stops tracking it, such as one only the image of the
    /// module that failed holds. Returns the first error.
    fn restore_left_mapped(
        &self,
        members: &[Member<'_>],
        references: &[u32],
        mapped: &[Option<HMODULE>],
    ) -> Result<(), Win32Error> {
        let Some(placeholders) = self.placeholders.get() else {
            return Ok(());
        };
        let known: Vec<Option<HMODULE>> = {
            let handles = self.handles();
            members
                .iter()
                .map(|member| handles.handle(member.instance))
                .collect()
        };
        members
            .iter()
            .zip(known)
            .zip(mapped)
            .zip(references)
            // One whose own load succeeded restored itself.
            .filter(|&(_, &references)| references == 0)
            .filter_map(|(((member, known), &mapped), _)| Some((member, known.or(mapped)?)))
            .map(|(member, base)| {
                placeholders
                    .restore_cfg(member.logical, base)
                    .map_err(|error| Win32Error(load_error_code(&error)))
            })
            .fold(Ok(()), Result::and)
    }

    /// Drops the instance reference of every module of `plan`, in its order, and finishes
    /// it; returns the error of the first release that failed.
    fn unload(&self, guard: &LoaderGuard<'_>, plan: &UnloadPlan) -> Option<u32> {
        let mut first_error = None;
        for &module in &plan.modules {
            let Some(live) = self.handles().remove(module) else {
                continue;
            };
            if release(live.handle as HMODULE) == 0 && first_error.is_none() {
                first_error = Some(hook_abi::last_error());
            }
        }
        let _ = guard.state().finish_unload(plan.transaction);
        first_error
    }

    fn deployed_path(&self, module: ModuleId) -> Arc<[u16]> {
        let state = self.shared.state();
        state
            .resolver()
            .deployed_path(module)
            .map_or_else(|| Arc::from([]), |path| Arc::from(path.as_units()))
    }

    /// Adds a loader reference without running `DllMain`, as `GetModuleHandleEx` does.
    pub(super) fn add_loader_reference(handle: HMODULE) -> bool {
        // SAFETY: `handle` is a live image base.
        unsafe { LdrAddRefDll::call(0, handle) == STATUS_SUCCESS }
    }

    pub(crate) fn free_library(&self, handle: HMODULE) -> Outcome<(), Win32Error> {
        match self.unload_dll(handle) {
            Outcome::PassThrough => self.free_view(handle),
            outcome => outcome,
        }
    }

    /// Releases one reference of the package module `handle`, as `LdrUnloadDll` does, which
    /// `FreeLibrary` calls for a module.
    pub(crate) fn unload_dll(&self, handle: HMODULE) -> Outcome<(), Win32Error> {
        let Some(instance) = self.instance_of(handle) else {
            return Outcome::PassThrough;
        };
        match self.shared.release(instance.module) {
            Ok(Released::Retained { released }) => {
                if released && release(handle) == 0 {
                    let code = hook_abi::last_error();
                    return Outcome::Fail(Win32Error(if code == 0 {
                        Win32Error::MOD_NOT_FOUND.0
                    } else {
                        code
                    }));
                }
                Outcome::Done(())
            }
            Ok(Released::Unload(guard, plan)) => {
                // This call's explicit reference owns its own loader reference; the plan
                // then drops the instance reference of every module it unloads.
                let released = (release(handle) == 0).then(hook_abi::last_error);
                let unloaded = self.unload(&guard, &plan);
                match released.or(unloaded) {
                    Some(0) => Outcome::Fail(Win32Error::MOD_NOT_FOUND),
                    Some(code) => Outcome::Fail(Win32Error(code)),
                    None => Outcome::Done(()),
                }
            }
            Err(error) => Outcome::Fail(error.win32()),
        }
    }
}

pub(super) fn release(handle: HMODULE) -> BOOL {
    // SAFETY: the service holds a loader reference on `handle`, which this gives back.
    unsafe { FreeLibrary::call(handle) }
}

/// Only an image the placeholder cannot represent is a bad image; a placeholder the file
/// system refuses fails with the system's error, as a DLL that cannot be opened does.
fn create_error_code(error: &load::PlaceholderError) -> u32 {
    match error {
        load::PlaceholderError::Io(error) => os_error_code(error),
        load::PlaceholderError::Image(_)
        | load::PlaceholderError::Pe(_)
        | load::PlaceholderError::Layout(_)
        | load::PlaceholderError::Shape(_) => Win32Error::BAD_EXE_FORMAT.0,
        load::PlaceholderError::Cfg(error) if error.is_image_defect() => {
            Win32Error::BAD_EXE_FORMAT.0
        }
        load::PlaceholderError::Cfg(_)
        | load::PlaceholderError::Logical(_)
        | load::PlaceholderError::NonceCollision => Win32Error::MOD_NOT_FOUND.0,
    }
}

fn load_error_code(error: &load::LoadError) -> u32 {
    match error {
        load::LoadError::Load(error) => os_error_code(error),
        load::LoadError::UnknownName => Win32Error::MOD_NOT_FOUND.0,
        load::LoadError::Cfg(error) if error.is_image_defect() => Win32Error::BAD_EXE_FORMAT.0,
        // The image loaded, so the failure is the runtime's, not the file's.
        load::LoadError::Cfg(_) => Win32Error::DLL_INIT_FAILED.0,
    }
}

fn os_error_code(error: &io::Error) -> u32 {
    error
        .raw_os_error()
        .map_or(Win32Error::MOD_NOT_FOUND.0, i32::cast_unsigned)
}

fn placeholder_path(placeholder: &[u16]) -> &[u16] {
    placeholder.strip_suffix(&[0]).unwrap_or(placeholder)
}

pub(super) fn image_size(handle: HMODULE) -> usize {
    let base = handle.cast::<u8>();
    // SAFETY: `handle` is an image this service loaded and has not freed.
    unsafe { Module::from_base(base, 0) }.map_or(0, |module| module.size())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_placeholder_that_cannot_be_written_fails_with_the_system_error() {
        let code = |error| create_error_code(&load::PlaceholderError::Io(error));
        assert_eq!(
            code(io::Error::from_raw_os_error(
                Win32Error::PATH_NOT_FOUND.0.cast_signed()
            )),
            Win32Error::PATH_NOT_FOUND.0
        );
        assert_eq!(
            code(io::Error::from_raw_os_error(
                Win32Error::ACCESS_DENIED.0.cast_signed()
            )),
            Win32Error::ACCESS_DENIED.0
        );
        assert_eq!(
            code(io::Error::other("no code")),
            Win32Error::MOD_NOT_FOUND.0
        );
        assert_eq!(
            create_error_code(&load::PlaceholderError::Shape("too small")),
            Win32Error::BAD_EXE_FORMAT.0
        );
        assert_eq!(
            create_error_code(&load::PlaceholderError::Cfg(
                load::CfgError::EntryOutOfImage(0x1000)
            )),
            Win32Error::BAD_EXE_FORMAT.0
        );
    }

    #[test]
    fn only_a_malformed_cfg_table_is_a_bad_image() {
        let code = |error| load_error_code(&load::LoadError::Cfg(error));
        assert_eq!(
            code(load::CfgError::EntryOutOfImage(0x1000)),
            Win32Error::BAD_EXE_FORMAT.0
        );
        for error in [
            load::CfgError::PageNotCommitted { address: 0x1000 },
            load::CfgError::SlotNotProcessed {
                page: 0x1000,
                offset: 0,
            },
            load::CfgError::Api(io::Error::other("refused")),
        ] {
            assert_eq!(code(error), Win32Error::DLL_INIT_FAILED.0);
        }
    }
}
