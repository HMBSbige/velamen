//! A module stays loaded while it is reachable through imports from a module with an explicit
//! reference, a pin, or an unfinished load, and every call leaves each loaded module so
//! reachable. Measured on Windows 11 build 26300:
//!
//! - A dependency also loaded explicitly survives the release of its importer.
//! - `FreeLibrary` on a module held only by an importer succeeds and does nothing, however
//!   often it is repeated.
//! - A pinned module and everything it imports stay until the process ends.
//! - `GetProcAddress` through a forwarder makes its target, and the target of every further
//!   forwarder it follows, a dependency of the module looked up, loading it if needed: the
//!   target then stays while that module does, even after its own explicit references are
//!   released, and a repeated lookup adds nothing.
//! - The import cycles of one load are freed as a unit, but a dependency added later that
//!   closes a cycle keeps every module of the cycle until the process ends. Windows does not
//!   pin them (their explicit references still count, to no effect); the registry does, which
//!   looks the same.
//! - Windows maps every module of a load before it initializes any. When an initialization
//!   fails, Windows keeps the modules the load mapped that something outside the load holds
//!   (an explicit reference, a cycle closed by a forwarder, an importer that stays), initialized
//!   or not. One it never initialized stays so: a later `LoadLibrary` of it returns it without
//!   running its `DllMain`, and its unload runs none either. The rest of the load goes, with
//!   what only it held, such as the target of a forwarder a `DllMain` of the load followed.
//!   The module that failed and those that import it go whatever holds them: a reference keeps
//!   only the image, which no name finds any more, with what it imports, until it is released.
//!   The registry tracks neither.
//!
//! The registry decides; the caller does the work and reports what Windows mapped. Modules being
//! loaded are visible to lookups, as in Windows, where `DllMain` may load modules of the same
//! load.

use std::collections::BTreeSet;

use velamen_path::{FullPath, VirtualRoot};

use crate::catalog::{Catalog, ModuleId};
use crate::error::LoadError;
use crate::name::ModuleKey;
use crate::order::{components, release_order};
use crate::plan::plan;
use crate::resolve::{LoadedModules, Resolver};
use crate::search::{LoadEnvironment, SearchContext};

/// The file bytes of package modules.
pub trait ImageSource {
    /// The bytes of `module` as stored in the package.
    fn image(&self, module: ModuleId) -> Option<&[u8]>;
}

/// One load of a module. A module unloaded and loaded again is a new instance, with new
/// global state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Instance {
    /// The module.
    pub module: ModuleId,
    /// Increases with every load of the module, including abandoned ones.
    pub generation: u32,
}

/// A load or unload in progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TransactionId(u64);

/// What keeps the module a load asks for loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holder {
    /// An explicit reference, as `LoadLibrary` takes.
    Reference,
    /// This loaded module, as its dependency: what `GetProcAddress` does with the target of
    /// one of its forwarders.
    Importer(ModuleId),
}

/// The result of [`Registry::load`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadStart {
    /// The module was already loaded and is now held as the load asked.
    Loaded(Instance),
    /// The module must be loaded; nothing changes until the plan is committed or aborted.
    Plan(LoadPlan),
}

/// New modules to load for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadPlan {
    /// The transaction to report progress to.
    pub transaction: TransactionId,
    /// The requested module.
    pub root: Instance,
    /// The new modules in initialization order; the root is last.
    pub modules: Vec<PlannedModule>,
}

/// A module to map and initialize.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedModule {
    /// The new instance.
    pub instance: Instance,
    /// For a dependency, the path Windows builds from the import or forwarder name that found
    /// it (the module path Windows reports); `None` for the requested module.
    pub path: Option<FullPath>,
}

/// What to undo after [`Registry::abort`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rollback {
    /// The modules of the plan that go; the others are loaded now.
    pub discard: Vec<Instance>,
    /// Loaded modules that only modules of the plan held, such as the target of a forwarder
    /// a `DllMain` of the load followed: to unload, as [`Release::Unload`] does, after the
    /// plan is undone.
    pub unload: Option<UnloadPlan>,
}

/// The result of [`Registry::release`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Release {
    /// The module stays loaded.
    Retained {
        /// Whether this release dropped an explicit reference.
        released: bool,
    },
    /// Modules to unload.
    Unload(UnloadPlan),
}

/// Modules that lost their last holder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnloadPlan {
    /// The transaction to finish.
    pub transaction: TransactionId,
    /// The modules in detach order; detach each, unmap all, then call
    /// [`Registry::finish_unload`].
    pub modules: Vec<Instance>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Loading(TransactionId),
    Ready,
    Unloading(TransactionId),
}

#[derive(Debug)]
struct Node {
    state: State,
    references: u32,
    pinned: bool,
    /// Statically or through forwarders, in order.
    imports: Vec<ModuleId>,
    /// Position in the process's initialization order.
    initialized: Option<u64>,
    /// Position in the process's load order.
    loaded: u64,
}

#[derive(Debug, Default)]
struct Slot {
    generation: u32,
    node: Option<Node>,
}

#[derive(Debug)]
enum Transaction {
    Load {
        root: ModuleId,
        holder: Holder,
        modules: Vec<ModuleId>,
    },
    Unload {
        modules: Vec<ModuleId>,
    },
}

/// The package modules of one process and their state. Not synchronized; see
/// [`SharedRegistry`](crate::SharedRegistry) for use from several threads.
#[derive(Debug)]
pub struct Registry {
    catalog: Catalog,
    root: VirtualRoot,
    slots: Vec<Slot>,
    transactions: Vec<(TransactionId, Transaction)>,
    next_transaction: u64,
    next_initialization: u64,
    next_load: u64,
}

impl LoadedModules for Registry {
    /// The one loaded first, which Windows finds by base name (measured on Windows 11 build
    /// 26300 with two same-named DLLs loaded by full path, in either order).
    fn loaded_with_base_name(&self, name: ModuleKey<'_>) -> Option<ModuleId> {
        self.catalog
            .with_base_name(name)
            .iter()
            .copied()
            .filter(|&module| self.is_loaded(module))
            .min_by_key(|&module| self.node(module).map_or(u64::MAX, |node| node.loaded))
    }

    fn is_loaded(&self, module: ModuleId) -> bool {
        self.node(module)
            .is_some_and(|node| !matches!(node.state, State::Unloading(_)))
    }
}

impl Registry {
    /// No module loaded yet.
    #[must_use]
    pub fn new(catalog: Catalog, root: VirtualRoot) -> Self {
        let slots = (0..catalog.len()).map(|_| Slot::default()).collect();
        Self {
            catalog,
            root,
            slots,
            transactions: Vec::new(),
            next_transaction: 0,
            next_initialization: 0,
            next_load: 0,
        }
    }

    /// The modules.
    #[must_use]
    pub const fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// A resolver over this registry's catalog and root; pass the registry itself as
    /// [`LoadedModules`].
    #[must_use]
    pub const fn resolver(&self) -> Resolver<'_> {
        Resolver::new(&self.catalog, &self.root)
    }

    fn node(&self, module: ModuleId) -> Option<&Node> {
        self.slots.get(module.index())?.node.as_ref()
    }

    fn node_mut(&mut self, module: ModuleId) -> Option<&mut Node> {
        self.slots.get_mut(module.index())?.node.as_mut()
    }

    /// A module that did not finish initializing (the one that failed) sorts last.
    fn initialized_at(&self, module: ModuleId) -> u64 {
        self.node(module)
            .and_then(|n| n.initialized)
            .unwrap_or(u64::MAX)
    }

    pub(crate) fn instance_of(&self, module: ModuleId) -> Instance {
        Instance {
            module,
            generation: self
                .slots
                .get(module.index())
                .map_or(0, |slot| slot.generation),
        }
    }

    /// The loaded instance of `module`, as `GetModuleHandle` finds it; modules whose load
    /// has not finished are included.
    #[must_use]
    pub fn instance(&self, module: ModuleId) -> Option<Instance> {
        self.is_loaded(module).then(|| self.instance_of(module))
    }

    /// Whether `module` is loaded and fully initialized.
    #[must_use]
    pub fn is_ready(&self, module: ModuleId) -> bool {
        self.node(module)
            .is_some_and(|node| node.state == State::Ready)
    }

    /// The explicit reference count and pin state of a loaded module.
    #[must_use]
    pub fn references(&self, module: ModuleId) -> Option<(u32, bool)> {
        self.node(module).map(|node| (node.references, node.pinned))
    }

    /// The package modules a loaded module imports, statically or through forwarders.
    #[must_use]
    pub fn imports(&self, module: ModuleId) -> &[ModuleId] {
        self.node(module).map_or(&[], |node| &node.imports)
    }

    /// Adds an explicit reference to a loaded module.
    ///
    /// # Errors
    ///
    /// [`LoadError::NotLoaded`] when the module is not loaded or is being unloaded.
    pub fn add_reference(&mut self, module: ModuleId) -> Result<Instance, LoadError> {
        let instance = self.instance(module).ok_or(LoadError::NotLoaded(module))?;
        if let Some(node) = self.node_mut(module) {
            node.references = node.references.saturating_add(1);
        }
        Ok(instance)
    }

    /// Makes the loaded `module` a dependency of the loaded `importer`, as resolving a
    /// forwarder into `module` for `importer` does; a dependency already recorded stays as it
    /// is. A dependency that closes a cycle of imports pins every module of the cycle.
    ///
    /// # Errors
    ///
    /// [`LoadError::NotLoaded`] when either module is not loaded or is being unloaded.
    pub fn add_import(
        &mut self,
        importer: ModuleId,
        module: ModuleId,
    ) -> Result<Instance, LoadError> {
        let instance = self.instance(module).ok_or(LoadError::NotLoaded(module))?;
        if !self.is_loaded(importer) {
            return Err(LoadError::NotLoaded(importer));
        }
        if importer == module || self.imports(importer).contains(&module) {
            return Ok(instance);
        }
        let reached = self.reach([module], &BTreeSet::new());
        // Modules already in a cycle together were loaded together, which Windows frees as a
        // unit (measured), or are pinned already.
        let closes_cycle = reached.contains(&importer)
            && !self.reach([importer], &BTreeSet::new()).contains(&module);
        if let Some(node) = self.node_mut(importer) {
            node.imports.push(module);
        }
        if closes_cycle {
            // Everything in the cycle is reachable from `module`.
            let component = components(&reached, &|m| self.imports(m));
            let cycle: Vec<ModuleId> = reached
                .iter()
                .copied()
                .filter(|m| component.get(m) == component.get(&importer))
                .collect();
            for m in cycle {
                if let Some(node) = self.node_mut(m) {
                    node.pinned = true;
                }
            }
        }
        Ok(instance)
    }

    fn hold(&mut self, module: ModuleId, holder: Holder) -> Result<Instance, LoadError> {
        match holder {
            Holder::Reference => self.add_reference(module),
            Holder::Importer(importer) => self.add_import(importer, module),
        }
    }

    /// Takes `module` out of every lookup by path and name, as if the package did not have it;
    /// whether it was: a module this registry tracks, loaded or not yet unloaded, stays.
    pub fn withdraw(&mut self, module: ModuleId) -> bool {
        if self.is_tracked(module) {
            return false;
        }
        self.catalog.withdraw(module);
        true
    }

    /// Pins a loaded module until the process ends (`GET_MODULE_HANDLE_EX_FLAG_PIN`).
    ///
    /// # Errors
    ///
    /// [`LoadError::NotLoaded`] when the module is not loaded or is being unloaded.
    pub fn pin(&mut self, module: ModuleId) -> Result<Instance, LoadError> {
        let instance = self.instance(module).ok_or(LoadError::NotLoaded(module))?;
        if let Some(node) = self.node_mut(module) {
            node.pinned = true;
        }
        Ok(instance)
    }

    /// Starts loading `module` as an image for a request resolved under `search`, or holds
    /// it for `holder` when it is loaded.
    ///
    /// The plan covers every package module the static imports reach, transitively and through
    /// forwarders, that is not loaded yet. Every symbol imported from a package module is
    /// checked, so a load Windows would fail with `ERROR_PROC_NOT_FOUND` fails before anything
    /// is mapped.
    ///
    /// # Errors
    ///
    /// [`LoadError::Unloading`] when the module is being unloaded, [`LoadError::NotLoaded`]
    /// when the importer that is to hold it is not loaded, and the image and binding errors
    /// of the modules to load. Nothing changes on error.
    pub fn load(
        &mut self,
        module: ModuleId,
        holder: Holder,
        search: &SearchContext,
        images: &impl ImageSource,
        env: &impl LoadEnvironment,
    ) -> Result<LoadStart, LoadError> {
        if let Holder::Importer(importer) = holder
            && !self.is_loaded(importer)
        {
            return Err(LoadError::NotLoaded(importer));
        }
        match self.node(module).map(|node| node.state) {
            Some(State::Unloading(_)) => return Err(LoadError::Unloading(module)),
            Some(_) => return self.hold(module, holder).map(LoadStart::Loaded),
            None => {}
        }
        let transaction = self.allocate_transaction();
        match plan(self, module, transaction, search, images, env) {
            Ok(modules) => {
                self.transactions.push((
                    transaction,
                    Transaction::Load {
                        root: module,
                        holder,
                        modules: modules.iter().map(|m| m.instance.module).collect(),
                    },
                ));
                Ok(LoadStart::Plan(LoadPlan {
                    transaction,
                    root: self.instance_of(module),
                    modules,
                }))
            }
            Err(error) => {
                self.discard_loading(transaction);
                Err(error)
            }
        }
    }

    fn allocate_transaction(&mut self) -> TransactionId {
        let transaction = TransactionId(self.next_transaction);
        self.next_transaction += 1;
        transaction
    }

    fn discard_loading(&mut self, transaction: TransactionId) {
        let discarded: Vec<ModuleId> = self
            .catalog
            .ids()
            .filter(|&m| {
                self.node(m)
                    .is_some_and(|node| node.state == State::Loading(transaction))
            })
            .collect();
        for module in &discarded {
            if let Some(slot) = self.slots.get_mut(module.index()) {
                slot.node = None;
            }
        }
        // A forwarder followed while the load ran can make a module outside it depend on one
        // of its modules.
        for node in self.slots.iter_mut().filter_map(|slot| slot.node.as_mut()) {
            node.imports.retain(|module| !discarded.contains(module));
        }
    }

    /// Loading, loaded or unloading.
    pub(crate) fn is_tracked(&self, module: ModuleId) -> bool {
        self.node(module).is_some()
    }

    pub(crate) fn insert_loading(
        &mut self,
        module: ModuleId,
        transaction: TransactionId,
    ) -> Result<(), LoadError> {
        let slot = self
            .slots
            .get_mut(module.index())
            .ok_or(LoadError::ImageUnavailable(module))?;
        slot.generation = slot.generation.wrapping_add(1);
        slot.node = Some(Node {
            state: State::Loading(transaction),
            references: 0,
            pinned: false,
            imports: Vec::new(),
            initialized: None,
            loaded: self.next_load,
        });
        self.next_load += 1;
        Ok(())
    }

    pub(crate) fn set_imports(&mut self, module: ModuleId, imports: Vec<ModuleId>) {
        if let Some(node) = self.node_mut(module) {
            node.imports = imports;
        }
    }

    fn load_transaction(
        &self,
        transaction: TransactionId,
    ) -> Result<(ModuleId, Holder, &[ModuleId]), LoadError> {
        match self.transactions.iter().find(|(id, _)| *id == transaction) {
            Some((
                _,
                Transaction::Load {
                    root,
                    holder,
                    modules,
                },
            )) => Ok((*root, *holder, modules)),
            _ => Err(LoadError::UnknownTransaction),
        }
    }

    /// Records that `module` of a load transaction finished initializing (or has nothing
    /// to run). Call in plan order.
    ///
    /// # Errors
    ///
    /// [`LoadError::UnknownTransaction`] or [`LoadError::NotInTransaction`].
    pub fn initialized(
        &mut self,
        transaction: TransactionId,
        module: ModuleId,
    ) -> Result<(), LoadError> {
        self.load_transaction(transaction)?;
        let sequence = self.next_initialization;
        let node = self
            .node_mut(module)
            .filter(|node| node.state == State::Loading(transaction) && node.initialized.is_none())
            .ok_or(LoadError::NotInTransaction(module))?;
        node.initialized = Some(sequence);
        self.next_initialization += 1;
        Ok(())
    }

    /// Finishes a load: every module of the plan is loaded and the root is held as the load
    /// asked. Modules not reported initialized count as initialized in plan order.
    ///
    /// # Errors
    ///
    /// [`LoadError::UnknownTransaction`], or [`LoadError::NotLoaded`] when the importer that
    /// is to hold the root is no longer loaded (a `DllMain` of the load released what held
    /// it); the load is then unchanged, to be aborted. An importer only modules of the load
    /// still hold ends up in a cycle with the root, which stays loaded (see
    /// [`add_import`](Self::add_import)).
    pub fn commit(&mut self, transaction: TransactionId) -> Result<Instance, LoadError> {
        if let (_, Holder::Importer(importer), _) = self.load_transaction(transaction)?
            && !self.is_loaded(importer)
        {
            return Err(LoadError::NotLoaded(importer));
        }
        let (root, holder, modules) = self.take_load_transaction(transaction)?;
        for module in modules {
            let sequence = self.next_initialization;
            if let Some(node) = self.node_mut(module) {
                node.state = State::Ready;
                if node.initialized.is_none() {
                    node.initialized = Some(sequence);
                    self.next_initialization += 1;
                }
            }
        }
        self.hold(root, holder)
    }

    fn take_load_transaction(
        &mut self,
        transaction: TransactionId,
    ) -> Result<(ModuleId, Holder, Vec<ModuleId>), LoadError> {
        let load = self
            .transactions
            .extract_if(.., |(id, entry)| {
                *id == transaction && matches!(entry, Transaction::Load { .. })
            })
            .next();
        match load {
            Some((
                _,
                Transaction::Load {
                    root,
                    holder,
                    modules,
                },
            )) => Ok((root, holder, modules)),
            _ => Err(LoadError::UnknownTransaction),
        }
    }

    /// Abandons a load after a failure. `mapped` names the modules of the plan Windows still
    /// has mapped: those it mapped for the load or initialized, without the module whose
    /// initialization failed and those it dropped with it. Of these, the ones something other
    /// than the load holds stay loaded, initialized or not; the rest of the plan goes, with
    /// what only it held.
    ///
    /// # Errors
    ///
    /// [`LoadError::UnknownTransaction`].
    pub fn abort(
        &mut self,
        transaction: TransactionId,
        mapped: &[ModuleId],
    ) -> Result<Rollback, LoadError> {
        let (root, _, modules) = self.load_transaction(transaction)?;
        let gone: BTreeSet<ModuleId> = modules
            .iter()
            .copied()
            .filter(|m| !mapped.contains(m))
            .collect();
        let held = self.held(Some(transaction), &gone);
        let (kept, abandoned): (BTreeSet<ModuleId>, BTreeSet<ModuleId>) =
            modules.iter().partition(|m| held.contains(m));
        let discard: Vec<Instance> = abandoned.iter().map(|&m| self.instance_of(m)).collect();
        let unheld = self.unheld(&abandoned);
        // Ordered with the abandoned modules, which import them.
        let unload: Vec<ModuleId> = release_order(
            root,
            &abandoned.union(&unheld).copied().collect(),
            |m| self.imports(m),
            |m| self.initialized_at(m),
        )
        .into_iter()
        .filter(|m| !abandoned.contains(m))
        .collect();
        for module in kept {
            if let Some(node) = self.node_mut(module) {
                node.state = State::Ready;
            }
        }
        self.discard_loading(transaction);
        self.transactions.retain(|(id, _)| *id != transaction);
        let unload = (!unload.is_empty()).then(|| self.begin_unload(unload));
        Ok(Rollback { discard, unload })
    }

    /// Drops an explicit reference, as `FreeLibrary` does, and unloads what nothing holds
    /// any more. A pinned module, or one without explicit references, stays as it is; so does
    /// one whose load has not finished, which that load holds.
    ///
    /// # Errors
    ///
    /// [`LoadError::NotLoaded`] when the module is not loaded or is being unloaded.
    pub fn release(&mut self, module: ModuleId) -> Result<Release, LoadError> {
        let node = self
            .node_mut(module)
            .filter(|node| !matches!(node.state, State::Unloading(_)))
            .ok_or(LoadError::NotLoaded(module))?;
        if node.pinned || node.references == 0 {
            return Ok(Release::Retained { released: false });
        }
        node.references -= 1;
        if node.references > 0 || node.state != State::Ready {
            return Ok(Release::Retained { released: true });
        }
        let unheld = self.unheld(&BTreeSet::new());
        if unheld.is_empty() {
            return Ok(Release::Retained { released: true });
        }
        let order = release_order(
            module,
            &unheld,
            |m| self.imports(m),
            |m| self.initialized_at(m),
        );
        Ok(Release::Unload(self.begin_unload(order)))
    }

    /// The ready modules nothing holds once the modules of `abandoned`, a load being
    /// aborted, are gone.
    fn unheld(&self, abandoned: &BTreeSet<ModuleId>) -> BTreeSet<ModuleId> {
        let held = self.held(None, abandoned);
        self.catalog
            .ids()
            .filter(|m| self.is_ready(*m) && !held.contains(m))
            .collect()
    }

    /// The modules reachable through imports, avoiding `gone`, from a module with an
    /// explicit reference, a pin, or an unfinished load other than `ending`.
    fn held(&self, ending: Option<TransactionId>, gone: &BTreeSet<ModuleId>) -> BTreeSet<ModuleId> {
        let roots = self.catalog.ids().filter(|&m| {
            self.node(m).is_some_and(|n| {
                n.references > 0
                    || n.pinned
                    || matches!(n.state, State::Loading(t) if Some(t) != ending)
            })
        });
        self.reach(roots, gone)
    }

    fn reach(
        &self,
        from: impl IntoIterator<Item = ModuleId>,
        gone: &BTreeSet<ModuleId>,
    ) -> BTreeSet<ModuleId> {
        let mut reached = BTreeSet::new();
        let mut stack: Vec<ModuleId> = from.into_iter().filter(|m| !gone.contains(m)).collect();
        while let Some(module) = stack.pop() {
            if reached.insert(module) {
                stack.extend(
                    self.imports(module)
                        .iter()
                        .filter(|m| !reached.contains(m) && !gone.contains(m)),
                );
            }
        }
        reached
    }

    /// Starts unloading `modules`, given in detach order.
    fn begin_unload(&mut self, modules: Vec<ModuleId>) -> UnloadPlan {
        let transaction = self.allocate_transaction();
        for &module in &modules {
            if let Some(node) = self.node_mut(module) {
                node.state = State::Unloading(transaction);
            }
        }
        let instances = modules.iter().map(|&m| self.instance_of(m)).collect();
        self.transactions
            .push((transaction, Transaction::Unload { modules }));
        UnloadPlan {
            transaction,
            modules: instances,
        }
    }

    /// Finishes an unload: its modules are no longer loaded.
    ///
    /// # Errors
    ///
    /// [`LoadError::UnknownTransaction`].
    pub fn finish_unload(&mut self, transaction: TransactionId) -> Result<(), LoadError> {
        let index = self
            .transactions
            .iter()
            .position(|(id, t)| *id == transaction && matches!(t, Transaction::Unload { .. }))
            .ok_or(LoadError::UnknownTransaction)?;
        let (_, unload) = self.transactions.swap_remove(index);
        if let Transaction::Unload { modules } = unload {
            for module in modules {
                if let Some(slot) = self.slots.get_mut(module.index()) {
                    slot.node = None;
                }
            }
        }
        Ok(())
    }
}
