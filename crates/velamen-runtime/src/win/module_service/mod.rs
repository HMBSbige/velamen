//! The package module service. A request is resolved by `velamen_modules` against the package's
//! module catalog; only one that selects a package module is handled here, everything else
//! goes to Windows with the original arguments. The registry owns load state and references;
//! this module maps the planned images and keeps each live instance's `HMODULE`.
//!
//! A live image holds one loader reference of its own (the instance reference) plus one for
//! every explicit registry reference; an unload plan drops the instance references, so the
//! last reference unmaps the image. Windows itself maps every module of a plan of native and
//! mixed-mode modules while it loads the root, before it initializes any of them, searching
//! their placeholder directories in the plan's own search order. A plan with an IL-only
//! assembly is loaded the way the CLR is validated with: Windows maps the modules it finds next
//! to the root, and the others are loaded first, dependencies before their importer. Plans
//! unload in the registry's detach order, so `DllMain`s run in Windows' order. A module of an
//! unfinished load is known to every handle and name lookup once Windows has mapped it, and
//! `LoadLibrary` of it has Windows load its placeholder, which initializes it if it has not
//! yet; one Windows has not mapped yet is loaded ahead of its load, after what it imports, and
//! its load takes it over. A failed load keeps only what Windows still has mapped and something
//! outside the load holds, and never falls back to a same-named file on disk.
//!
//! The loader ignores an IL-only image's static imports, so they never pull in a package
//! module; an R2R image's imports are native and resolved normally.

use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, RwLock};

use velamen_format::{EntryKind, Index, Lookup};
use velamen_modules::{Catalog, CatalogError, ModuleId, Registry, SharedRegistry};
use velamen_path::LogicalPath;

use super::file_service::FileService;
use super::hook::{DllEvent, DllNotifications, NotificationError};
use super::load::{self, MapError, PlaceholderSet};
use environment::SearchState;
pub(crate) use exports::ProcSymbol;
use handles::HandleMap;
use images::Images;
use views::ViewMap;

mod api_sets;
mod entry_imports;
mod enumeration;
mod environment;
mod exports;
mod handles;
mod identity;
mod images;
mod loading;
mod resources;
mod unbound;
mod views;

pub(crate) use enumeration::Level;

/// Why the module service cannot be built for a package.
#[derive(Debug)]
pub enum ModuleServiceError {
    /// The package's module paths are not a valid catalog.
    Catalog(CatalogError),
    /// The placeholder backend cannot be installed in this process.
    Backend(MapError),
    /// Windows does not report module unloads to the service.
    Notifications(NotificationError),
}

impl fmt::Display for ModuleServiceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Catalog(error) => error.fmt(f),
            Self::Backend(error) => error.fmt(f),
            Self::Notifications(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ModuleServiceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Catalog(error) => Some(error),
            Self::Backend(error) => Some(error),
            Self::Notifications(error) => Some(error),
        }
    }
}

static SERVICE: RwLock<Option<Arc<ModuleService>>> = RwLock::new(None);

#[derive(Debug)]
pub(crate) struct ModuleService {
    catalog: Catalog,
    shared: SharedRegistry,
    images: Images,
    placeholders: OnceLock<PlaceholderSet>,
    handles: Mutex<HandleMap>,
    views: Arc<Mutex<ViewMap>>,
    search: SearchState,
    /// The image whose imports are the entry's imports of package modules.
    entry_imports: Option<ModuleId>,
    /// While Windows initializes its load.
    entry_initialization: Mutex<Option<entry_imports::EntryInitialization>>,
    /// Forgets the images Windows unloads.
    _unloads: DllNotifications,
}

impl Drop for ModuleService {
    fn drop(&mut self) {
        // A file still mapped by a pinned module stays until the process ends.
        if let Some(set) = self.placeholders.take() {
            let _ = set.remove();
        }
    }
}

impl ModuleService {
    pub(crate) fn current() -> Option<Arc<Self>> {
        SERVICE
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn set_published(service: Option<Arc<Self>>) {
        *SERVICE.write().unwrap_or_else(PoisonError::into_inner) = service;
    }

    /// `entry_imports` is an image whose imports are the entry's imports of package modules,
    /// served as a module of the package's root directory that the package does not hold.
    pub(crate) fn new(
        files: &'static FileService,
        entry_imports: Option<Vec<u8>>,
    ) -> Result<Self, ModuleServiceError> {
        let index = files.index();
        let mut paths: Vec<_> = index
            .entries()
            .filter(|entry| entry.kind() == EntryKind::File && entry.is_module())
            .filter_map(|entry| LogicalPath::new(&entry.path()).ok())
            .collect();
        let entry_imports =
            entry_imports.and_then(|image| Some((entry_imports_path(&index)?, image)));
        paths.extend(entry_imports.iter().map(|(path, _)| path.clone()));
        let catalog = Catalog::new(paths).map_err(ModuleServiceError::Catalog)?;
        if !catalog.is_empty() {
            load::install().map_err(ModuleServiceError::Backend)?;
        }
        let root = files.root().clone();
        let images = Images::new(files, catalog.clone());
        let entry_imports = entry_imports.and_then(|(path, image)| {
            let module = catalog.find(path.as_units())?;
            images.set(module, image);
            Some(module)
        });
        let search = SearchState::read(root.directory().as_units());
        let views = Arc::new(Mutex::new(ViewMap::default()));
        let unloads = {
            let views = Arc::downgrade(&views);
            DllNotifications::register(move |event| {
                if let (DllEvent::Unloaded(base), Some(views)) = (event, views.upgrade()) {
                    views
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .unloaded(base);
                }
            })
            .map_err(ModuleServiceError::Notifications)?
        };
        Ok(Self {
            shared: SharedRegistry::new(Registry::new(catalog.clone(), root)),
            catalog,
            images,
            placeholders: OnceLock::new(),
            handles: Mutex::new(HandleMap::default()),
            views,
            search,
            entry_imports,
            entry_initialization: Mutex::default(),
            _unloads: unloads,
        })
    }

    fn handles(&self) -> MutexGuard<'_, HandleMap> {
        self.handles.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn views(&self) -> MutexGuard<'_, ViewMap> {
        self.views.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A root directory file name for the image whose imports are the entry's that no entry of the
/// package has, random, so that no module an application loads or looks up by name is taken for
/// it: one of more names than it has entries is free.
fn entry_imports_path(index: &Index<'_>) -> Option<LogicalPath> {
    let random = RandomState::new();
    (0..=index.header().entry_count()).find_map(|n| {
        let tag = [n, !n].map(|salt| random.hash_one(salt));
        let name = format!("velamen-imports-{:016x}{:016x}.dll", tag[0], tag[1]);
        let name: Vec<u16> = name.encode_utf16().collect();
        matches!(index.find(&name), Lookup::NotFound)
            .then(|| LogicalPath::new(&name).ok())
            .flatten()
    })
}
