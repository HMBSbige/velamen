//! A package module is selected only where Windows, given the package files at their deployed
//! paths, would load that file. Everything else goes to Windows unchanged, so callers that probe
//! several names (as .NET does) see Windows' own results.
//!
//! Image loads (measured on Windows 11 build 26300):
//!
//! 1. A bare name is checked against the API set schema, the loaded-module list by base name,
//!    and `KnownDLLs`, in that order. A loaded module is returned even when the flags would not
//!    search its directory, including `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR` with a bare name,
//!    which otherwise fails; a module loaded by full path under a `KnownDLLs` name is returned
//!    in place of the known DLL.
//! 2. `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR` without a full path fails.
//! 3. A relative name is looked up in each directory of the [`SearchContext`]; the first
//!    existing file wins.
//!
//! A data or resource load first returns an image already loaded under the bare name or full
//! path, with one more reference. Otherwise it searches like `SearchPath`: a full or
//! dot-relative path is tried as is, then with `.dll` appended even when it has an extension;
//! a search-relative name gets `.dll` only without an extension. Data loads consult neither the
//! API set schema nor `KnownDLLs` (measured).

use velamen_path::units::ascii;
use velamen_path::{FullPath, NoCurrentDirectory, Placement, VirtualRoot, full_path, join};

use crate::catalog::{Catalog, ModuleId};
use crate::error::RequestError;
use crate::flags::{DataView, LoadFlags, LoadMode};
use crate::locate::{Locate, SystemModules, locate, preempt};
use crate::name::{ModuleKey, ModuleName, trim_request};
use crate::search::{
    LoadEnvironment, SearchContext, is_direct, is_dot_relative, is_fully_qualified,
};

const DATA_EXTENSION: &[u16] = &ascii(b".dll");

/// The package modules currently loaded as images.
pub trait LoadedModules {
    /// A loaded module whose base name is `name`.
    fn loaded_with_base_name(&self, name: ModuleKey<'_>) -> Option<ModuleId>;

    /// Whether `module` is loaded as an image.
    fn is_loaded(&self, module: ModuleId) -> bool;
}

/// A `LoadLibraryEx` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    /// `lpLibFileName`, without the terminating NUL.
    pub name: &'a [u16],
    /// `dwFlags`.
    pub flags: LoadFlags,
}

/// Where a request is served.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Resolution {
    /// By a package module.
    Package(Selection),
    /// By Windows, with the original arguments.
    Windows,
}

/// A request that selected a package module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    /// The module.
    pub module: ModuleId,
    /// What to do with it.
    pub target: Target,
    /// The path as Windows builds it (the module path Windows would report); for a
    /// loaded-module hit, its deployed path.
    pub path: FullPath,
    /// The search context for the module's imports.
    pub search: SearchContext,
}

/// What a selected module is loaded as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// The executable image, loaded or referenced once more.
    Image,
    /// A data or resource load of a module loaded as an image: the image gets one more
    /// reference and its handle is returned (measured).
    LoadedImage,
    /// A separate data or resource view.
    View(DataView),
}

/// Where an import or forwarder of a package module resolves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dependency {
    /// A package module.
    Package(ModuleId),
    /// A module Windows loads.
    Windows(WindowsDependency),
}

/// Why a dependency is left to Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowsDependency {
    /// An API set contract.
    ApiSet,
    /// A module with this base name is loaded by Windows.
    Loaded,
    /// A known DLL.
    KnownDll,
    /// The search path holds no package module of this name, so Windows searches.
    Searched,
    /// The search finds this file outside the package before any package module.
    Found(FullPath),
}

/// Applies the rules to one virtual root and catalog.
#[derive(Debug, Clone, Copy)]
pub struct Resolver<'a> {
    catalog: &'a Catalog,
    root: &'a VirtualRoot,
}

impl<'a> Resolver<'a> {
    #[must_use]
    pub(crate) const fn new(catalog: &'a Catalog, root: &'a VirtualRoot) -> Self {
        Self { catalog, root }
    }

    fn application(&self) -> &'a [u16] {
        self.root.directory().as_units()
    }

    /// The module whose deployed path is `path`.
    #[must_use]
    pub fn module_at(&self, path: &FullPath) -> Option<ModuleId> {
        match self.root.place(path) {
            Placement::Inside(relative) if !relative.has_trailing_separator() => {
                self.catalog.find(relative.as_units())
            }
            _ => None,
        }
    }

    /// The deployed path of `module`: the virtual root joined with its logical path.
    #[must_use]
    pub fn deployed_path(&self, module: ModuleId) -> Option<FullPath> {
        let logical = self.catalog.path(module)?;
        full_path(
            &join(self.application(), logical.as_units()),
            &NoCurrentDirectory,
        )
        .ok()
    }

    /// Decides where `LoadLibraryEx(request.name, NULL, request.flags)` is served.
    ///
    /// # Errors
    ///
    /// The request selects a package module with flags that conflict or that the package
    /// does not support.
    pub fn resolve(
        &self,
        request: Request<'_>,
        loaded: &impl LoadedModules,
        env: &impl LoadEnvironment,
    ) -> Result<Resolution, RequestError> {
        let flags = request.flags;
        let name = trim_request(request.name);
        if flags.rejected_by_windows() || name.is_empty() {
            return Ok(Resolution::Windows);
        }
        let selection = match flags.mode() {
            LoadMode::Image => self.image(name, flags, loaded, env),
            LoadMode::Data(view) => self.data(name, flags, view, loaded, env),
        };
        match selection {
            Some(selection) => {
                flags.check_for_package()?;
                Ok(Resolution::Package(selection))
            }
            None => Ok(Resolution::Windows),
        }
    }

    fn image(
        &self,
        name: &[u16],
        flags: LoadFlags,
        loaded: &impl LoadedModules,
        env: &impl LoadEnvironment,
    ) -> Option<Selection> {
        let name = ModuleName::new(name);
        let search = SearchContext::for_request(flags, name.as_units(), env);
        let strategy = Search::new(*self, &search, loaded, env);
        let located = match preempt(&strategy, &name) {
            Some(located) => located,
            None if flags.contains(LoadFlags::SEARCH_DLL_LOAD_DIR)
                && !is_fully_qualified(name.as_units()) =>
            {
                return None;
            }
            None => strategy.search(&name),
        };
        let (Dependency::Package(module), path) = located else {
            return None;
        };
        self.selection(module, Target::Image, path, search)
    }

    fn data(
        &self,
        name: &[u16],
        flags: LoadFlags,
        view: DataView,
        loaded: &impl LoadedModules,
        env: &impl LoadEnvironment,
    ) -> Option<Selection> {
        let search = SearchContext::for_request(flags, name, env);
        let completed = ModuleName::new(name);
        if completed.is_bare() {
            let found = Search::new(*self, &search, loaded, env).loaded(completed.key());
            match found {
                Some((Dependency::Package(module), _)) => {
                    return self.selection(module, Target::LoadedImage, None, search);
                }
                Some((Dependency::Windows(_), _)) => return None,
                None => {}
            }
        } else if is_direct(name)
            && let Ok(path) = full_path(completed.as_units(), env)
            && let Some(module) = self.module_at(&path)
            && loaded.is_loaded(module)
        {
            return self.selection(module, Target::LoadedImage, Some(path), search);
        }
        if flags.contains(LoadFlags::SEARCH_DLL_LOAD_DIR) && !is_fully_qualified(name) {
            return None;
        }
        let hit = if is_direct(name) || is_dot_relative(name) {
            let with_extension = [name, DATA_EXTENSION].concat();
            self.first_hit(
                full_path(name, env).ok().into_iter().chain(
                    std::iter::once_with(|| full_path(&with_extension, env)).filter_map(Result::ok),
                ),
                env,
            )
        } else {
            self.first_hit(
                search.candidate_paths(completed.as_units(), self.application(), env),
                env,
            )
        };
        let (module, path) = hit.ok()?;
        self.selection(module, Target::View(view), Some(path), search)
    }

    /// Resolves an import or forwarder module name of a module loaded under `search`, with
    /// the path Windows builds from the name (the module path it reports) when a search found
    /// a package module.
    #[must_use]
    pub fn resolve_dependency(
        &self,
        name: &ModuleName<'_>,
        search: &SearchContext,
        loaded: &impl LoadedModules,
        env: &impl LoadEnvironment,
    ) -> (Dependency, Option<FullPath>) {
        locate(&Search::new(*self, search, loaded, env), name)
    }

    fn search(
        &self,
        name: &[u16],
        search: &SearchContext,
        env: &impl LoadEnvironment,
    ) -> Result<(ModuleId, FullPath), Option<FullPath>> {
        if is_direct(name) {
            self.first_hit(full_path(name, env).ok(), env)
        } else {
            self.first_hit(search.candidate_paths(name, self.application(), env), env)
        }
    }

    /// The first candidate that is a package module, unless an existing file comes before it
    /// (`Err(Some)`); `Err(None)` without probing when no candidate is a package module.
    fn first_hit(
        &self,
        candidates: impl IntoIterator<Item = FullPath>,
        env: &impl LoadEnvironment,
    ) -> Result<(ModuleId, FullPath), Option<FullPath>> {
        let mut before = Vec::new();
        for path in candidates {
            if let Some(module) = self.module_at(&path) {
                if let Some(earlier) = before.into_iter().find(|earlier| env.exists(earlier)) {
                    return Err(Some(earlier));
                }
                return Ok((module, path));
            }
            before.push(path);
        }
        Err(None)
    }

    fn selection(
        &self,
        module: ModuleId,
        target: Target,
        path: Option<FullPath>,
        search: SearchContext,
    ) -> Option<Selection> {
        let path = path.or_else(|| self.deployed_path(module))?;
        Some(Selection {
            module,
            target,
            path,
            search,
        })
    }
}

pub(crate) struct Search<'a, M, E> {
    resolver: Resolver<'a>,
    context: &'a SearchContext,
    loaded: &'a M,
    env: &'a E,
}

impl<'a, M: LoadedModules, E: LoadEnvironment> Search<'a, M, E> {
    pub(crate) const fn new(
        resolver: Resolver<'a>,
        context: &'a SearchContext,
        loaded: &'a M,
        env: &'a E,
    ) -> Self {
        Self {
            resolver,
            context,
            loaded,
            env,
        }
    }
}

impl<M: LoadedModules, E: LoadEnvironment> Locate for Search<'_, M, E> {
    /// The path a search found a package module at, as Windows builds it from the name;
    /// `None` for a loaded-module hit.
    type Target = (Dependency, Option<FullPath>);
    const API_SET: Self::Target = (Dependency::Windows(WindowsDependency::ApiSet), None);
    const KNOWN_DLL: Self::Target = (Dependency::Windows(WindowsDependency::KnownDll), None);

    fn system(&self) -> &impl SystemModules {
        self.env
    }

    fn loaded(&self, key: ModuleKey<'_>) -> Option<Self::Target> {
        if let Some(module) = self.loaded.loaded_with_base_name(key) {
            return Some((Dependency::Package(module), None));
        }
        self.env
            .is_loaded_by_windows(key)
            .then_some((Dependency::Windows(WindowsDependency::Loaded), None))
    }

    fn search(&self, name: &ModuleName<'_>) -> Self::Target {
        match self
            .resolver
            .search(name.as_units(), self.context, self.env)
        {
            Ok((module, path)) => (Dependency::Package(module), Some(path)),
            Err(found) => (
                Dependency::Windows(
                    found.map_or(WindowsDependency::Searched, WindowsDependency::Found),
                ),
                None,
            ),
        }
    }

    fn package((dependency, _): &Self::Target) -> Option<ModuleId> {
        match dependency {
            Dependency::Package(module) => Some(*module),
            Dependency::Windows(_) => None,
        }
    }
}
