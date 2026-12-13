use std::borrow::Cow;

use velamen_modules::{
    Catalog, DefaultDirectories, ImageSource, LoadEnvironment, ModuleId, ModuleKey, ModuleName,
    Registry, SystemModules,
};
use velamen_path::{
    CurrentDirectories, FullPath, LogicalPath, VirtualRoot, eq_ignore_case, full_path,
};
use velamen_testkit::pe::{Pe, Sym};
use velamen_testkit::utf16;

pub(crate) fn s(units: &[u16]) -> String {
    String::from_utf16_lossy(units)
}

pub(crate) const APP: &str = r"C:\app";

#[derive(Debug, Clone)]
pub(crate) struct Env {
    pub(crate) system: Vec<u16>,
    pub(crate) windows: Vec<u16>,
    pub(crate) cwd: Vec<u16>,
    pub(crate) dll_directory: Option<Vec<u16>>,
    pub(crate) user: Vec<Vec<u16>>,
    pub(crate) defaults: DefaultDirectories,
    pub(crate) path: Option<Vec<u16>>,
    /// Files on disk, as full paths.
    pub(crate) disk: Vec<String>,
    pub(crate) known: Vec<String>,
    pub(crate) api_sets: Vec<String>,
    pub(crate) windows_loaded: Vec<String>,
}

impl Default for Env {
    fn default() -> Self {
        Self {
            system: utf16(r"C:\Windows\System32"),
            windows: utf16(r"C:\Windows"),
            cwd: utf16(r"C:\cwd"),
            dll_directory: None,
            user: Vec::new(),
            defaults: DefaultDirectories::Unset,
            path: Some(utf16(r"C:\path1;C:\path2")),
            disk: Vec::new(),
            known: vec!["kernel32.dll".into(), "normaliz.dll".into()],
            api_sets: vec!["api-ms-win-core-file-l1-1".into()],
            windows_loaded: vec!["kernel32.dll".into(), "ntdll.dll".into()],
        }
    }
}

fn listed(list: &[String], name: &[u16]) -> bool {
    list.iter().any(|item| eq_ignore_case(&utf16(item), name))
}

impl CurrentDirectories for Env {
    fn process(&self) -> &[u16] {
        &self.cwd
    }

    fn drive(&self, _: u16) -> Option<Cow<'_, [u16]>> {
        None
    }
}

impl SystemModules for Env {
    fn is_api_set(&self, name: &ModuleName<'_>) -> bool {
        name.api_set_contract()
            .is_some_and(|contract| listed(&self.api_sets, contract))
    }

    fn is_known_dll(&self, name: ModuleKey<'_>) -> bool {
        listed(&self.known, name.as_units())
    }
}

impl LoadEnvironment for Env {
    fn system_directory(&self) -> &[u16] {
        &self.system
    }

    fn windows_directory(&self) -> &[u16] {
        &self.windows
    }

    fn dll_directory(&self) -> Option<&[u16]> {
        self.dll_directory.as_deref()
    }

    fn user_directories(&self) -> impl Iterator<Item = &[u16]> {
        self.user.iter().map(Vec::as_slice)
    }

    fn default_directories(&self) -> DefaultDirectories {
        self.defaults
    }

    fn listed_directories(&self, _: &[u16], _: bool) -> Option<Vec<u16>> {
        None
    }

    fn safe_search_mode(&self) -> bool {
        true
    }

    fn path_variable(&self) -> Option<&[u16]> {
        self.path.as_deref()
    }

    fn is_loaded_by_windows(&self, name: ModuleKey<'_>) -> bool {
        listed(&self.windows_loaded, name.as_units())
    }

    fn exists(&self, path: &FullPath) -> bool {
        listed(&self.disk, path.as_units())
    }
}

/// Module images by catalog position.
#[derive(Debug, Clone, Default)]
pub(crate) struct Images(pub(crate) Vec<Vec<u8>>);

impl ImageSource for Images {
    fn image(&self, module: ModuleId) -> Option<&[u8]> {
        self.0.get(module.index()).map(Vec::as_slice)
    }
}

/// A DLL exporting `f` that imports `f` from each of `imports`.
pub(crate) fn lib(imports: &[&'static str]) -> Vec<u8> {
    imports
        .iter()
        .fold(Pe::dll().exports(&["f"]), |dll, name| {
            dll.import(name, &[Sym::Name("f")])
        })
        .build()
}

pub(crate) fn root() -> VirtualRoot {
    VirtualRoot::new(full_path(&utf16(APP), &Env::default()).unwrap()).unwrap()
}

pub(crate) fn logical(path: &str) -> LogicalPath {
    LogicalPath::new(&utf16(path)).unwrap()
}

/// A registry over `modules` (logical path, image) deployed under [`APP`].
pub(crate) fn package(modules: &[(&str, Vec<u8>)]) -> (Registry, Images) {
    let catalog = Catalog::new(modules.iter().map(|(path, _)| logical(path))).unwrap();
    let images = Images(modules.iter().map(|(_, image)| image.clone()).collect());
    (Registry::new(catalog, root()), images)
}

pub(crate) fn id(registry: &Registry, path: &str) -> ModuleId {
    registry.catalog().find(&utf16(path)).unwrap()
}

/// The loaded modules, in catalog order.
pub(crate) fn loaded(registry: &Registry) -> Vec<ModuleId> {
    registry
        .catalog()
        .ids()
        .filter(|&module| registry.instance(module).is_some())
        .collect()
}
