use std::cmp::Ordering;
use std::fmt;

use velamen_path::{LogicalPath, compare_ignore_case, directory_part, file_name};

use crate::name::ModuleKey;

/// A package module, numbered in catalog order. Every spelling of a path that resolves to
/// the module's logical path names the same `ModuleId`, which is its identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ModuleId(u32);

impl ModuleId {
    /// The position in the catalog.
    #[must_use]
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// Why a catalog cannot be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogError {
    /// Two entries have the same logical path under ordinal ignore-case comparison.
    DuplicatePath(LogicalPath),
    /// More entries than a `u32` can number.
    TooManyModules,
}

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicatePath(path) => write!(f, "module path {path} is listed twice"),
            Self::TooManyModules => f.write_str("too many modules"),
        }
    }
}

impl std::error::Error for CatalogError {}

/// The package entries that may be loaded as modules: those with the package module mark,
/// managed assemblies included.
#[derive(Debug, Clone)]
pub struct Catalog {
    paths: Vec<LogicalPath>,
    by_path: Vec<ModuleId>,
    by_base_name: Vec<ModuleId>,
}

impl Catalog {
    /// Indexes the module entries; their order defines the [`ModuleId`]s.
    ///
    /// # Errors
    ///
    /// Returns [`CatalogError`] when a path repeats or there are too many entries.
    pub fn new(paths: impl IntoIterator<Item = LogicalPath>) -> Result<Self, CatalogError> {
        let paths: Vec<LogicalPath> = paths.into_iter().collect();
        let count = u32::try_from(paths.len()).map_err(|_| CatalogError::TooManyModules)?;
        let ids: Vec<ModuleId> = (0..count).map(ModuleId).collect();
        let path_of = |id: &ModuleId| paths.get(id.index()).map_or_default(LogicalPath::as_units);

        let mut by_path = ids.clone();
        by_path.sort_by(|a, b| compare_ignore_case(path_of(a), path_of(b)));
        if let Some([_, second]) = by_path
            .array_windows()
            .find(|[a, b]| compare_ignore_case(path_of(a), path_of(b)) == Ordering::Equal)
            && let Some(path) = paths.get(second.index())
        {
            return Err(CatalogError::DuplicatePath(path.clone()));
        }

        let mut by_base_name = ids;
        let base = |id: &ModuleId| ModuleKey::new(file_name(path_of(id)));
        // Stable, so modules with one base name stay in catalog order.
        by_base_name.sort_by_key(base);
        Ok(Self {
            paths,
            by_path,
            by_base_name,
        })
    }

    /// The number of modules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.paths.len()
    }

    /// Whether there are no modules.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// Every module in catalog order.
    pub fn ids(&self) -> impl ExactSizeIterator<Item = ModuleId> + use<> {
        // `new` checked that the count fits.
        (0..u32::try_from(self.paths.len()).unwrap_or(u32::MAX)).map(ModuleId)
    }

    /// The module's logical path, or `None` for an id of another catalog.
    #[must_use]
    pub fn path(&self, module: ModuleId) -> Option<&LogicalPath> {
        self.paths.get(module.index())
    }

    fn units(&self, module: ModuleId) -> &[u16] {
        self.path(module).map_or_default(LogicalPath::as_units)
    }

    /// The last component of the module's logical path.
    #[must_use]
    pub fn base_name(&self, module: ModuleId) -> &[u16] {
        file_name(self.units(module))
    }

    /// The logical directory holding the module, empty for the root.
    #[must_use]
    pub(crate) fn directory(&self, module: ModuleId) -> &[u16] {
        directory_part(self.units(module)).unwrap_or_default()
    }

    /// The module at a root-relative path with backslash separators.
    #[must_use]
    pub fn find(&self, relative: &[u16]) -> Option<ModuleId> {
        self.by_path
            .binary_search_by(|&id| compare_ignore_case(self.units(id), relative))
            .ok()
            .and_then(|i| self.by_path.get(i).copied())
    }

    /// The modules whose base name is `name`, in catalog order.
    #[must_use]
    pub(crate) fn with_base_name(&self, name: ModuleKey<'_>) -> &[ModuleId] {
        let key = |id: ModuleId| ModuleKey::new(self.base_name(id));
        let start = self.by_base_name.partition_point(|&id| key(id) < name);
        let len = self
            .by_base_name
            .get(start..)
            .unwrap_or_default()
            .partition_point(|&id| key(id) == name);
        self.by_base_name
            .get(start..start + len)
            .unwrap_or_default()
    }

    /// Leaves `module` out of [`find`](Self::find) and [`with_base_name`](Self::with_base_name)
    /// from now on; its id and path stay.
    pub(crate) fn withdraw(&mut self, module: ModuleId) {
        self.by_path.retain(|&id| id != module);
        self.by_base_name.retain(|&id| id != module);
    }
}

#[cfg(test)]
mod tests {
    use velamen_testkit::utf16;

    use super::*;

    fn catalog(paths: &[&str]) -> Result<Catalog, CatalogError> {
        Catalog::new(paths.iter().map(|p| LogicalPath::new(&utf16(p)).unwrap()))
    }

    #[test]
    fn finds_by_path_and_base_name_ignoring_case() {
        let c = catalog(&["b.dll", r"plugins\Codec.dll", "a.dll", r"x\codec.DLL"]).unwrap();
        assert_eq!(c.len(), 4);
        assert_eq!(c.find(&utf16(r"PLUGINS\codec.dll")), Some(ModuleId(1)));
        assert_eq!(c.find(&utf16("A.DLL")), Some(ModuleId(2)));
        assert_eq!(c.find(&utf16("plugins")), None);
        assert_eq!(c.find(&utf16(r"plugins\codec")), None);
        let with_base_name = |name: &str| c.with_base_name(ModuleKey::new(&utf16(name))).to_vec();
        assert_eq!(with_base_name("CODEC.dll"), [ModuleId(1), ModuleId(3)]);
        assert_eq!(with_base_name("b.dll"), [ModuleId(0)]);
        assert_eq!(with_base_name("c.dll"), []);
        let mut withdrawn = c.clone();
        withdrawn.withdraw(ModuleId(1));
        assert_eq!(withdrawn.find(&utf16(r"plugins\codec.dll")), None);
        assert_eq!(withdrawn.find(&utf16("a.dll")), Some(ModuleId(2)));
        assert_eq!(
            withdrawn.with_base_name(ModuleKey::new(&utf16("codec.dll"))),
            [ModuleId(3)]
        );
        assert_eq!(withdrawn.base_name(ModuleId(1)), utf16("Codec.dll"));
        assert_eq!(
            String::from_utf16_lossy(c.directory(ModuleId(1))),
            "plugins"
        );
        assert_eq!(c.directory(ModuleId(0)), []);
    }

    #[test]
    fn rejects_duplicate_paths() {
        assert!(matches!(
            catalog(&["a.dll", "b.dll", "A.dll"]),
            Err(CatalogError::DuplicatePath(_))
        ));
    }
}
