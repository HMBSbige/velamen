//! Why Windows fails a load whose plan bound every import of a package module: the images of the
//! package modules the load reaches, and of the modules Windows provides them, show an import
//! Windows cannot bind. The imports of Windows' own modules are not checked.

use velamen_pe::PeError;

use crate::catalog::ModuleId;
use crate::image::{Binding, ImportRef, ModuleImage, Symbol};
use crate::link::{BindError, BindFailure, link};
use crate::locate::locate;
use crate::name::ModuleName;
use crate::push_unique;
use crate::registry::{ImageSource, Registry};
use crate::resolve::{Dependency, Search, WindowsDependency};
use crate::search::{LoadEnvironment, SearchContext};

/// A module Windows provides, as [`Registry::unbound`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WindowsImage {
    /// Windows finds no module of the name.
    NotFound,
    /// The contents of the file Windows finds.
    Found(Vec<u8>),
    /// What Windows finds is not known, or cannot be read.
    Unknown,
}

/// The modules Windows provides.
pub trait WindowsImages {
    /// The module Windows loads for `name`, which resolves to it as `dependency`.
    fn image(&self, name: &ModuleName<'_>, dependency: &WindowsDependency) -> WindowsImage;
}

/// What keeps Windows from binding a load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unbound {
    /// An import of a package module does not bind.
    Import {
        /// The module whose import table names it.
        importer: ModuleId,
        /// The module it names, as the loader completes the name.
        module: ModuleName<'static>,
        /// The symbol; `None` when the module is not found.
        symbol: Option<Symbol>,
        /// Why it does not bind.
        failure: ImportFailure,
    },
    /// The image of a package module the load reaches is unusable.
    Image {
        /// The module.
        module: ModuleId,
        /// What is wrong with it; `None` when it is unavailable.
        error: Option<PeError>,
    },
}

/// Why an import does not bind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportFailure {
    /// Windows finds no module of this name: the one imported, or one a forwarder names.
    NotFound(ModuleName<'static>),
    /// A module Windows provides, which the import may reach through forwarders, does not
    /// export the symbol.
    MissingExport {
        /// The module.
        module: ModuleName<'static>,
        /// The symbol it is asked for.
        symbol: Symbol,
    },
    /// Package modules do not bind it.
    Bind(BindError),
}

impl Registry {
    /// The first import Windows cannot bind among the static imports of the package modules a
    /// load of `root` with `search` reaches, from `root` on, and the forwarders they follow;
    /// `None` when the images show none, as when a `DllMain` fails the load.
    #[must_use]
    pub fn unbound(
        &self,
        root: ModuleId,
        search: &SearchContext,
        images: &impl ImageSource,
        env: &impl LoadEnvironment,
        windows: &impl WindowsImages,
    ) -> Option<Unbound> {
        let strategy = Search::new(self.resolver(), search, self, env);
        let mut parse = |module| images.image(module).map(ModuleImage::parse);
        let mut system = SystemImages {
            source: windows,
            read: Vec::new(),
        };
        let mut reached = vec![root];
        let mut next = 0;
        while let Some(&importer) = reached.get(next) {
            next += 1;
            let unusable = |error| Unbound::Image {
                module: importer,
                error,
            };
            let imports = match parse(importer) {
                None => return Some(unusable(None)),
                Some(image) => image.and_then(|image| image.imports()),
            };
            let imports = match imports {
                Ok(imports) => imports,
                Err(error) => return Some(unusable(Some(error))),
            };
            for import in imports.iter().filter(|i| i.binding == Binding::Static) {
                let Some(module) = ModuleName::from_import(import.name) else {
                    continue;
                };
                let unbound = |symbol: Option<ImportRef<'_>>, failure| Unbound::Import {
                    importer,
                    module: module.clone(),
                    symbol: symbol.map(|symbol| symbol.symbol.to_symbol()),
                    failure,
                };
                let provider = match locate(&strategy, &module).0 {
                    Dependency::Package(provider) => provider,
                    Dependency::Windows(dependency) => {
                        if system.image(&module, &dependency) == Some(&WindowsImage::NotFound) {
                            return Some(unbound(None, ImportFailure::NotFound(module.clone())));
                        }
                        for &symbol in &import.symbols {
                            if let Some(failure) = system.bind(&module, &dependency, symbol) {
                                return Some(unbound(Some(symbol), failure));
                            }
                        }
                        continue;
                    }
                };
                push_unique(&mut reached, provider);
                for &symbol in &import.symbols {
                    let linked = link(&strategy, provider, [symbol], &mut parse);
                    match linked.failures.into_iter().next() {
                        Some(BindFailure::Bind(error)) => {
                            return Some(unbound(Some(symbol), ImportFailure::Bind(error)));
                        }
                        Some(BindFailure::Image { provider, error }) => {
                            return Some(Unbound::Image {
                                module: provider,
                                error,
                            });
                        }
                        None => {}
                    }
                    // Only the last forwarder can name a module Windows provides.
                    if let Some((name, (Dependency::Windows(dependency), _), forwarded)) =
                        linked.forwarders.last()
                        && let Some(failure) = system.bind(name, dependency, (*forwarded).into())
                    {
                        return Some(unbound(Some(symbol), failure));
                    }
                    for module in linked.forwarded_to {
                        push_unique(&mut reached, module);
                    }
                }
            }
        }
        None
    }
}

/// The modules Windows provides, each read once.
struct SystemImages<'w, W> {
    source: &'w W,
    read: Vec<(ModuleName<'static>, WindowsImage)>,
}

impl<W: WindowsImages> SystemImages<'_, W> {
    fn image(
        &mut self,
        name: &ModuleName<'_>,
        dependency: &WindowsDependency,
    ) -> Option<&WindowsImage> {
        let read = self
            .read
            .iter()
            .position(|(read, _)| read.key() == name.key());
        let index = read.unwrap_or_else(|| {
            let image = self.source.image(name, dependency);
            self.read.push((name.clone().into_owned(), image));
            self.read.len() - 1
        });
        self.read.get(index).map(|(_, image)| image)
    }

    /// Why `import` from `name` does not bind; `None` when it binds or the image does not show.
    fn bind(
        &mut self,
        name: &ModuleName<'_>,
        dependency: &WindowsDependency,
        import: ImportRef<'_>,
    ) -> Option<ImportFailure> {
        match self.image(name, dependency)? {
            WindowsImage::NotFound => Some(ImportFailure::NotFound(name.clone().into_owned())),
            WindowsImage::Unknown => None,
            WindowsImage::Found(bytes) => {
                let bound = ModuleImage::parse(bytes).and_then(|image| image.bound_target(import));
                matches!(bound, Ok(None)).then(|| ImportFailure::MissingExport {
                    module: name.clone().into_owned(),
                    symbol: import.symbol.to_symbol(),
                })
            }
        }
    }
}
