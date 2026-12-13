//! Planning runs under the loader lock, so each image is parsed once and import and symbol
//! names are borrowed from the images instead of copied.

use velamen_path::FullPath;
use velamen_pe::PeError;

use crate::catalog::ModuleId;
use crate::error::LoadError;
use crate::image::{Binding, ImportedModule, ModuleImage};
use crate::link::{BindFailure, link};
use crate::locate::locate;
use crate::name::ModuleName;
use crate::push_unique;
use crate::registry::{ImageSource, PlannedModule, Registry, TransactionId};
use crate::resolve::{Dependency, Search};
use crate::search::{LoadEnvironment, SearchContext};

/// Depth-first over static imports; each new module is inserted into `registry` as loading so
/// later imports of it resolve through the loaded-module list, as in Windows.
pub(crate) fn plan(
    registry: &mut Registry,
    root: ModuleId,
    transaction: TransactionId,
    search: &SearchContext,
    source: &impl ImageSource,
    env: &impl LoadEnvironment,
) -> Result<Vec<PlannedModule>, LoadError> {
    let mut images = Images {
        source,
        parsed: Vec::new(),
    };
    let mut planned = Vec::new();
    // The first path each new dependency was found at: the lookup that loads it.
    let mut found: Vec<(ModuleId, FullPath)> = Vec::new();
    let mut stack = vec![Frame::new(root, images.static_imports(root)?)];
    registry.insert_loading(root, transaction)?;
    while let Some(frame) = stack.last_mut() {
        if let Some(child) = frame.descend.pop() {
            if !registry.is_tracked(child) {
                let imports = images.static_imports(child)?;
                registry.insert_loading(child, transaction)?;
                stack.push(Frame::new(child, imports));
            }
            continue;
        }
        let Some(import) = frame.imports.get(frame.next) else {
            let Some(frame) = stack.pop() else { break };
            registry.set_imports(frame.module, frame.edges);
            let path = found
                .iter()
                .position(|(module, _)| *module == frame.module)
                .map(|index| found.swap_remove(index).1);
            planned.push(PlannedModule {
                instance: registry.instance_of(frame.module),
                path,
            });
            continue;
        };
        frame.next += 1;
        let (reached, paths) =
            resolve_import(registry, frame.module, import, search, &mut images, env)?;
        for (module, path) in paths {
            if !registry.is_tracked(module) && !found.iter().any(|(m, _)| *m == module) {
                found.push((module, path));
            }
        }
        for module in reached {
            push_unique(&mut frame.edges, module);
            // Visited in reached order: `descend` is a stack.
            frame.descend.insert(0, module);
        }
    }
    Ok(planned)
}

fn resolve_import<'s>(
    registry: &Registry,
    importer: ModuleId,
    import: &ImportedModule<'s>,
    search: &SearchContext,
    images: &mut Images<'s, impl ImageSource>,
    env: &impl LoadEnvironment,
) -> Result<ResolvedImports, LoadError> {
    // The loader converts a non-ASCII name with the ANSI code page; it is Windows' to find.
    let Some(name) = ModuleName::from_import(import.name) else {
        return Ok((Vec::new(), Vec::new()));
    };
    let strategy = Search::new(registry.resolver(), search, registry, env);
    let (Dependency::Package(provider), path) = locate(&strategy, &name) else {
        return Ok((Vec::new(), Vec::new()));
    };
    let linked = link(
        &strategy,
        provider,
        import.symbols.iter().copied(),
        &mut |module| images.image(module),
    );
    if let Some(failure) = linked.failures.into_iter().next() {
        return Err(match failure {
            BindFailure::Bind(error) => LoadError::Bind { importer, error },
            BindFailure::Image {
                provider,
                error: Some(error),
            } => LoadError::BadImage {
                module: provider,
                error,
            },
            BindFailure::Image {
                provider,
                error: None,
            } => LoadError::ImageUnavailable(provider),
        });
    }
    let mut reached = vec![provider];
    for module in linked.forwarded_to {
        push_unique(&mut reached, module);
    }
    let found = linked
        .forwarders
        .into_iter()
        .filter_map(|(_, located, _)| match located {
            (Dependency::Package(module), Some(path)) => Some((module, path)),
            _ => None,
        });
    let paths = path.map(|path| (provider, path)).into_iter().chain(found);
    Ok((reached, paths.collect()))
}

/// The package modules reached, in order, and where a search found them.
type ResolvedImports = (Vec<ModuleId>, Vec<(ModuleId, FullPath)>);

struct Images<'s, I> {
    source: &'s I,
    parsed: Vec<(ModuleId, ModuleImage<'s>)>,
}

impl<'s, I: ImageSource> Images<'s, I> {
    fn image(&mut self, module: ModuleId) -> Option<Result<ModuleImage<'s>, PeError>> {
        if let Some(&(_, image)) = self.parsed.iter().find(|(parsed, _)| *parsed == module) {
            return Some(Ok(image));
        }
        let image = ModuleImage::parse(self.source.image(module)?);
        if let Ok(image) = image {
            self.parsed.push((module, image));
        }
        Some(image)
    }

    fn static_imports(&mut self, module: ModuleId) -> Result<Vec<ImportedModule<'s>>, LoadError> {
        let bad = |error| LoadError::BadImage { module, error };
        let image = self
            .image(module)
            .ok_or(LoadError::ImageUnavailable(module))?
            .map_err(bad)?;
        let mut imports = image.imports().map_err(bad)?;
        imports.retain(|import| import.binding == Binding::Static);
        Ok(imports)
    }
}

#[derive(Debug)]
struct Frame<'s> {
    module: ModuleId,
    imports: Vec<ImportedModule<'s>>,
    next: usize,
    edges: Vec<ModuleId>,
    /// Package modules to visit before the next import, as a stack.
    descend: Vec<ModuleId>,
}

impl<'s> Frame<'s> {
    const fn new(module: ModuleId, imports: Vec<ImportedModule<'s>>) -> Self {
        Self {
            module,
            imports,
            next: 0,
            edges: Vec::new(),
            descend: Vec::new(),
        }
    }
}
