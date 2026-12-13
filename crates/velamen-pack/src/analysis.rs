use std::collections::BTreeSet;
use std::{fmt, io};

use serde::Serialize;
use velamen_modules::{
    BindError, Binding, CatalogError, Chain, EntrySource, ImageKind, ImportName,
    ImportTarget as GraphTarget, ImportedModule, ModuleGraph, ModuleId, ModuleName, ModuleSource,
    Node, Problem as GraphProblem, Warning as GraphWarning,
};
use velamen_path::{LogicalPath, eq_ignore_case};
use velamen_pe::PeFile;

use crate::arch::Arch;
use crate::classify::{DllFlagPatch, FileClass, classify};
use crate::diagnostics::{DiagnosticPath, ImportChain, Problem, SystemModule, Warning};
use crate::dotnet::{self, DotnetInfo, EntryBundle};
use crate::sxs;
use crate::system::BuiltinSystemModules;

#[derive(Debug, Clone)]
pub(crate) struct AppFile {
    pub(crate) path: LogicalPath,
    pub(crate) is_file: bool,
}

pub(crate) trait FileData {
    fn starts_with_mz(&mut self, index: usize) -> io::Result<bool>;
    fn read(&mut self, index: usize) -> io::Result<Vec<u8>>;
}

#[derive(Debug)]
pub(crate) struct EntryExe<'e> {
    /// The product's file name, the main module's base name at run time: imports find the
    /// entry by this name only.
    pub(crate) module_name: &'e str,
    /// Names the .NET sidecar files and the external manifest.
    pub(crate) file_name: EntryName<'e>,
    /// May end after the section data.
    pub(crate) pe: PeFile<'e>,
    /// Static imports a product moved out of the import directory for the runtime to bind;
    /// empty in `pack`.
    pub(crate) redirected_imports: &'e [ImportedModule<'e>],
    pub(crate) bundle: EntryBundle,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum EntryName<'e> {
    Known(&'e str),
    /// Inferred from the package, since a product does not record it.
    Inferred(&'e str),
}

impl<'e> EntryName<'e> {
    const fn as_str(self) -> &'e str {
        match self {
            Self::Known(name) | Self::Inferred(name) => name,
        }
    }
}

#[derive(Debug)]
pub(crate) enum AnalysisError {
    Read(io::Error),
    /// Collection and the package index rule this out.
    Catalog(CatalogError),
}

impl From<io::Error> for AnalysisError {
    fn from(error: io::Error) -> Self {
        Self::Read(error)
    }
}

/// How an import is bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ImportBinding {
    /// Through the import table, when the importer loads.
    Static,
    /// Through the delay-load table, when first called.
    DelayLoad,
    /// Through an export forwarder of a module that is itself imported.
    Forwarder,
}

impl From<Binding> for ImportBinding {
    fn from(binding: Binding) -> Self {
        match binding {
            Binding::Static => Self::Static,
            Binding::Delay => Self::DelayLoad,
            Binding::Forwarder => Self::Forwarder,
        }
    }
}

impl fmt::Display for ImportBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Static => "static",
            Self::DelayLoad => "delay-load",
            Self::Forwarder => "forwarder",
        })
    }
}

/// Where an import resolves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "target", rename_all = "kebab-case")]
pub enum ImportTarget {
    /// A package module.
    Package {
        /// Its logical path.
        module: String,
    },
    /// The entry EXE.
    Entry,
    /// An API set.
    ApiSet,
    /// A known DLL.
    KnownDll,
    /// A module Windows ships.
    System,
    /// Nothing provides it.
    Missing,
    /// The name is not ASCII, so what it names depends on the target's code page.
    NonAscii,
}

impl fmt::Display for ImportTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Package { module } => write!(f, "packaged DLL {module}"),
            Self::Entry => f.write_str("entry"),
            Self::ApiSet => f.write_str("api set"),
            Self::KnownDll => f.write_str("known dll"),
            Self::System => f.write_str("system"),
            Self::Missing => f.write_str("missing"),
            Self::NonAscii => f.write_str("non ascii"),
        }
    }
}

/// One import of a module or the entry, as `inspect` lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportInfo {
    /// The module name as imported.
    pub name: String,
    /// How it is bound.
    pub binding: ImportBinding,
    /// Whether the product redirected this static import of the entry to the runtime.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub redirected: bool,
    /// Where it resolves.
    #[serde(flatten)]
    pub target: ImportTarget,
}

/// What kind of image a package module is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ModuleKind {
    /// A native DLL.
    Native,
    /// A managed assembly.
    Managed,
    /// An image the module rules cannot read.
    Invalid,
}

impl fmt::Display for ModuleKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Native => "native",
            Self::Managed => "managed",
            Self::Invalid => "invalid",
        })
    }
}

/// A package module and its imports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModuleInfo {
    /// The logical path.
    pub path: String,
    /// What kind of image it is.
    pub kind: ModuleKind,
    /// Its imports; empty for IL-only assemblies, whose imports the loader ignores.
    pub imports: Vec<ImportInfo>,
}

/// `classes`, `modules` and `dll_flags` are indexed like the [`AppFile`]s.
#[derive(Debug, Clone)]
pub(crate) struct Analysis {
    pub(crate) classes: Vec<FileClass>,
    pub(crate) modules: Vec<bool>,
    pub(crate) dll_flags: Vec<Option<DllFlagPatch>>,
    pub(crate) dotnet: Option<DotnetInfo>,
    pub(crate) entry_imports: Vec<ImportInfo>,
    pub(crate) module_infos: Vec<ModuleInfo>,
}

pub(crate) fn file_stem(name: &str) -> &str {
    name.rsplit_once('.').map_or(name, |(stem, _)| stem)
}

pub(crate) fn analyze(
    entry: &EntryExe<'_>,
    arch: Arch,
    files: &[AppFile],
    data: &mut impl FileData,
    problems: &mut Vec<Problem>,
    warnings: &mut Vec<Warning>,
) -> Result<Analysis, AnalysisError> {
    let root_file = |name: &str| {
        let units: Vec<u16> = name.encode_utf16().collect();
        files
            .iter()
            .position(|f| f.is_file && eq_ignore_case(f.path.as_units(), &units))
    };
    let mut sidecar = |name: &str| -> io::Result<Option<Vec<u8>>> {
        root_file(name).map(|index| data.read(index)).transpose()
    };
    let dotnet = dotnet::analyze(
        &entry.pe,
        &entry.bundle,
        file_stem(entry.file_name.as_str()),
        &mut sidecar,
        problems,
        warnings,
    )?;
    sxs::check(
        &entry.pe,
        entry.file_name.as_str(),
        files,
        problems,
        warnings,
    );

    let mut classes = Vec::with_capacity(files.len());
    let mut dll_flags = Vec::with_capacity(files.len());
    let mut images: Vec<(usize, Vec<u8>)> = Vec::new();
    for (index, file) in files.iter().enumerate() {
        if !file.is_file || !data.starts_with_mz(index)? {
            classes.push(FileClass::Data);
            dll_flags.push(None);
            continue;
        }
        let bytes = data.read(index)?;
        let classified = classify(&file.path, &bytes, arch, problems, warnings);
        classes.push(classified.class);
        dll_flags.push(classified.dll_flag);
        if classified.class.is_native_dll() || classified.class.is_managed() {
            images.push((index, bytes));
        }
    }

    let module_name: Vec<u16> = entry.module_name.encode_utf16().collect();
    let mut graph = module_graph(entry, &module_name, files, &images)?;
    let unreachable = unreachable_modules(&graph, warnings);
    if !unreachable.is_empty() {
        let mut module = 0;
        images.retain(|_| {
            module += 1;
            !unreachable.contains(&(module - 1))
        });
        graph = module_graph(entry, &module_name, files, &images)?;
    }
    let mut modules = vec![false; files.len()];
    for (index, _) in &images {
        if let Some(module) = modules.get_mut(*index) {
            *module = true;
        }
    }
    let renamed_from = renamed_from(entry.file_name, &module_name);
    report_graph(&graph, renamed_from.as_deref(), problems, warnings);
    let (entry_imports, module_infos) = describe_graph(&graph);
    dedupe(problems);
    Ok(Analysis {
        classes,
        modules,
        dll_flags,
        dotnet,
        entry_imports,
        module_infos,
    })
}

fn renamed_from(file_name: EntryName<'_>, module_name: &[u16]) -> Option<Vec<u16>> {
    let EntryName::Known(name) = file_name else {
        return None;
    };
    let name: Vec<u16> = name.encode_utf16().collect();
    (!eq_ignore_case(&name, module_name)).then_some(name)
}

fn finds_loaded(import: &ImportName, base_name: &[u16]) -> bool {
    let finds =
        |name: &ModuleName<'_>| name.is_bare() && eq_ignore_case(name.key().as_units(), base_name);
    match import {
        ImportName::Stored(bytes) => {
            ModuleName::from_import(bytes).is_some_and(|name| finds(&name))
        }
        ImportName::Forwarded(name) => finds(name),
    }
}

/// Module ids are positions in `images`.
fn module_graph(
    entry: &EntryExe<'_>,
    entry_name: &[u16],
    files: &[AppFile],
    images: &[(usize, Vec<u8>)],
) -> Result<ModuleGraph, AnalysisError> {
    let sources: Vec<ModuleSource<'_>> = images
        .iter()
        .filter_map(|(index, bytes)| {
            Some(ModuleSource {
                path: files.get(*index)?.path.clone(),
                image: bytes,
            })
        })
        .collect();
    ModuleGraph::analyze(
        Some(EntrySource {
            name: entry_name,
            image: entry.pe.data(),
            supplied_imports: entry.redirected_imports,
        }),
        &sources,
        &BuiltinSystemModules,
    )
    .map_err(AnalysisError::Catalog)
}

fn unreachable_modules(graph: &ModuleGraph, warnings: &mut Vec<Warning>) -> BTreeSet<usize> {
    let mut unreachable = BTreeSet::new();
    for problem in graph.problems() {
        if let GraphProblem::ShadowedBySystem { module, by } = problem {
            unreachable.insert(module.index());
            if let Some(path) = module_path(graph, *module) {
                warnings.push(Warning::SystemModuleName {
                    path,
                    system: if *by == GraphTarget::ApiSet {
                        SystemModule::ApiSet
                    } else {
                        SystemModule::KnownDll
                    },
                });
            }
        }
    }
    unreachable
}

/// One per name ignoring case: the redirect planner matches by bare name.
pub(crate) fn package_static_imports(analysis: &Analysis) -> Vec<String> {
    let mut names: Vec<String> = analysis
        .entry_imports
        .iter()
        .filter(|import| {
            import.binding == ImportBinding::Static
                && matches!(import.target, ImportTarget::Package { .. })
        })
        .map(|import| import.name.clone())
        .collect();
    names.sort_by_cached_key(|name| name.to_ascii_lowercase());
    names.dedup_by(|first, second| first.eq_ignore_ascii_case(second));
    names
}

/// Classification and the graph can both report the same image error.
fn dedupe(problems: &mut Vec<Problem>) {
    let mut kept = Vec::with_capacity(problems.len());
    for problem in problems.drain(..) {
        if !kept.contains(&problem) {
            kept.push(problem);
        }
    }
    *problems = kept;
}

fn module_name(graph: &ModuleGraph, module: ModuleId) -> String {
    String::from_utf16_lossy(graph.name(Node::Module(module)))
}

// Only a module of another graph has no path; callers drop what would name one.
fn module_path(graph: &ModuleGraph, module: ModuleId) -> Option<LogicalPath> {
    graph.catalog().path(module).cloned()
}

fn node_path(graph: &ModuleGraph, node: Node) -> Option<DiagnosticPath> {
    match node {
        Node::Entry => Some(DiagnosticPath::Entry(String::from_utf16_lossy(
            graph.entry_name(),
        ))),
        Node::Module(module) => module_path(graph, module).map(DiagnosticPath::Package),
    }
}

fn import_chain(graph: &ModuleGraph, chain: &Chain) -> Option<ImportChain> {
    let nodes = chain.path.iter().map(|&node| node_path(graph, node));
    nodes.collect::<Option<_>>().map(ImportChain)
}

fn chain_problem<'g>(
    graph: &ModuleGraph,
    renamed_from: Option<&[u16]>,
    problem: &'g GraphProblem,
) -> Option<(&'g Chain, Problem)> {
    let reached = |chain: &Chain| Some((import_chain(graph, chain)?, chain.import.clone()));
    let provider = |module: &ModuleId| module_path(graph, *module);
    Some(match problem {
        // `unreachable_modules` takes the shadowed modules out of the graph.
        GraphProblem::InvalidImage { .. } | GraphProblem::ShadowedBySystem { .. } => return None,
        GraphProblem::MissingModule { chain, binding } => {
            let (path, import) = reached(chain)?;
            let binding = (*binding).into();
            let problem = if renamed_from.is_some_and(|name| finds_loaded(&import, name)) {
                Problem::RenamedEntryImport {
                    chain: path,
                    import,
                    binding,
                    product: String::from_utf16_lossy(graph.entry_name()),
                }
            } else {
                Problem::MissingModule {
                    chain: path,
                    import,
                    binding,
                }
            };
            (chain, problem)
        }
        GraphProblem::Bind { chain, error } => {
            let (path, import) = reached(chain)?;
            let reported = match error {
                BindError::MissingExport {
                    provider: module,
                    symbol,
                } => Problem::MissingExport {
                    chain: path,
                    import,
                    provider: provider(module)?,
                    symbol: symbol.clone(),
                },
                BindError::ForwarderLoop { provider: module } => Problem::ForwarderLoop {
                    chain: path,
                    import,
                    provider: provider(module)?,
                },
                BindError::NonAsciiForwarder { provider: module } => Problem::NonAsciiForwarder {
                    chain: path,
                    import,
                    provider: provider(module)?,
                },
            };
            (chain, reported)
        }
        GraphProblem::NonAsciiImport { chain } => {
            let (path, import) = reached(chain)?;
            (
                chain,
                Problem::NonAsciiImport {
                    chain: path,
                    import,
                },
            )
        }
    })
}

fn report_graph(
    graph: &ModuleGraph,
    renamed_from: Option<&[u16]>,
    problems: &mut Vec<Problem>,
    warnings: &mut Vec<Warning>,
) {
    for problem in graph.problems() {
        if let GraphProblem::InvalidImage { node, error } = problem {
            problems.extend(node_path(graph, *node).map(|path| Problem::InvalidPe {
                path,
                error: (*error).into(),
            }));
        } else if let Some((chain, reported)) = chain_problem(graph, renamed_from, problem) {
            // A module the entry does not import loads only on request, so its problems are
            // warnings; but the product's name alone breaks an import of the entry's own name.
            if chain.path.first() == Some(&Node::Entry)
                || matches!(reported, Problem::RenamedEntryImport { .. })
            {
                problems.push(reported);
            } else {
                warnings.push(Warning::ModuleImport(Box::new(reported)));
            }
        }
    }
    for warning in graph.warnings() {
        match warning {
            GraphWarning::OutsideApplicationDirectory { chain, module } => {
                if let Some(chain) = import_chain(graph, chain)
                    && let Some(module) = module_path(graph, *module)
                {
                    warnings.push(Warning::OutsideApplicationDirectory { chain, module });
                }
            }
        }
    }
}

fn describe_graph(graph: &ModuleGraph) -> (Vec<ImportInfo>, Vec<ModuleInfo>) {
    let imports = |node: Node| {
        graph.node(node).map_or_default(|n| {
            n.imports
                .iter()
                .map(|import| ImportInfo {
                    name: import.name.to_string(),
                    binding: import.binding.into(),
                    redirected: import.supplied,
                    target: match import.target {
                        GraphTarget::Package(module) => ImportTarget::Package {
                            module: module_name(graph, module),
                        },
                        GraphTarget::Entry => ImportTarget::Entry,
                        GraphTarget::ApiSet => ImportTarget::ApiSet,
                        GraphTarget::KnownDll => ImportTarget::KnownDll,
                        GraphTarget::System => ImportTarget::System,
                        GraphTarget::Missing => ImportTarget::Missing,
                        GraphTarget::NonAscii => ImportTarget::NonAscii,
                    },
                })
                .collect()
        })
    };
    let modules = graph
        .catalog()
        .ids()
        .map(|module| {
            let node = Node::Module(module);
            ModuleInfo {
                path: module_name(graph, module),
                kind: match graph.node(node).and_then(|n| n.kind) {
                    Some(ImageKind::Native) => ModuleKind::Native,
                    Some(ImageKind::Managed { .. }) => ModuleKind::Managed,
                    None => ModuleKind::Invalid,
                },
                imports: imports(node),
            }
        })
        .collect();
    (imports(Node::Entry), modules)
}
