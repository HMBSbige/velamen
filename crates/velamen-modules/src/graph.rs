//! The packer cannot know how a module will be requested at run time, so imports are matched
//! by base name with the precedence Windows gives a bare name: API sets and `KnownDLLs`, then the
//! package (the application directory precedes System32), then the system. Among package modules
//! sharing a base name, native comes before managed, then one in the importer's directory, then
//! one in the application directory. A DLL only on the build machine's `PATH` is not a system
//! module. Import cycles are allowed, as in Windows.

use std::collections::{BTreeSet, HashMap, VecDeque};

use velamen_path::{LogicalPath, eq_ignore_case};
use velamen_pe::PeError;

use crate::catalog::{Catalog, CatalogError, ModuleId};
use crate::image::{Binding, ImageKind, ImportRef, ImportedModule, ModuleImage};
use crate::link::{BindError, BindFailure, link};
use crate::locate::{Locate, SystemModules, locate};
use crate::name::{ImportName, ModuleKey, ModuleName};
use crate::push_unique;

/// The packer's knowledge of the modules Windows provides on the target.
pub trait ShippedModules: SystemModules {
    /// Whether Windows ships a module with this name on every supported target.
    fn is_shipped(&self, name: ModuleKey<'_>) -> bool;
}

/// A package module and its bytes.
#[derive(Debug, Clone)]
pub struct ModuleSource<'a> {
    /// Its logical path.
    pub path: LogicalPath,
    /// Its file contents.
    pub image: &'a [u8],
}

/// The entry EXE, its bytes and the imports it has beyond those its image lists.
#[derive(Debug, Clone, Copy)]
pub struct EntrySource<'a> {
    /// Its file name; the EXE is always loaded, so imports of this name resolve to it.
    pub name: &'a [u16],
    /// Its file contents.
    pub image: &'a [u8],
    /// Imports the image's import tables do not list; each is analyzed after the listed
    /// imports of the same binding.
    pub supplied_imports: &'a [ImportedModule<'a>],
}

/// A node of the graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Node {
    /// The entry EXE.
    Entry,
    /// A package module.
    Module(ModuleId),
}

/// Where an import of a node resolves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImportTarget {
    /// A package module.
    Package(ModuleId),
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

/// One import of a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphImport {
    /// The module it names.
    pub name: ImportName,
    /// How it is bound.
    pub binding: Binding,
    /// Where it resolves.
    pub target: ImportTarget,
    /// Whether it is one of [`EntrySource::supplied_imports`].
    pub supplied: bool,
}

/// What the graph knows about one node.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GraphNode {
    /// The image kind, or `None` when the image is malformed.
    pub kind: Option<ImageKind>,
    /// Static imports, delay imports, then modules reached through export forwarders; the
    /// entry's supplied imports follow the imports its image lists of the same binding.
    pub imports: Vec<GraphImport>,
    /// Every package module this node can pull in, including delay imports.
    all_edges: Vec<Node>,
}

/// A path through imports: from a node that can be loaded on its own to the node whose
/// import `import` fails or is reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    /// The nodes, starting at a root and ending at the importer.
    pub path: Vec<Node>,
    /// The module name the last node imports.
    pub import: ImportName,
}

/// A reason the package cannot be produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// A module or the entry EXE is not a valid image.
    InvalidImage {
        /// The node.
        node: Node,
        /// What is wrong.
        error: PeError,
    },
    /// A native module has the name of an API set or known DLL. A bare-name load or
    /// import never reaches it, and package files must not stand in for system components.
    ShadowedBySystem {
        /// The module.
        module: ModuleId,
        /// What takes its name.
        by: ImportTarget,
    },
    /// Neither the package nor Windows provides an imported module.
    MissingModule {
        /// How it is reached.
        chain: Chain,
        /// How the import is bound.
        binding: Binding,
    },
    /// An import cannot be bound in the package module that provides it.
    Bind {
        /// How it is reached; `chain.import` names the module imported from.
        chain: Chain,
        /// What is wrong.
        error: BindError,
    },
    /// An import names a module with a non-ASCII name.
    NonAsciiImport {
        /// How it is reached.
        chain: Chain,
    },
}

/// Something `pack` reports without failing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// An import resolves to a package module outside the application directory, which the
    /// standard search order does not reach: only an altered or `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`
    /// search from its directory, user directories, or an earlier load find it.
    OutsideApplicationDirectory {
        /// How it is reached; `chain.import` names the dependency.
        chain: Chain,
        /// The dependency.
        module: ModuleId,
    },
}

/// The package modules, their imports and everything wrong with them.
#[derive(Debug, Clone)]
pub struct ModuleGraph {
    catalog: Catalog,
    entry_name: Vec<u16>,
    modules: Vec<GraphNode>,
    entry: Option<GraphNode>,
    problems: Vec<Problem>,
    warnings: Vec<Warning>,
}

struct Analysis<'s, S> {
    catalog: &'s Catalog,
    images: Vec<Option<ModuleImage<'s>>>,
    system: &'s S,
    entry_name: &'s [u16],
}

impl<'s, S: ShippedModules> Analysis<'s, S> {
    fn image(&self, module: ModuleId) -> Option<&ModuleImage<'s>> {
        self.images.get(module.index())?.as_ref()
    }

    fn is_native(&self, module: ModuleId) -> bool {
        self.image(module)
            .is_some_and(|image| image.kind() == ImageKind::Native)
    }

    fn package(&self, name: ModuleKey<'_>, importer: Node) -> Option<ModuleId> {
        let importer_directory = match importer {
            Node::Module(module) => self.catalog.directory(module),
            Node::Entry => &[],
        };
        self.catalog
            .with_base_name(name)
            .iter()
            .copied()
            .min_by_key(|&module| {
                let native = self.is_native(module);
                let directory = self.catalog.directory(module);
                (
                    !native,
                    !eq_ignore_case(directory, importer_directory),
                    !directory.is_empty(),
                )
            })
    }

    const fn at(&self, importer: Node) -> Static<'_, 's, S> {
        Static {
            analysis: self,
            importer,
        }
    }
}

struct Static<'a, 's, S> {
    analysis: &'a Analysis<'s, S>,
    importer: Node,
}

impl<S: ShippedModules> Locate for Static<'_, '_, S> {
    type Target = ImportTarget;
    const API_SET: ImportTarget = ImportTarget::ApiSet;
    const KNOWN_DLL: ImportTarget = ImportTarget::KnownDll;

    fn system(&self) -> &impl SystemModules {
        self.analysis.system
    }

    fn loaded(&self, key: ModuleKey<'_>) -> Option<ImportTarget> {
        (key == ModuleKey::new(self.analysis.entry_name)).then_some(ImportTarget::Entry)
    }

    fn search(&self, name: &ModuleName<'_>) -> ImportTarget {
        let analysis = self.analysis;
        if !name.is_bare() {
            return analysis
                .catalog
                .find(name.as_units())
                .map_or(ImportTarget::Missing, ImportTarget::Package);
        }
        let key = name.key();
        if let Some(module) = analysis.package(key, self.importer) {
            ImportTarget::Package(module)
        } else if analysis.system.is_shipped(key) {
            ImportTarget::System
        } else {
            ImportTarget::Missing
        }
    }

    fn package(target: &ImportTarget) -> Option<ModuleId> {
        match *target {
            ImportTarget::Package(module) => Some(module),
            _ => None,
        }
    }
}

enum Found {
    Missing {
        import: ImportName,
        binding: Binding,
    },
    Bind {
        import: ImportName,
        error: BindError,
    },
    NonAscii {
        import: ImportName,
    },
    Image {
        node: Node,
        error: PeError,
    },
}

impl ModuleGraph {
    /// Analyzes the package modules and, if given, the entry EXE.
    ///
    /// # Errors
    ///
    /// Two modules have the same logical path.
    pub fn analyze(
        entry: Option<EntrySource<'_>>,
        modules: &[ModuleSource<'_>],
        system: &impl ShippedModules,
    ) -> Result<Self, CatalogError> {
        let catalog = Catalog::new(modules.iter().map(|m| m.path.clone()))?;
        let mut problems = Vec::new();
        let mut parse = |node, image| {
            ModuleImage::parse(image)
                .inspect_err(|&error| problems.push(Problem::InvalidImage { node, error }))
                .ok()
        };
        let images: Vec<Option<ModuleImage<'_>>> = catalog
            .ids()
            .zip(modules)
            .map(|(id, source)| parse(Node::Module(id), source.image))
            .collect();
        let entry_image = entry.and_then(|entry| parse(Node::Entry, entry.image));
        let entry_name = entry.map_or_default(|e| e.name.to_vec());
        let analysis = Analysis {
            catalog: &catalog,
            images,
            system,
            entry_name: &entry_name,
        };

        for module in catalog.ids().filter(|&module| analysis.is_native(module)) {
            let name = catalog.base_name(module);
            let by = if system.is_api_set(&ModuleName::new(name)) {
                ImportTarget::ApiSet
            } else if system.is_known_dll(ModuleKey::new(name)) {
                ImportTarget::KnownDll
            } else {
                continue;
            };
            problems.push(Problem::ShadowedBySystem { module, by });
        }

        let mut found = Vec::new();
        let module_nodes: Vec<GraphNode> = catalog
            .ids()
            .map(|module| {
                let image = analysis.image(module);
                let (node, issues) = analyze_node(&analysis, Node::Module(module), image, &[]);
                found.push((Node::Module(module), issues));
                node
            })
            .collect();
        let supplied = entry.map_or_default(|entry| entry.supplied_imports);
        let entry_node = entry_image.map(|image| {
            let (node, issues) = analyze_node(&analysis, Node::Entry, Some(&image), supplied);
            found.push((Node::Entry, issues));
            node
        });

        let mut graph = Self {
            catalog,
            entry_name,
            modules: module_nodes,
            entry: entry_node,
            problems,
            warnings: Vec::new(),
        };
        graph.report(found);
        Ok(graph)
    }

    fn report(&mut self, found: Vec<(Node, Vec<Found>)>) {
        let parent_of: HashMap<Node, Node> = self
            .parents()
            .into_iter()
            .filter_map(|(node, parent)| Some((node, parent?)))
            .collect();
        let chain = |node: Node, import: ImportName| Chain {
            path: path_to(&parent_of, node),
            import,
        };
        let mut problems = Vec::new();
        let mut warnings = Vec::new();
        for (node, issues) in found {
            for issue in issues {
                match issue {
                    // Every import that binds in a provider finds its malformed exports.
                    Found::Image { node, error } => {
                        push_unique(&mut problems, Problem::InvalidImage { node, error });
                    }
                    Found::Missing { import, binding } => {
                        problems.push(Problem::MissingModule {
                            chain: chain(node, import),
                            binding,
                        });
                    }
                    Found::Bind { import, error } => problems.push(Problem::Bind {
                        chain: chain(node, import),
                        error,
                    }),
                    Found::NonAscii { import } => {
                        problems.push(Problem::NonAsciiImport {
                            chain: chain(node, import),
                        });
                    }
                }
            }
            let Some(graph_node) = self.node(node) else {
                continue;
            };
            for import in &graph_node.imports {
                let ImportTarget::Package(module) = import.target else {
                    continue;
                };
                if !self.catalog.directory(module).is_empty() {
                    warnings.push(Warning::OutsideApplicationDirectory {
                        chain: chain(node, import.name.clone()),
                        module,
                    });
                }
            }
        }
        self.problems.extend(problems);
        self.warnings.extend(warnings);
    }

    /// Shortest-path parents from the roots: the entry, then modules nothing imports, then
    /// the rest, each in catalog order.
    fn parents(&self) -> Vec<(Node, Option<Node>)> {
        let mut imported = BTreeSet::new();
        for node in self.nodes() {
            if let Some(graph_node) = self.node(node) {
                imported.extend(graph_node.all_edges.iter().copied().filter(|&n| n != node));
            }
        }
        let mut roots: Vec<Node> = Vec::new();
        if self.entry.is_some() {
            roots.push(Node::Entry);
        }
        let modules = || self.catalog.ids().map(Node::Module);
        roots.extend(modules().filter(|n| !imported.contains(n)));
        roots.extend(modules().filter(|n| imported.contains(n)));
        let mut parents: Vec<(Node, Option<Node>)> = Vec::new();
        let mut known = BTreeSet::new();
        for root in roots {
            if !known.insert(root) {
                continue;
            }
            parents.push((root, None));
            let mut queue = VecDeque::from([root]);
            while let Some(node) = queue.pop_front() {
                for &child in self.node(node).map_or_default(|n| n.all_edges.as_slice()) {
                    if known.insert(child) {
                        parents.push((child, Some(node)));
                        queue.push_back(child);
                    }
                }
            }
        }
        parents
    }

    /// The modules.
    #[must_use]
    pub const fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// The entry EXE's name, empty when there is none.
    #[must_use]
    pub fn entry_name(&self) -> &[u16] {
        &self.entry_name
    }

    /// The display name of a node: the entry's file name or the module's logical path.
    #[must_use]
    pub fn name(&self, node: Node) -> &[u16] {
        match node {
            Node::Entry => &self.entry_name,
            Node::Module(module) => self.catalog.path(module).map_or(&[], LogicalPath::as_units),
        }
    }

    fn nodes(&self) -> impl Iterator<Item = Node> + '_ {
        self.entry
            .is_some()
            .then_some(Node::Entry)
            .into_iter()
            .chain(self.catalog.ids().map(Node::Module))
    }

    /// What is known about a node.
    #[must_use]
    pub fn node(&self, node: Node) -> Option<&GraphNode> {
        match node {
            Node::Entry => self.entry.as_ref(),
            Node::Module(module) => self.modules.get(module.index()),
        }
    }

    /// Everything that makes the package unusable; empty when it can be produced.
    #[must_use]
    pub fn problems(&self) -> &[Problem] {
        &self.problems
    }

    /// Things worth reporting that do not stop packing.
    #[must_use]
    pub fn warnings(&self) -> &[Warning] {
        &self.warnings
    }
}

fn path_to(parents: &HashMap<Node, Node>, node: Node) -> Vec<Node> {
    let mut path = vec![node];
    let mut current = node;
    while let Some(&parent) = parents.get(&current) {
        if path.contains(&parent) {
            break;
        }
        path.push(parent);
        current = parent;
    }
    path.reverse();
    path
}

fn analyze_node<S: ShippedModules>(
    analysis: &Analysis<'_, S>,
    id: Node,
    image: Option<&ModuleImage<'_>>,
    supplied: &[ImportedModule<'_>],
) -> (GraphNode, Vec<Found>) {
    let mut node = GraphNode::default();
    let mut found = Vec::new();
    let Some(image) = image else {
        return (node, found);
    };
    node.kind = Some(image.kind());
    let listed = match image.imports() {
        Ok(imports) => imports,
        Err(error) => {
            found.push(Found::Image { node: id, error });
            node.kind = None;
            return (node, found);
        }
    };
    let mut imports: Vec<(&ImportedModule<'_>, bool)> = listed
        .iter()
        .map(|import| (import, false))
        .chain(supplied.iter().map(|import| (import, true)))
        .collect();
    // A stable sort, so the listed imports of each binding stay ahead of the supplied ones.
    imports.sort_by_key(|(import, _)| import.binding != Binding::Static);
    let mut forwarded = Vec::new();
    for (import, supplied) in imports {
        let stored = ImportName::Stored(import.name.into());
        let Some(name) = ModuleName::from_import(import.name) else {
            found.push(Found::NonAscii {
                import: stored.clone(),
            });
            node.imports.push(GraphImport {
                name: stored,
                binding: import.binding,
                target: ImportTarget::NonAscii,
                supplied,
            });
            continue;
        };
        let target = locate(&analysis.at(id), &name);
        match target {
            ImportTarget::Missing => found.push(Found::Missing {
                import: stored.clone(),
                binding: import.binding,
            }),
            ImportTarget::Package(provider) => {
                push_unique(&mut node.all_edges, Node::Module(provider));
                bind_all(
                    analysis,
                    &stored,
                    provider,
                    &import.symbols,
                    &mut node,
                    &mut forwarded,
                    &mut found,
                );
            }
            ImportTarget::Entry
            | ImportTarget::ApiSet
            | ImportTarget::KnownDll
            | ImportTarget::System
            | ImportTarget::NonAscii => {}
        }
        node.imports.push(GraphImport {
            name: stored,
            binding: import.binding,
            target,
            supplied,
        });
    }
    node.imports.extend(forwarded);
    (node, found)
}

fn bind_all<S: ShippedModules>(
    analysis: &Analysis<'_, S>,
    import: &ImportName,
    provider: ModuleId,
    symbols: &[ImportRef<'_>],
    node: &mut GraphNode,
    forwarded: &mut Vec<GraphImport>,
    found: &mut Vec<Found>,
) {
    let mut images = |module: ModuleId| analysis.image(module).copied().map(Ok);
    let linked = link(
        &analysis.at(Node::Module(provider)),
        provider,
        symbols.iter().copied(),
        &mut images,
    );
    for module in linked.forwarded_to {
        push_unique(&mut node.all_edges, Node::Module(module));
    }
    for failure in linked.failures {
        match failure {
            BindFailure::Bind(error) => found.push(Found::Bind {
                import: import.clone(),
                error,
            }),
            BindFailure::Image {
                provider,
                error: Some(error),
            } => found.push(Found::Image {
                node: Node::Module(provider),
                error,
            }),
            // A provider without an image is already reported as invalid.
            BindFailure::Image { error: None, .. } => {}
        }
    }
    for (name, target, _) in linked.forwarders {
        let name = ImportName::Forwarded(name);
        if target == ImportTarget::Missing {
            found.push(Found::Missing {
                import: name.clone(),
                binding: Binding::Forwarder,
            });
        }
        if !forwarded.iter().any(|f| f.name == name) {
            forwarded.push(GraphImport {
                name,
                binding: Binding::Forwarder,
                target,
                supplied: false,
            });
        }
    }
}
