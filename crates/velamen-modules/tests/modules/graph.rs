use velamen_modules::{
    BindError, Binding, Chain, EntrySource, ImportName, ImportTarget, ImportedModule, ModuleGraph,
    ModuleId, ModuleKey, ModuleName, ModuleSource, Node, Problem, ShippedModules, Symbol,
    SymbolRef, SystemModules, Warning,
};
use velamen_testkit::pe::{AMD64, ARM64, ExportDef, Pe, Sym};
use velamen_testkit::utf16;

use crate::env::{logical, s};

struct System;

impl SystemModules for System {
    fn is_api_set(&self, name: &ModuleName<'_>) -> bool {
        name.api_set_contract()
            .is_some_and(|contract| s(contract).starts_with("api-ms-"))
    }

    fn is_known_dll(&self, name: ModuleKey<'_>) -> bool {
        s(name.as_units()).eq_ignore_ascii_case("kernel32.dll")
    }
}

impl ShippedModules for System {
    fn is_shipped(&self, name: ModuleKey<'_>) -> bool {
        ["user32.dll", "version.dll"].contains(&s(name.as_units()).to_ascii_lowercase().as_str())
    }
}

fn graph(entry: Option<&[u8]>, modules: &[(&str, Vec<u8>)]) -> ModuleGraph {
    graph_with(entry, &[], modules)
}

fn graph_with(
    entry: Option<&[u8]>,
    supplied: &[ImportedModule<'_>],
    modules: &[(&str, Vec<u8>)],
) -> ModuleGraph {
    let sources: Vec<ModuleSource<'_>> = modules
        .iter()
        .map(|(path, image)| ModuleSource {
            path: logical(path),
            image,
        })
        .collect();
    let name = utf16("Viewer.exe");
    let entry = entry.map(|image| EntrySource {
        name: &name,
        image,
        supplied_imports: supplied,
    });
    ModuleGraph::analyze(entry, &sources, &System).unwrap()
}

fn names(graph: &ModuleGraph, nodes: &[Node]) -> Vec<String> {
    nodes.iter().map(|&n| s(graph.name(n))).collect()
}

fn module(graph: &ModuleGraph, path: &str) -> ModuleId {
    graph.catalog().find(&utf16(path)).unwrap()
}

fn chain(graph: &ModuleGraph, chain: &Chain) -> String {
    let mut parts = names(graph, &chain.path);
    parts.push(chain.import.to_string());
    parts.join(" -> ")
}

fn lib(imports: &[&'static str]) -> Pe {
    imports.iter().fold(Pe::dll().exports(&["f"]), |dll, name| {
        dll.import(name, &[Sym::Name("f")])
    })
}

#[test]
fn builds_the_dependency_graph() {
    for machine in [AMD64, ARM64] {
        let dll = |imports| lib(imports).machine(machine);
        let g = graph(
            None,
            &[
                ("a.dll", dll(&["b.dll", "KERNEL32.dll", "c.dll"]).build()),
                (
                    "b.dll",
                    dll(&["d.dll", "api-ms-win-core-file-l1-1-0.dll"]).build(),
                ),
                ("c.dll", dll(&["d.dll", "user32.dll"]).build()),
                ("d.dll", dll(&[]).build()),
            ],
        );
        assert_eq!(g.problems(), [], "machine {machine:#x}");
        let a = Node::Module(module(&g, "a.dll"));
        let targets: Vec<ImportTarget> = g
            .node(a)
            .unwrap()
            .imports
            .iter()
            .map(|i| i.target)
            .collect();
        assert_eq!(
            targets,
            [
                ImportTarget::Package(module(&g, "b.dll")),
                ImportTarget::KnownDll,
                ImportTarget::Package(module(&g, "c.dll")),
            ]
        );
        let b = g.node(Node::Module(module(&g, "b.dll"))).unwrap();
        assert_eq!(b.imports[1].target, ImportTarget::ApiSet);
        let c = g.node(Node::Module(module(&g, "c.dll"))).unwrap();
        assert_eq!(c.imports[1].target, ImportTarget::System);
    }
}

#[test]
fn cycles_are_allowed() {
    let g = graph(
        None,
        &[
            ("a.dll", lib(&["b.dll"]).build()),
            ("b.dll", lib(&["a.dll"]).build()),
            ("x.dll", lib(&["y.dll"]).build()),
            ("y.dll", lib(&["z.dll"]).build()),
            ("z.dll", lib(&["x.dll"]).build()),
            ("self.dll", lib(&["self.dll"]).build()),
        ],
    );
    assert_eq!(g.problems(), []);
}

#[test]
fn reports_missing_modules_with_the_full_chain() {
    let g = graph(
        Some(&lib(&["engine.dll"]).exe_flags().build()),
        &[
            ("engine.dll", lib(&["base.dll"]).build()),
            ("base.dll", lib(&["gone.dll"]).build()),
            (
                r"plugins\codec.dll",
                lib(&[])
                    .delay_import("later.dll", &[Sym::Name("f")])
                    .build(),
            ),
        ],
    );
    let found: Vec<(String, Binding)> = g
        .problems()
        .iter()
        .map(|p| match p {
            Problem::MissingModule { chain: c, binding } => (chain(&g, c), *binding),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        found,
        [
            (
                "Viewer.exe -> engine.dll -> base.dll -> gone.dll".into(),
                Binding::Static
            ),
            (r"plugins\codec.dll -> later.dll".into(), Binding::Delay),
        ]
    );
}

#[test]
fn reports_missing_exports_by_name_ordinal_and_through_forwarders() {
    let g = graph(
        None,
        &[
            (
                "app.dll",
                Pe::dll()
                    .import(
                        "lib.dll",
                        &[
                            Sym::Name("f"),
                            Sym::Name("nope"),
                            Sym::Ordinal(1),
                            Sym::Ordinal(9),
                        ],
                    )
                    .import(
                        "fwd.dll",
                        &[Sym::Name("good"), Sym::Name("bad"), Sym::Name("out")],
                    )
                    .build(),
            ),
            ("lib.dll", Pe::dll().exports(&["f"]).build()),
            (
                "fwd.dll",
                Pe::dll()
                    .export(ExportDef::Forward("good", "lib.f"))
                    .export(ExportDef::Forward("bad", "lib.g"))
                    .export(ExportDef::Forward("out", "user32.MessageBoxW"))
                    .build(),
            ),
        ],
    );
    let lib = module(&g, "lib.dll");
    let found: Vec<(String, ModuleId, Symbol)> = g
        .problems()
        .iter()
        .map(|p| match p {
            Problem::Bind {
                chain: c,
                error: BindError::MissingExport { provider, symbol },
            } => (chain(&g, c), *provider, symbol.clone()),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        found,
        [
            (
                "app.dll -> lib.dll".into(),
                lib,
                Symbol::Name(b"nope"[..].into())
            ),
            ("app.dll -> lib.dll".into(), lib, Symbol::Ordinal(9)),
            (
                "app.dll -> fwd.dll".into(),
                lib,
                Symbol::Name(b"g"[..].into())
            ),
        ]
    );
    let app = Node::Module(module(&g, "app.dll"));
    let forwarded: Vec<(String, ImportTarget)> = g
        .node(app)
        .unwrap()
        .imports
        .iter()
        .filter(|i| i.binding == Binding::Forwarder)
        .map(|i| (i.name.to_string(), i.target))
        .collect();
    assert_eq!(
        forwarded,
        [
            ("lib.DLL".into(), ImportTarget::Package(lib)),
            ("user32.DLL".into(), ImportTarget::System)
        ]
    );
}

#[test]
fn forwarder_loops_and_missing_forwarder_targets() {
    let g = graph(
        None,
        &[
            (
                "app.dll",
                Pe::dll()
                    .import("loop.dll", &[Sym::Name("f")])
                    .import("away.dll", &[Sym::Name("f")])
                    .build(),
            ),
            (
                "loop.dll",
                Pe::dll().export(ExportDef::Forward("f", "loop.f")).build(),
            ),
            (
                "away.dll",
                Pe::dll()
                    .export(ExportDef::Forward("f", "nowhere.f"))
                    .build(),
            ),
        ],
    );
    let kinds: Vec<String> = g
        .problems()
        .iter()
        .map(|p| match p {
            Problem::Bind {
                chain: c,
                error: BindError::ForwarderLoop { .. },
            } => format!("loop {}", chain(&g, c)),
            Problem::MissingModule { chain: c, binding } => format!("{binding:?} {}", chain(&g, c)),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "loop app.dll -> loop.dll",
            "Forwarder app.dll -> nowhere.DLL"
        ]
    );
}

#[test]
fn the_entry_imports_are_checked() {
    let entry = Pe::dll()
        .exe_flags()
        .import("engine.dll", &[Sym::Name("f")])
        .import("gone.dll", &[Sym::Name("f")])
        .delay_import("late.dll", &[Sym::Name("f")])
        .build();
    let modules = [
        ("engine.dll", lib(&[]).build()),
        ("late.dll", lib(&[]).build()),
    ];
    let g = graph(Some(&entry), &modules);
    assert!(matches!(
        g.problems(),
        [Problem::MissingModule { chain: c, binding: Binding::Static }] if c.path == [Node::Entry]
    ));
}

#[test]
fn supplied_entry_imports_are_analyzed_with_the_listed_ones() {
    let entry = Pe::dll()
        .exe_flags()
        .import("KERNEL32.dll", &[Sym::Name("f")])
        .delay_import("late.dll", &[Sym::Name("f")])
        .build();
    let supplied = [ImportedModule {
        name: b"engine.dll",
        binding: Binding::Static,
        symbols: vec![SymbolRef::Name(b"f").into()],
    }];
    let g = graph_with(
        Some(&entry),
        &supplied,
        &[
            ("engine.dll", lib(&["base.dll"]).build()),
            ("base.dll", Pe::dll().exports(&["g"]).build()),
            ("late.dll", lib(&[]).build()),
        ],
    );
    let imports: Vec<(String, Binding, bool)> = g
        .node(Node::Entry)
        .unwrap()
        .imports
        .iter()
        .map(|i| (i.name.to_string(), i.binding, i.supplied))
        .collect();
    assert_eq!(
        imports,
        [
            ("KERNEL32.dll".into(), Binding::Static, false),
            ("engine.dll".into(), Binding::Static, true),
            ("late.dll".into(), Binding::Delay, false),
        ]
    );
    assert!(matches!(
        g.problems(),
        [Problem::Bind { chain: c, error: BindError::MissingExport { .. } }]
            if chain(&g, c) == "Viewer.exe -> engine.dll -> base.dll"
    ));
}

#[test]
fn same_named_modules_resolve_by_directory() {
    let managed = Pe::dll()
        .managed(true)
        .import("mscoree.dll", &[Sym::Name("_CorDllMain")])
        .build();
    let entry = Pe::dll()
        .exe_flags()
        .import("codec.dll", &[Sym::Name("f")])
        .build();
    let g = graph(
        Some(&entry),
        &[
            (r"plugins\a\codec.dll", lib(&[]).build()),
            ("codec.dll", lib(&[]).build()),
            (r"plugins\a\host.dll", lib(&["codec.dll"]).build()),
            (r"plugins\b\host.dll", lib(&["codec.dll"]).build()),
            (r"de\App.resources.dll", managed.clone()),
            (r"fr\App.resources.dll", managed.clone()),
            ("App.dll", managed),
        ],
    );
    assert_eq!(g.problems(), []);
    let target = |node: Node| match g.node(node).unwrap().imports[0].target {
        ImportTarget::Package(module) => s(g.name(Node::Module(module))),
        other => panic!("{other:?}"),
    };
    assert_eq!(target(Node::Entry), "codec.dll");
    let host = |path: &str| Node::Module(module(&g, path));
    assert_eq!(target(host(r"plugins\a\host.dll")), r"plugins\a\codec.dll");
    assert_eq!(target(host(r"plugins\b\host.dll")), "codec.dll");
    // The assemblies' mscoree import is ignored like the loader ignores it.
    assert_eq!(
        g.node(Node::Module(module(&g, "App.dll"))).unwrap().imports,
        []
    );
}

/// Measured: `api-ms-win-core-file-l1-1-0.dll.` is searched and loads a file of that name.
#[test]
fn an_api_set_name_with_a_trailing_dot_is_searched() {
    let entry = Pe::dll()
        .exe_flags()
        .import("api-ms-win-core-file-l1-1-0.dll", &[Sym::Name("f")])
        .import("api-ms-win-core-file-l1-1-0.dll.", &[Sym::Name("f")])
        .build();
    let g = graph(
        Some(&entry),
        &[("api-ms-win-core-file-l1-1-0.dll", lib(&[]).build())],
    );
    let targets: Vec<ImportTarget> = g
        .node(Node::Entry)
        .unwrap()
        .imports
        .iter()
        .map(|i| i.target)
        .collect();
    assert_eq!(
        targets,
        [
            ImportTarget::ApiSet,
            ImportTarget::Package(module(&g, "api-ms-win-core-file-l1-1-0.dll"))
        ]
    );
}

#[test]
fn invalid_images_are_reported() {
    let g = graph(
        Some(b"MZ"),
        &[
            ("bad.dll", vec![0; 64]),
            ("ok.dll", lib(&["bad.dll"]).build()),
        ],
    );
    let nodes: Vec<Node> = g
        .problems()
        .iter()
        .filter_map(|p| match p {
            Problem::InvalidImage { node, .. } => Some(*node),
            _ => None,
        })
        .collect();
    assert_eq!(nodes, [Node::Module(module(&g, "bad.dll")), Node::Entry]);
}

/// The runtime refuses a load that binds in malformed exports; the provider is reported once
/// however many imports bind there.
#[test]
fn malformed_exports_of_a_provider_are_reported() {
    let g = graph(
        None,
        &[
            (
                "bad.dll",
                Pe::dll().export(ExportDef::Forward("f", "NoDot")).build(),
            ),
            ("a.dll", lib(&["bad.dll"]).build()),
            ("b.dll", lib(&["bad.dll"]).build()),
        ],
    );
    let bad = Node::Module(module(&g, "bad.dll"));
    assert!(
        matches!(g.problems(), [Problem::InvalidImage { node, .. }] if *node == bad),
        "{:?}",
        g.problems()
    );
}

#[test]
fn system_names_and_outside_application_directory() {
    let g = graph(
        None,
        &[
            ("kernel32.dll", lib(&[]).build()),
            ("api-ms-win-core-x-l1-1-0.dll", lib(&[]).build()),
            ("main.dll", lib(&[r"core.dll"]).build()),
            (r"plugins\core.dll", lib(&[]).build()),
        ],
    );
    assert_eq!(
        g.problems(),
        [
            Problem::ShadowedBySystem {
                module: module(&g, "kernel32.dll"),
                by: ImportTarget::KnownDll
            },
            Problem::ShadowedBySystem {
                module: module(&g, "api-ms-win-core-x-l1-1-0.dll"),
                by: ImportTarget::ApiSet
            },
        ]
    );
    let core = module(&g, r"plugins\core.dll");
    assert_eq!(
        g.warnings(),
        [Warning::OutsideApplicationDirectory {
            chain: Chain {
                path: vec![Node::Module(module(&g, "main.dll"))],
                import: ImportName::Stored(b"core.dll"[..].into())
            },
            module: core,
        },]
    );
}

/// Windows binds a static import to the name at its hint before it searches, so it finds
/// `Bravo` stored third of `Alpha`, `Charlie`, `Bravo` and `Delta` through hint 2 only. The
/// delay-load helper searches with `GetProcAddress`, which misses it.
#[test]
fn static_imports_bind_the_name_at_their_hint() {
    let g = graph(
        None,
        &[
            (
                "app.dll",
                Pe::dll()
                    .import(
                        "lib.dll",
                        &[Sym::Hinted("Bravo", 2), Sym::Hinted("Charlie", 3)],
                    )
                    .delay_import("lib.dll", &[Sym::Hinted("Bravo", 2)])
                    .build(),
            ),
            (
                "lib.dll",
                Pe::dll()
                    .exports(&["Alpha", "Charlie", "Bravo", "Delta"])
                    .unsorted_names()
                    .build(),
            ),
        ],
    );
    let missing: Vec<Symbol> = g
        .problems()
        .iter()
        .map(|p| match p {
            Problem::Bind {
                error: BindError::MissingExport { symbol, .. },
                ..
            } => symbol.clone(),
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(missing, [Symbol::Name(b"Bravo"[..].into())]);
}

/// `Bravo`, which a search of every name misses, is found among the names after `Alpha` at
/// the hint.
#[test]
fn a_missed_hint_has_the_names_on_one_side_of_it_searched() {
    let g = graph(
        None,
        &[
            (
                "app.dll",
                Pe::dll()
                    .import("lib.dll", &[Sym::Hinted("Bravo", 0)])
                    .build(),
            ),
            (
                "lib.dll",
                Pe::dll()
                    .exports(&["Alpha", "Charlie", "Bravo", "Delta"])
                    .unsorted_names()
                    .build(),
            ),
        ],
    );
    assert_eq!(g.problems(), []);
}

/// `Bravo`, which a search misses, is ordinal 65537: no import by ordinal names it.
#[test]
fn a_hint_binds_an_export_past_ordinal_65535() {
    let g = graph(
        None,
        &[
            (
                "app.dll",
                Pe::dll()
                    .import("lib.dll", &[Sym::Hinted("Bravo", 2)])
                    .build(),
            ),
            (
                "lib.dll",
                Pe::dll()
                    .exports(&["Alpha", "Charlie", "Bravo", "Delta"])
                    .unsorted_names()
                    .ordinal_base(65535)
                    .build(),
            ),
        ],
    );
    assert_eq!(g.problems(), []);
}
