//! "Measured" orders reproduce `DllMain` logs of the same graphs on Windows 11 build 26300.

use std::cell::RefCell;

use velamen_modules::{
    BindError, Holder, ImageSource, Instance, LoadError, LoadFlags, LoadPlan, LoadStart,
    LoadedModules, ModuleId, ModuleName, Registry, Release, Request, Resolution, SearchContext,
    Symbol, Target,
};
use velamen_testkit::pe::{ExportDef, Pe, Sym};
use velamen_testkit::utf16;

use crate::env::{Env, Images, id, lib, loaded, package, s};

fn forwarding(name: &'static str, target: &'static str) -> Pe {
    Pe::dll()
        .exports(&["f"])
        .export(ExportDef::Forward(name, target))
}

fn altered() -> SearchContext {
    SearchContext::for_request(
        LoadFlags::WITH_ALTERED_SEARCH_PATH,
        &utf16(r"C:\app\plugins\x.dll"),
        &Env::default(),
    )
}

fn names(registry: &Registry, instances: impl IntoIterator<Item = Instance>) -> Vec<String> {
    instances
        .into_iter()
        .map(|i| s(registry.catalog().base_name(i.module)))
        .collect()
}

fn plan(
    registry: &mut Registry,
    images: &Images,
    module: ModuleId,
    search: &SearchContext,
) -> LoadPlan {
    match registry
        .load(module, Holder::Reference, search, images, &Env::default())
        .unwrap()
    {
        LoadStart::Plan(plan) => plan,
        LoadStart::Loaded(instance) => panic!("already loaded: {instance:?}"),
    }
}

fn modules(plan: &LoadPlan) -> Vec<ModuleId> {
    plan.modules.iter().map(|m| m.instance.module).collect()
}

/// The plan's modules in initialization order.
fn planned(registry: &Registry, plan: &LoadPlan) -> Vec<String> {
    names(registry, plan.modules.iter().map(|m| m.instance))
}

/// Initializes every module of a load that started and commits it; returns the
/// initialization order, empty when the module was loaded.
fn run(registry: &mut Registry, start: LoadStart) -> Vec<String> {
    match start {
        LoadStart::Loaded(_) => Vec::new(),
        LoadStart::Plan(plan) => {
            for planned in &plan.modules {
                registry
                    .initialized(plan.transaction, planned.instance.module)
                    .unwrap();
            }
            assert_eq!(registry.commit(plan.transaction), Ok(plan.root));
            planned(registry, &plan)
        }
    }
}

/// `LoadLibrary`; returns the initialization order.
fn load(
    registry: &mut Registry,
    images: &Images,
    module: ModuleId,
    search: &SearchContext,
) -> Vec<String> {
    let start = registry
        .load(module, Holder::Reference, search, images, &Env::default())
        .unwrap();
    run(registry, start)
}

/// Finishes any unload and returns the detach order.
fn release(registry: &mut Registry, module: ModuleId) -> Vec<String> {
    match registry.release(module).unwrap() {
        Release::Retained { .. } => Vec::new(),
        Release::Unload(plan) => {
            let order = names(registry, plan.modules.iter().copied());
            registry.finish_unload(plan.transaction).unwrap();
            order
        }
    }
}

#[test]
fn diamond_initializes_in_post_order_and_detaches_as_measured() {
    let (mut r, images) = package(&[
        (
            r"plugins\dia_a.dll",
            lib(&["dia_b.dll", "KERNEL32.dll", "dia_c.dll"]),
        ),
        (r"plugins\dia_b.dll", lib(&["dia_d.dll"])),
        (r"plugins\dia_c.dll", lib(&["dia_d.dll"])),
        (r"plugins\dia_d.dll", lib(&[])),
    ]);
    let a = id(&r, r"plugins\dia_a.dll");
    let p = plan(&mut r, &images, a, &altered());
    assert_eq!(
        planned(&r, &p),
        ["dia_d.dll", "dia_b.dll", "dia_c.dll", "dia_a.dll"]
    );
    for m in &p.modules {
        r.initialized(p.transaction, m.instance.module).unwrap();
    }
    assert_eq!(r.commit(p.transaction).unwrap(), p.root);
    assert_eq!(
        r.imports(a),
        [id(&r, r"plugins\dia_b.dll"), id(&r, r"plugins\dia_c.dll")]
    );
    assert_eq!(r.references(a), Some((1, false)));
    assert_eq!(r.references(id(&r, r"plugins\dia_d.dll")), Some((0, false)));
    assert_eq!(
        release(&mut r, a),
        ["dia_a.dll", "dia_b.dll", "dia_c.dll", "dia_d.dll"]
    );
    assert_eq!(loaded(&r), []);
}

#[test]
fn cycles_load_once_and_unload_together() {
    let (mut r, images) = package(&[
        (r"plugins\cyc_a.dll", lib(&["cyc_b.dll"])),
        (r"plugins\cyc_b.dll", lib(&["cyc_a.dll"])),
    ]);
    let (a, b) = (id(&r, r"plugins\cyc_a.dll"), id(&r, r"plugins\cyc_b.dll"));
    // Measured: loading a initializes b, a; loading b too then freeing a detaches
    // nothing; freeing b detaches a, b.
    assert_eq!(
        load(&mut r, &images, a, &altered()),
        ["cyc_b.dll", "cyc_a.dll"]
    );
    assert_eq!(load(&mut r, &images, b, &altered()), Vec::<String>::new());
    assert_eq!(release(&mut r, a), Vec::<String>::new());
    assert_eq!(release(&mut r, b), ["cyc_a.dll", "cyc_b.dll"]);
    assert_eq!(
        load(&mut r, &images, b, &altered()),
        ["cyc_a.dll", "cyc_b.dll"]
    );
    assert_eq!(release(&mut r, b), ["cyc_b.dll", "cyc_a.dll"]);
}

#[test]
fn release_reports_whether_a_reference_was_dropped() {
    let (mut r, images) = package(&[
        (r"plugins\hold_a.dll", lib(&["hold_b.dll"])),
        (r"plugins\hold_b.dll", lib(&[])),
    ]);
    let (a, b) = (id(&r, r"plugins\hold_a.dll"), id(&r, r"plugins\hold_b.dll"));
    assert_eq!(
        load(&mut r, &images, a, &altered()),
        ["hold_b.dll", "hold_a.dll"]
    );
    // The dependency holds no explicit reference.
    assert_eq!(r.release(b), Ok(Release::Retained { released: false }));
    r.add_reference(a).unwrap();
    assert_eq!(r.release(a), Ok(Release::Retained { released: true }));
    r.pin(a).unwrap();
    assert_eq!(r.release(a), Ok(Release::Retained { released: false }));
}

#[test]
fn identity_and_references() {
    let (mut r, images) = package(&[
        (r"plugins\dep_a.dll", lib(&["dep_b.dll"])),
        (r"plugins\dep_b.dll", lib(&[])),
    ]);
    let (a, b) = (id(&r, r"plugins\dep_a.dll"), id(&r, r"plugins\dep_b.dll"));
    let env = Env::default();
    for name in [
        r"C:\app\plugins\dep_a.dll",
        r"c:\APP\plugins\..\plugins\DEP_A",
        r"\\?\C:\app\plugins\dep_a.dll",
        r"C:/app/plugins/dep_a.dll",
    ] {
        let request = Request {
            name: &utf16(name),
            flags: LoadFlags(0x8),
        };
        let Ok(Resolution::Package(selection)) = r.resolver().resolve(request, &r, &env) else {
            panic!("{name}");
        };
        assert_eq!(selection.module, a, "{name}");
    }
    assert_eq!(
        load(&mut r, &images, a, &altered()),
        ["dep_b.dll", "dep_a.dll"]
    );
    let first = r.instance(a).unwrap();
    assert_eq!(
        r.load(a, Holder::Reference, &altered(), &images, &env)
            .unwrap(),
        LoadStart::Loaded(first)
    );
    assert_eq!(r.references(a), Some((2, false)));
    // Bare names now find the loaded module, whatever the flags.
    let request = Request {
        name: &utf16("dep_b"),
        flags: LoadFlags::SEARCH_SYSTEM32,
    };
    assert!(matches!(
        r.resolver().resolve(request, &r, &env),
        Ok(Resolution::Package(selection)) if selection.module == b && selection.target == Target::Image
    ));
    // Measured: FreeLibrary twice on a dependency held only by its importer succeeds and
    // unloads nothing.
    r.add_reference(b).unwrap();
    assert_eq!(release(&mut r, b), Vec::<String>::new());
    assert_eq!(release(&mut r, b), Vec::<String>::new());
    assert!(r.instance(b).is_some());
    assert_eq!(release(&mut r, a), Vec::<String>::new());
    assert_eq!(release(&mut r, a), ["dep_a.dll", "dep_b.dll"]);
    assert_eq!(r.release(a), Err(LoadError::NotLoaded(a)));
    assert_eq!(
        load(&mut r, &images, a, &altered()),
        ["dep_b.dll", "dep_a.dll"]
    );
    assert_eq!(r.instance(a).unwrap().generation, first.generation + 1);
}

#[test]
fn an_explicitly_loaded_dependency_outlives_its_importer() {
    let (mut r, images) = package(&[
        (r"plugins\dep_a.dll", lib(&["dep_b.dll"])),
        (r"plugins\dep_b.dll", lib(&[])),
    ]);
    let (a, b) = (id(&r, r"plugins\dep_a.dll"), id(&r, r"plugins\dep_b.dll"));
    load(&mut r, &images, a, &altered());
    assert_eq!(load(&mut r, &images, b, &altered()), Vec::<String>::new());
    // Measured: freeing dep_a detaches only dep_a; dep_b goes with its own release.
    assert_eq!(release(&mut r, a), ["dep_a.dll"]);
    assert_eq!(release(&mut r, b), ["dep_b.dll"]);
}

#[test]
fn pinned_modules_and_their_imports_stay() {
    let (mut r, images) = package(&[
        (r"plugins\dep_a.dll", lib(&["dep_b.dll"])),
        (r"plugins\dep_b.dll", lib(&[])),
    ]);
    let (a, b) = (id(&r, r"plugins\dep_a.dll"), id(&r, r"plugins\dep_b.dll"));
    load(&mut r, &images, a, &altered());
    r.pin(a).unwrap();
    assert_eq!(release(&mut r, a), Vec::<String>::new());
    assert_eq!(release(&mut r, a), Vec::<String>::new());
    assert_eq!(r.references(a), Some((1, true)));
    assert!(r.instance(b).is_some());
    assert_eq!(loaded(&r), [a, b]);
    assert_eq!(r.pin(id(&r, r"plugins\dep_b.dll")).unwrap().module, b);
}

#[test]
fn a_failed_initialization_drops_what_only_the_load_held() {
    let (mut r, images) = package(&[
        (r"plugins\fail_a.dll", lib(&["dep_b.dll"])),
        (r"plugins\dep_b.dll", lib(&[])),
        (r"plugins\held.dll", lib(&[])),
    ]);
    let (a, b) = (id(&r, r"plugins\fail_a.dll"), id(&r, r"plugins\dep_b.dll"));
    let p = plan(&mut r, &images, a, &altered());
    // Modules of an unfinished load are visible, as in Windows.
    assert!(r.instance(b).is_some());
    r.initialized(p.transaction, b).unwrap();
    // fail_a's DllMain returns FALSE: Windows drops it, and nothing else holds dep_b.
    let rollback = r.abort(p.transaction, &[b]).unwrap();
    assert_eq!(rollback.discard.len(), 2);
    assert_eq!(r.instance(a), None);
    assert_eq!(r.instance(b), None);
    assert_eq!(r.commit(p.transaction), Err(LoadError::UnknownTransaction));
    // A mapping failure leaves nothing mapped.
    let p = plan(&mut r, &images, a, &altered());
    r.abort(p.transaction, &[]).unwrap();
    assert_eq!(loaded(&r), []);
    // An already loaded dependency is untouched by a rollback.
    load(&mut r, &images, b, &altered());
    let p = plan(&mut r, &images, a, &altered());
    assert_eq!(planned(&r, &p), ["fail_a.dll"]);
    let rollback = r.abort(p.transaction, &[]).unwrap();
    assert_eq!(names(&r, rollback.discard.iter().copied()), ["fail_a.dll"]);
    assert_eq!(r.references(b), Some((1, false)));
}

#[test]
fn plan_errors_change_nothing() {
    let (mut r, images) = package(&[
        (
            r"plugins\a.dll",
            Pe::dll()
                .import("b.dll", &[Sym::Name("f"), Sym::Name("missing")])
                .build(),
        ),
        (r"plugins\b.dll", lib(&[])),
        (
            r"plugins\c.dll",
            Pe::dll().import("bad.dll", &[Sym::Name("f")]).build(),
        ),
        (r"plugins\bad.dll", b"MZ".to_vec()),
    ]);
    let (a, b, c, bad) = (
        id(&r, r"plugins\a.dll"),
        id(&r, r"plugins\b.dll"),
        id(&r, r"plugins\c.dll"),
        id(&r, r"plugins\bad.dll"),
    );
    let env = Env::default();
    let error = r
        .load(a, Holder::Reference, &altered(), &images, &env)
        .unwrap_err();
    assert_eq!(
        error,
        LoadError::Bind {
            importer: a,
            error: BindError::MissingExport {
                provider: b,
                symbol: Symbol::Name(b"missing"[..].into())
            }
        }
    );
    assert_eq!(error.win32().0, 127);
    assert_eq!(loaded(&r), []);
    let error = r
        .load(c, Holder::Reference, &altered(), &images, &env)
        .unwrap_err();
    assert!(matches!(error, LoadError::BadImage { module, .. } if module == bad));
    assert_eq!(error.win32().0, 193);
    assert_eq!(loaded(&r), []);
    let empty = Images::default();
    assert_eq!(
        r.load(b, Holder::Reference, &altered(), &empty, &env),
        Err(LoadError::ImageUnavailable(b))
    );
}

#[test]
fn forwarders_pull_in_their_targets() {
    let (mut r, images) = package(&[
        (
            "app.dll",
            Pe::dll()
                .import("fwd.dll", &[Sym::Name("g"), Sym::Name("m")])
                .build(),
        ),
        (
            "fwd.dll",
            Pe::dll()
                .export(ExportDef::Forward("g", "lib.f"))
                .export(ExportDef::Forward("m", "user32.MessageBoxW"))
                .build(),
        ),
        ("lib.dll", lib(&[])),
    ]);
    let app = id(&r, "app.dll");
    let p = plan(&mut r, &images, app, &SearchContext::standard());
    assert_eq!(planned(&r, &p), ["fwd.dll", "lib.dll", "app.dll"]);
    // Measured: a forwarder to `MyLib.f` loads `MyLib.DLL` and reports that spelling.
    let paths: Vec<Option<String>> = p
        .modules
        .iter()
        .map(|m| m.path.as_ref().map(|path| s(path.as_units())))
        .collect();
    assert_eq!(
        paths,
        [
            Some(r"C:\app\fwd.dll".into()),
            Some(r"C:\app\lib.DLL".into()),
            None
        ]
    );
    r.commit(p.transaction).unwrap();
    assert_eq!(r.imports(app), [id(&r, "fwd.dll"), id(&r, "lib.dll")]);
}

fn forwarding_package() -> (Registry, Images, [ModuleId; 4]) {
    let (r, images) = package(&[
        ("fwd.dll", forwarding("g", "lib.f").build()),
        ("lib.dll", lib(&["dep.dll"])),
        ("dep.dll", lib(&[])),
        ("app.dll", lib(&["fwd.dll"])),
    ]);
    let modules = ["fwd.dll", "lib.dll", "dep.dll", "app.dll"].map(|path| id(&r, path));
    (r, images, modules)
}

/// Measured: loading `fwd` loads nothing its exports forward to; `GetProcAddress(fwd, "g")`
/// loads `lib`, which `FreeLibrary(fwd)` then unloads, however often `g` was looked up.
#[test]
fn followed_forwarders_load_their_targets_as_dependencies() {
    let (mut r, images, [fwd, lib, dep, _]) = forwarding_package();
    let search = SearchContext::standard();
    let env = Env::default();
    assert_eq!(load(&mut r, &images, fwd, &search), ["fwd.dll"]);
    let LoadStart::Plan(p) = r
        .load(lib, Holder::Importer(fwd), &search, &images, &env)
        .unwrap()
    else {
        panic!("lib.dll is not loaded yet");
    };
    assert_eq!(planned(&r, &p), ["dep.dll", "lib.dll"]);
    let root = r.commit(p.transaction).unwrap();
    assert_eq!(r.imports(fwd), [lib]);
    assert_eq!(r.references(lib), Some((0, false)));
    assert_eq!(
        r.load(lib, Holder::Importer(fwd), &search, &images, &env),
        Ok(LoadStart::Loaded(root))
    );
    assert_eq!(r.add_import(fwd, lib), Ok(root));
    assert_eq!(r.imports(fwd), [lib]);
    assert_eq!(r.references(lib), Some((0, false)));
    assert_eq!(release(&mut r, fwd), ["fwd.dll", "lib.dll", "dep.dll"]);
    assert!(r.instance(dep).is_none());
}

/// Measured: after `LoadLibrary(lib)`, `LoadLibrary(fwd)` and `GetProcAddress(fwd, "g")`,
/// `FreeLibrary(lib)` succeeds, even twice, and `lib` stays until `fwd` goes.
#[test]
fn a_followed_forwarder_holds_a_target_loaded_before() {
    let (mut r, images, [fwd, lib, _, _]) = forwarding_package();
    let search = SearchContext::standard();
    load(&mut r, &images, lib, &search);
    load(&mut r, &images, fwd, &search);
    r.add_import(fwd, lib).unwrap();
    assert_eq!(r.release(lib), Ok(Release::Retained { released: true }));
    assert_eq!(r.release(lib), Ok(Release::Retained { released: false }));
    assert!(r.instance(lib).is_some());
    assert_eq!(release(&mut r, fwd), ["fwd.dll", "lib.dll", "dep.dll"]);
}

#[test]
fn a_dependency_needs_a_loaded_importer() {
    let (mut r, images, [fwd, lib, _, _]) = forwarding_package();
    let search = SearchContext::standard();
    let env = Env::default();
    assert_eq!(
        r.load(lib, Holder::Importer(fwd), &search, &images, &env),
        Err(LoadError::NotLoaded(fwd))
    );
    load(&mut r, &images, lib, &search);
    assert_eq!(r.add_import(fwd, lib), Err(LoadError::NotLoaded(fwd)));
    release(&mut r, lib);
    // A `DllMain` of the dependency's load releases the importer: the load cannot commit
    // and is abandoned whole.
    load(&mut r, &images, fwd, &search);
    let LoadStart::Plan(p) = r
        .load(lib, Holder::Importer(fwd), &search, &images, &env)
        .unwrap()
    else {
        panic!("lib.dll is not loaded yet");
    };
    assert_eq!(release(&mut r, fwd), ["fwd.dll"]);
    assert_eq!(r.commit(p.transaction), Err(LoadError::NotLoaded(fwd)));
    r.abort(p.transaction, &modules(&p)).unwrap();
    assert_eq!(loaded(&r), []);
}

#[test]
fn an_abandoned_load_leaves_no_dependency_on_its_modules() {
    let (mut r, images, [fwd, lib, _, _]) = forwarding_package();
    let search = SearchContext::standard();
    load(&mut r, &images, fwd, &search);
    // A `DllMain` of the load follows a forwarder of `fwd` into it.
    let p = plan(&mut r, &images, lib, &search);
    r.add_import(fwd, lib).unwrap();
    let mapped: Vec<ModuleId> = modules(&p).into_iter().filter(|&m| m != lib).collect();
    r.abort(p.transaction, &mapped).unwrap();
    assert_eq!(r.imports(fwd), []);
    assert_eq!(load(&mut r, &images, lib, &search), ["dep.dll", "lib.dll"]);
    assert_eq!(release(&mut r, fwd), ["fwd.dll"]);
    assert_eq!(release(&mut r, lib), ["lib.dll", "dep.dll"]);
}

/// `GetProcAddress` through a forwarder into `target` for `importer`; returns the
/// initialization order of the modules it loaded.
fn follow(r: &mut Registry, images: &Images, importer: ModuleId, target: ModuleId) -> Vec<String> {
    let start = r
        .load(
            target,
            Holder::Importer(importer),
            &SearchContext::standard(),
            images,
            &Env::default(),
        )
        .unwrap();
    run(r, start)
}

/// Measured: `app`'s `DllMain` loads `lib` through `fwd`'s forwarder, then fails; `lib` goes
/// with `fwd`.
#[test]
fn an_abandoned_load_unloads_the_targets_only_it_held() {
    let (mut r, images, [fwd, lib, _, app]) = forwarding_package();
    let p = plan(&mut r, &images, app, &SearchContext::standard());
    r.initialized(p.transaction, fwd).unwrap();
    assert_eq!(follow(&mut r, &images, fwd, lib), ["dep.dll", "lib.dll"]);
    let rollback = r.abort(p.transaction, &[fwd]).unwrap();
    let mut discarded = names(&r, rollback.discard.iter().copied());
    discarded.sort();
    assert_eq!(discarded, ["app.dll", "fwd.dll"]);
    let unload = rollback.unload.expect("lib.dll lost its importer");
    assert_eq!(
        names(&r, unload.modules.iter().copied()),
        ["lib.dll", "dep.dll"]
    );
    assert_eq!(r.instance(lib), None);
    r.finish_unload(unload.transaction).unwrap();
    assert_eq!(loaded(&r), []);
}

/// Measured: with `fwd` loaded before, `lib` stays after `app` fails and goes with `fwd`.
#[test]
fn an_abandoned_load_keeps_the_targets_of_modules_held_elsewhere() {
    let (mut r, images, [fwd, lib, _, app]) = forwarding_package();
    let search = SearchContext::standard();
    load(&mut r, &images, fwd, &search);
    let p = plan(&mut r, &images, app, &search);
    assert_eq!(follow(&mut r, &images, fwd, lib), ["dep.dll", "lib.dll"]);
    assert_eq!(r.abort(p.transaction, &[]).unwrap().unload, None);
    assert!(r.is_ready(lib));
    assert_eq!(release(&mut r, fwd), ["fwd.dll", "lib.dll", "dep.dll"]);
    // The same from `fwd`'s own `DllMain`: its unfinished load holds `lib`.
    let outer = plan(&mut r, &images, fwd, &search);
    let p = plan(&mut r, &images, app, &search);
    assert_eq!(follow(&mut r, &images, fwd, lib), ["dep.dll", "lib.dll"]);
    assert_eq!(r.abort(p.transaction, &[]).unwrap().unload, None);
    assert!(r.is_ready(lib));
    r.commit(outer.transaction).unwrap();
    assert_eq!(release(&mut r, fwd), ["fwd.dll", "lib.dll", "dep.dll"]);
}

fn mutual_forwarding_package() -> (Registry, Images, [ModuleId; 3]) {
    let (r, images) = package(&[
        ("fwd.dll", forwarding("g", "target.f").build()),
        ("target.dll", lib(&["fwd.dll", "dep.dll"])),
        ("dep.dll", lib(&[])),
    ]);
    let modules = ["fwd.dll", "target.dll", "dep.dll"].map(|path| id(&r, path));
    (r, images, modules)
}

/// Measured: after `LoadLibrary(fwd)` and `GetProcAddress(fwd, "g")`, `FreeLibrary` on either
/// module succeeds, however often, and nothing unloads until the process ends; explicit
/// references to `dep` still count.
#[test]
fn a_forwarder_closing_a_cycle_keeps_it_until_the_process_ends() {
    let (mut r, images, [fwd, target, dep]) = mutual_forwarding_package();
    let search = SearchContext::standard();
    load(&mut r, &images, fwd, &search);
    assert_eq!(
        follow(&mut r, &images, fwd, target),
        ["dep.dll", "target.dll"]
    );
    assert_eq!(r.references(fwd), Some((1, true)));
    assert_eq!(r.references(target), Some((0, true)));
    assert_eq!(r.references(dep), Some((0, false)));
    for module in [fwd, fwd, target, target] {
        assert_eq!(release(&mut r, module), Vec::<String>::new());
    }
    load(&mut r, &images, dep, &search);
    assert_eq!(r.release(dep), Ok(Release::Retained { released: true }));
    let mut all = [fwd, target, dep];
    all.sort_unstable();
    assert_eq!(loaded(&r), all);
}

/// Measured: the same when `target` was loaded first, with `fwd` as its import, and the
/// lookup only adds the dependency.
#[test]
fn a_forwarder_into_a_loaded_module_closes_a_cycle_too() {
    let (mut r, images, [fwd, target, dep]) = mutual_forwarding_package();
    load(&mut r, &images, target, &SearchContext::standard());
    assert_eq!(follow(&mut r, &images, fwd, target), Vec::<String>::new());
    assert_eq!(release(&mut r, target), Vec::<String>::new());
    assert!([fwd, target, dep].into_iter().all(|m| r.is_ready(m)));
}

/// Starts `GetProcAddress(fwd, "g")`, which loads `target`, whose `DllMain` frees `fwd`;
/// `target`'s import keeps `fwd` loaded meanwhile.
fn follow_forwarder_freeing_it(
    r: &mut Registry,
    images: &Images,
    fwd: ModuleId,
    target: ModuleId,
) -> LoadPlan {
    let start = r.load(
        target,
        Holder::Importer(fwd),
        &SearchContext::standard(),
        images,
        &Env::default(),
    );
    let Ok(LoadStart::Plan(p)) = start else {
        panic!("target.dll is already loaded: {start:?}");
    };
    for planned in &p.modules {
        if planned.instance.module == target {
            assert_eq!(r.release(fwd), Ok(Release::Retained { released: true }));
        }
        r.initialized(p.transaction, planned.instance.module)
            .unwrap();
    }
    p
}

/// Measured: `target`'s `DllMain` frees the only explicit reference to `fwd`; the lookup
/// succeeds all the same, and both stay.
#[test]
fn a_forwarder_target_freeing_its_importer_keeps_both() {
    let (mut r, images, [fwd, target, _]) = mutual_forwarding_package();
    load(&mut r, &images, fwd, &SearchContext::standard());
    let p = follow_forwarder_freeing_it(&mut r, &images, fwd, target);
    assert_eq!(r.commit(p.transaction), Ok(p.root));
    assert_eq!(r.references(fwd), Some((0, true)));
    assert_eq!(release(&mut r, target), Vec::<String>::new());
    assert_eq!(loaded(&r).len(), 3);
}

/// Measured: `a` forwards `g` to `b`, which imports `c`, which imports `a`.
#[test]
fn a_longer_cycle_closed_by_a_forwarder_stays() {
    let (mut r, images) = package(&[
        ("a.dll", forwarding("g", "b.f").build()),
        ("b.dll", lib(&["c.dll"])),
        ("c.dll", lib(&["a.dll"])),
    ]);
    let [a, b, c] = ["a.dll", "b.dll", "c.dll"].map(|path| id(&r, path));
    load(&mut r, &images, a, &SearchContext::standard());
    assert_eq!(follow(&mut r, &images, a, b), ["c.dll", "b.dll"]);
    assert_eq!(release(&mut r, a), Vec::<String>::new());
    for module in [a, b, c] {
        assert_eq!(r.references(module).map(|(_, pinned)| pinned), Some(true));
    }
}

/// Measured: `x` forwards `g` to `y`'s forwarder `h` into `z`, which imports `x`. The lookup
/// makes both `y` and `z` dependencies of `x`, closing `x ⇄ z`, which keeps `y` too.
#[test]
fn a_chain_of_forwarders_closing_a_cycle_keeps_every_module() {
    let (mut r, images) = package(&[
        ("x.dll", forwarding("g", "y.h").build()),
        ("y.dll", forwarding("h", "z.f").build()),
        ("z.dll", lib(&["x.dll"])),
    ]);
    let [x, y, z] = ["x.dll", "y.dll", "z.dll"].map(|path| id(&r, path));
    load(&mut r, &images, x, &SearchContext::standard());
    assert_eq!(follow(&mut r, &images, x, y), ["y.dll"]);
    assert_eq!(follow(&mut r, &images, x, z), ["z.dll"]);
    assert_eq!(r.references(y), Some((0, false)));
    assert_eq!(release(&mut r, x), Vec::<String>::new());
    assert!(r.is_ready(y));
}

/// Measured: a forwarder between the modules of one load's cycle `i → u → t → i` adds nothing
/// that outlives it.
#[test]
fn a_forwarder_within_the_cycle_of_one_load_pins_nothing() {
    let (mut r, images) = package(&[
        (
            "i.dll",
            forwarding("g", "t.f")
                .import("u.dll", &[Sym::Name("f")])
                .build(),
        ),
        ("u.dll", lib(&["t.dll"])),
        ("t.dll", lib(&["i.dll"])),
    ]);
    let [i, t] = ["i.dll", "t.dll"].map(|path| id(&r, path));
    load(&mut r, &images, i, &SearchContext::standard());
    assert_eq!(follow(&mut r, &images, i, t), Vec::<String>::new());
    assert_eq!(release(&mut r, i), ["i.dll", "u.dll", "t.dll"]);
}

/// Measured: `x` forwards `g` to `y`'s forwarder `h` into `z`, which imports `y`: the lookup
/// closes no cycle, and all go with `x`.
#[test]
fn a_chain_of_forwarders_closing_no_cycle_pins_nothing() {
    let (mut r, images) = package(&[
        ("x.dll", forwarding("g", "y.h").build()),
        ("y.dll", forwarding("h", "z.f").build()),
        ("z.dll", lib(&["y.dll"])),
    ]);
    let [x, y, z] = ["x.dll", "y.dll", "z.dll"].map(|path| id(&r, path));
    load(&mut r, &images, x, &SearchContext::standard());
    assert_eq!(follow(&mut r, &images, x, y), ["y.dll"]);
    assert_eq!(follow(&mut r, &images, x, z), ["z.dll"]);
    assert_eq!(release(&mut r, x), ["x.dll", "z.dll", "y.dll"]);
}

/// Measured: `app` imports `g` from `fwd`, which forwards it to `lib`, which imports `app`; the
/// cycle is the load's own and goes with `app`.
#[test]
fn a_forwarder_bound_by_a_load_closes_a_cycle_freed_with_it() {
    let (mut r, images) = package(&[
        (
            "app.dll",
            Pe::dll()
                .exports(&["f"])
                .import("fwd.dll", &[Sym::Name("g")])
                .build(),
        ),
        ("fwd.dll", forwarding("g", "lib.f").build()),
        ("lib.dll", lib(&["app.dll"])),
    ]);
    let app = id(&r, "app.dll");
    assert_eq!(
        load(&mut r, &images, app, &SearchContext::standard()),
        ["fwd.dll", "lib.dll", "app.dll"]
    );
    assert_eq!(release(&mut r, app), ["app.dll", "lib.dll", "fwd.dll"]);
}

fn attach_package() -> (Registry, Images, [ModuleId; 3]) {
    let (r, images) = package(&[
        ("attach.dll", lib(&["b.dll"])),
        ("b.dll", forwarding("next", "c.f").build()),
        ("c.dll", lib(&["b.dll"])),
    ]);
    let modules = ["attach.dll", "b.dll", "c.dll"].map(|path| id(&r, path));
    (r, images, modules)
}

/// Measured: `attach`'s `DllMain` looks up `next` in `b`, then fails; `attach` goes, but `b`
/// and `c` stay in the cycle the lookup closed.
#[test]
fn a_failed_load_keeps_the_cycle_its_dllmain_closed() {
    let (mut r, images, [attach, b, c]) = attach_package();
    let p = plan(&mut r, &images, attach, &SearchContext::standard());
    r.initialized(p.transaction, b).unwrap();
    assert_eq!(follow(&mut r, &images, b, c), ["c.dll"]);
    let rollback = r.abort(p.transaction, &[b]).unwrap();
    assert_eq!(names(&r, rollback.discard.iter().copied()), ["attach.dll"]);
    assert_eq!(rollback.unload, None);
    assert!(r.is_ready(b) && r.is_ready(c));
    assert_eq!(r.imports(c), [b]);
    assert_eq!(release(&mut r, c), Vec::<String>::new());
}

/// Measured: `attach`'s `DllMain` loads `b` explicitly, then fails; `b` stays until that
/// reference is released.
#[test]
fn a_failed_load_keeps_the_modules_its_dllmain_referenced() {
    let (mut r, images, [attach, b, _]) = attach_package();
    let p = plan(&mut r, &images, attach, &SearchContext::standard());
    r.initialized(p.transaction, b).unwrap();
    r.add_reference(b).unwrap();
    let rollback = r.abort(p.transaction, &[b]).unwrap();
    assert_eq!(names(&r, rollback.discard.iter().copied()), ["attach.dll"]);
    assert_eq!(r.references(b), Some((1, false)));
    assert_eq!(release(&mut r, b), ["b.dll"]);
}

fn own_cycle_package() -> (Registry, Images, [ModuleId; 2]) {
    let (r, images) = package(&[
        ("m.dll", forwarding("g", "t.f").build()),
        ("t.dll", lib(&["m.dll"])),
    ]);
    let modules = ["m.dll", "t.dll"].map(|path| id(&r, path));
    (r, images, modules)
}

/// Measured: `m`'s own `DllMain` looks up `g`; `m` loads, and stays with `t` until the process
/// ends.
#[test]
fn a_cycle_closed_by_a_dllmain_of_its_load_stays() {
    let (mut r, images, [m, t]) = own_cycle_package();
    let p = plan(&mut r, &images, m, &SearchContext::standard());
    assert_eq!(follow(&mut r, &images, m, t), ["t.dll"]);
    r.initialized(p.transaction, m).unwrap();
    assert_eq!(r.commit(p.transaction), Ok(p.root));
    assert_eq!(release(&mut r, m), Vec::<String>::new());
    assert!(r.is_ready(m) && r.is_ready(t));
}

/// Measured: when that `DllMain` then fails, `m` goes all the same, while `t` stays until the
/// process ends.
#[test]
fn a_module_that_fails_goes_from_the_cycle_its_dllmain_closed() {
    let (mut r, images, [m, t]) = own_cycle_package();
    let p = plan(&mut r, &images, m, &SearchContext::standard());
    assert_eq!(follow(&mut r, &images, m, t), ["t.dll"]);
    let rollback = r.abort(p.transaction, &[]).unwrap();
    assert_eq!(names(&r, rollback.discard.iter().copied()), ["m.dll"]);
    assert_eq!(rollback.unload, None);
    assert_eq!(r.instance(m), None);
    assert_eq!(r.imports(t), []);
    assert_eq!(r.references(t), Some((0, true)));
}

fn siblings_package() -> (Registry, Images, [ModuleId; 4]) {
    let (r, images) = package(&[
        ("root.dll", lib(&["early.dll", "late.dll"])),
        ("early.dll", lib(&[])),
        ("late.dll", lib(&["late_dep.dll"])),
        ("late_dep.dll", lib(&[])),
    ]);
    let modules = ["root.dll", "early.dll", "late.dll", "late_dep.dll"].map(|path| id(&r, path));
    (r, images, modules)
}

/// Measured: Windows maps the whole load before `early`, which initializes first, takes a
/// reference to `late`, then fails. Windows drops `early` and `root`, which imports it; `late`
/// stays with its reference and is never initialized: a later `LoadLibrary` returns it as it
/// is, and its last release unloads it.
#[test]
fn a_failed_load_keeps_a_mapped_module_held_elsewhere_uninitialized() {
    let (mut r, images, [root, early, late, late_dep]) = siblings_package();
    let search = SearchContext::standard();
    let p = plan(&mut r, &images, root, &search);
    assert_eq!(
        planned(&r, &p),
        ["early.dll", "late_dep.dll", "late.dll", "root.dll"]
    );
    assert_eq!(r.add_reference(late).unwrap().module, late);
    let rollback = r.abort(p.transaction, &[late, late_dep]).unwrap();
    let mut discarded = names(&r, rollback.discard.iter().copied());
    discarded.sort();
    assert_eq!(discarded, ["early.dll", "root.dll"]);
    assert_eq!(rollback.unload, None);
    assert_eq!(r.instance(root), None);
    assert_eq!(r.instance(early), None);
    assert!(r.is_ready(late) && r.is_ready(late_dep));
    assert_eq!(r.references(late), Some((1, false)));
    assert_eq!(r.imports(late), [late_dep]);
    assert_eq!(load(&mut r, &images, late, &search), Vec::<String>::new());
    assert_eq!(r.references(late), Some((2, false)));
    assert_eq!(release(&mut r, late), Vec::<String>::new());
    assert_eq!(release(&mut r, late), ["late.dll", "late_dep.dll"]);
    assert_eq!(loaded(&r), []);
}

/// Measured: without that reference, `late` goes with the load.
#[test]
fn a_failed_load_drops_the_mapped_modules_nothing_else_holds() {
    let (mut r, images, [root, _, late, late_dep]) = siblings_package();
    let p = plan(&mut r, &images, root, &SearchContext::standard());
    let rollback = r.abort(p.transaction, &[late, late_dep]).unwrap();
    assert_eq!(rollback.discard.len(), 4);
    assert_eq!(loaded(&r), []);
}

/// Measured: a reference `early`'s `DllMain` takes to `root` does not keep it, as Windows drops
/// it with the module it imports that failed.
#[test]
fn a_failed_load_drops_the_modules_that_need_the_failed_one_whatever_holds_them() {
    let (mut r, images, [root, ..]) = siblings_package();
    let p = plan(&mut r, &images, root, &SearchContext::standard());
    r.add_reference(root).unwrap();
    let rollback = r.abort(p.transaction, &[]).unwrap();
    assert_eq!(rollback.discard.len(), 4);
    assert_eq!(r.references(root), None);
    assert_eq!(loaded(&r), []);
}

/// A `DllMain` may free a reference it took during its own load; the load still holds the
/// module.
#[test]
fn a_release_during_the_load_drops_only_the_reference() {
    let (mut r, images, [root, _, late, _]) = siblings_package();
    let p = plan(&mut r, &images, root, &SearchContext::standard());
    r.add_reference(late).unwrap();
    assert_eq!(r.release(late), Ok(Release::Retained { released: true }));
    assert_eq!(r.release(late), Ok(Release::Retained { released: false }));
    assert!(r.instance(late).is_some());
    for planned in &p.modules {
        r.initialized(p.transaction, planned.instance.module)
            .unwrap();
    }
    assert_eq!(r.commit(p.transaction), Ok(p.root));
    assert_eq!(r.references(late), Some((0, false)));
    assert_eq!(
        release(&mut r, root),
        ["root.dll", "early.dll", "late.dll", "late_dep.dll"]
    );
}

#[test]
fn a_plan_reads_each_image_once() {
    struct Counted(Images, RefCell<Vec<usize>>);
    impl ImageSource for Counted {
        fn image(&self, module: ModuleId) -> Option<&[u8]> {
            if let Some(reads) = self.1.borrow_mut().get_mut(module.index()) {
                *reads += 1;
            }
            self.0.image(module)
        }
    }
    let (mut r, images) = package(&[
        (
            "app.dll",
            Pe::dll()
                .import("fwd.dll", &[Sym::Name("g"), Sym::Name("h"), Sym::Name("m")])
                .build(),
        ),
        (
            "fwd.dll",
            Pe::dll()
                .export(ExportDef::Forward("g", "lib.f"))
                .export(ExportDef::Forward("h", "lib.f"))
                .export(ExportDef::Forward("m", "user32.MessageBoxW"))
                .build(),
        ),
        ("lib.dll", lib(&[])),
    ]);
    let images = Counted(images, RefCell::new(vec![0; 3]));
    let app = id(&r, "app.dll");
    let start = r.load(
        app,
        Holder::Reference,
        &SearchContext::standard(),
        &images,
        &Env::default(),
    );
    assert!(matches!(start, Ok(LoadStart::Plan(_))));
    assert_eq!(images.1.into_inner(), [1, 1, 1]);
}

/// Windows reports a dependency at the directory its search found it in, joined with the
/// name of the import that loaded it (measured: `VCRUNTIME140.dll` for `vcruntime140.dll`).
/// A later import with another spelling finds the module loaded and changes nothing.
#[test]
fn dependencies_are_reported_as_the_loading_import_spells_them() {
    let (mut r, images) = package(&[
        (r"plugins\root.dll", lib(&["DEP.DLL", "mid.dll"])),
        (r"plugins\mid.dll", lib(&["dep.dll"])),
        (r"plugins\dep.dll", lib(&[])),
    ]);
    let root = id(&r, r"plugins\root.dll");
    let p = plan(&mut r, &images, root, &altered());
    let paths: Vec<(String, Option<String>)> = p
        .modules
        .iter()
        .map(|m| {
            (
                s(r.catalog().base_name(m.instance.module)),
                m.path.as_ref().map(|path| s(path.as_units())),
            )
        })
        .collect();
    assert_eq!(
        paths,
        [
            ("dep.dll".into(), Some(r"C:\app\plugins\DEP.DLL".into())),
            ("mid.dll".into(), Some(r"C:\app\plugins\mid.dll".into())),
            ("root.dll".into(), None),
        ]
    );
}

#[test]
fn managed_assemblies_are_modules_without_native_imports() {
    let (mut r, images) = package(&[(
        "App.dll",
        Pe::dll()
            .managed(true)
            .import("mscoree.dll", &[Sym::Name("_CorDllMain")])
            .build(),
    )]);
    let app = id(&r, "App.dll");
    let p = plan(&mut r, &images, app, &altered());
    assert_eq!(p.modules.len(), 1);
    r.commit(p.transaction).unwrap();
    assert_eq!(r.imports(app), []);
    // Data loads of the loaded image share it (measured for native images).
    let request = Request {
        name: &utf16(r"C:\app\App.dll"),
        flags: LoadFlags::AS_DATAFILE,
    };
    assert!(matches!(
        r.resolver().resolve(request, &r, &Env::default()),
        Ok(Resolution::Package(selection)) if selection.target == Target::LoadedImage
    ));
    assert_eq!(release(&mut r, app), ["App.dll"]);
}

#[test]
fn transactions_are_checked() {
    let (mut r, images) = package(&[("a.dll", lib(&[])), ("b.dll", lib(&[]))]);
    let (a, b) = (id(&r, "a.dll"), id(&r, "b.dll"));
    let p = plan(&mut r, &images, a, &SearchContext::standard());
    assert_eq!(
        r.initialized(p.transaction, b),
        Err(LoadError::NotInTransaction(b))
    );
    r.initialized(p.transaction, a).unwrap();
    assert_eq!(
        r.initialized(p.transaction, a),
        Err(LoadError::NotInTransaction(a))
    );
    // Not committed: nested lookups and references work, and a release leaves what the load
    // holds.
    assert_eq!(r.release(a), Ok(Release::Retained { released: false }));
    r.add_reference(a).unwrap();
    r.commit(p.transaction).unwrap();
    assert_eq!(r.references(a), Some((2, false)));
    assert_eq!(
        r.finish_unload(p.transaction),
        Err(LoadError::UnknownTransaction)
    );
    release(&mut r, a);
    let Release::Unload(unload) = r.release(a).unwrap() else {
        panic!("expected an unload");
    };
    assert_eq!(
        r.load(
            a,
            Holder::Reference,
            &SearchContext::standard(),
            &images,
            &Env::default()
        ),
        Err(LoadError::Unloading(a))
    );
    assert_eq!(r.add_reference(a), Err(LoadError::NotLoaded(a)));
    r.finish_unload(unload.transaction).unwrap();
    assert_eq!(
        load(&mut r, &images, a, &SearchContext::standard()),
        ["a.dll"]
    );
}

/// Measured, whatever the modules' paths.
#[test]
fn a_bare_name_finds_the_same_named_module_loaded_first() {
    let (mut registry, images) = package(&[(r"a\x.dll", lib(&[])), (r"b\x.dll", lib(&[]))]);
    let (a, b) = (id(&registry, r"a\x.dll"), id(&registry, r"b\x.dll"));
    let search = SearchContext::standard();
    load(&mut registry, &images, b, &search);
    load(&mut registry, &images, a, &search);
    assert_eq!(
        registry.loaded_with_base_name(ModuleName::new(&utf16("x.dll")).key()),
        Some(b)
    );
    release(&mut registry, b);
    assert_eq!(
        registry.loaded_with_base_name(ModuleName::new(&utf16("x.dll")).key()),
        Some(a)
    );
}

/// Windows binds a static import to the name at its hint before it searches, so it loads
/// `app.dll`, whose import of `Bravo` stored third in `lib.dll` a search misses.
#[test]
fn static_imports_bind_the_name_at_their_hint() {
    let (mut r, images) = package(&[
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
                .build(),
        ),
    ]);
    let app = id(&r, "app.dll");
    let p = plan(&mut r, &images, app, &SearchContext::standard());
    assert_eq!(planned(&r, &p), ["lib.dll", "app.dll"]);
}

#[test]
fn a_withdrawn_module_is_found_by_no_path_or_name() {
    let (mut r, images) = package(&[("a.dll", lib(&[]))]);
    let a = id(&r, "a.dll");
    load(&mut r, &images, a, &SearchContext::standard());
    assert!(!r.withdraw(a), "a loaded module stays");
    release(&mut r, a);
    assert!(r.withdraw(a));
    for name in [r"C:\app\a.dll", "a.dll"] {
        let request = Request {
            name: &utf16(name),
            flags: LoadFlags(0),
        };
        assert_eq!(
            r.resolver().resolve(request, &r, &Env::default()),
            Ok(Resolution::Windows),
            "{name}"
        );
    }
}
