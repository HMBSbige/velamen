use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

use crate::env::{Env, Images, id, lib, loaded, package};
use velamen_modules::{
    Holder, LoadError, LoadStart, LoaderGuard, ModuleId, Registry, Released, SearchContext,
    SharedRegistry, UnloadPlan,
};

struct World {
    shared: SharedRegistry,
    images: Images,
    live: Vec<AtomicBool>,
    attaches: AtomicUsize,
    detaches: AtomicUsize,
    nested: ModuleId,
}

impl World {
    /// `nested` is the module a nesting `DllMain` loads and frees.
    fn new(registry: Registry, images: Images, nested: ModuleId) -> Arc<Self> {
        let count = registry.catalog().len();
        Arc::new(Self {
            shared: SharedRegistry::new(registry),
            images,
            live: (0..count).map(|_| AtomicBool::new(false)).collect(),
            attaches: AtomicUsize::new(0),
            detaches: AtomicUsize::new(0),
            nested,
        })
    }

    fn attach(&self, module: ModuleId) {
        let was = self.live[module.index()].swap(true, Ordering::SeqCst);
        assert!(!was, "module {} initialized twice", module.index());
        self.attaches.fetch_add(1, Ordering::SeqCst);
    }

    fn detach(&self, module: ModuleId) {
        let was = self.live[module.index()].swap(false, Ordering::SeqCst);
        assert!(
            was,
            "module {} detached while not initialized",
            module.index()
        );
        self.detaches.fetch_add(1, Ordering::SeqCst);
    }

    /// `LoadLibrary`, or `GetProcAddress` through a forwarder into `module` for an importer:
    /// the fast path for a loaded module, else a transaction.
    fn load(&self, module: ModuleId, holder: Holder, nest: bool) {
        let held = match holder {
            Holder::Reference => self.shared.add_reference(module),
            Holder::Importer(importer) => self.shared.add_import(importer, module),
        };
        match held {
            Ok(_) => return,
            Err(LoadError::NotLoaded(missing)) if missing == module => {}
            Err(other) => panic!("{other:?}"),
        }
        let guard = self.shared.loader();
        let start = guard
            .state()
            .load(
                module,
                holder,
                &SearchContext::standard(),
                &self.images,
                &Env::default(),
            )
            .unwrap();
        let LoadStart::Plan(plan) = start else {
            return;
        };
        for planned in &plan.modules {
            let m = planned.instance.module;
            self.attach(m);
            if nest && m != self.nested {
                // A DllMain that loads and frees another module on the same thread.
                self.load(self.nested, Holder::Reference, false);
                self.release(self.nested);
            }
            guard.state().initialized(plan.transaction, m).unwrap();
        }
        guard.state().commit(plan.transaction).unwrap();
    }

    /// `LoadLibrary` of `module`, whose `DllMain` follows a forwarder of its dependency
    /// `importer` into `target`, then fails.
    fn fail(&self, module: ModuleId, importer: ModuleId, target: ModuleId) {
        let guard = self.shared.loader();
        let start = guard
            .state()
            .load(
                module,
                Holder::Reference,
                &SearchContext::standard(),
                &self.images,
                &Env::default(),
            )
            .unwrap();
        let LoadStart::Plan(plan) = start else {
            panic!("module {} never finishes loading", module.index());
        };
        for planned in &plan.modules {
            let m = planned.instance.module;
            self.attach(m);
            if m == module {
                self.load(target, Holder::Importer(importer), false);
            } else {
                guard.state().initialized(plan.transaction, m).unwrap();
            }
        }
        // Windows drops the module that failed and detaches it, as it detaches every
        // initialized module that goes.
        let mapped: Vec<ModuleId> = plan
            .modules
            .iter()
            .map(|planned| planned.instance.module)
            .filter(|&m| m != module)
            .collect();
        let rollback = guard.state().abort(plan.transaction, &mapped).unwrap();
        for instance in &rollback.discard {
            self.detach(instance.module);
        }
        if let Some(unload) = rollback.unload {
            self.unload(&guard, &unload);
        }
    }

    /// `LoadLibrary(importer)`, then `GetProcAddress` through a forwarder of `importer` into
    /// `target`, which imports `importer` and whose `DllMain` frees `importer`: both stay for
    /// good.
    fn follow_freeing_importer(&self, importer: ModuleId, target: ModuleId) {
        self.load(importer, Holder::Reference, false);
        match self.shared.add_import(importer, target) {
            Ok(_) => {
                self.release(importer);
                return;
            }
            Err(LoadError::NotLoaded(missing)) if missing == target => {}
            Err(other) => panic!("{other:?}"),
        }
        let guard = self.shared.loader();
        let start = guard
            .state()
            .load(
                target,
                Holder::Importer(importer),
                &SearchContext::standard(),
                &self.images,
                &Env::default(),
            )
            .unwrap();
        let LoadStart::Plan(plan) = start else {
            self.release(importer);
            return;
        };
        for planned in &plan.modules {
            let m = planned.instance.module;
            self.attach(m);
            if m == target {
                self.release(importer);
            }
            guard.state().initialized(plan.transaction, m).unwrap();
        }
        guard.state().commit(plan.transaction).unwrap();
    }

    /// Every loaded module is reachable through imports from one with an explicit reference,
    /// a pin or an unfinished load.
    fn assert_held(&self) {
        let state = self.shared.state();
        let mut held: Vec<ModuleId> = loaded(&state)
            .into_iter()
            .filter(|&m| {
                !state.is_ready(m)
                    || state
                        .references(m)
                        .is_some_and(|(references, pinned)| references > 0 || pinned)
            })
            .collect();
        let mut next = 0;
        while let Some(&module) = held.get(next) {
            for &import in state.imports(module) {
                if !held.contains(&import) {
                    held.push(import);
                }
            }
            next += 1;
        }
        assert!(
            loaded(&state).iter().all(|m| held.contains(m)),
            "a loaded module lost its last holder"
        );
    }

    /// `FreeLibrary`.
    fn release(&self, module: ModuleId) {
        match self.shared.release(module).unwrap() {
            Released::Retained { .. } => {}
            Released::Unload(guard, plan) => self.unload(&guard, &plan),
        }
    }

    fn unload(&self, guard: &LoaderGuard<'_>, plan: &UnloadPlan) {
        for instance in &plan.modules {
            self.detach(instance.module);
        }
        guard.state().finish_unload(plan.transaction).unwrap();
    }
}

#[test]
fn concurrent_loads_and_releases_stay_consistent() {
    let (registry, images) = package(&[
        ("a.dll", lib(&["b.dll"])),
        ("b.dll", lib(&[])),
        ("c.dll", lib(&["b.dll", "a.dll"])),
        ("d.dll", lib(&[])),
        ("e.dll", lib(&["w.dll"])),
        ("w.dll", lib(&[])),
        ("x.dll", lib(&["g.dll"])),
        ("g.dll", lib(&[])),
        ("i.dll", lib(&[])),
        ("t.dll", lib(&["i.dll"])),
        ("y.dll", lib(&["h.dll"])),
        ("h.dll", lib(&[])),
        ("k.dll", lib(&["h.dll"])),
    ]);
    let modules: Vec<ModuleId> = ["a.dll", "b.dll", "c.dll"]
        .iter()
        .map(|p| id(&registry, p))
        .collect();
    let nested = id(&registry, "d.dll");
    let forwarded = id(&registry, "e.dll");
    let (failing, failing_dependency) = (id(&registry, "x.dll"), id(&registry, "g.dll"));
    let (importer, target) = (id(&registry, "i.dll"), id(&registry, "t.dll"));
    // `y`'s `DllMain` closes the cycle `h ⇄ k`, then fails.
    let [cycle_failing, cycle_importer, cycle_target] =
        ["y.dll", "h.dll", "k.dll"].map(|p| id(&registry, p));
    let world = World::new(registry, images, nested);
    let threads: Vec<_> = (0..8_usize)
        .map(|t| {
            let world = Arc::clone(&world);
            let modules = modules.clone();
            thread::spawn(move || {
                for i in 0..300_usize {
                    let module = modules[(t + i) % modules.len()];
                    world.load(module, Holder::Reference, i % 7 == 0);
                    // Lookups never wait and always see a loaded module.
                    assert!(world.shared.state().instance(module).is_some());
                    if i % 3 == 0 {
                        world.load(module, Holder::Reference, false);
                        world.release(module);
                    }
                    if i % 4 == 0 {
                        world.load(forwarded, Holder::Importer(module), i % 8 == 0);
                        assert!(world.shared.state().imports(module).contains(&forwarded));
                    }
                    if i % 5 == 0 {
                        world.fail(failing, failing_dependency, forwarded);
                        world.assert_held();
                        world.fail(cycle_failing, cycle_importer, cycle_target);
                        world.assert_held();
                    }
                    if i % 6 == 0 {
                        world.follow_freeing_importer(importer, target);
                        world.assert_held();
                    }
                    world.release(module);
                    world.assert_held();
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    // Only the cycles closed by forwarders stay.
    let mut staying = [importer, target, cycle_importer, cycle_target];
    staying.sort_unstable();
    assert_eq!(loaded(&world.shared.state()), staying);
    for (index, live) in world.live.iter().enumerate() {
        assert_eq!(
            live.load(Ordering::SeqCst),
            staying.iter().any(|m| m.index() == index),
            "module {index}"
        );
    }
    let attaches = world.attaches.load(Ordering::SeqCst);
    assert!(attaches > 0);
    assert_eq!(
        attaches,
        world.detaches.load(Ordering::SeqCst) + staying.len()
    );
}

#[test]
fn pinned_modules_survive_concurrent_releases() {
    let (registry, images) = package(&[("a.dll", lib(&["b.dll"])), ("b.dll", lib(&[]))]);
    let a = id(&registry, "a.dll");
    let world = World::new(registry, images, a);
    world.load(a, Holder::Reference, false);
    world.shared.pin(a).unwrap();
    let threads: Vec<_> = (0..4)
        .map(|_| {
            let world = Arc::clone(&world);
            thread::spawn(move || {
                for _ in 0..200 {
                    world.load(a, Holder::Reference, false);
                    world.release(a);
                    world.release(a);
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    assert_eq!(loaded(&world.shared.state()).len(), 2);
    assert_eq!(world.detaches.load(Ordering::SeqCst), 0);
    assert_eq!(world.attaches.load(Ordering::SeqCst), 2);
}
