use velamen_modules::{
    BindError, ImportFailure, ModuleName, SearchContext, Symbol, Unbound, WindowsDependency,
    WindowsImage, WindowsImages,
};
use velamen_path::eq_ignore_case;
use velamen_testkit::pe::{ExportDef, Pe, Sym};
use velamen_testkit::utf16;

use crate::env::{Env, id, package};

struct Windows(Vec<u8>);

impl Windows {
    fn new() -> Self {
        Self(Pe::dll().exports(&["timeGetTime"]).build())
    }
}

impl WindowsImages for Windows {
    fn image(&self, name: &ModuleName<'_>, _: &WindowsDependency) -> WindowsImage {
        if eq_ignore_case(name.as_units(), &utf16("winmm.dll")) {
            WindowsImage::Found(self.0.clone())
        } else {
            WindowsImage::NotFound
        }
    }
}

fn name(name: &str) -> ModuleName<'static> {
    ModuleName::new(&utf16(name)).into_owned()
}

fn symbol(name: &str) -> Symbol {
    Symbol::Name(name.as_bytes().into())
}

/// What a load of `a.dll` from `modules` shows.
fn load_a(modules: &[(&str, Vec<u8>)]) -> Option<Unbound> {
    let (registry, images) = package(modules);
    registry.unbound(
        id(&registry, "a.dll"),
        &SearchContext::standard(),
        &images,
        &Env::default(),
        &Windows::new(),
    )
}

fn unbound(b: Pe) -> Option<Unbound> {
    load_a(&[
        (
            "a.dll",
            Pe::dll().import("b.dll", &[Sym::Name("f")]).build(),
        ),
        ("b.dll", b.export(ExportDef::Named("f")).build()),
    ])
}

#[test]
fn a_load_that_binds_shows_nothing() {
    let b = Pe::dll().import("winmm.dll", &[Sym::Name("timeGetTime")]);
    assert_eq!(unbound(b), None);
}

#[test]
fn imports_of_what_windows_lacks_are_found_in_reached_modules() {
    let (registry, _) = package(&[("a.dll", Vec::new()), ("b.dll", Vec::new())]);
    let b = id(&registry, "b.dll");
    let absent = Pe::dll().import("absent.dll", &[Sym::Name("g")]);
    assert_eq!(
        unbound(absent),
        Some(Unbound::Import {
            importer: b,
            module: name("absent.dll"),
            symbol: None,
            failure: ImportFailure::NotFound(name("absent.dll")),
        })
    );
    let missing = Pe::dll().import("winmm.dll", &[Sym::Name("timeGetTime"), Sym::Name("Nope")]);
    assert_eq!(
        unbound(missing),
        Some(Unbound::Import {
            importer: b,
            module: name("winmm.dll"),
            symbol: Some(symbol("Nope")),
            failure: ImportFailure::MissingExport {
                module: name("winmm.dll"),
                symbol: symbol("Nope"),
            },
        })
    );
}

fn forwarded(forwarder: &'static str) -> Option<Unbound> {
    load_a(&[
        (
            "a.dll",
            Pe::dll().import("b.dll", &[Sym::Name("g")]).build(),
        ),
        (
            "b.dll",
            Pe::dll().export(ExportDef::Forward("g", forwarder)).build(),
        ),
        ("c.dll", Pe::dll().exports(&["x"]).build()),
    ])
}

#[test]
fn forwarders_are_followed_into_package_and_windows_modules() {
    let (registry, _) = package(&[
        ("a.dll", Vec::new()),
        ("b.dll", Vec::new()),
        ("c.dll", Vec::new()),
    ]);
    let (a, c) = (id(&registry, "a.dll"), id(&registry, "c.dll"));
    let failure = |failure| {
        Some(Unbound::Import {
            importer: a,
            module: name("b.dll"),
            symbol: Some(symbol("g")),
            failure,
        })
    };
    assert_eq!(forwarded("c.x"), None);
    assert_eq!(forwarded("winmm.timeGetTime"), None);
    assert_eq!(
        forwarded("c.h"),
        failure(ImportFailure::Bind(BindError::MissingExport {
            provider: c,
            symbol: symbol("h"),
        }))
    );
    assert_eq!(
        forwarded("winmm.Nope"),
        failure(ImportFailure::MissingExport {
            module: name("winmm"),
            symbol: symbol("Nope"),
        })
    );
    assert_eq!(
        forwarded("absent.g"),
        failure(ImportFailure::NotFound(name("absent")))
    );
}

#[test]
fn an_unusable_image_is_named() {
    let (registry, images) = package(&[
        (
            "a.dll",
            Pe::dll().import("b.dll", &[Sym::Name("f")]).build(),
        ),
        ("b.dll", b"MZ".to_vec()),
    ]);
    let found = registry.unbound(
        id(&registry, "a.dll"),
        &SearchContext::standard(),
        &images,
        &Env::default(),
        &Windows::new(),
    );
    assert!(
        matches!(found, Some(Unbound::Image { module, error: Some(_) }) if module == id(&registry, "b.dll")),
        "{found:?}"
    );
}
