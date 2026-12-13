use velamen_modules::{Binding, Export, ImageKind, ImportRef, ModuleImage, SymbolRef};
use velamen_testkit::pe::{AMD64, ARM64, ExportDef, Pe, Sym};

#[test]
fn reads_static_and_delay_imports_by_name_and_ordinal() {
    for machine in [AMD64, ARM64] {
        let bytes = Pe::dll()
            .machine(machine)
            .import("b.dll", &[Sym::Hinted("f", 4), Sym::Ordinal(7)])
            .import("KERNEL32.dll", &[Sym::Name("CreateFileW")])
            .delay_import("late.dll", &[Sym::Ordinal(2), Sym::Hinted("g", 5)])
            .build();
        let image = ModuleImage::parse(&bytes).unwrap();
        assert_eq!(image.kind(), ImageKind::Native);
        let imports = image.imports().unwrap();
        let summary: Vec<(&[u8], Binding, Vec<ImportRef<'_>>)> = imports
            .iter()
            .map(|i| (i.name, i.binding, i.symbols.clone()))
            .collect();
        let hinted = |name, hint| ImportRef {
            symbol: SymbolRef::Name(name),
            hint,
        };
        assert_eq!(
            summary,
            [
                (
                    &b"b.dll"[..],
                    Binding::Static,
                    vec![hinted(b"f", Some(4)), SymbolRef::Ordinal(7).into()]
                ),
                (
                    &b"KERNEL32.dll"[..],
                    Binding::Static,
                    vec![hinted(b"CreateFileW", Some(0))]
                ),
                // The delay-load helper looks names up with `GetProcAddress`.
                (
                    &b"late.dll"[..],
                    Binding::Delay,
                    vec![SymbolRef::Ordinal(2).into(), hinted(b"g", None)]
                ),
            ],
            "machine {machine:#x}"
        );
    }
}

#[test]
fn looks_up_exports_by_name_ordinal_and_forwarder() {
    let bytes = Pe::dll()
        .export(ExportDef::Named("zeta"))
        .export(ExportDef::Unnamed)
        .export(ExportDef::Forward("alpha", "core.real"))
        .export(ExportDef::Forward("byord", "core.#5"))
        .build();
    let image = ModuleImage::parse(&bytes).unwrap();
    assert_eq!(
        image.export(SymbolRef::Name(b"zeta")).unwrap(),
        Some(Export::Local)
    );
    assert_eq!(
        image.export(SymbolRef::Ordinal(2)).unwrap(),
        Some(Export::Local)
    );
    assert_eq!(
        image.export(SymbolRef::Name(b"alpha")).unwrap(),
        Some(Export::Forwarder {
            module: b"core",
            symbol: SymbolRef::Name(b"real")
        })
    );
    assert_eq!(
        image.export(SymbolRef::Ordinal(4)).unwrap(),
        Some(Export::Forwarder {
            module: b"core",
            symbol: SymbolRef::Ordinal(5)
        })
    );
    assert_eq!(image.export(SymbolRef::Name(b"missing")).unwrap(), None);
    assert_eq!(image.export(SymbolRef::Ordinal(9)).unwrap(), None);
    assert_eq!(image.export(SymbolRef::Ordinal(0)).unwrap(), None);
    let none = Pe::dll().build();
    assert_eq!(
        ModuleImage::parse(&none)
            .unwrap()
            .export(SymbolRef::Ordinal(1))
            .unwrap(),
        None
    );
}

#[test]
fn the_loader_ignores_imports_of_il_only_assemblies() {
    let il_only = Pe::dll()
        .managed(true)
        .import("mscoree.dll", &[Sym::Name("_CorDllMain")])
        .build();
    let image = ModuleImage::parse(&il_only).unwrap();
    assert_eq!(
        image.kind(),
        ImageKind::Managed {
            il_only: true,
            ready_to_run: false
        }
    );
    assert!(!image.kind().has_native_imports());
    assert_eq!(image.imports().unwrap(), []);

    let mixed = Pe::dll()
        .managed(false)
        .import("mscoree.dll", &[Sym::Name("_CorDllMain")])
        .build();
    let image = ModuleImage::parse(&mixed).unwrap();
    assert!(image.kind().has_native_imports());
    assert_eq!(image.imports().unwrap().len(), 1);
}

#[test]
fn malformed_images_are_errors_not_panics() {
    let bytes = Pe::dll().import("b.dll", &[Sym::Name("f")]).build();
    for len in (0..bytes.len()).step_by(37) {
        if let Ok(image) = ModuleImage::parse(&bytes[..len]) {
            let _ = image.imports();
            let _ = image.export(SymbolRef::Name(b"f"));
        }
    }
    assert!(ModuleImage::parse(b"MZ").is_err());
}
