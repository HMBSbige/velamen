use velamen_format::{DATA_ALIGNMENT, descriptor_flags};
use velamen_pack::{
    Finding, ImportBinding, ImportInfo, ImportTarget, Inspection, PackError, Problem, inspect,
    locate, verify, verify_reader,
};
use velamen_pe::{PeFile, SectionCharacteristics};
use velamen_product::{IMPORT_METADATA_SECTION, Inconsistency, RESOLVED_SLOTS_SECTION};
use velamen_testkit::Scratch;
use velamen_testkit::pe::{FILE_HEADER, GuardCf, OPTIONAL_HEADER, Pe, Sym};

use crate::common::{
    OwnedRuntimes, STAND_IN_CODE, assert_rejects, manifest, messages, pack_with, pattern, read,
};

fn app(name: &str, entry: &[u8]) -> Scratch {
    let scratch = Scratch::new(name);
    scratch.write("app/app.exe", entry);
    scratch.write("app/engine.dll", &Pe::dll().exports(&["run"]).build());
    manifest(&scratch, "app.exe", &["."]);
    scratch
}

fn iat_slot(image: &[u8], module: &str) -> u32 {
    let pe = PeFile::parse(image).unwrap();
    let descriptor = pe
        .imports()
        .unwrap()
        .map(Result::unwrap)
        .find(|descriptor| {
            descriptor
                .name
                .to_str()
                .is_ok_and(|name| name.eq_ignore_ascii_case(module))
        })
        .unwrap();
    descriptor
        .entries()
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .iat_rva
}

#[test]
fn redirects_entry_static_imports_of_package_modules() {
    let entry = Pe::exe().import("engine.dll", &[Sym::Name("run")]).build();
    let scratch = app("imports", &entry);
    let report = pack_with(&scratch, &OwnedRuntimes::runtime(), "dist/app.exe").unwrap();
    assert!(report.starts_runtime);
    let product = read(&scratch.path("dist/app.exe"));

    let pe = PeFile::parse(&product).unwrap();
    let sections: Vec<_> = pe.sections().collect();
    let added = &sections[sections.len() - 3..];
    assert_eq!(added[0].name, IMPORT_METADATA_SECTION);
    assert_eq!(added[1].name, RESOLVED_SLOTS_SECTION);
    assert_eq!(added[2].name, velamen_pack::DESCRIPTOR_SECTION);
    assert!(
        !added[0]
            .characteristics
            .contains(SectionCharacteristics::WRITE)
    );
    assert!(
        added[1]
            .characteristics
            .contains(SectionCharacteristics::WRITE)
    );
    assert!(
        added[2]
            .characteristics
            .contains(SectionCharacteristics::EXECUTE)
    );
    assert!(added[0].pointer_to_raw_data < added[1].pointer_to_raw_data);
    assert!(
        added[1].pointer_to_raw_data < added[2].pointer_to_raw_data,
        "the .vlmn section must stay last and appended"
    );
    assert_eq!(
        pe.sections().last().unwrap().name,
        velamen_pack::DESCRIPTOR_SECTION
    );

    let located = locate(&product).unwrap();
    assert_eq!(located.descriptor.flags, descriptor_flags::TLS_ENTRY);
    assert_eq!(located.runtime_code, STAND_IN_CODE);
    assert_eq!(located.descriptor.package_offset % DATA_ALIGNMENT, 0);
    assert!(
        located.descriptor.package_offset
            >= u64::from(located.section.pointer_to_raw_data)
                + u64::from(located.section.size_of_raw_data)
    );
    assert!(verify(&scratch.path("dist/app.exe")).unwrap().ok);

    let original = PeFile::parse(&entry).unwrap();
    assert_eq!(
        located.descriptor.original_entry_point,
        original.optional_header().address_of_entry_point
    );
    assert_eq!(
        pe.optional_header().address_of_entry_point,
        located.descriptor.original_entry_point
    );
    let tls = pe.tls().unwrap().unwrap();
    let callbacks: Vec<u64> = tls.callbacks().unwrap().map(Result::unwrap).collect();
    let base = pe.optional_header().image_base;
    assert_eq!(
        callbacks.len(),
        1,
        "only the preloader, with no app callback"
    );
    assert_eq!(
        callbacks[0],
        base + u64::from(located.descriptor.runtime_rva) + 2
    );

    // Gone from the import directory, yet listed as the static import it was.
    let inspection = inspect(&product, "app.exe").unwrap();
    assert_eq!(inspection.problems, []);
    let engine = inspection
        .entry_imports
        .iter()
        .find(|import| import.name == "engine.dll")
        .unwrap();
    assert_eq!(
        *engine,
        ImportInfo {
            name: "engine.dll".into(),
            binding: ImportBinding::Static,
            redirected: true,
            target: ImportTarget::Package {
                module: "engine.dll".into()
            },
        }
    );
    assert_eq!(
        serde_json::to_value(engine).unwrap(),
        serde_json::json!({
            "name": "engine.dll",
            "binding": "static",
            "redirected": true,
            "target": "package",
            "module": "engine.dll",
        })
    );
}

/// A broken dependency of a redirected import must be a problem along the entry's chain, as
/// in `pack`, not a warning about a module loaded on request.
#[test]
fn inspect_sees_the_entry_imports_pack_saw() {
    let engine = |symbol| {
        Pe::dll()
            .exports(&["run"])
            .import("base.dll", &[Sym::Name(symbol)])
            .build()
    };
    let (good, broken) = (engine("f"), engine("g"));
    let scratch = app(
        "imports-graph",
        &Pe::exe().import("engine.dll", &[Sym::Name("run")]).build(),
    );
    scratch.write("app/engine.dll", &good);
    scratch.write("app/base.dll", &Pe::dll().exports(&["f"]).build());
    let report = pack_with(&scratch, &OwnedRuntimes::runtime(), "dist/app.exe").unwrap();
    let mut product = read(&scratch.path("dist/app.exe"));
    let inspection = inspect(&product, "app.exe").unwrap();
    assert_eq!(inspection.problems, []);
    assert_eq!(inspection.warnings, report.warnings);

    scratch.write("app/engine.dll", &broken);
    let Err(PackError::Rejected { problems, warnings }) =
        pack_with(&scratch, &OwnedRuntimes::runtime(), "dist/app.exe")
    else {
        panic!("the broken input was not rejected");
    };
    assert!(matches!(problems[..], [Problem::MissingExport { .. }]));
    let at = product
        .windows(good.len())
        .position(|bytes| bytes == good)
        .unwrap();
    product[at..at + good.len()].copy_from_slice(&broken);
    let inspection = inspect(&product, "app.exe").unwrap();
    assert_eq!(inspection.problems, problems);
    assert_eq!(inspection.warnings, warnings);
}

#[test]
fn layout_only_products_list_the_import_directory() {
    let entry = Pe::exe().import("engine.dll", &[Sym::Name("run")]).build();
    let scratch = app("imports-layout", &entry);
    pack_with(&scratch, &OwnedRuntimes::runtime(), "dist/app.exe").unwrap();
    pack_with(&scratch, &OwnedRuntimes::LayoutOnly, "layout/app.exe").unwrap();
    let redirected = inspect(&read(&scratch.path("dist/app.exe")), "app.exe").unwrap();
    let layout = inspect(&read(&scratch.path("layout/app.exe")), "app.exe").unwrap();

    let marked = |inspection: &Inspection| -> Vec<String> {
        inspection
            .entry_imports
            .iter()
            .filter(|import| import.redirected)
            .map(|import| import.name.clone())
            .collect()
    };
    assert_eq!(marked(&redirected), ["engine.dll"]);
    assert_eq!(marked(&layout), [] as [&str; 0]);
    let json = serde_json::to_value(&layout.entry_imports).unwrap();
    assert!(
        json.as_array()
            .unwrap()
            .iter()
            .all(|import| import.get("redirected").is_none())
    );
    let unmarked: Vec<ImportInfo> = redirected
        .entry_imports
        .iter()
        .map(|import| ImportInfo {
            redirected: false,
            ..import.clone()
        })
        .collect();
    assert_eq!(unmarked, layout.entry_imports);
    assert_eq!(redirected.modules, layout.modules);
    assert_eq!(redirected.problems, layout.problems);
}

#[test]
fn a_guarded_entry_keeps_one_cfg_table_with_every_added_target() {
    let entry = Pe::exe()
        .import("engine.dll", &[Sym::Name("run")])
        .guard_cf(GuardCf::Table {
            entries: vec![0x1000, 0x1010],
            extra: 0,
        })
        .build();
    let scratch = app("imports-cfg", &entry);
    pack_with(&scratch, &OwnedRuntimes::runtime(), "dist/app.exe").unwrap();
    let product = read(&scratch.path("dist/app.exe"));
    assert!(verify(&scratch.path("dist/app.exe")).unwrap().ok);

    let pe = PeFile::parse(&product).unwrap();
    let config = pe.load_config().unwrap().unwrap();
    let table_address = config.guard_cf_function_table().unwrap();
    let table_rva = pe.va_to_rva(table_address).unwrap();
    let vlmnt = pe
        .sections()
        .find(|section| section.name == IMPORT_METADATA_SECTION)
        .unwrap();
    assert!(
        vlmnt.contains_rva(table_rva),
        "the one table lives in .vlmnt"
    );
    let table = config.guard_cf_functions().unwrap();
    let stride = table.stride();
    assert_eq!(stride, 4);
    let entries: Vec<u32> = table
        .as_bytes()
        .chunks_exact(stride)
        .map(|entry| u32::from_le_bytes(*entry.first_chunk().unwrap()))
        .collect();
    // Original two entries, the trampoline and the TLS preloader. A TLS entry has no
    // separate runtime entry target.
    assert_eq!(entries.len(), 4, "{entries:?}");
    assert!(entries.is_sorted());

    let iat = iat_slot(&entry, "engine.dll");
    let trampoline = u32::try_from(
        pe.read_rva(iat, 8)
            .map(|slot| u64::from_le_bytes(*slot.as_array().unwrap()))
            .unwrap()
            - pe.optional_header().image_base,
    )
    .unwrap();
    assert!(entries.contains(&trampoline));
    let tls = pe.tls().unwrap().unwrap();
    let preloader = pe.va_to_rva(tls.address_of_callbacks).unwrap();
    let first_callback = pe.read_rva(preloader, 8).unwrap();
    let first_callback = u32::try_from(
        u64::from_le_bytes(*first_callback.as_array().unwrap()) - pe.optional_header().image_base,
    )
    .unwrap();
    assert!(entries.contains(&first_callback));
    assert_eq!(
        first_callback,
        locate(&product).unwrap().descriptor.runtime_rva + 2
    );
    assert_eq!(
        pe.optional_header().address_of_entry_point,
        PeFile::parse(&entry)
            .unwrap()
            .optional_header()
            .address_of_entry_point
    );

    assert!(
        config
            .guard_cf_function_count()
            .is_some_and(|count| count == entries.len() as u64)
    );
}

#[test]
fn a_product_without_package_imports_has_one_added_section() {
    let entry = Pe::exe().build();
    let scratch = Scratch::new("imports-none");
    scratch.write("app/app.exe", &entry);
    scratch.write("app/data/a.txt", b"a");
    manifest(&scratch, "app.exe", &["."]);
    pack_with(&scratch, &OwnedRuntimes::runtime(), "dist/app.exe").unwrap();
    let product = read(&scratch.path("dist/app.exe"));
    let pe = PeFile::parse(&product).unwrap();
    let sections: Vec<_> = pe.sections().collect();
    assert_eq!(sections.len(), 2);
    assert_eq!(sections[1].name, velamen_pack::DESCRIPTOR_SECTION);
    assert!(
        sections
            .iter()
            .all(|section| section.name != IMPORT_METADATA_SECTION
                && section.name != RESOLVED_SLOTS_SECTION)
    );
    assert!(verify(&scratch.path("dist/app.exe")).unwrap().ok);
    let inspection = inspect(&product, "app.exe").unwrap();
    assert!(
        !inspection
            .entry_imports
            .iter()
            .any(|import| import.redirected)
    );
}

#[test]
fn stripped_relocations_are_refused_for_redirected_imports() {
    let mut entry = Pe::exe().import("engine.dll", &[Sym::Name("run")]).build();
    // IMAGE_FILE_RELOCS_STRIPPED, in the file header characteristics.
    entry[FILE_HEADER + 18] |= 0x01;
    let scratch = app("imports-no-relocs", &entry);
    let problems = assert_rejects(
        pack_with(&scratch, &OwnedRuntimes::runtime(), "dist/app.exe"),
        "import-redirect",
    );
    let text = messages(&problems);
    assert!(text.contains("RELOCS_STRIPPED"), "{text}");
}

#[test]
fn not_enough_section_slots_is_refused_before_writing() {
    let mut entry = Pe::exe().import("engine.dll", &[Sym::Name("run")]).build();
    // Only one section header slot fits inside SizeOfHeaders.
    entry[OPTIONAL_HEADER + 60..OPTIONAL_HEADER + 64].copy_from_slice(&0x200_u32.to_le_bytes());
    let scratch = app("imports-no-slots", &entry);
    let output = scratch.write("dist/app.exe", b"previous product");
    assert_rejects(
        pack_with(&scratch, &OwnedRuntimes::runtime(), "dist/app.exe"),
        "no-free-section-slot",
    );
    assert_eq!(read(&output), b"previous product");
}

#[test]
fn the_package_stays_on_a_64_kib_boundary_after_the_last_section() {
    let entry = Pe::exe()
        .import("engine.dll", &[Sym::Name("run")])
        .overlay(&pattern(0x8000, 7))
        .build();
    let scratch = app("imports-boundary", &entry);
    pack_with(&scratch, &OwnedRuntimes::runtime(), "dist/app.exe").unwrap();
    let product = read(&scratch.path("dist/app.exe"));
    let located = locate(&product).unwrap();
    let section_end = u64::from(located.section.pointer_to_raw_data)
        + u64::from(located.section.size_of_raw_data);
    assert_eq!(located.descriptor.package_offset % DATA_ALIGNMENT, 0);
    assert!(located.descriptor.package_offset >= section_end);
    assert!(located.descriptor.package_offset - section_end < DATA_ALIGNMENT);
    assert!(verify(&scratch.path("dist/app.exe")).unwrap().ok);

    // A descriptor offset off the boundary is refused when the product is located.
    let field = located.section.pointer_to_raw_data as usize + 32;
    let mut broken = product.clone();
    broken[field..field + 8]
        .copy_from_slice(&(located.descriptor.package_offset + 1).to_le_bytes());
    assert!(locate(&broken).is_err());
}

#[test]
fn a_damaged_import_extension_is_a_finding() {
    let entry = Pe::exe().import("engine.dll", &[Sym::Name("run")]).build();
    let scratch = app("imports-damaged", &entry);
    pack_with(&scratch, &OwnedRuntimes::runtime(), "dist/app.exe").unwrap();
    let mut product = read(&scratch.path("dist/app.exe"));
    let vlmnt = PeFile::parse(&product)
        .unwrap()
        .sections()
        .find(|section| section.name == IMPORT_METADATA_SECTION)
        .unwrap();
    product[vlmnt.pointer_to_raw_data as usize] ^= 1;
    let path = scratch.write("dist/damaged.exe", &product);
    let report = verify(&path).unwrap();
    assert!(!report.ok);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| matches!(finding, Finding::Inconsistent(Inconsistency::Imports(_)))),
        "{:?}",
        report.findings
    );
    assert!(verify_reader(&mut std::io::Cursor::new(&product), product.len() as u64).is_ok());
}

#[test]
fn verify_checks_trampolines_relocations_and_the_cfg_table() {
    let entry = Pe::exe()
        .import("engine.dll", &[Sym::Name("run")])
        .guard_cf(GuardCf::Table {
            entries: vec![0x1000, 0x1010],
            extra: 0,
        })
        .build();
    let scratch = app("imports-verify", &entry);
    pack_with(&scratch, &OwnedRuntimes::runtime(), "dist/app.exe").unwrap();
    let product = read(&scratch.path("dist/app.exe"));

    let pe = PeFile::parse(&product).unwrap();
    let iat = iat_slot(&entry, "engine.dll");
    let trampoline = u32::try_from(
        u64::from_le_bytes(*pe.read_rva(iat, 8).unwrap().as_array().unwrap())
            - pe.optional_header().image_base,
    )
    .unwrap();
    let trampoline_at = pe.rva_to_offset(trampoline).unwrap();

    // A trampoline that no longer jumps through its resolved slot.
    let mut broken = product.clone();
    broken[trampoline_at] = 0x90;
    let path = scratch.write("dist/trampoline.exe", &broken);
    assert!(
        verify(&path)
            .unwrap()
            .findings
            .iter()
            .any(|finding| matches!(finding, Finding::Inconsistent(Inconsistency::Imports(_))))
    );

    // No relocation directory, so the patched IAT and resolved slots are no longer moved.
    let mut broken = product.clone();
    let reloc = OPTIONAL_HEADER + 112 + 5 * 8;
    broken[reloc..reloc + 8].fill(0);
    let path = scratch.write("dist/reloc.exe", &broken);
    assert!(
        verify(&path)
            .unwrap()
            .findings
            .iter()
            .any(|finding| matches!(finding, Finding::Inconsistent(Inconsistency::Imports(_))))
    );

    // The one CFG table loses the TLS preloader, an added call target.
    let config = pe.load_config().unwrap().unwrap();
    let table_rva = pe
        .va_to_rva(config.guard_cf_function_table().unwrap())
        .unwrap();
    let table_at = pe.rva_to_offset(table_rva).unwrap();
    let callback = pe
        .tls()
        .unwrap()
        .unwrap()
        .callbacks()
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let preloader = pe.va_to_rva(callback).unwrap();
    let table = config.guard_cf_functions().unwrap();
    let stride = table.stride();
    let index = table
        .as_bytes()
        .chunks_exact(stride)
        .position(|entry| u32::from_le_bytes(*entry.first_chunk().unwrap()) == preloader)
        .unwrap();
    let at = table_at + index * stride;
    let mut broken = product.clone();
    broken[at..at + 4].fill(0);
    let path = scratch.write("dist/cfg.exe", &broken);
    assert!(
        verify(&path)
            .unwrap()
            .findings
            .iter()
            .any(|finding| matches!(finding, Finding::Inconsistent(Inconsistency::Imports(_))))
    );

    // The first TLS callback points at a trampoline in `.vlmn`, not the runtime code.
    let tls = pe.tls().unwrap().unwrap();
    let callbacks = pe.va_to_rva(tls.address_of_callbacks).unwrap();
    let callbacks_at = pe.rva_to_offset(callbacks).unwrap();
    let mut broken = product.clone();
    broken[callbacks_at..callbacks_at + 8]
        .copy_from_slice(&(pe.optional_header().image_base + u64::from(trampoline)).to_le_bytes());
    let path = scratch.write("dist/tls-preloader.exe", &broken);
    let verification = verify(&path).unwrap();
    assert!(
        verification.findings.contains(&Finding::Inconsistent(
            Inconsistency::PreloaderOutsideRuntime
        )),
        "{:?}",
        verification.findings
    );
}

#[test]
fn a_single_file_bundle_survives_the_redirection_sections() {
    use crate::dotnet::{SCD_CONFIG, bundle_onto};

    let entry = bundle_onto(
        Pe::exe().import("engine.dll", &[Sym::Name("run")]).build(),
        6,
        0,
        &[("app.runtimeconfig.json", 4, SCD_CONFIG)],
    );
    let scratch = app("imports-bundle", &entry);
    pack_with(&scratch, &OwnedRuntimes::runtime(), "dist/app.exe").unwrap();
    let product = read(&scratch.path("dist/app.exe"));
    let located = locate(&product).unwrap();
    assert!(located.descriptor.package_offset > u64::from(located.section.pointer_to_raw_data));
    assert!(verify(&scratch.path("dist/app.exe")).unwrap().ok);
    let inspection = inspect(&product, "app.exe").unwrap();
    assert_eq!(inspection.problems, []);
    assert!(
        inspection
            .entry_imports
            .iter()
            .any(|import| import.redirected && import.name == "engine.dll")
    );
    assert!(inspection.dotnet.is_some());
}

#[test]
fn bound_imports_are_refused_for_redirected_imports() {
    let mut entry = Pe::exe().import("engine.dll", &[Sym::Name("run")]).build();
    // A bound import directory: its addresses would not move with the image.
    let bound = OPTIONAL_HEADER + 112 + 11 * 8;
    entry[bound..bound + 4].copy_from_slice(&0x1000_u32.to_le_bytes());
    entry[bound + 4..bound + 8].copy_from_slice(&8_u32.to_le_bytes());
    let scratch = app("imports-bound", &entry);
    let problems = assert_rejects(
        pack_with(&scratch, &OwnedRuntimes::runtime(), "dist/app.exe"),
        "import-redirect",
    );
    let text = messages(&problems);
    assert!(text.contains("bound import"), "{text}");
}
