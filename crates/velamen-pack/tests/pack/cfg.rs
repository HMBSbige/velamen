use std::fs;
use std::path::Path;

use velamen_pack::{Arch, RUNTIME_CODE_OFFSET, encode_runtime_image, locate};
use velamen_pe::{DirectoryIndex, DllCharacteristics, LoadConfig, PeFile};
use velamen_testkit::Scratch;
use velamen_testkit::pe::{GuardCf, Pe};

use crate::common::{OwnedRuntimes, assert_rejects, manifest, messages, pack_with, read};

/// Stand-in runtime code with an aligned entry, which CFG requires of a target.
const CODE: &[u8] = &[0xCC; 0x20];
const ENTRY: u32 = 0x10;
const PRELOADER: u32 = 2;

fn runtimes() -> OwnedRuntimes {
    OwnedRuntimes::Images {
        x64: encode_runtime_image(Arch::X64, Some(ENTRY), Some(PRELOADER), CODE).unwrap(),
        arm64: encode_runtime_image(Arch::Arm64, Some(ENTRY), Some(PRELOADER), CODE).unwrap(),
    }
}

fn app(name: &str, entry: &[u8]) -> Scratch {
    let scratch = Scratch::new(name);
    scratch.write("app/app.exe", entry);
    scratch.write("app/data/a.txt", b"a");
    manifest(&scratch, "app.exe", &["."]);
    scratch
}

fn load_config_range(pe: &PeFile<'_>, config: &LoadConfig<'_>) -> std::ops::Range<usize> {
    let offset = pe
        .rva_to_offset(
            pe.directory(DirectoryIndex::LoadConfig)
                .unwrap()
                .virtual_address,
        )
        .unwrap();
    offset..offset + config.size() as usize
}

fn has_tls_callback(pe: &PeFile<'_>) -> bool {
    pe.tls().unwrap().is_some_and(|tls| {
        tls.callbacks()
            .unwrap()
            .next()
            .transpose()
            .unwrap()
            .is_some()
    })
}

fn assert_table_adds_the_runtime_start(entry: &[u8], product: &[u8]) {
    let original_pe = PeFile::parse(entry).unwrap();
    let original_cfg = original_pe.load_config().unwrap().unwrap();
    let original_table = original_cfg.guard_cf_functions().unwrap();
    let stride = original_table.stride();
    let original_bytes = original_table.as_bytes().to_vec();
    let original_count = original_cfg.guard_cf_function_count().unwrap();
    let original_va = original_cfg.guard_cf_function_table().unwrap();

    let located = locate(product).unwrap();
    let pe = located.pe;
    let cfg = pe.load_config().unwrap().unwrap();
    assert_eq!(cfg.guard_flags(), original_cfg.guard_flags());
    assert_eq!(cfg.guard_cf_function_count(), Some(original_count + 1));

    let table_address = cfg.guard_cf_function_table().unwrap();
    assert_ne!(table_address, original_va, "the table pointer must move");
    let copy_rva = pe.va_to_rva(table_address).unwrap();
    assert!(
        located.section.contains_rva(copy_rva),
        "the table RVA {copy_rva:#x} is outside .vlmn"
    );
    let delta = copy_rva - located.section.virtual_address;
    assert!(
        delta >= RUNTIME_CODE_OFFSET + located.descriptor.runtime_len,
        "the table overlaps the descriptor or the runtime code"
    );
    let table_len = (usize::try_from(original_count).unwrap() + 1) * stride;
    assert!(
        u64::from(delta) + table_len as u64 <= u64::from(located.section.size_of_raw_data),
        "the table is not backed by the section's raw data"
    );
    assert!(
        located.section.virtual_size >= delta + u32::try_from(table_len).unwrap(),
        "VirtualSize does not cover the table"
    );
    assert!(
        pe.optional_header().size_of_image
            >= located.section.virtual_address + located.section.virtual_size,
        "SizeOfImage does not cover the section"
    );

    // The runtime images have a preloader, so an entry with a TLS callback keeps its entry
    // point and the runtime starts at the preloader; any other starts at the runtime's entry.
    let code = located.section.virtual_address + RUNTIME_CODE_OFFSET;
    let (entry_rva, start_rva) = if has_tls_callback(&original_pe) {
        (
            original_pe.optional_header().address_of_entry_point,
            code + PRELOADER,
        )
    } else {
        (code + ENTRY, code + ENTRY)
    };
    assert_eq!(
        pe.optional_header().address_of_entry_point,
        entry_rva,
        "AddressOfEntryPoint"
    );
    let table = pe.read_rva(copy_rva, table_len).unwrap();
    let mut expected = original_bytes.clone();
    expected.extend_from_slice(&start_rva.to_le_bytes());
    expected.resize(expected.len() + (stride - 4), 0);
    assert_eq!(table, expected, "the copied table differs");

    let entries = cfg.guard_cf_functions().unwrap();
    assert_eq!(entries.len(), usize::try_from(original_count).unwrap() + 1);
    let last = entries.last().expect("the table has the runtime's start");
    assert_eq!(last.rva, start_rva);
    assert_eq!(last.flags, 0);

    let original_location = original_pe.va_to_rva(original_va).unwrap();
    assert_eq!(
        pe.read_rva(original_location, original_bytes.len())
            .unwrap(),
        original_bytes,
        "the entry's original table changed"
    );

    let range = load_config_range(&original_pe, &original_cfg);
    let allowed = [
        original_cfg.guard_cf_function_table_field().unwrap(),
        original_cfg.guard_cf_function_count_field().unwrap(),
    ];
    for (index, (old, new)) in entry[range.clone()].iter().zip(&product[range]).enumerate() {
        if old != new {
            assert!(
                allowed.iter().any(|field| field.contains(&index)),
                "load configuration byte {index:#x} changed"
            );
        }
    }
}

#[test]
fn a_guarded_entry_gets_a_function_table_for_the_runtime_entry() {
    for (extra, stride) in [(0, 4_usize), (1, 5)] {
        let entry = Pe::exe()
            .guard_cf(GuardCf::Table {
                entries: vec![0x1000, 0x1010],
                extra,
            })
            .build();
        let scratch = app(&format!("cfg-{extra}"), &entry);
        let runtimes = runtimes();
        let report = pack_with(&scratch, &runtimes, "dist/app.exe").unwrap();
        assert!(report.starts_runtime);
        let product = read(&scratch.path("dist/app.exe"));

        let original = PeFile::parse(&entry).unwrap();
        let table = original
            .load_config()
            .unwrap()
            .unwrap()
            .guard_cf_functions()
            .unwrap();
        assert_eq!(table.stride(), stride);
        assert_table_adds_the_runtime_start(&entry, &product);
    }
}

#[test]
fn an_entry_without_guard_cf_keeps_its_metadata() {
    let entry = Pe::exe().build();
    let scratch = app("cfg-none", &entry);
    let runtimes = runtimes();
    pack_with(&scratch, &runtimes, "dist/app.exe").unwrap();
    let product = read(&scratch.path("dist/app.exe"));

    let original = PeFile::parse(&entry).unwrap();
    let pe = PeFile::parse(&product).unwrap();
    assert_eq!(
        pe.optional_header().dll_characteristics,
        original.optional_header().dll_characteristics
    );
    assert!(
        !pe.optional_header()
            .dll_characteristics
            .contains(DllCharacteristics::GUARD_CF)
    );
    assert!(pe.load_config().unwrap().is_none());
    let added = pe.sections().last().unwrap();
    assert_eq!(
        added.virtual_size,
        RUNTIME_CODE_OFFSET + u32::try_from(CODE.len()).unwrap(),
        "a product without CFG has no table"
    );
}

#[test]
fn a_guarded_entry_without_usable_metadata_is_rejected() {
    let cases = [
        (
            Pe::exe().guard_cf(GuardCf::NoLoadConfig).build(),
            "no load configuration",
        ),
        (
            Pe::exe().guard_cf(GuardCf::OutOfRange).build(),
            "unreadable",
        ),
        (
            Pe::exe().guard_cf(GuardCf::NoTable).build(),
            "has no Control Flow Guard function table",
        ),
        (
            Pe::exe().guard_cf(GuardCf::NoFlags).build(),
            "does not record GuardFlags",
        ),
    ];
    for (index, (entry, expected)) in cases.into_iter().enumerate() {
        let scratch = app(&format!("cfg-reject-{index}"), &entry);
        let runtimes = runtimes();
        let problems = assert_rejects(pack_with(&scratch, &runtimes, "dist/app.exe"), "guard-cfg");
        let text = messages(&problems);
        assert!(text.contains(expected), "{text}");
        assert!(
            !scratch.path("dist/app.exe").exists(),
            "the rejected input produced a product"
        );
    }
}

fn pack_sample(scratch: &Scratch, exe: &Path) -> Vec<u8> {
    let manifest = format!("entry = {:?}\nfiles = [\".\"]\n", exe.to_str().unwrap());
    let manifest = scratch.write("run/velamen.toml", manifest.as_bytes());
    let out = scratch.path("run/dist").join(exe.file_name().unwrap());
    let runtimes = runtimes();
    velamen_pack::pack(&manifest, &out, &runtimes.get(), None).unwrap();
    read(&out)
}

#[test]
#[ignore = "needs the built x64 Avalonia sample: cargo xtask samples build --arch x64 --sample avalonia --dotnet 10"]
fn the_guarded_avalonia_sample_gets_a_function_table() {
    let exe =
        velamen_testkit::samples::require("x64/avalonia/net10.0/singlefile-scd/AvaloniaProbe.exe");
    let entry = fs::read(&exe).unwrap();
    assert!(
        PeFile::parse(&entry)
            .unwrap()
            .optional_header()
            .dll_characteristics
            .contains(DllCharacteristics::GUARD_CF),
        "the sample's entry must request CFG"
    );
    let scratch = Scratch::new("cfg-sample");
    let product = pack_sample(&scratch, &exe);
    assert_table_adds_the_runtime_start(&entry, &product);
}
