use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Cursor};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use velamen_format::{DATA_ALIGNMENT, Package, descriptor_flags};
use velamen_pack::{
    Arch, DESCRIPTOR_SECTION, ErrorCategory, Finding, InspectError, Mismatch, PackError, PackMode,
    PackReport, ProductError, RUNTIME_CODE_OFFSET, Runtimes, SelfCheckError, Warning,
    encode_runtime_image, inspect, locate, verify_reader,
};
use velamen_pe::write::checksum;
use velamen_pe::{DirectoryIndex, PeFile, SectionCharacteristics};
use velamen_testkit::Scratch;
use velamen_testkit::pe::{ARM64, FILE_HEADER, OPTIONAL_HEADER, Pe, sign};

use crate::common::{
    OwnedRuntimes, STAND_IN_CODE, STAND_IN_ENTRY, manifest, pack, pack_with, read, rejection,
    runtime_image,
};
use crate::dotnet::{SCD_CONFIG, bundle_onto};

fn app(name: &str, entry: &[u8]) -> Scratch {
    let scratch = Scratch::new(name);
    scratch.write("app/app.exe", entry);
    scratch.write("app/lib.dll", &Pe::dll().exports(&["f"]).build());
    scratch.write("app/data/中文.txt", "数据".as_bytes());
    scratch.write("app/data/empty.bin", b"");
    scratch.dir("app/data/empty dir");
    manifest(&scratch, "app.exe", &["."]);
    scratch
}

/// Only `pack`'s own temporaries count: other processes, such as a scanner, may create
/// short-lived entries there.
fn assert_no_temporary_leftovers(scratch: &Scratch) {
    let leftovers =
        velamen_testkit::pack_temp::leftovers(&scratch.path("dist"), OsStr::new("app.exe"));
    assert!(
        leftovers.is_empty(),
        "pack left temporary files behind: {leftovers:?}"
    );
}

/// Security software may briefly rename a freshly written file to inspect it, so that it is
/// not found for a moment; only that transient `NotFound` is retried, until a short deadline.
fn retry_transient<T, E>(
    is_transient: impl Fn(&E) -> bool,
    mut operation: impl FnMut() -> Result<T, E>,
) -> Result<T, E> {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match operation() {
            Err(error) if is_transient(&error) && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(1));
            }
            result => return result,
        }
    }
}

fn not_found(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
}

fn read_settled(path: &Path) -> Vec<u8> {
    retry_transient(not_found, || fs::read(path)).expect("reading the output failed")
}

fn remove_settled(path: &Path) {
    retry_transient(not_found, || fs::remove_file(path)).expect("removing the input failed");
}

fn pack_settled(scratch: &Scratch) -> Result<PackReport, PackError> {
    let is_transient = |error: &PackError| match error {
        PackError::Io { error, .. } | PackError::Read(error) => not_found(error),
        _ => false,
    };
    retry_transient(is_transient, || pack(scratch))
}

fn assert_same_except(product: &[u8], entry: &[u8], allowed: &[std::ops::Range<usize>]) {
    for (offset, (a, b)) in product.iter().zip(entry).enumerate() {
        if a != b {
            assert!(
                allowed.iter().any(|r| r.contains(&offset)),
                "byte {offset:#x} changed"
            );
        }
    }
}

#[test]
fn keeps_original_offsets_and_appends_section_and_package() {
    let entry = Pe::exe().overlay(b"overlay data read by the app").build();
    let scratch = app("layout", &entry);
    let report = pack(&scratch).unwrap();
    let product = read(&scratch.path("dist/app.exe"));
    assert_eq!(report.product_len, product.len() as u64);

    let original = PeFile::parse(&entry).unwrap();
    let pe = PeFile::parse(&product).unwrap();
    pe.validate_layout().unwrap();
    let sections: Vec<_> = pe.sections().collect();
    assert_eq!(sections.len(), 2);
    assert_eq!(sections[0], original.sections().next().unwrap());
    let added = sections[1];
    assert_eq!(added.name, DESCRIPTOR_SECTION);
    assert!(added.characteristics.contains(SectionCharacteristics::READ));
    assert!(
        !added
            .characteristics
            .contains(SectionCharacteristics::WRITE)
    );
    assert!(
        !added
            .characteristics
            .contains(SectionCharacteristics::EXECUTE)
    );
    assert!(added.pointer_to_raw_data as usize >= entry.len());
    assert_eq!(added.virtual_address % 0x1000, 0);
    let (old, new) = (original.optional_header(), pe.optional_header());
    assert_eq!(
        new.size_of_initialized_data,
        old.size_of_initialized_data + added.size_of_raw_data
    );
    assert_eq!(new.size_of_code, old.size_of_code);
    assert_eq!(new.address_of_entry_point, old.address_of_entry_point);
    assert!(new.size_of_image >= added.virtual_address + added.virtual_size);

    let section_table_end = PeFile::parse(&entry)
        .unwrap()
        .header_offsets()
        .section_table_end;
    let allowed = [
        FILE_HEADER + 2..FILE_HEADER + 4,
        OPTIONAL_HEADER + 8..OPTIONAL_HEADER + 12,
        OPTIONAL_HEADER + 56..OPTIONAL_HEADER + 60,
        section_table_end..section_table_end + 40,
    ];
    assert_same_except(&product, &entry, &allowed);
    assert_eq!(
        &product[entry.len() - 28..entry.len()],
        b"overlay data read by the app"
    );

    let located = locate(&product).unwrap();
    assert_eq!(located.descriptor.package_offset % DATA_ALIGNMENT, 0);
    assert_eq!(
        located.descriptor.flags & descriptor_flags::RUNTIME_ENTRY,
        0
    );
    assert_eq!(
        located.descriptor.original_entry_point,
        old.address_of_entry_point
    );
    let package = Package::parse(located.package).unwrap();
    assert_eq!(package.verify_contents(), []);
    located
        .descriptor
        .check_package(package.index().header())
        .unwrap();
    let paths: Vec<String> = package
        .index()
        .entries()
        .map(|e| String::from_utf16_lossy(&e.path()))
        .collect();
    assert_eq!(
        paths,
        [
            "data",
            "lib.dll",
            r"data\empty dir",
            r"data\empty.bin",
            r"data\中文.txt"
        ]
    );
    let module = package
        .index()
        .entries()
        .find(velamen_format::Entry::is_module)
        .map(|e| String::from_utf16_lossy(&e.path()));
    assert_eq!(module.as_deref(), Some("lib.dll"));
}

#[test]
fn inputs_are_not_modified() {
    let entry = Pe::exe().build();
    let scratch = app("inputs", &entry);
    let inputs =
        || ["app/app.exe", "app/lib.dll", "app/data/中文.txt"].map(|p| read(&scratch.path(p)));
    let before = inputs();
    pack(&scratch).unwrap();
    assert_eq!(inputs(), before);
}

#[test]
fn identical_inputs_give_identical_products() {
    let scratch = app("reproducible", &Pe::exe().build());
    let runtimes = OwnedRuntimes::LayoutOnly;
    pack_with(&scratch, &runtimes, "one/app.exe").unwrap();
    pack_with(&scratch, &runtimes, "two/app.exe").unwrap();
    assert_eq!(
        read(&scratch.path("one/app.exe")),
        read(&scratch.path("two/app.exe"))
    );
}

#[test]
fn times_after_the_latest_time_do_not_change_the_product() {
    let scratch = app("latest-time", &Pe::exe().build());
    let runtimes = OwnedRuntimes::LayoutOnly;
    let latest = SystemTime::now() - Duration::from_secs(3600);
    let pack_into = |out: &str| {
        let path = scratch.path(out);
        velamen_pack::pack(
            &scratch.path("velamen.toml"),
            &path,
            &runtimes.get(),
            Some(latest),
        )
        .unwrap();
        read(&path)
    };
    let set_modified = |time| {
        let file = File::options()
            .write(true)
            .open(scratch.path("app/lib.dll"));
        file.unwrap().set_modified(time).unwrap();
    };
    let product = pack_into("one/app.exe");
    set_modified(SystemTime::now() + Duration::from_secs(3600));
    assert_eq!(pack_into("two/app.exe"), product);
    set_modified(latest - Duration::from_secs(1));
    assert_ne!(pack_into("three/app.exe"), product);
}

/// Each entry keeps its creation and last write times; a creation time after the latest time
/// is recorded as it, as a last write time is.
#[cfg(windows)]
#[test]
fn creation_times_are_recorded_up_to_the_latest_time() {
    use std::fs::FileTimes;
    use std::os::windows::fs::{FileTimesExt as _, OpenOptionsExt as _};

    use velamen_format::Lookup;

    const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const UNIX_EPOCH_FILETIME: u64 = 116_444_736_000_000_000;
    let filetime = |time: SystemTime| {
        let since = time.duration_since(SystemTime::UNIX_EPOCH).unwrap();
        UNIX_EPOCH_FILETIME + u64::try_from(since.as_nanos() / 100).unwrap()
    };
    let scratch = app("creation-times", &Pe::exe().build());
    let runtimes = OwnedRuntimes::LayoutOnly;
    let created = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
    let written = created + Duration::from_secs(3600);
    let latest = written + Duration::from_secs(3600);
    let stamp = |path: &str, created: SystemTime| {
        File::options()
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(scratch.path(path))
            .unwrap()
            .set_times(FileTimes::new().set_created(created).set_modified(written))
            .unwrap();
    };
    let pack_into = |out: &str| {
        let path = scratch.path(out);
        velamen_pack::pack(
            &scratch.path("velamen.toml"),
            &path,
            &runtimes.get(),
            Some(latest),
        )
        .unwrap();
        read(&path)
    };
    for path in ["app/data/中文.txt", "app/data"] {
        stamp(path, created);
    }
    let product = pack_into("one/app.exe");
    let package = Package::parse(locate(&product).unwrap().package).unwrap();
    for path in ["data", r"data\中文.txt"] {
        let Lookup::Entry(entry) = package.index().find(&velamen_testkit::utf16(path)) else {
            panic!("{path}: missing from the package");
        };
        assert_eq!(
            (entry.creation_time(), entry.last_write_time()),
            (filetime(created), filetime(written)),
            "{path}"
        );
    }

    stamp("app/data/中文.txt", latest + Duration::from_secs(1));
    let later = pack_into("two/app.exe");
    assert_ne!(later, product);
    stamp("app/data/中文.txt", latest + Duration::from_secs(3600));
    assert_eq!(pack_into("three/app.exe"), later);
}

#[test]
fn removes_the_signature_and_survives_re_signing() {
    let unsigned = Pe::exe().build();
    let mut signed = unsigned.clone();
    sign(&mut signed, SIGNATURE);
    let scratch = app("signed", &signed);
    let report = pack(&scratch).unwrap();
    assert!(report.warnings.contains(&Warning::SignatureRemoved));
    let product = read(&scratch.path("dist/app.exe"));
    let pe = PeFile::parse(&product).unwrap();
    assert!(pe.directory(DirectoryIndex::Security).is_none());
    let security = SECURITY_DIRECTORY;
    let section_table_end = PeFile::parse(&unsigned)
        .unwrap()
        .header_offsets()
        .section_table_end;
    let allowed = [
        FILE_HEADER + 2..FILE_HEADER + 4,
        OPTIONAL_HEADER + 8..OPTIONAL_HEADER + 12,
        OPTIONAL_HEADER + 56..OPTIONAL_HEADER + 60,
        security..security + 8,
        section_table_end..section_table_end + 40,
    ];
    assert_same_except(&product, &unsigned, &allowed);
    assert!(!product.windows(SIGNATURE.len()).any(|w| w == SIGNATURE));

    let mut resigned = product;
    sign(&mut resigned, SIGNATURE);
    let located = locate(&resigned).unwrap();
    let package = Package::parse(located.package).unwrap();
    assert_eq!(package.verify_contents(), []);
    let inspection = inspect(&resigned, "app.exe").unwrap();
    assert!(inspection.signed);
    assert_eq!(inspection.problems, []);
    // The flipped data byte is inside the signed range.
    let mut tampered = resigned.clone();
    let data = usize::try_from(located.descriptor.package_offset).unwrap() + 0x1_0000;
    tampered[data] ^= 1;
    let located = locate(&tampered).unwrap();
    let package = Package::parse(located.package).unwrap();
    assert_ne!(package.verify_contents(), []);
}

const SIGNATURE: &[u8] = b"PKCS7 signature stand-in";

const SECURITY_DIRECTORY: usize = OPTIONAL_HEADER + 112 + 8 * 4;

fn put_u32(bytes: &mut [u8], at: usize, value: usize) {
    bytes[at..at + 4].copy_from_slice(&u32::try_from(value).unwrap().to_le_bytes());
}

#[test]
fn malformed_entry_layout_never_replaces_the_output() {
    let entry = Pe::exe().build();
    let original = PeFile::parse(&entry).unwrap();
    let size = original.optional_header().size_of_image as usize;
    let end = original.end_of_image_data();
    let mut overlaps = entry.clone();
    sign(&mut overlaps, SIGNATURE);
    // Move the otherwise genuine certificate record across the last eight section bytes.
    overlaps.copy_within(end.., end - 8);
    overlaps.truncate(overlaps.len() - 8);
    put_u32(&mut overlaps, SECURITY_DIRECTORY, end - 8);
    let bad_entry_point = |rva| {
        let mut broken = entry.clone();
        put_u32(&mut broken, OPTIONAL_HEADER + 16, rva);
        broken
    };
    let scratch = app("malformed-entry-layout", &entry);
    let output = "dist/app.exe";
    scratch.write(output, b"previous product");
    for (bytes, reason) in [
        (overlaps, "certificate table overlaps"),
        (bad_entry_point(size), "AddressOfEntryPoint"),
        (bad_entry_point(size + 0x10000), "AddressOfEntryPoint"),
    ] {
        scratch.write("app/app.exe", &bytes);
        let problems = rejection(pack(&scratch));
        assert!(
            problems.iter().any(|p| {
                let message = p.to_string();
                message.contains("app.exe") && message.contains(reason)
            }),
            "{problems:?}"
        );
        assert_eq!(read(&scratch.path(output)), b"previous product");
    }
}

#[test]
fn updates_a_present_checksum() {
    let scratch = app("checksum", &Pe::exe().checksum(0x1234).build());
    pack(&scratch).unwrap();
    let product = read(&scratch.path("dist/app.exe"));
    let stored = PeFile::parse(&product).unwrap().optional_header().check_sum;
    assert_eq!(stored, checksum(&product, OPTIONAL_HEADER + 64));
    assert_ne!(stored, 0x1234);

    let scratch = app("no-checksum", &Pe::exe().build());
    pack(&scratch).unwrap();
    let product = read(&scratch.path("dist/app.exe"));
    assert_eq!(
        PeFile::parse(&product).unwrap().optional_header().check_sum,
        0
    );
}

#[test]
fn runtime_code_and_entry_redirection() {
    let entry = Pe::exe().build();
    let scratch = app("runtime-entry", &entry);
    let runtimes = OwnedRuntimes::runtime();
    pack_with(&scratch, &runtimes, "dist/app.exe").unwrap();
    let product = read(&scratch.path("dist/app.exe"));
    let pe = PeFile::parse(&product).unwrap();
    let added = pe.sections().last().unwrap();
    assert!(added.characteristics.contains(SectionCharacteristics::CODE));
    assert!(
        added
            .characteristics
            .contains(SectionCharacteristics::EXECUTE)
    );
    assert!(
        !added
            .characteristics
            .contains(SectionCharacteristics::WRITE)
    );
    let located = locate(&product).unwrap();
    let descriptor = located.descriptor;
    assert_eq!(descriptor.flags, descriptor_flags::RUNTIME_ENTRY);
    assert_eq!(
        descriptor.runtime_rva,
        added.virtual_address + RUNTIME_CODE_OFFSET
    );
    assert_eq!(located.runtime_code, STAND_IN_CODE);
    let header = pe.optional_header();
    assert_eq!(
        header.address_of_entry_point,
        descriptor.runtime_rva + STAND_IN_ENTRY
    );
    let original = PeFile::parse(&entry).unwrap();
    assert_eq!(
        descriptor.original_entry_point,
        original.optional_header().address_of_entry_point
    );
    assert_eq!(
        header.size_of_code,
        original.optional_header().size_of_code + added.size_of_raw_data
    );
    assert_eq!(
        pe.rva_to_offset(descriptor.runtime_rva),
        Some(added.pointer_to_raw_data as usize + RUNTIME_CODE_OFFSET as usize)
    );
}

fn assert_refused(product: &[u8], expected: ProductError) {
    assert_eq!(locate(product).unwrap_err(), expected);
    let error = inspect(product, "app.exe").unwrap_err();
    assert!(
        matches!(error, InspectError::Product(error) if error == expected),
        "{error}"
    );
    assert_eq!(error.category(), ErrorCategory::Input);
    let report = verify_reader(Cursor::new(product), product.len() as u64).unwrap();
    assert!(!report.ok);
    assert_eq!(report.findings, [Finding::Product(expected)]);
}

#[test]
fn the_entry_point_must_agree_with_the_descriptor() {
    let entry_point = OPTIONAL_HEADER + 16;
    // A layout-only product starts as the entry EXE; anywhere else contradicts it.
    let scratch = app("entry-layout-only", &Pe::exe().build());
    pack(&scratch).unwrap();
    let product = read(&scratch.path("dist/app.exe"));
    let original = locate(&product).unwrap().descriptor.original_entry_point as usize;
    let mut moved = product;
    put_u32(&mut moved, entry_point, original + 1);
    assert_refused(&moved, ProductError::EntryPointMismatch);

    // A product with a runtime entry starts in its runtime code, mapped executable and
    // read-only; the flag alone does not make it start the runtime.
    let scratch = app("entry-runtime", &Pe::exe().build());
    let runtimes = OwnedRuntimes::runtime();
    pack_with(&scratch, &runtimes, "dist/app.exe").unwrap();
    let product = read(&scratch.path("dist/app.exe"));
    let located = locate(&product).unwrap();
    let descriptor = located.descriptor;
    let code_end = (descriptor.runtime_rva + descriptor.runtime_len) as usize;
    for at in [original, code_end, descriptor.runtime_rva as usize - 1] {
        let mut moved = product.clone();
        put_u32(&mut moved, entry_point, at);
        assert_refused(&moved, ProductError::EntryPointMismatch);
    }
    let characteristics = located.pe.header_offsets().section_table_end - 4;
    let added = located.section.characteristics;
    for access in [
        added.0 | SectionCharacteristics::WRITE.0,
        added.0 & !SectionCharacteristics::EXECUTE.0,
    ] {
        let mut changed = product.clone();
        put_u32(&mut changed, characteristics, access as usize);
        assert_refused(&changed, ProductError::RuntimeNotExecutable);
    }
}

#[test]
fn failures_leave_existing_output_alone() {
    let scratch = app("atomic", &Pe::exe().build());
    let target = scratch.write("dist/app.exe", b"previous product");
    scratch.write("app/arm.dll", &Pe::dll().hybrid().build());
    assert!(matches!(
        pack_settled(&scratch),
        Err(PackError::Rejected { .. })
    ));
    assert_eq!(read_settled(&target), b"previous product");
    assert_no_temporary_leftovers(&scratch);

    remove_settled(&scratch.path("app/arm.dll"));
    pack_settled(&scratch).unwrap();
    assert!(locate(&read_settled(&target)).is_ok());
    assert_no_temporary_leftovers(&scratch);
}

#[test]
fn bundles_that_reach_into_the_removed_signature_are_not_published() {
    // The bundled runtimeconfig.json runs on to the end of the signed entry, into the
    // certificate table that the product leaves out.
    let name = "app.runtimeconfig.json";
    let bundled = bundle_onto(Pe::exe().build(), 6, 0, &[(name, 4, SCD_CONFIG)]);
    let record = bundled.len() - (8 * 3 + 1 + 1 + name.len());
    let mut entry = bundled;
    sign(&mut entry, SIGNATURE);
    let offset = u64::from_le_bytes(*entry[record..].first_chunk().unwrap());
    let size = entry.len() as u64 - offset;
    entry[record + 8..record + 16].copy_from_slice(&size.to_le_bytes());
    let scratch = app("bundle-into-signature", &entry);
    let target = scratch.write("dist/app.exe", b"previous product");

    let error = pack(&scratch).unwrap_err();
    assert!(
        matches!(
            &error,
            PackError::SelfCheck(SelfCheckError::Mismatch(Mismatch::BundleEntry(path)))
                if path == name
        ),
        "{error}"
    );
    assert_eq!(
        error.to_string(),
        format!(
            "the generated product failed its check and was discarded: bundle entry {name} \
             differs from the input"
        )
    );
    assert_eq!(error.category(), ErrorCategory::Input);
    assert_eq!(read(&target), b"previous product");
    assert_no_temporary_leftovers(&scratch);
}

#[test]
fn force_integrity_is_reported() {
    let scratch = app("integrity", &Pe::exe().force_integrity().build());
    let report = pack(&scratch).unwrap();
    assert!(report.warnings.contains(&Warning::ForceIntegrity));
}

#[test]
fn arm64_products() {
    let entry = Pe::exe().machine(ARM64).build();
    let scratch = Scratch::new("arm64");
    scratch.write("app/app.exe", &entry);
    scratch.write(
        "app/lib.dll",
        &Pe::dll().machine(ARM64).exports(&["f"]).build(),
    );
    manifest(&scratch, "app.exe", &["."]);
    let report = pack(&scratch).unwrap();
    assert_eq!(report.architecture, Arch::Arm64);
    let product = read(&scratch.path("dist/app.exe"));
    let located = locate(&product).unwrap();
    assert_eq!(located.descriptor.machine, ARM64);
    let x64_only = runtime_image(Arch::X64);
    let wrong = PackMode::Runtime(Runtimes {
        x64: None,
        arm64: Some(&x64_only),
    });
    assert!(matches!(
        velamen_pack::pack(
            &scratch.path("velamen.toml"),
            &scratch.path("x.exe"),
            &wrong,
            None
        ),
        Err(PackError::RuntimeArchitecture { .. })
    ));
}

#[test]
fn products_need_a_runtime_that_starts() {
    let scratch = app("no-runtime", &Pe::exe().build());
    let target = scratch.write("dist/app.exe", b"previous product");
    let pack_into = |runtimes: Runtimes<'_>| {
        velamen_pack::pack(
            &scratch.path("velamen.toml"),
            &target,
            &PackMode::Runtime(runtimes),
            None,
        )
    };
    let missing = pack_into(Runtimes::default()).unwrap_err();
    assert!(matches!(missing, PackError::RuntimeMissing(Arch::X64)));
    assert_eq!(missing.category(), ErrorCategory::Usage);
    // An empty image, and one with code but no entry, would not start.
    for code in [&[][..], STAND_IN_CODE] {
        let image = encode_runtime_image(Arch::X64, None, None, code).unwrap();
        let error = pack_into(Runtimes {
            x64: Some(&image),
            arm64: None,
        })
        .unwrap_err();
        assert!(matches!(error, PackError::RuntimeWithoutEntry(Arch::X64)));
        assert_eq!(error.category(), ErrorCategory::Usage);
    }
    assert_eq!(read(&target), b"previous product");
    assert_no_temporary_leftovers(&scratch);
}

#[test]
fn development_runtime_files() {
    let scratch = app("runtime-file", &Pe::exe().build());
    let target = scratch.write("dist/app.exe", b"previous product");
    let file = scratch.path("runtime.bin");
    let pack_file = |path: &Path| {
        velamen_pack::pack(
            &scratch.path("velamen.toml"),
            &target,
            &PackMode::RuntimeFile(path),
            None,
        )
    };
    let pack_image = |image: &[u8]| {
        fs::write(&file, image).unwrap();
        pack_file(&file).unwrap_err()
    };
    let error = pack_image(&runtime_image(Arch::Arm64));
    assert!(
        matches!(
            error,
            PackError::RuntimeArchitecture {
                runtime: Arch::Arm64,
                entry: Arch::X64
            }
        ),
        "{error:?}"
    );
    let no_entry = encode_runtime_image(Arch::X64, None, None, STAND_IN_CODE).unwrap();
    let error = pack_image(&no_entry);
    assert!(matches!(error, PackError::RuntimeWithoutEntry(Arch::X64)));
    let error = pack_image(b"junk");
    assert!(
        matches!(&error, PackError::RuntimeFileInvalid { path, .. } if *path == file),
        "{error:?}"
    );
    let error = pack_file(&scratch.path("app")).unwrap_err();
    assert!(matches!(error, PackError::Io { .. }), "{error:?}");
    assert_eq!(error.category(), ErrorCategory::Usage);
    assert_eq!(read(&target), b"previous product");

    fs::write(&file, runtime_image(Arch::X64)).unwrap();
    let report = pack_file(&file).unwrap();
    assert!(report.starts_runtime);
    assert_eq!(locate(&read(&target)).unwrap().runtime_code, STAND_IN_CODE);
}

#[test]
fn layout_only_and_runtime_products_report_differently() {
    let scratch = app("layout-only", &Pe::exe().build());
    let report = pack(&scratch).unwrap();
    assert!(!report.starts_runtime);
    assert!(report.warnings.contains(&Warning::LayoutOnly));
    let product = read(&scratch.path("dist/app.exe"));
    let descriptor = locate(&product).unwrap().descriptor;
    assert_eq!((descriptor.flags, descriptor.runtime_len), (0, 0));
    let inspection = inspect(&product, "app.exe").unwrap();
    assert!(!inspection.runtime.entry);
    assert_eq!(inspection.verified, None);
    assert_eq!(inspection.warnings, [Warning::LayoutOnly]);
    assert_eq!(inspection.problems, []);
    let json = serde_json::to_value(&inspection).unwrap();
    assert_eq!(json["runtime"]["entry"], false);
    assert_eq!(json["warnings"][0]["code"], "layout-only");

    let report = pack_with(&scratch, &OwnedRuntimes::runtime(), "runtime/app.exe").unwrap();
    assert!(report.starts_runtime);
    assert!(!report.warnings.contains(&Warning::LayoutOnly));
    let inspection = inspect(&read(&scratch.path("runtime/app.exe")), "app.exe").unwrap();
    assert!(inspection.runtime.entry);
    assert_eq!(inspection.verified, Some(true));
    assert_eq!(inspection.warnings, Vec::new());
}
