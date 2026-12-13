use std::fs::File;
use std::io::{self, Cursor};
use std::ops::Range;

use velamen_format::MAX_FILE_LEN;
use velamen_pack::dotnet::{AppModel, Extraction};
use velamen_pack::{
    Arch, ErrorCategory, FileClass, ImportTarget, InspectError, ProductError, Subsystem, inspect,
    inspect_reader, locate,
};
use velamen_testkit::Scratch;
use velamen_testkit::pe::{ARM64, OPTIONAL_HEADER, Pe, Sym};

use crate::common::{OwnedRuntimes, PIECE, Recorder, manifest, pack, pack_with, pattern, read};
use crate::dotnet::{SCD_CONFIG, SIGNATURE, bundle_onto};

/// A bundled file the inspection must leave unread.
const BUNDLED_LEN: usize = 4 << 20;
/// A package data file of which only the `MZ` check is read.
const DATA_LEN: usize = (8 << 20) + 12_345;

/// The entry carries its bundle marker in its image, as a real apphost does.
fn product(name: &str) -> (Scratch, Vec<u8>) {
    let scratch = Scratch::new(name);
    let image = Pe::exe().data(&[&[0; 8][..], &SIGNATURE].concat()).build();
    let bundled = pattern(BUNDLED_LEN, 7);
    let entry = bundle_onto(
        image,
        6,
        0,
        &[
            ("big.dll", 1, &bundled),
            ("app.runtimeconfig.json", 4, SCD_CONFIG),
        ],
    );
    scratch.write("app/app.exe", &entry);
    scratch.write("app/lib.dll", &Pe::dll().exports(&["f"]).build());
    scratch.write("app/data/big.bin", &pattern(DATA_LEN, 5));
    scratch.write("app/tools/helper.exe", &Pe::exe().build());
    manifest(&scratch, "app.exe", &["."]);
    pack(&scratch).unwrap();
    let bytes = read(&scratch.path("dist/app.exe"));
    (scratch, bytes)
}

fn read_within(reads: &[Range<u64>], range: &Range<u64>) -> u64 {
    reads
        .iter()
        .map(|read| {
            read.end
                .min(range.end)
                .saturating_sub(read.start.max(range.start))
        })
        .sum()
}

#[test]
fn reads_metadata_and_the_mz_check_of_data_files() {
    let (scratch, bytes) = product("inspect-reads");
    let mut file = Recorder::new(File::open(scratch.path("dist/app.exe")).unwrap());
    let inspection = inspect_reader(&mut file, bytes.len() as u64, "app.exe").unwrap();
    assert_eq!(inspection.problems, []);
    let in_memory = inspect(&bytes, "app.exe").unwrap();
    assert_eq!(
        serde_json::to_value(&inspection).unwrap(),
        serde_json::to_value(&in_memory).unwrap()
    );

    let dotnet = inspection.dotnet.as_ref().unwrap();
    assert_eq!(dotnet.model, AppModel::SingleFile);
    assert_eq!(dotnet.extraction, Some(Extraction::No));
    assert_eq!(dotnet.major_version, Some(10));
    let class = |path: &str| {
        let file = inspection.files.iter().find(|f| f.path == path).unwrap();
        (file.class, file.module)
    };
    assert_eq!(class("lib.dll"), (FileClass::Native { dll: true }, true));
    assert_eq!(class(r"data\big.bin"), (FileClass::Data, false));
    assert_eq!(
        class(r"tools\helper.exe"),
        (FileClass::Native { dll: false }, false)
    );

    let located = locate(&bytes).unwrap();
    let package = located.descriptor.package_offset;
    let entry = velamen_format::Package::parse(located.package)
        .unwrap()
        .index()
        .entries()
        .find(|e| String::from_utf16_lossy(&e.path()) == r"data\big.bin")
        .unwrap();
    let data = entry.data_range().unwrap();
    let data = package + data.start..package + data.end;
    assert_eq!(read_within(&file.reads, &data), 2);
    assert!(
        file.reads
            .iter()
            .any(|r| *r == (data.start..data.start + 2))
    );
    let bundled = dotnet.bundle.as_ref().unwrap().entries[0].stored_range();
    assert_eq!(bundled.end - bundled.start, BUNDLED_LEN as u64);
    assert_eq!(read_within(&file.reads, &bundled), 0);
    // No buffer as large as either: the image, the index and the modules are small.
    assert!(file.largest <= PIECE, "{}", file.largest);
    assert!(
        file.bytes_read() < (BUNDLED_LEN / 8) as u64,
        "{}",
        file.bytes_read()
    );
}

/// Import redirection is an x64 extension, so its absence on ARM64 is no problem.
#[test]
fn arm64_products_have_no_problems() {
    let scratch = Scratch::new("inspect-arm64");
    scratch.write("app/app.exe", &Pe::exe().machine(ARM64).build());
    manifest(&scratch, "app.exe", &["."]);
    pack_with(&scratch, &OwnedRuntimes::runtime(), "dist/app.exe").unwrap();
    let inspection = inspect(&read(&scratch.path("dist/app.exe")), "app.exe").unwrap();
    assert_eq!(inspection.architecture, Arch::Arm64);
    assert_eq!(inspection.problems, []);
}

#[test]
fn rejects_products_at_the_size_limit_before_reading() {
    for len in [MAX_FILE_LEN, u64::MAX] {
        let mut source = Recorder::new(Cursor::new(Vec::new()));
        let error = inspect_reader(&mut source, len, "app.exe").unwrap_err();
        assert!(
            matches!(error, InspectError::Product(ProductError::TooLarge)),
            "{error}"
        );
        assert_eq!(error.category(), ErrorCategory::Input);
        assert_eq!(error.to_string(), "the file reaches the 4 GiB limit");
        assert!(source.reads.is_empty() && source.seeks == 0);
    }
}

#[test]
fn truncated_products_are_input_errors_and_files_that_shrink_io_errors() {
    let (_scratch, bytes) = product("inspect-truncated");
    let located = locate(&bytes).unwrap();
    let package = usize::try_from(located.descriptor.package_offset).unwrap();

    // Cut inside the package: the descriptor places it past the end.
    let cut = &bytes[..package + 100];
    let error = inspect_reader(Cursor::new(cut), cut.len() as u64, "app.exe").unwrap_err();
    assert!(
        matches!(
            error,
            InspectError::Product(ProductError::PackageOutsideFile)
        ),
        "{error}"
    );
    assert_eq!(error.category(), ErrorCategory::Input);

    // A file shorter than its opened length changed while it was read, wherever it ends.
    let inspection = inspect(&bytes, "app.exe").unwrap();
    let manifest = inspection.dotnet.unwrap().bundle.unwrap().header_offset;
    let manifest = usize::try_from(manifest).unwrap();
    let record = usize::try_from(located.section.raw_range().unwrap().start).unwrap();
    let module = velamen_format::Package::parse(located.package)
        .unwrap()
        .index()
        .entries()
        .find(|e| String::from_utf16_lossy(&e.path()) == "lib.dll")
        .unwrap()
        .data_range()
        .unwrap();
    let module = package + usize::try_from(module.start).unwrap();
    for end in [
        100,
        0x500,
        manifest + 10,
        record + 40,
        package + 100,
        module + 100,
    ] {
        let error =
            inspect_reader(Cursor::new(&bytes[..end]), bytes.len() as u64, "app.exe").unwrap_err();
        let InspectError::Io(io) = &error else {
            panic!("{end:#x}: {error}");
        };
        assert_eq!(io.kind(), io::ErrorKind::UnexpectedEof, "{end:#x}");
        assert_eq!(error.category(), ErrorCategory::Usage);
    }
}

/// Even when a .NET sidecar file is named after the entry.
#[test]
fn imports_find_the_entry_by_the_product_name() {
    let scratch = Scratch::new("inspect-renamed");
    scratch.write("app/app.exe", &Pe::exe().build());
    scratch.write("app/app.runtimeconfig.json", SCD_CONFIG);
    scratch.write(
        "app/plugin.dll",
        &Pe::dll().import("app.exe", &[Sym::Name("host")]).build(),
    );
    manifest(&scratch, "app.exe", &["."]);
    pack(&scratch).unwrap();
    let product = read(&scratch.path("dist/app.exe"));
    let target = |name: &str| {
        let inspection = inspect(&product, name).unwrap();
        let plugin = inspection.modules.iter().find(|m| m.path == "plugin.dll");
        plugin.unwrap().imports[0].target.clone()
    };
    assert_eq!(target("app.exe"), ImportTarget::Entry);
    assert_eq!(target("other.exe"), ImportTarget::Missing);
}

/// `pack` writes only GUI and console products.
#[test]
fn other_subsystems_are_reported_by_value() {
    let scratch = Scratch::new("inspect-subsystem");
    scratch.write("app/app.exe", &Pe::exe().build());
    manifest(&scratch, "app.exe", &["."]);
    pack(&scratch).unwrap();
    let mut product = read(&scratch.path("dist/app.exe"));
    let subsystem = |product: &[u8]| inspect(product, "app.exe").unwrap().subsystem;
    assert_eq!(subsystem(&product), Subsystem::Console);

    product[OPTIONAL_HEADER + 68..OPTIONAL_HEADER + 70].copy_from_slice(&10_u16.to_le_bytes());
    let other = subsystem(&product);
    assert_eq!(other, Subsystem::Other(10));
    assert_eq!(other.to_string(), "subsystem 10");
    assert_eq!(serde_json::to_value(other).unwrap(), 10);
    assert_eq!(serde_json::to_value(Subsystem::Console).unwrap(), "console");
}
