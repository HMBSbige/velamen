use velamen_pack::dotnet::{AppModel, Deployment, Extraction};
use velamen_pack::{Arch, FileClass, ImportTarget, ModuleKind, Warning, inspect};
use velamen_testkit::Scratch;
use velamen_testkit::pe::{I386, Pe, Sym};

use crate::common::{OwnedRuntimes, assert_rejects, manifest, pack, pack_with, read};

pub(crate) const SIGNATURE: [u8; 32] = [
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
];

pub(crate) const SCD_CONFIG: &[u8] = br#"{"runtimeOptions":{"tfm":"net10.0","includedFrameworks":[{"name":"Microsoft.NETCore.App","version":"10.0.15"}]}}"#;
const FDD_CONFIG: &[u8] = br#"{"runtimeOptions":{"tfm":"net11.0","framework":{"name":"Microsoft.NETCore.App","version":"11.0.0"}}}"#;

fn push_path(out: &mut Vec<u8>, path: &str) {
    out.push(u8::try_from(path.len()).unwrap());
    out.extend_from_slice(path.as_bytes());
}

fn single_file(version: u32, flags: u64, files: &[(&str, u8, &[u8])]) -> Vec<u8> {
    bundle_onto(Pe::exe().build(), version, flags, files)
}

/// The marker is where `image` holds the signature, as in a real apphost, or else starts
/// the overlay.
pub(crate) fn bundle_onto(
    image: Vec<u8>,
    version: u32,
    flags: u64,
    files: &[(&str, u8, &[u8])],
) -> Vec<u8> {
    let mut out = image;
    let found = out.windows(SIGNATURE.len()).position(|w| w == SIGNATURE);
    let marker = found.map_or_else(
        || {
            out.extend_from_slice(&[0; 8]);
            out.extend_from_slice(&SIGNATURE);
            out.len() - 40
        },
        |signature| signature - 8,
    );
    let mut offsets = Vec::new();
    for (_, _, data) in files {
        out.resize(out.len().next_multiple_of(16), 0);
        offsets.push(out.len() as u64);
        out.extend_from_slice(data);
    }
    let header = out.len() as u64;
    out[marker..marker + 8].copy_from_slice(&header.to_le_bytes());
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&i32::try_from(files.len()).unwrap().to_le_bytes());
    push_path(&mut out, "BUNDLEID01");
    for kind in [3_u8, 4] {
        let found = files.iter().zip(&offsets).find(|((_, t, _), _)| *t == kind);
        let (offset, size) = found.map_or((0, 0), |((_, _, d), &o)| (o, d.len() as u64));
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
    }
    out.extend_from_slice(&flags.to_le_bytes());
    for ((path, kind, data), offset) in files.iter().zip(&offsets) {
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&(data.len() as u64).to_le_bytes());
        out.extend_from_slice(&0_u64.to_le_bytes());
        out.push(*kind);
        push_path(&mut out, path);
    }
    out
}

fn app(name: &str, entry: &[u8]) -> Scratch {
    let scratch = Scratch::new(name);
    scratch.write("app/app.exe", entry);
    scratch.write("app/appsettings.json", b"{}");
    manifest(&scratch, "app.exe", &["."]);
    scratch
}

#[test]
fn single_file_without_extraction() {
    let assembly = Pe::dll().managed(true).machine(I386).build();
    let entry = single_file(
        6,
        0,
        &[
            ("app.dll", 1, &assembly),
            ("app.runtimeconfig.json", 4, SCD_CONFIG),
            ("app.deps.json", 3, b"{}"),
        ],
    );
    let scratch = app("single-file", &entry);
    scratch.write("app/libnative.dll", &Pe::dll().build());
    let report = pack(&scratch).unwrap();
    let dotnet = report.dotnet.unwrap();
    assert_eq!(dotnet.model, AppModel::SingleFile);
    assert_eq!(dotnet.extraction, Some(Extraction::No));
    assert_eq!(dotnet.major_version, Some(10));
    assert!(matches!(
        dotnet.deployment,
        Some(Deployment::SelfContained { ref frameworks }) if frameworks[0].version == "10.0.15"
    ));
    assert_eq!(dotnet.bundle.as_ref().unwrap().entries.len(), 3);
    assert!(
        !report
            .warnings
            .iter()
            .any(|w| matches!(w, Warning::SelfExtraction { .. }))
    );

    let product = read(&scratch.path("dist/app.exe"));
    let inspection = inspect(&product, "app.exe").unwrap();
    assert!(inspection.problems.is_empty(), "{:?}", inspection.problems);
    let seen = inspection.dotnet.unwrap();
    assert_eq!(seen.bundle, dotnet.bundle);
    assert_eq!(seen.extraction, Some(Extraction::No));
    let module = inspection
        .files
        .iter()
        .find(|f| f.path == "libnative.dll")
        .unwrap();
    assert!(module.module);
    assert_eq!(module.class, FileClass::Native { dll: true });
}

#[test]
fn single_file_extraction() {
    let native = Pe::dll().build();
    let entry = single_file(
        6,
        0,
        &[
            ("app.runtimeconfig.json", 4, FDD_CONFIG),
            ("libnative.dll", 2, &native),
        ],
    );
    let scratch = app("extract-native", &entry);
    let report = pack(&scratch).unwrap();
    let dotnet = report.dotnet.unwrap();
    assert_eq!(dotnet.extraction, Some(Extraction::Yes));
    assert_eq!(dotnet.major_version, Some(11));
    assert!(matches!(
        dotnet.deployment,
        Some(Deployment::FrameworkDependent { .. })
    ));
    assert!(
        report
            .warnings
            .contains(&Warning::SelfExtraction { all_content: false })
    );

    let entry = single_file(6, 1, &[("app.runtimeconfig.json", 4, SCD_CONFIG)]);
    let scratch = app("extract-all", &entry);
    let report = pack(&scratch).unwrap();
    assert!(
        report
            .warnings
            .contains(&Warning::SelfExtraction { all_content: true })
    );
}

#[test]
fn unknown_bundle_format_is_undetermined_not_fatal() {
    let entry = single_file(7, 0, &[("app.dll", 1, b"x")]);
    let scratch = app("bundle-v7", &entry);
    let report = pack(&scratch).unwrap();
    let dotnet = report.dotnet.unwrap();
    assert_eq!(dotnet.extraction, Some(Extraction::Undetermined));
    assert!(
        report
            .warnings
            .iter()
            .any(|w| matches!(w, Warning::BundleUndetermined(_)))
    );
    let product = read(&scratch.path("dist/app.exe"));
    let inspection = inspect(&product, "app.exe").unwrap();
    assert_eq!(
        inspection.dotnet.unwrap().extraction,
        Some(Extraction::Undetermined)
    );
}

/// A bundle marker with a zero header offset.
fn unbundled_apphost() -> Vec<u8> {
    let mut apphost = Pe::exe().build();
    apphost.extend_from_slice(&[0; 8]);
    apphost.extend_from_slice(&SIGNATURE);
    apphost
}

/// An apphost without a bundle next to its files.
fn multi_file(name: &str) -> Scratch {
    let scratch = app(name, &unbundled_apphost());
    scratch.write(
        "app/app.dll",
        &Pe::dll().managed(true).machine(I386).build(),
    );
    scratch.write("app/app.runtimeconfig.json", SCD_CONFIG);
    scratch.write("app/app.deps.json", b"{}");
    scratch.write(
        "app/coreclr.dll",
        &Pe::dll()
            .import("kernel32.dll", &[Sym::Name("Sleep")])
            .build(),
    );
    scratch.write("app/libnative.dll", &Pe::dll().build());
    scratch.write("app/libnative.pdb", b"symbols");
    scratch.write("app/createdump.exe", &Pe::exe().build());
    scratch
}

#[test]
fn multi_file_publish_modules() {
    let scratch = multi_file("multi-file");
    scratch.write("app/stray.dll", &Pe::dll().build());
    let report = pack(&scratch).unwrap();
    assert_eq!(report.dotnet.unwrap().model, AppModel::MultiFile);
    // Every DLL and the managed app.dll; not createdump.exe or the symbols.
    assert_eq!(report.modules, 4);

    let product = read(&scratch.path("dist/app.exe"));
    let inspection = inspect(&product, "app.exe").unwrap();
    assert!(inspection.problems.is_empty(), "{:?}", inspection.problems);
    let modules: Vec<(&str, ModuleKind)> = inspection
        .modules
        .iter()
        .map(|m| (m.path.as_str(), m.kind))
        .collect();
    assert_eq!(
        modules,
        [
            ("app.dll", ModuleKind::Managed),
            ("coreclr.dll", ModuleKind::Native),
            ("libnative.dll", ModuleKind::Native),
            ("stray.dll", ModuleKind::Native)
        ]
    );
    let coreclr = &inspection.modules[1].imports[0];
    assert_eq!(
        (coreclr.name.as_str(), &coreclr.target),
        ("kernel32.dll", &ImportTarget::KnownDll)
    );
    for (path, class) in [
        ("createdump.exe", FileClass::Native { dll: false }),
        ("libnative.pdb", FileClass::Data),
    ] {
        let file = inspection.files.iter().find(|f| f.path == path).unwrap();
        assert_eq!(file.class, class);
        assert!(!file.module);
    }
}

#[test]
fn an_invalid_runtime_config_is_rejected() {
    let scratch = multi_file("bad-runtime-config");
    scratch.write("app/app.runtimeconfig.json", b"{ not json");
    assert_rejects(pack(&scratch), "invalid-json");
}

#[test]
fn native_aot_is_recognized_by_its_diagnostics_export() {
    let entry = Pe::exe().exports(&["DotNetRuntimeDebugHeader"]).build();
    let scratch = app("aot", &entry);
    let report = pack(&scratch).unwrap();
    assert_eq!(report.dotnet.unwrap().model, AppModel::NativeAot);

    let scratch = app("plain-native", &Pe::exe().build());
    assert!(pack(&scratch).unwrap().dotnet.is_none());
}

#[test]
fn a_bundle_marker_in_package_data_is_not_the_entrys() {
    let scratch = app("marker-in-data", &Pe::exe().build());
    scratch.write("app/tools/apphost.bin", &unbundled_apphost());
    let report = pack_with(&scratch, &OwnedRuntimes::runtime(), "runtime.exe").unwrap();
    assert!(report.dotnet.is_none());
    let inspection = inspect(&read(&scratch.path("runtime.exe")), "app.exe").unwrap();
    assert_eq!(inspection.problems, []);
    assert_eq!(inspection.dotnet, None);
}

#[test]
fn inspect_lists_files_modules_and_dependencies() {
    let scratch = Scratch::new("inspect");
    scratch.write("app/app.exe", &Pe::exe().build());
    scratch.write(
        "app/plugin.dll",
        &Pe::dll()
            .import("core.dll", &[Sym::Name("init")])
            .import("USER32.dll", &[Sym::Name("MessageBoxW")])
            .import("api-ms-win-core-synch-l1-2-0.dll", &[Sym::Name("Sleep")])
            .delay_import("d3d11.dll", &[Sym::Name("D3D11CreateDevice")])
            .build(),
    );
    scratch.write("app/core.dll", &Pe::dll().exports(&["init"]).build());
    scratch.write("app/data/a.txt", b"a");
    manifest(&scratch, "app.exe", &["."]);
    pack(&scratch).unwrap();
    let product = read(&scratch.path("dist/app.exe"));
    let inspection = inspect(&product, "app.exe").unwrap();
    assert_eq!(inspection.architecture, Arch::X64);
    assert_eq!(inspection.verified, None);
    assert!(!inspection.signed);
    assert_eq!(inspection.runtime.code_len, 0);
    assert_eq!(inspection.package.entries, 4);
    let plugin = inspection
        .modules
        .iter()
        .find(|m| m.path == "plugin.dll")
        .unwrap();
    let targets: Vec<(&str, &ImportTarget)> = plugin
        .imports
        .iter()
        .map(|i| (i.name.as_str(), &i.target))
        .collect();
    let core = ImportTarget::Package {
        module: "core.dll".into(),
    };
    assert_eq!(
        targets,
        [
            ("core.dll", &core),
            ("USER32.dll", &ImportTarget::KnownDll),
            ("api-ms-win-core-synch-l1-2-0.dll", &ImportTarget::ApiSet),
            ("d3d11.dll", &ImportTarget::System),
        ]
    );
    assert_eq!(inspection.entry_imports[0].target, ImportTarget::KnownDll);
    assert!(inspection.warnings.contains(&Warning::LayoutOnly));
    let json = serde_json::to_value(&inspection).unwrap();
    assert_eq!(json["architecture"], "x64");
    let files = json["files"].as_array().unwrap();
    let kinds: Vec<&str> = files
        .iter()
        .map(|f| f["class"]["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["native", "data", "native", "data"]);
    assert!(json["warnings"][0]["code"].is_string());
}
