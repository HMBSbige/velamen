//! Real x64 inputs built by `cargo xtask samples build --arch x64`; `VELAMEN_SAMPLES` may
//! name another output directory (the one holding `x64\`). The offline checks run on any
//! host and never execute a sample or a product:
//! ```text
//! cargo test --release -p velamen-pack --test pack -- --ignored --exact samples::dotnet_forms_offline
//! cargo test --release -p velamen-pack --test pack -- --ignored --exact samples::single_file_and_aot_offline
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use velamen_format::Hasher;
use velamen_pack::dotnet::bundle::BundleFileType;
use velamen_pack::dotnet::{AppModel, Deployment, DotnetInfo, Extraction};
use velamen_pack::{
    Arch, FileClass, FileKind, ImportTarget, Inspection, PackMode, PackReport, Subsystem, Warning,
    inspect_file, verify,
};
use velamen_pe::{PeFile, ResourceKey, ResourceName, resource_type};
use velamen_testkit::Scratch;

use crate::common::{file_info, messages, package_characteristics, read};

#[cfg(windows)]
mod windows;

const NATIVE_LIBRARIES: [&str; 3] = [
    "libSkiaSharp.dll",
    "libHarfBuzzSharp.dll",
    "av_libglesv2.dll",
];

const AVALONIA_EXE: &str = "AvaloniaProbe.exe";

fn required_samples() -> PathBuf {
    fs::canonicalize(velamen_testkit::samples::require("x64")).unwrap()
}

struct Packed {
    report: PackReport,
    out: PathBuf,
}

fn pack_layout(scratch: &Scratch, run: &str, dir: &Path, exe: &str) -> Packed {
    let manifest = format!(
        "entry = {:?}\nfiles = [\".\"]\n",
        dir.join(exe).to_str().unwrap(),
    );
    let manifest = scratch.write(format!("{run}/velamen.toml"), manifest.as_bytes());
    let out = scratch.path(run).join("dist").join(exe);
    let report =
        velamen_pack::pack(&manifest, &out, &PackMode::LayoutOnly, None).unwrap_or_else(|error| {
            match error {
                velamen_pack::PackError::Rejected { problems, .. } => {
                    panic!("{run}:\n{}", messages(&problems))
                }
                other => panic!("{run}: {other}"),
            }
        });
    Packed { report, out }
}

fn check_product(packed: &Packed, label: &str) -> Inspection {
    let inspection = inspect_file(&packed.out).unwrap();
    assert!(
        inspection.problems.is_empty(),
        "{label}: {:?}",
        inspection.problems
    );
    let report = &packed.report;
    assert_eq!(inspection.dotnet, report.dotnet, "{label}: .NET report");
    assert_eq!(
        inspection.files.iter().filter(|file| file.module).count(),
        report.modules,
        "{label}: package module count"
    );
    let shared_warnings = report
        .warnings
        .iter()
        .filter(|warning| !matches!(warning, Warning::SignatureRemoved | Warning::ForceIntegrity));
    assert!(
        inspection.warnings.iter().eq(shared_warnings),
        "{label}: inspect warnings {:?}, pack warnings {:?}",
        inspection.warnings,
        report.warnings
    );
    let verification = verify(&packed.out).unwrap();
    assert!(verification.ok, "{label}: {:?}", verification.findings);
    assert_eq!(verification.entries, inspection.package.entries, "{label}");
    assert_eq!(
        verification.files,
        inspection
            .files
            .iter()
            .filter(|f| f.kind == FileKind::File)
            .count(),
        "{label}"
    );
    inspection
}

fn pack_in(scratch: &Scratch, run: &str, dir: &Path, exe: &str) -> (Packed, Inspection) {
    let packed = pack_layout(scratch, run, dir, exe);
    let inspection = check_product(&packed, run);
    (packed, inspection)
}

fn present(dir: &Path, names: &[&'static str]) -> Vec<&'static str> {
    names
        .iter()
        .copied()
        .filter(|n| dir.join(n).is_file())
        .collect()
}

#[test]
#[ignore = "needs the built x64 native samples"]
fn native_driver_and_viewer() {
    let root = required_samples();
    let scratch = Scratch::new("native-samples");
    let dir = root.join("driver/net10.0");
    let (_, inspection) = pack_in(&scratch, "driver", &dir, "Driver.exe");
    let plugin = inspection
        .modules
        .iter()
        .find(|m| m.path == "plugin.dll")
        .unwrap();
    assert!(plugin.imports.iter().any(
        |i| matches!(&i.target, ImportTarget::Package { module } if module == "plugin_core.dll")
    ));

    // Viewer statically imports engine.dll; its plugin lives in a subdirectory.
    let dir = root.join("viewer");
    let (_, inspection) = pack_in(&scratch, "viewer", &dir, "Viewer.exe");
    let engine = inspection
        .entry_imports
        .iter()
        .find(|i| i.name.eq_ignore_ascii_case("engine.dll"))
        .unwrap();
    assert!(matches!(engine.target, ImportTarget::Package { .. }));
}

/// By logical path (components joined with `\`).
#[derive(Default)]
struct InputTree {
    dirs: BTreeSet<String>,
    files: BTreeMap<String, PathBuf>,
}

fn input_tree(dir: &Path) -> InputTree {
    fn walk(root: &Path, dir: &Path, tree: &mut InputTree) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let name = path
                .strip_prefix(root)
                .unwrap()
                .iter()
                .map(|c| c.to_str().unwrap())
                .collect::<Vec<_>>()
                .join("\\");
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                tree.dirs.insert(name);
                walk(root, &path, tree);
            } else {
                assert!(kind.is_file(), "unexpected input: {}", path.display());
                tree.files.insert(name, path);
            }
        }
    }
    let mut tree = InputTree::default();
    walk(dir, dir, &mut tree);
    tree
}

fn file_digest(path: &Path) -> [u8; 32] {
    Hasher::new()
        .update_reader(fs::File::open(path).unwrap())
        .unwrap()
        .finalize()
}

fn tree_digests(dir: &Path) -> BTreeMap<String, [u8; 32]> {
    input_tree(dir)
        .files
        .into_iter()
        .map(|(name, path)| (name, file_digest(&path)))
        .collect()
}

fn hex(bytes: &[u8]) -> impl fmt::Display {
    fmt::from_fn(move |f| bytes.iter().try_for_each(|b| write!(f, "{b:02x}")))
}

fn manifests(image: &[u8]) -> Vec<(ResourceName<'_>, ResourceName<'_>, &[u8])> {
    let pe = PeFile::parse(image).unwrap();
    let Some(root) = pe.resources().unwrap() else {
        return Vec::new();
    };
    let Some(kind) = root.find(ResourceKey::Id(resource_type::MANIFEST)).unwrap() else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for name in kind.directory().unwrap().entries() {
        let name = name.unwrap();
        for language in name.directory().unwrap().entries() {
            let language = language.unwrap();
            let bytes = pe.resource_bytes(language.data().unwrap()).unwrap();
            found.push((name.name, language.name, bytes));
        }
    }
    found
}

/// Self-contained single-file and AOT publishes: packing leaves the inputs unchanged, is
/// reproducible and keeps the entry's manifest resources.
#[test]
#[ignore = "needs the built Avalonia samples; see the module documentation"]
fn single_file_and_aot_offline() {
    let root = required_samples();
    for tfm in ["net10.0", "net11.0"] {
        for (form, model) in [
            ("singlefile-scd", AppModel::SingleFile),
            ("aot", AppModel::NativeAot),
        ] {
            let sample = format!("{tfm} {form}");
            let dir = root.join("avalonia").join(tfm).join(form);
            let exe = AVALONIA_EXE;
            assert!(
                dir.join(exe).is_file(),
                "{}: missing",
                dir.join(exe).display()
            );
            let modules = present(&dir, &NATIVE_LIBRARIES);
            assert_eq!(modules, NATIVE_LIBRARIES, "{sample}");

            let before = tree_digests(&dir);
            let scratch = Scratch::new(&format!("reproducible-{tfm}-{form}"));
            let first = pack_layout(&scratch, "first", &dir, exe);
            let product = fs::read(&first.out).unwrap();
            let inspection = check_product(&first, &sample);

            let dotnet = first.report.dotnet.unwrap();
            assert_eq!(dotnet.model, model, "{sample}");
            if model == AppModel::SingleFile {
                assert!(
                    matches!(dotnet.deployment, Some(Deployment::SelfContained { .. })),
                    "{sample}"
                );
                assert_eq!(dotnet.extraction, Some(Extraction::No), "{sample}");
            }

            assert!(!inspection.signed, "{sample}");
            let original = fs::read(dir.join(exe)).unwrap();
            let original_manifests = manifests(&original);
            assert!(
                original_manifests
                    .iter()
                    .any(|(_, _, data)| !data.is_empty()),
                "{sample}: no embedded manifest"
            );
            assert_eq!(manifests(&product), original_manifests, "{sample}");
            let digest = Hasher::new().update(&product).finalize();
            let len = product.len();
            drop(original);
            drop(product);
            let second = pack_layout(&scratch, "second", &dir, exe);
            assert_eq!(
                file_digest(&second.out),
                digest,
                "{sample}: two packs differ"
            );
            assert_eq!(tree_digests(&dir), before, "{sample}: the input changed");
            eprintln!(
                "{sample}: {} input files unchanged; {len} bytes, BLAKE3 {}, \
                 identical on repack; manifest resources preserved",
                before.len(),
                hex(&digest),
            );
        }
    }
}

struct Form {
    /// Directory name under `avalonia/<tfm>/`.
    name: &'static str,
    /// `None` for `PublishAot`.
    single_file: Option<SingleFile>,
}

struct SingleFile {
    self_contained: bool,
    /// `Some(all_content)` with `IncludeNativeLibrariesForSelfExtract` (`false`) or
    /// `IncludeAllContentForSelfExtract` (`true`).
    extract: Option<bool>,
}

impl Form {
    fn extract(&self) -> Option<bool> {
        self.single_file.as_ref().and_then(|s| s.extract)
    }

    /// The native libraries stay beside the EXE unless the bundle carries them, which
    /// either self-extraction option makes it do.
    fn sidecar_libraries(&self) -> &'static [&'static str] {
        if self.extract().is_some() {
            &[]
        } else {
            &NATIVE_LIBRARIES
        }
    }
}

const OFFLINE_FORMS: [Form; 5] = [
    Form {
        name: "singlefile-fdd",
        single_file: Some(SingleFile {
            self_contained: false,
            extract: None,
        }),
    },
    Form {
        name: "singlefile-scd",
        single_file: Some(SingleFile {
            self_contained: true,
            extract: None,
        }),
    },
    Form {
        name: "singlefile-scd-extract-native",
        single_file: Some(SingleFile {
            self_contained: true,
            extract: Some(false),
        }),
    },
    Form {
        name: "singlefile-scd-extract-all",
        single_file: Some(SingleFile {
            self_contained: true,
            extract: Some(true),
        }),
    },
    Form {
        name: "aot",
        single_file: None,
    },
];

/// Every single-file and AOT publish form of both major versions; `samples::windows`
/// launches the products of some.
#[test]
#[ignore = "needs the built Avalonia samples; see the module documentation"]
fn dotnet_forms_offline() {
    let root = required_samples();
    for (tfm, major) in [("net10.0", 10), ("net11.0", 11)] {
        for form in &OFFLINE_FORMS {
            let sample = format!("{tfm} {}", form.name);
            let dir = root.join("avalonia").join(tfm).join(form.name);
            assert!(
                dir.join(AVALONIA_EXE).is_file(),
                "{}: missing",
                dir.join(AVALONIA_EXE).display()
            );
            let input = input_tree(&dir);
            let modules = present(&dir, &NATIVE_LIBRARIES);
            assert_eq!(
                modules,
                form.sidecar_libraries(),
                "{sample}: native libraries beside the EXE"
            );

            let scratch = Scratch::new(&format!("{tfm}-{}", form.name));
            let (packed, inspection) = pack_in(&scratch, &sample, &dir, AVALONIA_EXE);
            let report = &packed.report;
            assert_eq!(report.architecture, Arch::X64, "{sample}");
            assert_eq!(inspection.architecture, Arch::X64, "{sample}");
            assert_eq!(inspection.subsystem, Subsystem::Gui, "{sample}");
            assert!(!report.starts_runtime, "{sample}");
            assert!(!inspection.runtime.entry, "{sample}");
            assert_eq!(inspection.verified, None, "{sample}");
            assert!(!inspection.signed, "{sample}");
            assert_eq!(report.product_len, inspection.product_len, "{sample}");

            let dotnet = report
                .dotnet
                .as_ref()
                .unwrap_or_else(|| panic!("{sample}: not recognized as .NET"));
            check_dotnet(&sample, form, major, dotnet);
            let expected = expected_warnings(form);
            assert_eq!(by_code(&report.warnings), expected, "{sample}: pack");
            assert_eq!(by_code(&inspection.warnings), expected, "{sample}: inspect");
            check_files(&sample, &input, &modules, report, &inspection);

            eprintln!(
                "{sample}: {:?}, .NET {}, {}, extraction {:?}, {} bundle entries; \
                 {} package entries ({} modules) verified; warnings {:?}",
                dotnet.model,
                dotnet
                    .major_version
                    .map_or_else(|| "major not recognized".to_owned(), |m| m.to_string()),
                match &dotnet.deployment {
                    Some(Deployment::FrameworkDependent { .. }) => "framework-dependent",
                    Some(Deployment::SelfContained { .. }) => "self-contained",
                    None => "deployment not recognized",
                },
                dotnet.extraction,
                dotnet.bundle.as_ref().map_or(0, |b| b.entries.len()),
                report.entries,
                report.modules,
                expected.iter().map(Warning::code).collect::<Vec<_>>(),
            );
        }
    }
}

#[test]
#[ignore = "needs the built Avalonia samples; see the module documentation"]
fn multifile_offline() {
    let root = required_samples();
    let dir = root.join("avalonia/net10.0/multifile-scd");
    let exe = dir.join(AVALONIA_EXE);
    assert!(exe.is_file(), "{}: missing", exe.display());

    let probe = dir.join("AvaloniaProbe.dll");
    let probe_digest = file_digest(&probe);
    let scratch = Scratch::new("multifile-scd");
    let (packed, inspection) = pack_in(&scratch, "multifile-scd", &dir, AVALONIA_EXE);
    let report = &packed.report;
    let file = |path: &str| file_info(&inspection, path);

    let dotnet = report.dotnet.as_ref().unwrap();
    assert_eq!(dotnet.model, AppModel::MultiFile);
    let is_managed = |class| matches!(class, FileClass::Managed { .. });
    let is_native_dll = |class| class == FileClass::Native { dll: true };
    for file in &inspection.files {
        let loadable = is_managed(file.class) || is_native_dll(file.class);
        assert_eq!(file.module, loadable, "{}: {:?}", file.path, file.class);
    }
    let count = |class: &dyn Fn(FileClass) -> bool| {
        inspection.files.iter().filter(|f| class(f.class)).count()
    };
    let managed = count(&is_managed);
    let native = count(&is_native_dll);
    assert!(managed >= 190, "{managed} managed assemblies");
    assert_eq!(report.modules, managed + native);

    let createdump = file("createdump.exe");
    assert_eq!(createdump.class, FileClass::Native { dll: false });
    assert!(!createdump.module);
    for symbols in ["libSkiaSharp.pdb", "libHarfBuzzSharp.pdb"] {
        assert_eq!(file(symbols).class, FileClass::Data, "{symbols}");
        assert!(!file(symbols).module, "{symbols}");
    }
    for config in [
        "AvaloniaProbe.deps.json",
        "AvaloniaProbe.runtimeconfig.json",
        "appsettings.json",
    ] {
        assert_eq!(file(config).class, FileClass::Data, "{config}");
    }
    let corelib = file("System.Private.CoreLib.dll");
    assert_eq!(corelib.class, FileClass::Managed { ready_to_run: true });
    assert!(corelib.module);

    check_managed_assembly_bytes(&dir, &packed, &inspection, &probe, probe_digest);

    eprintln!(
        "multifile-scd: {managed} managed assemblies and {native} native DLLs are modules; \
         {} package entries verified",
        inspection.package.entries,
    );
}

/// Only the entry assembly's package copy differs from its input, in `IMAGE_FILE_DLL`.
fn check_managed_assembly_bytes(
    dir: &Path,
    packed: &Packed,
    inspection: &Inspection,
    probe: &Path,
    probe_digest: [u8; 32],
) {
    assert_eq!(
        file_digest(probe),
        probe_digest,
        "the input assembly changed"
    );
    let product = read(&packed.out);
    assert_eq!(
        package_characteristics(&product, inspection, "AvaloniaProbe.dll"),
        0x2022
    );
    assert!(file_info(inspection, "AvaloniaProbe.dll").dll_flag_added);
    for assembly in inspection
        .files
        .iter()
        .filter(|f| matches!(f.class, FileClass::Managed { .. }))
    {
        let path = assembly.path.as_str();
        if path.eq_ignore_ascii_case("AvaloniaProbe.dll") {
            continue;
        }
        let input = fs::read(dir.join(path)).unwrap();
        let characteristics = PeFile::parse(&input)
            .unwrap()
            .file_header()
            .characteristics
            .0;
        assert_eq!(
            package_characteristics(&product, inspection, path),
            characteristics,
            "{path}"
        );
        assert!(!assembly.dll_flag_added, "{path}");
    }
}

fn check_dotnet(sample: &str, form: &Form, major: u32, dotnet: &DotnetInfo) {
    let Some(single) = &form.single_file else {
        assert_eq!(dotnet.model, AppModel::NativeAot, "{sample}");
        // A NativeAOT image has no runtimeconfig.json; what is recognized must still fit.
        assert!(
            dotnet.major_version.is_none_or(|m| m == major),
            "{sample}: {:?}",
            dotnet.major_version
        );
        assert!(
            matches!(
                dotnet.deployment,
                None | Some(Deployment::SelfContained { .. })
            ),
            "{sample}: {:?}",
            dotnet.deployment
        );
        assert_eq!(dotnet.extraction, None, "{sample}");
        assert_eq!(dotnet.bundle, None, "{sample}");
        return;
    };
    assert_eq!(dotnet.model, AppModel::SingleFile, "{sample}");
    assert_eq!(dotnet.major_version, Some(major), "{sample}");
    let frameworks = match (&dotnet.deployment, single.self_contained) {
        (Some(Deployment::FrameworkDependent { frameworks }), false)
        | (Some(Deployment::SelfContained { frameworks }), true) => frameworks,
        (other, _) => panic!("{sample}: {other:?}"),
    };
    // An Avalonia desktop application uses the base framework alone.
    assert!(
        matches!(
            frameworks.as_slice(),
            [framework] if framework.name == "Microsoft.NETCore.App"
                && framework.version.starts_with(&format!("{major}."))
        ),
        "{sample}: {frameworks:?}"
    );
    let extraction = match single.extract {
        Some(_) => Extraction::Yes,
        None => Extraction::No,
    };
    assert_eq!(dotnet.extraction, Some(extraction), "{sample}");

    let bundle = dotnet.bundle.as_ref().unwrap();
    assert_eq!(bundle.version, (6, 0), "{sample}: bundle format 6.0");
    assert_eq!(
        bundle.compat_mode(),
        single.extract == Some(true),
        "{sample}"
    );
    assert!(bundle.deps_json.size > 0, "{sample}");
    assert!(bundle.runtimeconfig_json.size > 0, "{sample}");
    let entry = |path: &str| bundle.entries.iter().find(|e| e.path == path);
    let app = entry("AvaloniaProbe.dll").unwrap();
    assert_eq!(app.file_type, BundleFileType::Assembly, "{sample}");
    assert_eq!(
        bundle.needs_extraction(app),
        single.extract == Some(true),
        "{sample}"
    );
    // Self-contained bundles carry the framework's assemblies; the runtime itself is
    // linked into the host and is no entry.
    assert_eq!(
        entry("System.Private.CoreLib.dll").is_some(),
        single.self_contained,
        "{sample}"
    );
    assert!(entry("coreclr.dll").is_none(), "{sample}");
    // `ExcludeFromSingleFile` keeps the configuration beside the EXE.
    assert!(entry("appsettings.json").is_none(), "{sample}");
    for library in NATIVE_LIBRARIES {
        match entry(library) {
            Some(native) => {
                assert!(single.extract.is_some(), "{sample}: {library} bundled");
                assert_eq!(native.file_type, BundleFileType::NativeBinary, "{sample}");
                assert!(bundle.needs_extraction(native), "{sample}: {library}");
            }
            None => assert!(single.extract.is_none(), "{sample}: {library} missing"),
        }
    }
}

fn expected_warnings(form: &Form) -> Vec<Warning> {
    let mut warnings = vec![Warning::LayoutOnly];
    if let Some(all_content) = form.extract() {
        warnings.push(Warning::SelfExtraction { all_content });
    }
    by_code(&warnings)
}

fn by_code(warnings: &[Warning]) -> Vec<Warning> {
    let mut warnings = warnings.to_vec();
    warnings.sort_by_key(Warning::code);
    warnings
}

/// Every input but the entry; the sidecar native libraries as native modules, the rest as
/// data.
fn check_files(
    sample: &str,
    input: &InputTree,
    modules: &[&str],
    report: &PackReport,
    inspection: &Inspection,
) {
    let mut dirs = BTreeSet::new();
    let mut files = BTreeMap::new();
    for file in &inspection.files {
        match file.kind {
            FileKind::Directory => {
                assert!(!file.module, "{sample}: {}", file.path);
                dirs.insert(file.path.as_str());
            }
            FileKind::File => {
                files.insert(file.path.as_str(), file);
            }
        }
    }
    assert_eq!(
        dirs,
        input.dirs.iter().map(String::as_str).collect(),
        "{sample}"
    );
    assert_eq!(
        files.keys().copied().collect::<Vec<_>>(),
        input
            .files
            .keys()
            .map(String::as_str)
            .filter(|name| *name != AVALONIA_EXE)
            .collect::<Vec<_>>(),
        "{sample}"
    );
    for (name, file) in files {
        let size = fs::metadata(&input.files[name]).unwrap().len();
        assert_eq!(file.size, size, "{sample}: {name}");
        let module = modules.contains(&name);
        assert_eq!(file.module, module, "{sample}: {name}");
        let class = if module {
            FileClass::Native { dll: true }
        } else {
            FileClass::Data
        };
        assert_eq!(file.class, class, "{sample}: {name}");
    }
    let mut found: Vec<&str> = inspection.modules.iter().map(|m| m.path.as_str()).collect();
    found.sort_unstable();
    let mut expected = modules.to_vec();
    expected.sort_unstable();
    assert_eq!(found, expected, "{sample}");
    assert_eq!(report.modules, modules.len(), "{sample}");
    assert_eq!(report.entries, inspection.files.len(), "{sample}");
}
