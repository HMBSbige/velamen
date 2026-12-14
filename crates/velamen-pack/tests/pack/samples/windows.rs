//! A layout-only product placed into a copy of its publish directory must behave like the
//! directory version.

use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use velamen_pack::Inspection;
use velamen_pack::dotnet::AppModel;
use velamen_pack::dotnet::bundle::{Bundle, BundleFileType};
use velamen_testkit::Scratch;

use super::{AVALONIA_EXE, NATIVE_LIBRARIES, Packed, pack_in, required_samples};

fn copy_sidecars(from: &Path, to: &Path, original: &Path) {
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let source = entry.path();
        if source == original {
            continue;
        }
        let target = to.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            fs::create_dir(&target).unwrap();
            copy_sidecars(&source, &target, original);
        } else {
            assert!(kind.is_file(), "unexpected sidecar: {}", source.display());
            fs::copy(source, target).unwrap();
        }
    }
}

fn pack_sample(name: &str, dir: &Path, exe: &str) -> (Scratch, Packed, Inspection) {
    let scratch = Scratch::new(name);
    let (packed, inspection) = pack_in(&scratch, name, dir, exe);
    (scratch, packed, inspection)
}

fn run(exe: &Path, result: &Path, cache: &Path) -> Value {
    let mut child = Command::new(exe)
        .arg(result)
        .current_dir(exe.parent().unwrap())
        .env("DOTNET_BUNDLE_EXTRACT_BASE_DIR", cache)
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("{} did not exit", exe.display());
        }
        std::thread::sleep(Duration::from_millis(200));
    };
    assert!(status.success(), "{}: {status}", exe.display());
    serde_json::from_slice(&fs::read(result).unwrap()).unwrap()
}

#[test]
#[ignore = "runs the built Windows x64 Avalonia samples"]
fn layout_of_an_ordinary_publish_runs_like_the_directory() {
    let avalonia = required_samples().join("avalonia/net10.0");
    for (form, model) in [
        ("singlefile-scd", AppModel::SingleFile),
        ("aot", AppModel::NativeAot),
        ("multifile-fdd", AppModel::MultiFile),
    ] {
        let dir = avalonia.join(form);
        let (scratch, packed, _) = pack_sample(form, &dir, AVALONIA_EXE);
        assert_eq!(
            packed.report.dotnet.as_ref().unwrap().model,
            model,
            "{form}"
        );
        let original = dir.join(AVALONIA_EXE);
        copy_sidecars(&dir, packed.out.parent().unwrap(), &original);
        let expected = run(
            &original,
            &scratch.path("original.json"),
            &scratch.path("original-cache"),
        );
        assert!(expected.get("error").is_none(), "{form}: {expected}");
        let layout = run(
            &packed.out,
            &scratch.path("layout.json"),
            &scratch.path("layout-cache"),
        );
        assert_eq!(layout, expected, "{form}");
    }
}

/// The *stock .NET host* extracts its original bundle. These checks do not establish
/// that Velamen loads package modules or that there were no other filesystem writes.
/// The original runs from a copy of its publish directory placed as the product is, so that
/// both run from directories spelled alike and extract to equally long paths.
#[test]
#[ignore = "runs the built self-extracting Windows x64 Avalonia samples"]
fn self_extracting_layout_preserves_cold_and_warm_behavior() {
    let avalonia = required_samples().join("avalonia");
    for tfm in ["net10.0", "net11.0"] {
        for (form, all) in [
            ("singlefile-scd-extract-native", false),
            ("singlefile-scd-extract-all", true),
        ] {
            let dir = avalonia.join(tfm).join(form);
            let entry = dir.join(AVALONIA_EXE);
            // Short names leave room below the limits `assert_extraction_fits` checks.
            let scratch = Scratch::new("extract");
            let (packed, inspection) = pack_in(&scratch, "pack", &dir, AVALONIA_EXE);
            let bundle = inspection.dotnet.unwrap().bundle.unwrap();
            copy_sidecars(&dir, packed.out.parent().unwrap(), &entry);
            let copy = scratch.dir(r"copy\dist");
            copy_sidecars(&dir, &copy, &entry);
            let original = copy.join(AVALONIA_EXE);
            fs::copy(&entry, &original).unwrap();
            let mut reference = None;
            for (kind, exe) in [("original", &original), ("layout", &packed.out)] {
                let cache = exe.parent().unwrap().join(CACHE);
                assert!(!cache.exists());
                assert_extraction_fits(&cache, &bundle);
                for state in ["cold", "warm"] {
                    let label = format!("{kind}-{state}");
                    let report = run(
                        exe,
                        &scratch.path(format!("{label}.json")),
                        Path::new(CACHE),
                    );
                    assert!(
                        report.get("error").is_none(),
                        "{tfm}/{form}/{label}: {report}"
                    );
                    check_extraction(&report, &cache, &bundle.bundle_id, all);
                    if let Some(reference) = &reference {
                        assert_eq!(&report, reference, "{tfm}/{form}/{label}");
                    } else {
                        reference = Some(report);
                    }
                }
            }
        }
    }
}

/// `DOTNET_BUNDLE_EXTRACT_BASE_DIR`, which the host resolves against the current directory.
const CACHE: &str = "extract-cache";

/// Fails unless the paths the stock host extracts `bundle` to below `cache` stay within what
/// a process that is not long-path aware, as the samples' is, can use (measured on build
/// 26300): the host writes each file below `<cache>\AvaloniaProbe\<process ID in hex>` and
/// exits with 0x800080a0 at a path of `MAX_PATH` units or more, and Windows loads a DLL with
/// a manifest, as `libHarfBuzzSharp.dll` has, from a path of at most 250 units; beyond, .NET
/// loads a DLL of that name from the search path, or names it with a `\\?\` prefix. The
/// original fails alike, so a failure here comes from a long temporary directory.
fn assert_extraction_fits(cache: &Path, bundle: &Bundle) {
    const MAX_PATH: usize = 260;
    let units = |path: &Path| path.as_os_str().encode_wide().count();
    let app = cache.join("AvaloniaProbe");
    // A process ID has at most 8 hex digits.
    let working = units(&app) + 1 + 8;
    let extracted = units(&app.join(&bundle.bundle_id));
    for entry in &bundle.entries {
        if !bundle.needs_extraction(entry) {
            continue;
        }
        let name = 1 + entry.path.encode_utf16().count();
        let (length, limit) = if entry.file_type == BundleFileType::NativeBinary {
            (extracted + name, 250)
        } else {
            (working + name, MAX_PATH - 1)
        };
        assert!(
            length <= limit,
            "{}: extracting {} may take {length} units, more than the {limit} the .NET host or \
             Windows handles here; run with a shorter TEMP",
            cache.display(),
            entry.path
        );
    }
}

fn check_extraction(report: &Value, cache: &Path, id: &str, all: bool) {
    let extracted = cache.join("AvaloniaProbe").join(id);
    assert!(extracted.is_dir(), "missing bundle cache {extracted:?}");
    assert_eq!(report["renderer"]["skia"], true);
    let base = if all {
        json!({"relative_to":"extraction_directory", "bundle_id":id, "path":"."})
    } else {
        json!({"relative_to":"deployment_root", "path":"."})
    };
    assert_eq!(report["base_directory"], base);
    for name in NATIVE_LIBRARIES {
        let lib = &report["native_libraries"][name];
        if name == "av_libglesv2.dll"
            && report["renderer"]["gpu"] == false
            && lib["loaded"] == false
        {
            continue;
        }
        assert_eq!(lib["loaded"], true, "{name}");
        let location = &lib["location"];
        assert_eq!(
            location["relative_to"], "extraction_directory",
            "{name}: {location}"
        );
        assert_eq!(location["bundle_id"], id, "{name}: {location}");
        assert!(
            location["path"]
                .as_str()
                .unwrap()
                .eq_ignore_ascii_case(name),
            "{location}"
        );
        assert!(extracted.join(name).is_file(), "{name}");
    }
}
