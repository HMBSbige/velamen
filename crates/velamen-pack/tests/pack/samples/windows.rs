//! A layout-only product placed into a copy of its publish directory must behave like the
//! directory version.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use velamen_pack::Inspection;
use velamen_pack::dotnet::AppModel;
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
            let (scratch, packed, inspection) = pack_sample(form, &dir, AVALONIA_EXE);
            let id = inspection.dotnet.unwrap().bundle.unwrap().bundle_id;
            let original = dir.join(AVALONIA_EXE);
            copy_sidecars(&dir, packed.out.parent().unwrap(), &original);
            let mut reference = None;
            let original_cache = scratch.path("original-cache");
            for (kind, exe, base) in [
                ("original", &original, original_cache.as_path()),
                ("layout", &packed.out, Path::new("extract-cache")),
            ] {
                let cache = exe.parent().unwrap().join(base);
                assert!(!cache.exists());
                for state in ["cold", "warm"] {
                    let label = format!("{kind}-{state}");
                    let report = run(exe, &scratch.path(format!("{label}.json")), base);
                    assert!(
                        report.get("error").is_none(),
                        "{tfm}/{form}/{label}: {report}"
                    );
                    check_extraction(&report, &cache, &id, all);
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
        assert_eq!(location["relative_to"], "extraction_directory", "{name}");
        assert_eq!(location["bundle_id"], id, "{name}");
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
