//! Where the `samples` commands may write: a new run directory of their own, never inside
//! the sample deployments, and nothing at all when they refuse.

use std::fs;
use std::path::Path;
use std::process::Output;

use velamen_testkit::link_dir;

use crate::{scratch, xtask};

/// Links are listed, not followed.
fn tree(dir: &Path) -> Vec<(String, Option<u64>)> {
    fn walk(base: &Path, dir: &Path, entries: &mut Vec<(String, Option<u64>)>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let name = path.strip_prefix(base).unwrap().display().to_string();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                entries.push((name, None));
                walk(base, &path, entries);
            } else {
                entries.push((name, Some(entry.metadata().unwrap().len())));
            }
        }
    }
    let mut entries = Vec::new();
    walk(dir, dir, &mut entries);
    entries.sort();
    entries
}

/// An error exit rather than a panic, with `reason`.
fn assert_refused(output: &Output, reason: &str) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(reason), "{stderr}");
}

/// The deployment here is a stand-in that must never run.
#[test]
fn baseline_checks_samples_and_output_before_running() {
    let dir = scratch("baseline");
    let target = dir.join("target");
    let out = dir.join("out");
    let baseline_of = |arch: &str, out: &Path| {
        xtask(
            &target,
            &[
                "samples".as_ref(),
                "baseline".as_ref(),
                "--arch".as_ref(),
                arch.as_ref(),
                "--sample".as_ref(),
                "driver".as_ref(),
                "--dotnet".as_ref(),
                "10".as_ref(),
                "--out".as_ref(),
                out.as_ref(),
            ],
        )
    };
    let baseline = |out: &Path| baseline_of("x64", out);

    assert_refused(&baseline(&out), "missing samples");
    assert!(!out.exists());

    let x64 = target.join("samples").join("x64");
    let driver = x64.join("driver").join("net10.0");
    fs::create_dir_all(&driver).unwrap();
    fs::write(driver.join("Driver.exe"), "not run").unwrap();
    let arm64 = target.join("samples").join("arm64");
    fs::create_dir_all(&arm64).unwrap();
    fs::write(arm64.join("keep.txt"), "keep").unwrap();
    let link = dir.join("link");
    link_dir(&x64, &link);
    let before = tree(&dir);
    for inside in [
        x64,
        driver.join("results"),
        // Another spelling of an existing directory, then names not created yet.
        target.join("SAMPLES").join("X64").join("Driver"),
        arm64.join("new").join("deeper"),
        target.join("samples").join("ARM64").join("new"),
        // A link that exists and leads into the deployments.
        link.join("new"),
    ] {
        assert_refused(&baseline(&inside), "inside the sample deployments");
        assert_eq!(tree(&dir), before, "{}", inside.display());
    }

    // An x64 host refuses ARM64 samples before anything is created; an ARM64 host rejects
    // this stand-in by its headers. Neither runs it.
    let arm64 = arm64.join("driver").join("net10.0");
    fs::create_dir_all(&arm64).unwrap();
    fs::write(arm64.join("Driver.exe"), "not run").unwrap();
    let output = baseline_of("arm64", &out);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    if velamen_pe::Machine(velamen_host::native_machine().unwrap()) == velamen_pe::Machine::ARM64 {
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("FAIL  net10.0/driver"), "{output:?}");
    } else {
        assert_refused(&output, "cannot run on this x64 host");
        assert!(!out.exists());
    }
}

/// The products are ARM64 applications built from data: x64 Windows cannot run them, and an
/// ARM64 host refuses the comparison before looking at them.
#[test]
fn candidate_refuses_products_before_running_anything() {
    use velamen_pack::PackMode;
    use velamen_testkit::pe::{ARM64, Pe};

    let dir = scratch("candidate");
    let target = dir.join("target");
    let out = dir.join("out");
    let app = dir.join("app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("Driver.exe"), Pe::exe().machine(ARM64).build()).unwrap();
    let plugin = Pe::dll().machine(ARM64).exports(&["plugin_version"]);
    fs::write(app.join("plugin.dll"), plugin.build()).unwrap();
    let manifest = dir.join("velamen.toml");
    let toml = "entry = \"app/Driver.exe\"\nfiles = [\".\"]\n";
    fs::write(&manifest, toml).unwrap();
    // Packed outside `dir` and copied in: security software may create a short-lived `.tmp`
    // file beside a freshly written product to inspect it, which would reach the snapshot.
    let pack_dir = scratch("candidate-pack");
    let packed = pack_dir.join("Driver.exe");
    velamen_pack::pack(&manifest, &packed, &PackMode::LayoutOnly, None).unwrap();
    let layout_only = dir.join("layout-only").join("Driver.exe");
    fs::create_dir_all(layout_only.parent().unwrap()).unwrap();
    fs::copy(&packed, &layout_only).unwrap();

    let mut bytes = fs::read(&layout_only).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    let corrupted = dir.join("corrupted").join("Driver.exe");
    fs::create_dir_all(corrupted.parent().unwrap()).unwrap();
    fs::write(&corrupted, bytes).unwrap();

    let not_a_product = dir.join("not-a-product").join("Driver.exe");
    fs::create_dir_all(not_a_product.parent().unwrap()).unwrap();
    fs::write(&not_a_product, "not run").unwrap();

    let downloaded = dir.join("downloaded").join("Driver.exe");
    fs::create_dir_all(downloaded.parent().unwrap()).unwrap();
    fs::copy(&layout_only, &downloaded).unwrap();
    let mut mark = downloaded.clone().into_os_string();
    mark.push(":Zone.Identifier");
    fs::write(mark, "[ZoneTransfer]\r\nZoneId=3\r\n").unwrap();

    let x64 =
        velamen_pe::Machine(velamen_host::native_machine().unwrap()) == velamen_pe::Machine::AMD64;
    let before = tree(&dir);
    for (product, reasons) in [
        (
            &layout_only,
            &["layout-only product", "an arm64 product"][..],
        ),
        (&corrupted, &["verify: content finding"]),
        (&not_a_product, &["inspect: "]),
        (&downloaded, &["marked as downloaded"]),
    ] {
        let output = xtask(
            &target,
            &[
                "samples".as_ref(),
                "candidate".as_ref(),
                "--product".as_ref(),
                product.as_ref(),
                "--sample".as_ref(),
                "driver".as_ref(),
                "--dotnet".as_ref(),
                "10".as_ref(),
                "--out".as_ref(),
                out.as_ref(),
            ],
        );
        if x64 {
            for reason in reasons {
                assert_refused(&output, reason);
            }
        } else {
            assert_refused(&output, "runs only on native x64 Windows");
        }
        assert_eq!(tree(&dir), before, "{}", product.display());
    }
}
