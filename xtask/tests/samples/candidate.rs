//! The candidate comparison on a real sample. The test does not build the sample or the
//! runtime it needs, so it is ignored by default and fails when they are missing.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use velamen_pack::{PackMode, pack};
use velamen_pe::{DirectoryIndex, Machine, PeFile};

use crate::{scratch, xtask};

fn target_dir(root: &Path) -> PathBuf {
    env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from)
}

#[test]
#[ignore = "needs native x64 Windows, the built x64 Avalonia sample and the runtime: cargo xtask samples build --arch x64 --sample avalonia --dotnet 10 and cargo xtask build"]
fn candidate_accepts_the_avalonia_single_file_with_a_copied_cfg_table() {
    assert_eq!(
        Machine(velamen_host::native_machine().unwrap()),
        Machine::AMD64,
        "the candidate comparison runs only on native x64 Windows"
    );
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let target = target_dir(root);
    let deployment = target
        .join("samples")
        .join("x64")
        .join("avalonia")
        .join("net10.0")
        .join("singlefile-scd");
    let exe = deployment.join("AvaloniaProbe.exe");
    let runtime = target
        .join("runtime")
        .join("x64")
        .join("velamen-runtime.bin");
    for (path, build) in [
        (
            &exe,
            "cargo xtask samples build --arch x64 --sample avalonia --dotnet 10",
        ),
        (&runtime, "cargo xtask build"),
    ] {
        assert!(
            path.is_file(),
            "{} is missing; build it with `{build}`",
            path.display()
        );
    }

    let scratch = scratch("candidate-cfg");
    let manifest = scratch.join("velamen.toml");
    let entry = exe.display().to_string().replace('\\', "/");
    fs::write(&manifest, format!("entry = {entry:?}\nfiles = [\".\"]\n")).unwrap();
    let product = scratch.join("product").join("AvaloniaProbe.exe");
    fs::create_dir_all(product.parent().unwrap()).unwrap();
    pack(&manifest, &product, &PackMode::RuntimeFile(&runtime), None).unwrap();

    let out = scratch.join("out");
    let candidate = |product: &Path| {
        xtask(
            &target,
            &[
                "samples".as_ref(),
                "candidate".as_ref(),
                "--sample".as_ref(),
                "avalonia".as_ref(),
                "--dotnet".as_ref(),
                "10".as_ref(),
                "--form".as_ref(),
                "singlefile-scd".as_ref(),
                "--product".as_ref(),
                product.as_ref(),
                "--out".as_ref(),
                out.as_ref(),
            ],
        )
    };
    let output = candidate(&product);
    assert!(
        output.status.success(),
        "the candidate comparison refused the product with its own CFG function table:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    // A byte of the load configuration outside the CFG function table fields still must match
    // the deployment.
    let mut bytes = fs::read(&product).unwrap();
    let at = {
        let pe = PeFile::parse(&bytes).unwrap();
        let directory = pe.directory(DirectoryIndex::LoadConfig).unwrap();
        pe.rva_to_offset(directory.virtual_address).unwrap()
    };
    bytes[at] ^= 1;
    let tampered = scratch.join("tampered").join("AvaloniaProbe.exe");
    fs::create_dir_all(tampered.parent().unwrap()).unwrap();
    fs::write(&tampered, bytes).unwrap();
    let output = candidate(&tampered);
    assert!(
        !output.status.success(),
        "the comparison accepted a product whose load configuration changed outside the CFG fields"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("not the deployment's EXE"),
        "refused for another reason:\n{stderr}"
    );
}
