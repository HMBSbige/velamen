//! The workspace's structure. A new crate fails these tests until it is placed here.

#[cfg(test)]
mod rules {
    use std::collections::BTreeSet;
    use std::env;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use serde_json::Value;

    /// Each member and the workspace crates its normal dependencies may name. The rule crates
    /// (`vfs`, `modules`, `product`) are shared by the packer and the runtime so that both
    /// judge by the same rules; `status` holds the Win32 and NT codes the file and module
    /// rules both decide and the runtime reports. The runtime links the dependency-free
    /// bootstrap for the argument block the bootstrap calls it with and the placeholder
    /// protocol both map modules by; the bootstrap itself is built by a bare `rustc` call and
    /// so depends on nothing. The testkit builds test inputs with the format and PE crates.
    /// `xtask` orchestrates and may use anything but the testkit.
    const ALLOWED: &[(&str, &[&str])] = &[
        ("velamen-path", &[]),
        ("velamen-pe", &[]),
        ("velamen-status", &[]),
        ("velamen-host", &[]),
        ("velamen-bootstrap", &[]),
        ("velamen-format", &["velamen-path"]),
        (
            "velamen-vfs",
            &["velamen-path", "velamen-format", "velamen-status"],
        ),
        (
            "velamen-modules",
            &["velamen-path", "velamen-pe", "velamen-status"],
        ),
        ("velamen-product", &["velamen-pe", "velamen-format"]),
        (
            "velamen-runtime",
            &[
                "velamen-path",
                "velamen-pe",
                "velamen-format",
                "velamen-vfs",
                "velamen-modules",
                "velamen-product",
                "velamen-status",
                "velamen-bootstrap",
            ],
        ),
        (
            "velamen-pack",
            &[
                "velamen-path",
                "velamen-pe",
                "velamen-format",
                "velamen-modules",
                "velamen-product",
                "velamen-host",
            ],
        ),
        ("velamen", &["velamen-pack"]),
        (
            "velamen-testkit",
            &["velamen-path", "velamen-format", "velamen-pe"],
        ),
    ];

    const TESTKIT: &str = "velamen-testkit";

    /// Crates that work on bytes and caller-supplied facts only, so they build and test on any
    /// host and never touch the file system, the network, processes or the environment.
    const PURE: &[&str] = &[
        "velamen-path",
        "velamen-pe",
        "velamen-status",
        "velamen-format",
        "velamen-vfs",
        "velamen-modules",
        "velamen-product",
    ];

    /// The only crates that may call Windows directly or contain `unsafe` code. `velamen-host`
    /// confines both to its Windows module and forbids `unsafe` on other hosts.
    const SYSTEM: &[&str] = &["velamen-runtime", "velamen-bootstrap", "velamen-host"];

    struct Member {
        name: String,
        root: PathBuf,
        /// All but dev-dependencies.
        normal: BTreeSet<String>,
    }

    fn members() -> Vec<Member> {
        let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let output = Command::new(cargo)
            .current_dir(&workspace)
            .args(["metadata", "--format-version", "1", "--no-deps"])
            .output()
            .expect("running cargo metadata");
        assert!(output.status.success(), "cargo metadata failed");
        let metadata: Value = serde_json::from_slice(&output.stdout).expect("cargo metadata JSON");
        metadata["packages"]
            .as_array()
            .expect("packages")
            .iter()
            .map(|package| Member {
                name: package["name"].as_str().expect("name").to_owned(),
                root: Path::new(package["manifest_path"].as_str().expect("manifest path"))
                    .parent()
                    .expect("package directory")
                    .to_owned(),
                normal: package["dependencies"]
                    .as_array()
                    .expect("dependencies")
                    .iter()
                    .filter(|dependency| dependency["kind"] != "dev")
                    .map(|dependency| dependency["name"].as_str().expect("name").to_owned())
                    .collect(),
            })
            .collect()
    }

    fn sources(dir: &Path) -> Vec<PathBuf> {
        let mut files = Vec::new();
        for entry in fs::read_dir(dir).expect("reading a source directory") {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                files.extend(sources(&path));
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                files.push(path);
            }
        }
        files
    }

    #[test]
    fn dependencies_point_down() {
        for member in members().iter().filter(|member| member.name != "xtask") {
            let allowed = ALLOWED
                .iter()
                .find(|(name, _)| *name == member.name)
                .unwrap_or_else(|| panic!("{} has no place in ALLOWED", member.name))
                .1;
            for dependency in member.normal.iter().filter(|d| d.starts_with("velamen")) {
                assert!(
                    allowed.contains(&dependency.as_str()),
                    "{} may not depend on {dependency}",
                    member.name
                );
            }
            assert!(
                !member.normal.contains("windows-sys") || SYSTEM.contains(&member.name.as_str()),
                "{} may not call Windows directly",
                member.name
            );
        }
    }

    #[test]
    fn only_tests_use_the_testkit() {
        for member in members() {
            assert!(
                !member.normal.contains(TESTKIT),
                "{} may name {TESTKIT} only as a dev-dependency",
                member.name
            );
        }
    }

    #[test]
    fn only_system_crates_contain_unsafe_code() {
        for member in members()
            .iter()
            .filter(|m| !SYSTEM.contains(&m.name.as_str()))
        {
            let root = ["src/lib.rs", "src/main.rs"]
                .iter()
                .map(|file| member.root.join(file))
                .find(|file| file.is_file())
                .unwrap_or_else(|| panic!("{} has no crate root", member.name));
            let text = fs::read_to_string(&root).expect("reading a crate root");
            assert!(
                text.contains("#![forbid(unsafe_code)]"),
                "{} must forbid unsafe code",
                root.display()
            );
        }
    }

    #[test]
    fn pure_crates_do_no_io() {
        const SYSTEM_APIS: &[&str] = &["std::fs", "std::net", "std::process", "std::env"];
        for member in members().iter().filter(|m| PURE.contains(&m.name.as_str())) {
            for file in sources(&member.root.join("src")) {
                let text = fs::read_to_string(&file).expect("reading a source file");
                for api in SYSTEM_APIS {
                    assert!(
                        !text.contains(api),
                        "{} uses {api}; {} works on bytes only",
                        file.display(),
                        member.name
                    );
                }
            }
        }
    }
}
