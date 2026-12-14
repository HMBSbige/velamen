use std::path::Path;

use anyhow::Result;

use crate::run;

pub(crate) fn run_all(root: &Path, locked: bool) -> Result<()> {
    let cargo = |args: &[&str]| {
        let mut command = crate::cargo();
        command.current_dir(root).args(args);
        if locked && args.first() != Some(&"fmt") {
            command.arg("--locked");
        }
        command
    };
    run(&mut cargo(&["fmt", "--all", "--check"]))?;
    run(cargo(&["clippy", "--workspace", "--all-targets"]).args(["--", "-D", "warnings"]))?;
    // Code for ARM64 Windows is checked only on a Windows host.
    if cfg!(windows) {
        run(cargo(&[
            "clippy",
            "--workspace",
            "--all-targets",
            "--target",
            "aarch64-pc-windows-msvc",
        ])
        .args(["--", "-D", "warnings"]))?;
    }
    // No other check compiles the bootstrap's C runtime replacements, which this feature adds.
    if cfg!(all(windows, target_arch = "x86_64")) {
        run(cargo(&[
            "clippy",
            "--package",
            "velamen-bootstrap",
            "--lib",
            "--features",
            "cdylib-nocrt",
        ])
        .args(["--", "-D", "warnings"]))?;
    }
    run(&mut cargo(&["test", "--workspace", "--no-fail-fast"]))?;
    run(cargo(&[
        "doc",
        "--workspace",
        "--no-deps",
        "--document-private-items",
    ])
    .env("RUSTDOCFLAGS", "-D warnings"))
}
