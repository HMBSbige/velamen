use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Builds `source` with `rustc --edition 2024` and `args` into `out` in `directory`, which also
/// receives the source under the stem of `out`.
pub(crate) fn rustc(
    directory: &Path,
    out: &str,
    source: &str,
    args: impl IntoIterator<Item = impl AsRef<OsStr>>,
) -> PathBuf {
    let stem = Path::new(out).file_stem().unwrap().to_str().unwrap();
    let source_path = directory.join(format!("{stem}.rs"));
    fs::write(&source_path, source).unwrap();
    let out = directory.join(out);
    let output = Command::new("rustc")
        .args(["--edition", "2024"])
        .args(args)
        .arg("-o")
        .arg(&out)
        .arg(&source_path)
        .output()
        .expect("running rustc");
    assert!(
        output.status.success(),
        "rustc could not build {}: {}",
        out.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    out
}
