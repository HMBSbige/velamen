//! Embeds the optional images named by `VELAMEN_RUNTIME_X64` and `VELAMEN_RUNTIME_ARM64`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::{env, fs};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out = PathBuf::from(env::var_os("OUT_DIR").ok_or("OUT_DIR is not set")?);
    let mut code = String::new();
    for (var, constant) in [
        ("VELAMEN_RUNTIME_X64", "RUNTIME_X64"),
        ("VELAMEN_RUNTIME_ARM64", "RUNTIME_ARM64"),
    ] {
        println!("cargo::rerun-if-env-changed={var}");
        let value = match env::var_os(var) {
            Some(path) => {
                let path = fs::canonicalize(&path)
                    .map_err(|error| format!("{var}={}: {error}", Path::new(&path).display()))?;
                let text = path
                    .to_str()
                    .ok_or_else(|| format!("{var} is not Unicode"))?;
                println!("cargo::rerun-if-changed={text}");
                format!("Some(include_bytes!({text:?}))")
            }
            None => "None".to_owned(),
        };
        writeln!(
            code,
            "pub(crate) const {constant}: Option<&[u8]> = {value};"
        )?;
    }
    fs::write(out.join("runtimes.rs"), code)?;
    Ok(())
}
