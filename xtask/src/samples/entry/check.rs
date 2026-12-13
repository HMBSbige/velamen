use std::fs;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use serde_json::Value;
use velamen_pack::dotnet::bundle::{find_marker, read_bundle};
use velamen_pack::dotnet::json::RuntimeOptions;
use velamen_pe::PeFile;

use super::{Run, Runtime, Start, push_key, shown};
use crate::samples::{Arch, Model};

pub(super) fn read(run: &Run, name: &str) -> Result<Vec<u8>> {
    let path = run.dir.join(name);
    fs::read(&path).with_context(|| format!("reading {}", path.display()))
}

pub(super) fn check_exe(run: &Run, name: &str) -> Result<()> {
    let exe = read(run, name)?;
    native_image(&exe, run.arch)?;
    let marker = find_marker(&exe).filter(|marker| marker.header_offset != 0);
    let model = match run.runtime {
        Runtime::Dotnet(_, Start::Published(form)) => Some(form.model()),
        Runtime::Native | Runtime::Dotnet(_, Start::Host) => None,
    };
    let config = match model {
        None | Some(Model::Aot) => {
            ensure!(marker.is_none(), "expected no single-file bundle");
            return Ok(());
        }
        Some(Model::MultiFile) => {
            ensure!(marker.is_none(), "expected no single-file bundle");
            let config = Path::new(name).with_extension("runtimeconfig.json");
            read(run, &config.to_string_lossy())?
        }
        Some(Model::SingleFile) => {
            let bundle = read_bundle(&exe, marker.context("no single-file bundle")?)
                .context("single-file bundle")?;
            ensure!(!bundle.extracts(), "the bundle extracts files when run");
            let config = bundle.runtimeconfig_json;
            exe.get(usize::try_from(config.offset)?..)
                .and_then(|rest| rest.get(..usize::try_from(config.size).ok()?))
                .context("bundled runtimeconfig.json is outside the input")?
                .to_vec()
        }
    };
    let options = RuntimeOptions::parse(&config).context("runtimeconfig.json")?;
    check_options(&options, run)
}

pub(super) fn check_options(options: &RuntimeOptions, run: &Run) -> Result<()> {
    let version = run.dotnet().context("a native deployment runs no .NET")?;
    if run.framework_dependent() {
        ensure!(
            options.included_frameworks.is_empty(),
            "not framework-dependent"
        );
        let shared = options.framework_references();
        ensure!(
            shared.iter().any(|f| f.name == "Microsoft.NETCore.App"),
            "no reference to the shared Microsoft.NETCore.App"
        );
    } else {
        ensure!(
            !options.included_frameworks.is_empty(),
            "not self-contained"
        );
    }
    ensure!(
        options.major_version() == Some(version.major()),
        "expected .NET {}",
        version.major()
    );
    Ok(())
}

pub(super) fn check_native(
    run: &Run,
    name: &str,
    imports: &[&str],
    delay_imports: &[&str],
) -> Result<()> {
    let check = || -> Result<()> {
        let bytes = read(run, name)?;
        let pe = native_image(&bytes, run.arch)?;
        let static_found = pe
            .imports()?
            .map(|module| module.map(|module| module.name.to_bytes()))
            .collect::<Result<Vec<_>, _>>()?;
        let delay_found = pe
            .delay_imports()?
            .map(|module| module.map(|module| module.name.to_bytes()))
            .collect::<Result<Vec<_>, _>>()?;
        for (want, found, kind) in [
            (imports, static_found, "a static import"),
            (delay_imports, delay_found, "a delay import"),
        ] {
            for import in want {
                ensure!(
                    found
                        .iter()
                        .any(|found| found.eq_ignore_ascii_case(import.as_bytes())),
                    "expected {kind} of {import}"
                );
            }
        }
        Ok(())
    };
    check().with_context(|| name.to_owned())
}

pub(super) fn native_image(image: &[u8], arch: Arch) -> Result<PeFile<'_>> {
    let pe = PeFile::parse(image)?;
    check_arch(&pe, arch)?;
    ensure!(pe.cli_header()?.is_none(), "expected a native image");
    Ok(pe)
}

/// No other machine, no hybrid image.
pub(super) fn check_arch(pe: &PeFile<'_>, arch: Arch) -> Result<()> {
    let got = pe.architecture()?;
    ensure!(got == arch.pe(), "expected {}, got {got:?}", arch.name());
    Ok(())
}

pub(super) fn expect(json: &Value, pointer: &str, want: &Value, problems: &mut Vec<String>) {
    let got = json.pointer(pointer);
    if got != Some(want) {
        problems.push(format!("{pointer}: expected {want}, got {}", shown(got)));
    }
}

/// A leaf of `want` is any value but a non-empty object; fields it leaves out are not checked.
pub(super) fn expect_leaves(json: &Value, want: &Value, problems: &mut Vec<String>) {
    fn walk(json: &Value, pointer: &mut String, want: &Value, problems: &mut Vec<String>) {
        match want {
            Value::Object(fields) if !fields.is_empty() => {
                for (key, want) in fields {
                    let len = pointer.len();
                    push_key(pointer, key);
                    walk(json, pointer, want, problems);
                    pointer.truncate(len);
                }
            }
            _ => expect(json, pointer, want, problems),
        }
    }
    walk(json, &mut String::new(), want, problems);
}

pub(super) fn expect_prefix(json: &Value, pointer: &str, prefix: &str, problems: &mut Vec<String>) {
    let got = json.pointer(pointer);
    if !got
        .and_then(Value::as_str)
        .is_some_and(|text| text.starts_with(prefix))
    {
        problems.push(format!(
            "{pointer}: expected \"{prefix}*\", got {}",
            shown(got)
        ));
    }
}

/// The loader keeps the spelling a module was requested by, such as the `.DLL` it appends, so
/// case is not compared.
pub(super) fn expect_module(json: &Value, pointer: &str, path: &str, problems: &mut Vec<String>) {
    let got = json.pointer(pointer);
    if !got
        .and_then(Value::as_str)
        .is_some_and(|got| got.eq_ignore_ascii_case(path))
    {
        problems.push(format!(
            "{pointer}: expected {path} in the deployment, got {}",
            shown(got)
        ));
    }
}
