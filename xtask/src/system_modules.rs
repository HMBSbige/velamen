//! Must run on a clean Windows 11 installation of the newest build the packer targets.
//!
//! - **Known DLLs**: the `KnownDLLs` registry values plus every module their static
//!   imports reach, API sets resolved to their hosts. That closure is what Session Manager
//!   maps into `\KnownDlls` (checked on build 26300 x64). Values whose file is absent, such
//!   as the ARM64 emulation modules on x64, are kept: a package module may not take their
//!   names on either architecture.
//! - **API sets**: contract names cut at their last hyphen the way the loader hashes them,
//!   so every minor version matches.
//! - **System modules**: `.dll`, `.drv` and `.ocx` files in System32 whose version resource
//!   names the Windows operating system as their product, which excludes redistributables
//!   and drivers that third parties install there.

use std::collections::{BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, ensure};
use velamen_modules::{ApiSetSchema, ModuleName};
use velamen_pe::PeFile;

use crate::output;

const KNOWN_DLLS_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs";

pub(crate) fn run(root: &Path) -> Result<()> {
    let system32 = PathBuf::from(std::env::var_os("SystemRoot").context("SystemRoot is not set")?)
        .join("System32");
    let schema_file = system32.join("apisetschema.dll");
    let schema_file =
        fs::read(&schema_file).with_context(|| format!("reading {}", schema_file.display()))?;
    let schema = ApiSetSchema::new(api_set_section(&schema_file)?)?;
    let mut contracts = schema
        .entries()
        .map(|entry| schema_name(entry?.contract()))
        .collect::<Result<Vec<_>>>()?;
    contracts.sort();
    let known = known_dlls(&system32, schema)?;
    let system = system_modules()?;
    let build = windows_build()?;
    let output = root.join("crates/velamen-pack/src/system/data.rs");
    fs::write(&output, render(&build, &known, &contracts, &system))
        .with_context(|| format!("writing {}", output.display()))?;
    println!(
        "wrote {} ({} known DLLs, {} API sets, {} system modules)",
        output.display(),
        known.len(),
        contracts.len(),
        system.len()
    );
    Ok(())
}

fn command_output(program: &str, args: &[&str]) -> Result<String> {
    String::from_utf8(output(Command::new(program).args(args))?)
        .with_context(|| format!("{program} output is not UTF-8"))
}

fn windows_build() -> Result<String> {
    let text = command_output(
        "powershell",
        &[
            "-NoProfile",
            "-Command",
            "$v = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'; \
             \"Windows NT $($v.CurrentMajorVersionNumber).$($v.CurrentMinorVersionNumber) \
             build $($v.CurrentBuild).$($v.UBR) $env:PROCESSOR_ARCHITECTURE\"",
        ],
    )?;
    Ok(text.trim().to_owned())
}

fn known_dlls(system32: &Path, schema: ApiSetSchema<'_>) -> Result<BTreeSet<String>> {
    let text = command_output("reg", &["query", KNOWN_DLLS_KEY])?;
    let mut known = BTreeSet::new();
    let mut queue = VecDeque::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        if let (Some(_), Some("REG_SZ"), Some(file)) = (fields.next(), fields.next(), fields.next())
        {
            let name = file.to_ascii_lowercase();
            if known.insert(name.clone()) {
                queue.push_back(name);
            }
        }
    }
    ensure!(!known.is_empty(), "no KnownDLLs values in {KNOWN_DLLS_KEY}");
    while let Some(name) = queue.pop_front() {
        let Ok(bytes) = fs::read(system32.join(&name)) else {
            continue;
        };
        let pe = PeFile::parse(&bytes).with_context(|| format!("parsing {name}"))?;
        for descriptor in pe.imports().with_context(|| format!("imports of {name}"))? {
            let descriptor = descriptor.with_context(|| format!("imports of {name}"))?;
            let import = descriptor.name.to_bytes();
            let api_set = ModuleName::from_import(import)
                .and_then(|name| schema.find(name.api_set_contract()?));
            let host = match api_set {
                Some(entry) => schema_name(entry.default_host())?,
                None => String::from_utf8_lossy(import).to_ascii_lowercase(),
            };
            if !host.is_empty() && known.insert(host.clone()) {
                queue.push_back(host);
            }
        }
    }
    known.insert("ntdll.dll".to_owned());
    Ok(known)
}

fn system_modules() -> Result<BTreeSet<String>> {
    let script = "[Console]::OutputEncoding = [Text.Encoding]::UTF8; \
        Get-ChildItem -LiteralPath (Join-Path $env:SystemRoot 'System32') -File | \
        Where-Object { $_.Extension -in '.dll', '.drv', '.ocx' } | \
        ForEach-Object { $_.Name + [char]9 + $_.VersionInfo.ProductName }";
    let text = command_output("powershell", &["-NoProfile", "-Command", script])?;
    let modules: BTreeSet<String> = text
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .filter(|(_, product)| product.contains("Windows") && product.contains("Operating System"))
        .map(|(name, _)| name.to_ascii_lowercase())
        .filter(|name| name.is_ascii())
        .collect();
    ensure!(
        modules.len() > 1000,
        "only {} system modules found",
        modules.len()
    );
    Ok(modules)
}

fn api_set_section(bytes: &[u8]) -> Result<&[u8]> {
    let pe = PeFile::parse(bytes).context("parsing apisetschema.dll")?;
    let section = pe
        .sections()
        .find(|s| s.name_bytes() == b".apiset")
        .context("apisetschema.dll has no .apiset section")?;
    let start = usize::try_from(section.pointer_to_raw_data)?;
    let len = usize::try_from(section.size_of_raw_data)?;
    start
        .checked_add(len)
        .and_then(|end| bytes.get(start..end))
        .context(".apiset section is truncated")
}

fn schema_name(units: impl Iterator<Item = u16>) -> Result<String> {
    let name: String = char::decode_utf16(units).collect::<Result<_, _>>()?;
    Ok(name.to_ascii_lowercase())
}

fn render(
    build: &str,
    known: &BTreeSet<String>,
    contracts: &[String],
    system: &BTreeSet<String>,
) -> String {
    let mut out =
        format!("// @generated by `cargo xtask gen-system-modules` on {build}. Do not edit.\n");
    list(&mut out, "Lowercase and sorted.", "KNOWN_DLLS", known);
    list(
        &mut out,
        "API set contract names up to their last hyphen, lowercase and sorted.",
        "API_SETS",
        contracts,
    );
    list(&mut out, "Lowercase and sorted.", "SYSTEM_MODULES", system);
    out
}

fn list<'a>(out: &mut String, doc: &str, name: &str, items: impl IntoIterator<Item = &'a String>) {
    let _ = write!(
        out,
        "\n/// {doc}\n#[rustfmt::skip]\npub(super) const {name}: &[&str] = &[\n"
    );
    for item in items {
        let _ = writeln!(out, "    \"{item}\",");
    }
    out.push_str("];\n");
}
