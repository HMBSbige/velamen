//! Smoke tests against images installed with Windows and .NET.
#![cfg(windows)]

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use velamen_pe::{
    Architecture, ExportTarget, ImportedSymbol, Machine, NativeHeader, PeFile, ResourceDirectory,
    ResourceKey, TargetOs, guard_flags, resource_type,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// The images installed on the host are x64 ones only on an x64 host.
const HOST_IS_X64: bool = cfg!(target_arch = "x86_64");

fn system32() -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    Path::new(&root).join("System32")
}

fn walk_resources(pe: &PeFile<'_>, directory: &ResourceDirectory<'_>) -> TestResult<usize> {
    let mut leaves = 0;
    for entry in directory.entries() {
        let entry = entry?;
        if let Some(sub) = entry.directory() {
            leaves += walk_resources(pe, sub)?;
        } else if let Some(data) = entry.data() {
            pe.resource_bytes(data)?;
            leaves += 1;
        }
    }
    Ok(leaves)
}

fn check_everything(pe: &PeFile<'_>) -> TestResult {
    pe.validate_layout()?;
    pe.architecture()?;
    for descriptor in pe.imports()? {
        for entry in descriptor?.entries()? {
            entry?;
        }
    }
    for descriptor in pe.delay_imports()? {
        for entry in descriptor?.entries()? {
            entry?;
        }
    }
    if let Some(exports) = pe.exports()? {
        for named in exports.names() {
            let named = named?;
            let found = exports.by_name(named.name.to_bytes())?;
            assert_eq!(found.map(|f| f.ordinal), Some(named.ordinal));
        }
    }
    for reloc in pe.base_relocations()? {
        reloc?;
    }
    if let Some(tls) = pe.tls()? {
        for callback in tls.callbacks()? {
            callback?;
        }
    }
    if let Some(config) = pe.load_config()? {
        config.guard_cf_functions()?.for_each(drop);
    }
    if let Some(root) = pe.resources()? {
        walk_resources(pe, &root)?;
    }
    if let Some(cli) = pe.cli_header()? {
        pe.native_header(&cli)?;
    }
    pe.certificate_range()?;
    Ok(())
}

#[test]
fn system_dlls_parse_completely() -> TestResult {
    let names = [
        "kernel32.dll",
        "kernelbase.dll",
        "ntdll.dll",
        "user32.dll",
        "gdi32.dll",
        "advapi32.dll",
        "combase.dll",
        "shell32.dll",
        "ole32.dll",
        "ucrtbase.dll",
        "msvcrt.dll",
        "notepad.exe",
        "cmd.exe",
    ];
    let mut delay_loaded = 0;
    for name in names {
        let path = system32().join(name);
        let data = fs::read(&path)?;
        let pe = PeFile::parse(&data)?;
        check_everything(&pe).map_err(|e| format!("{}: {e}", path.display()))?;
        if HOST_IS_X64 {
            assert_eq!(pe.architecture()?, Architecture::X64, "{name}");
        }
        assert!(pe.is_pe32_plus());
        delay_loaded += pe.delay_imports()?.count();
    }
    assert!(delay_loaded > 0, "some system DLL delay-loads a module");
    Ok(())
}

#[test]
fn kernel32_exports_imports_and_resources() -> TestResult {
    let data = fs::read(system32().join("kernel32.dll"))?;
    let pe = PeFile::parse(&data)?;
    assert!(pe.is_dll());

    let exports = pe.exports()?.ok_or("kernel32 exports")?;
    assert_eq!(exports.name, Some(c"KERNEL32.dll"));
    let create = exports.by_name(b"CreateFileW")?.ok_or("CreateFileW")?;
    assert!(matches!(create.target, ExportTarget::Rva(_)));
    assert_eq!(
        exports.by_ordinal(create.ordinal)?,
        Some(create.target),
        "name and ordinal lookups agree"
    );
    let forwarders = exports
        .names()
        .filter(|n| matches!(n, Ok(n) if matches!(n.target, ExportTarget::Forwarder(_))))
        .count();
    assert!(forwarders > 10, "kernel32 forwards to NTDLL and API sets");

    let modules: Vec<_> = pe
        .imports()?
        .map(|d| d.map(|d| d.name.to_string_lossy().to_ascii_lowercase()))
        .collect::<Result<_, _>>()?;
    assert!(modules.iter().any(|m| m.starts_with("api-ms-win-")));
    let by_name = pe
        .imports()?
        .flatten()
        .flat_map(|d| d.entries().into_iter().flatten().flatten())
        .filter(|e| matches!(e.symbol, ImportedSymbol::Name { .. }))
        .count();
    assert!(by_name > 100);

    let config = pe.load_config()?.ok_or("load config")?;
    let flags = config.guard_flags().ok_or("guard flags")?;
    assert_ne!(flags & guard_flags::CF_INSTRUMENTED, 0);
    assert!(config.guard_cf_functions()?.len() > 100);
    assert!(pe.base_relocations()?.count() > 100);

    // VS_VERSIONINFO starts with wLength, wValueLength, wType and then the key.
    let versions = pe
        .resources()?
        .ok_or("resources")?
        .find(ResourceKey::Id(resource_type::VERSION))?
        .ok_or("RT_VERSION")?;
    let name = versions
        .directory()
        .ok_or("type directory")?
        .entries()
        .next();
    let language = name.ok_or("version name")??;
    let language = language
        .directory()
        .ok_or("name directory")?
        .entries()
        .next();
    let data = *language
        .ok_or("version language")??
        .data()
        .ok_or("data entry")?;
    let bytes = pe.resource_bytes(&data)?;
    let key: Vec<u8> = "VS_VERSION_INFO"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert_eq!(bytes.get(6..6 + key.len()), Some(&key[..]));
    Ok(())
}

fn newest_dir(parent: &Path) -> Option<PathBuf> {
    let mut dirs: Vec<_> = fs::read_dir(parent)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    dirs.pop()
}

#[test]
fn dotnet_runtime_images_are_classified() -> TestResult {
    let program_files =
        std::env::var_os("ProgramFiles").unwrap_or_else(|| "C:\\Program Files".into());
    let dotnet = Path::new(&program_files).join("dotnet");
    let Some(runtime) = newest_dir(&dotnet.join("shared").join("Microsoft.NETCore.App")) else {
        eprintln!("no .NET runtime installed; skipped");
        return Ok(());
    };

    let data = fs::read(runtime.join("System.Private.CoreLib.dll"))?;
    let pe = PeFile::parse(&data)?;
    check_everything(&pe)?;
    let cli = pe.cli_header()?.ok_or("CoreLib is managed")?;
    let NativeHeader::ReadyToRun(r2r) = pe.native_header(&cli)? else {
        panic!("CoreLib is ReadyToRun");
    };
    let target = r2r.target.ok_or("R2R target")?;
    assert_eq!(target.os, TargetOs::Windows);
    if HOST_IS_X64 {
        assert_eq!(target.machine, Machine::AMD64);
    }

    let data = fs::read(runtime.join("coreclr.dll"))?;
    let pe = PeFile::parse(&data)?;
    check_everything(&pe)?;
    assert_eq!(pe.cli_header()?, None);
    if HOST_IS_X64 {
        assert_eq!(pe.architecture()?, Architecture::X64);
    }

    let packs = dotnet.join("packs").join("Microsoft.NETCore.App.Ref");
    if let Some(reference) = newest_dir(&packs).and_then(|p| newest_dir(&p.join("ref"))) {
        let data = fs::read(reference.join("System.Runtime.dll"))?;
        let pe = PeFile::parse(&data)?;
        check_everything(&pe)?;
        let cli = pe.cli_header()?.ok_or("reference assembly is managed")?;
        assert_eq!(pe.native_header(&cli)?, NativeHeader::None);
    }
    Ok(())
}

#[test]
#[ignore = "reads thousands of files"]
fn all_of_system32_parses_completely() -> TestResult {
    let mut architectures = std::collections::BTreeMap::<String, usize>::new();
    for entry in fs::read_dir(system32())? {
        let path = entry?.path();
        let is_pe = path.extension().is_some_and(|e| {
            ["dll", "exe", "sys", "cpl", "ocx"]
                .iter()
                .any(|x| e.eq_ignore_ascii_case(x))
        });
        if !is_pe {
            continue;
        }
        let Ok(data) = fs::read(&path) else {
            continue;
        };
        let Ok(pe) = PeFile::parse(&data) else {
            continue;
        };
        check_everything(&pe).map_err(|e| format!("{}: {e}", path.display()))?;
        *architectures
            .entry(format!("{:?}", pe.architecture()?))
            .or_default() += 1;
    }
    eprintln!("checked images by architecture: {architectures:?}");
    Ok(())
}
