//! Expected values come from the sources in `samples/interop/` and from documented Windows
//! behavior, not from earlier runs.

use anyhow::{Context as _, Result, ensure};
use serde_json::{Value, json};
use velamen_pack::dotnet::json::RuntimeOptions;
use velamen_pe::{CliFlags, PeFile};

use super::check::{
    check_arch, check_exe, check_native, check_options, expect, expect_leaves, expect_module,
    expect_prefix, native_image, read,
};
use super::{Deployments, Entry, Expectations, Run, Start};
use crate::samples::{INTEROP_HOST, INTEROP_LAUNCHER, Model, Sample};

pub(super) const ENTRY: Entry = Entry {
    sample: Sample::Interop,
    exe: "Interop.exe",
    modules: &BRIDGE_NATIVE,
    deployments: Deployments::Forms {
        default: Sample::Interop.forms(),
    },
    error: ERROR,
    expectations: |_| Ok(Box::new(Interop)),
};

pub(super) const HOST: Entry = Entry {
    sample: Sample::Interop,
    exe: "Host.exe",
    modules: &BRIDGE_NATIVE,
    deployments: Deployments::Dotnet {
        dir: Some(INTEROP_HOST),
        start: Start::Host,
    },
    error: ERROR,
    expectations: |_| Ok(Box::new(Host)),
};

pub(super) const LAUNCHER: Entry = Entry {
    sample: Sample::Interop,
    exe: "Launcher.exe",
    modules: &LAUNCHER_NATIVE,
    deployments: Deployments::Dotnet {
        dir: Some(INTEROP_LAUNCHER),
        start: Start::Host,
    },
    error: ERROR,
    expectations: |_| Ok(Box::new(Launcher)),
};

const ERROR: &str = "/error";

const BRIDGE_NATIVE: [&str; 6] = [
    CALC,
    BRIDGE,
    "Ijwhost.dll",
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "msvcp140.dll",
];
const CALC: &str = "calc.dll";
const BRIDGE: &str = "Bridge.dll";

const LAUNCHER_NATIVE: [&str; 3] = [CALC, AOT_LIB, "nethost.dll"];
const AOT_LIB: &str = "AotLib.dll";

#[derive(Debug)]
struct Interop;

#[derive(Debug)]
struct Host;

#[derive(Debug)]
struct Launcher;

impl Expectations for Interop {
    fn check_files(&self, run: &Run) -> Result<()> {
        check_exe(run, ENTRY.exe).context(ENTRY.exe)?;
        check_libraries(run)
    }

    fn check_result(&self, run: &Run, json: &Value, problems: &mut Vec<String>) -> Result<()> {
        let (_, form) = run.published()?;
        let bundled = form.model() == Model::SingleFile;
        let managed = |name| if bundled { "" } else { name };
        let want = json!({
            "entry": ENTRY.exe,
            "pinvoke_next_id": 1,
            "bridge": { "multiply": 42, "next_id": 2, "greeting": "你好，Velamen" },
            "assemblies": { "Interop": managed("Interop.dll"), "Probe": managed("Probe.dll") },
            "events": "calc:construct;calc:attach;",
        });
        check_report(run, json, &want, &BRIDGE_NATIVE, problems)
    }
}

impl Expectations for Host {
    fn check_files(&self, run: &Run) -> Result<()> {
        check_exe(run, HOST.exe).context(HOST.exe)?;
        check_native(run, HOST.exe, &[CALC, BRIDGE], &[])?;
        check_runtimeconfig(run, "Bridge.runtimeconfig.json")?;
        check_libraries(run)
    }

    fn check_result(&self, run: &Run, json: &Value, problems: &mut Vec<String>) -> Result<()> {
        let want = json!({
            "entry": HOST.exe,
            "native_next_id": 1,
            "bridge": { "multiply": 42, "next_id": 2, "greeting": "你好，Velamen" },
            "assemblies": { "Probe": "Probe.dll" },
            "events": "calc:construct;calc:attach;Host:main;",
        });
        check_report(run, json, &want, &BRIDGE_NATIVE, problems)?;
        expect_absent(json, "/assemblies/Interop", problems);
        Ok(())
    }
}

impl Expectations for Launcher {
    fn check_files(&self, run: &Run) -> Result<()> {
        check_exe(run, LAUNCHER.exe).context(LAUNCHER.exe)?;
        check_native(run, LAUNCHER.exe, &[CALC, "nethost.dll"], &[])?;
        check_runtimeconfig(run, "Probe.runtimeconfig.json")?;
        check_native(run, CALC, &[], &[])?;
        let aot = read(run, AOT_LIB)?;
        let pe = native_image(&aot, run.arch).context(AOT_LIB)?;
        let exports = pe.exports()?.context("no export table")?;
        ensure!(
            exports.by_name(b"aot_next_id")?.is_some(),
            "{AOT_LIB}: expected an export aot_next_id"
        );
        Ok(())
    }

    /// The entry, `AotLib.dll` and `Probe.dll` share one `calc.dll`: the counter goes on.
    fn check_result(&self, run: &Run, json: &Value, problems: &mut Vec<String>) -> Result<()> {
        let want = json!({
            "entry": LAUNCHER.exe,
            "native_next_id": 1,
            "aot_next_id": 2,
            "managed_next_id": 3,
            "assemblies": { "Probe": "Probe.dll" },
            "events": "calc:construct;calc:attach;Launcher:main;",
        });
        check_report(run, json, &want, &LAUNCHER_NATIVE, problems)?;
        for pointer in ["/assemblies/Interop", "/assemblies/Bridge"] {
            expect_absent(json, pointer, problems);
        }
        expect(json, "/modules/Bridge.dll", &Value::Null, problems);
        Ok(())
    }
}

fn expect_absent(json: &Value, pointer: &str, problems: &mut Vec<String>) {
    if let Some(got) = json.pointer(pointer) {
        problems.push(format!("{pointer}: expected nothing, got {got}"));
    }
}

fn check_runtimeconfig(run: &Run, name: &'static str) -> Result<()> {
    let options = RuntimeOptions::parse(&read(run, name)?).context(name)?;
    check_options(&options, run).context(name)
}

fn check_libraries(run: &Run) -> Result<()> {
    check_native(run, CALC, &[], &[])?;
    let bridge = read(run, BRIDGE)?;
    let pe = PeFile::parse(&bridge).context(BRIDGE)?;
    check_arch(&pe, run.arch).context(BRIDGE)?;
    let header = pe
        .cli_header()?
        .with_context(|| format!("{BRIDGE}: no CLI header"))?;
    ensure!(
        !header.flags.contains(CliFlags::IL_ONLY),
        "{BRIDGE}: expected a mixed-mode assembly, got IL only"
    );
    Ok(())
}

fn check_report(
    run: &Run,
    json: &Value,
    want: &Value,
    modules: &[&str],
    problems: &mut Vec<String>,
) -> Result<()> {
    let version = run.dotnet().context("the interop sample runs on .NET")?;
    expect_leaves(json, want, problems);
    let prefix = format!(".NET {}.", version.major());
    expect_prefix(json, "/runtime", &prefix, problems);
    for name in modules {
        expect_module(json, &format!("/modules/{name}"), name, problems);
    }
    Ok(())
}
