//! C++/CLI projects build with Visual Studio's `MSBuild`, not `dotnet`.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result};

use super::dotnet;
use super::msvc::Toolchain;
use super::{copy_into, native, recreate_dir};
use crate::run;
use crate::samples::{Arch, Dotnet, Form, INTEROP_HOST, INTEROP_LAUNCHER, Layout, Model, Sample};

/// `InteropSelfContained`, not `SelfContained`: as a global property that would also reach
/// `Bridge.vcxproj`, and C++/CLI projects cannot be self-contained.
fn properties(form: Form) -> impl Iterator<Item = &'static str> {
    let self_contained = if form.framework_dependent() {
        "-p:InteropSelfContained=false"
    } else {
        "-p:InteropSelfContained=true"
    };
    let single_file = (form.model() == Model::SingleFile).then_some("-p:PublishSingleFile=true");
    [self_contained].into_iter().chain(single_file)
}

const BRIDGE_FILES: [&str; 5] = [
    "Bridge.dll",
    "Bridge.runtimeconfig.json",
    "Bridge.deps.json",
    "Ijwhost.dll",
    "Probe.dll",
];

/// `/clr` needs the DLL CRT, which every deployment carries beside its EXE.
const CRT: [&str; 3] = ["vcruntime140.dll", "vcruntime140_1.dll", "msvcp140.dll"];

pub(super) fn build(layout: &Layout, toolchain: &Toolchain, versions: &[Dotnet]) -> Result<()> {
    let obj = layout.obj(Arch::X64).join("interop");
    let calc_dir = obj.join("native");
    let calc = native::build_calc(layout, toolchain, &calc_dir)?;
    let mut shared = vec![calc.clone()];
    shared.extend(crt(toolchain)?);
    for &version in versions {
        let deployments = Path::new(Sample::Interop.name()).join(version.tfm());
        for &form in Sample::Interop.forms() {
            let dir = deployments.join(form.name());
            let out = layout.out(Arch::X64).join(&dir);
            recreate_dir(&out)?;
            run(msbuild(layout, toolchain, version, &dir, &calc_dir)
                .arg("interop/Interop/Interop.csproj")
                .args(["-t:Publish", "-p:RuntimeIdentifier=win-x64"])
                .arg(format!("-p:PublishDir={}\\", out.display()))
                .args(properties(form)))?;
            for file in &shared {
                copy_into(file, &out)?;
            }
        }

        let dir = deployments.join(INTEROP_HOST);
        let out = layout.out(Arch::X64).join(&dir);
        recreate_dir(&out)?;
        run(msbuild(layout, toolchain, version, &dir, &calc_dir)
            .arg("interop/Bridge/Bridge.vcxproj"))?;
        let bridge = layout.obj(Arch::X64).join(&dir).join(r"bin\Bridge");
        for name in BRIDGE_FILES {
            copy_into(&bridge.join(name), &out)?;
        }
        let host_obj = layout.obj(Arch::X64).join(&dir).join("native");
        recreate_dir(&host_obj)?;
        for lib in [calc_dir.join("calc.lib"), bridge.join("Bridge.lib")] {
            copy_into(&lib, &host_obj)?;
        }
        native::build_host(layout, toolchain, &host_obj, &out)?;
        for file in &shared {
            copy_into(file, &out)?;
        }

        build_launcher(layout, toolchain, version, &calc_dir, &calc)?;
    }
    Ok(())
}

fn build_launcher(
    layout: &Layout,
    toolchain: &Toolchain,
    version: Dotnet,
    calc_dir: &Path,
    calc: &Path,
) -> Result<()> {
    let dir = Path::new(Sample::Interop.name())
        .join(version.tfm())
        .join(INTEROP_LAUNCHER);
    let out = layout.out(Arch::X64).join(&dir);
    dotnet::publish(
        layout,
        toolchain,
        Arch::X64,
        version,
        "interop/AotLib/AotLib.csproj",
        &dir,
        Form::Aot,
    )?;
    let obj = layout.obj(Arch::X64).join(&dir);
    run(
        dotnet::prepare(Command::new("dotnet").arg("publish"), layout)
            .args([
                "interop/Probe/Probe.csproj",
                "-c",
                "Release",
                "-f",
                version.tfm(),
                "-o",
            ])
            .arg(&out)
            .arg(format!("-p:ArtifactsPath={}", obj.join("probe").display())),
    )?;
    let pack = host_pack(version)?;
    copy_into(&pack.join("nethost.dll"), &out)?;
    copy_into(calc, &out)?;
    let native = obj.join("native");
    recreate_dir(&native)?;
    for lib in [calc_dir.join("calc.lib"), pack.join("nethost.lib")] {
        copy_into(&lib, &native)?;
    }
    native::build_launcher(layout, toolchain, &native, &out, &pack)
}

/// The newest x64 host pack of `version` in the .NET installation of the SDK that `dotnet`
/// runs.
fn host_pack(version: Dotnet) -> Result<PathBuf> {
    let major = version.major();
    let output = Command::new("dotnet")
        .arg("--list-sdks")
        .output()
        .context("running dotnet --list-sdks")?;
    // Lines read `<version> [<installation>\sdk]`.
    let stdout = String::from_utf8(output.stdout)?;
    let sdks = stdout
        .lines()
        .find_map(|line| line.split_once(" [")?.1.strip_suffix(']'))
        .context("dotnet --list-sdks lists no SDK")?;
    let packs = Path::new(sdks)
        .parent()
        .context("the SDK directory has no parent")?
        .join(r"packs\Microsoft.NETCore.App.Host.win-x64");
    let version = fs::read_dir(&packs)
        .with_context(|| format!("reading {}", packs.display()))?
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let parts: Vec<u32> = name
                .split('.')
                .map(str::parse)
                .collect::<Result<_, _>>()
                .ok()?;
            (parts.first() == Some(&major)).then_some((parts, name))
        })
        .max()
        .map(|(_, name)| name)
        .with_context(|| format!("no .NET {major} host pack in {}", packs.display()))?;
    Ok(packs.join(version).join(r"runtimes\win-x64\native"))
}

fn msbuild(
    layout: &Layout,
    toolchain: &Toolchain,
    version: Dotnet,
    dir: &Path,
    calc_dir: &Path,
) -> Command {
    let mut command = toolchain.command("msbuild");
    // vcvarsall's `Platform` would become an MSBuild property; x64 is passed explicitly.
    dotnet::prepare(command.env_remove("Platform"), layout)
        .args(["-nologo", "-v:m", "-restore"])
        .args(["-p:Configuration=Release", "-p:Platform=x64"])
        .arg(format!("-p:TargetFramework={}", version.tfm()))
        .arg(format!("-p:BridgeFramework={}", version.tfm()))
        .arg(format!(
            "-p:ArtifactsPath={}",
            layout.obj(Arch::X64).join(dir).display()
        ))
        .arg(format!("-p:CalcDir={}", calc_dir.display()));
    command
}

fn crt(toolchain: &Toolchain) -> Result<Vec<PathBuf>> {
    let redist = toolchain
        .var("VCToolsRedistDir")
        .context("vcvarsall set no VCToolsRedistDir")?;
    let x64 = Path::new(redist).join("x64");
    let dir = fs::read_dir(&x64)
        .with_context(|| format!("reading {}", x64.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| {
            path.file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|name| {
                    name.starts_with("Microsoft.VC")
                        && Path::new(name)
                            .extension()
                            .is_some_and(|extension| extension.eq_ignore_ascii_case("CRT"))
                })
        })
        .with_context(|| format!("no Microsoft.VC*.CRT in {}", x64.display()))?;
    Ok(CRT.iter().map(|name| dir.join(name)).collect())
}
