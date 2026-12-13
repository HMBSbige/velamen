use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Result;

use super::msvc::Toolchain;
use super::recreate_dir;
use crate::run;
use crate::samples::{Arch, Dotnet, Form, Layout, Model, Sample};

fn properties(form: Form) -> &'static [&'static str] {
    match form {
        Form::SinglefileScd => &["-p:PublishSingleFile=true", "--self-contained", "true"],
        Form::Aot => &["-p:PublishAot=true"],
        Form::SinglefileFdd => &["-p:PublishSingleFile=true", "--self-contained", "false"],
        Form::MultifileFdd => &["--self-contained", "false"],
        Form::MultifileScd => &["--self-contained", "true"],
        Form::MultifileFddR2r => &["--self-contained", "false", "-p:PublishReadyToRun=true"],
        // Without a runtime identifier, a publish is framework-dependent.
        Form::MultifilePortable => &[],
        Form::SinglefileScdExtractNative => &[
            "-p:PublishSingleFile=true",
            "--self-contained",
            "true",
            "-p:IncludeNativeLibrariesForSelfExtract=true",
        ],
        Form::SinglefileScdExtractAll => &[
            "-p:PublishSingleFile=true",
            "--self-contained",
            "true",
            "-p:IncludeAllContentForSelfExtract=true",
        ],
    }
}

pub(super) fn publish_avalonia(
    layout: &Layout,
    toolchain: &Toolchain,
    arch: Arch,
    version: Dotnet,
) -> Result<()> {
    let sample = Sample::Avalonia;
    for &form in sample.forms() {
        let dir = Path::new(sample.name())
            .join(version.tfm())
            .join(form.name());
        let project = "avalonia/AvaloniaProbe.csproj";
        publish(layout, toolchain, arch, version, project, &dir, form)?;
    }
    Ok(())
}

pub(super) fn publish_driver(
    layout: &Layout,
    toolchain: &Toolchain,
    arch: Arch,
    version: Dotnet,
) -> Result<PathBuf> {
    let dir = Path::new(Sample::Driver.name()).join(version.tfm());
    let project = "driver/Driver.csproj";
    publish(layout, toolchain, arch, version, project, &dir, Form::Aot)?;
    Ok(layout.out(arch).join(dir))
}

/// Recreates `dir`.
pub(super) fn publish(
    layout: &Layout,
    toolchain: &Toolchain,
    arch: Arch,
    version: Dotnet,
    project: &str,
    dir: &Path,
    form: Form,
) -> Result<()> {
    let out = layout.out(arch).join(dir);
    recreate_dir(&out)?;
    let aot = form.model() == Model::Aot;
    let mut command = if aot {
        // NativeAOT links with the tools of the MSVC environment instead of locating
        // Visual Studio itself, whose search does not set up the x64 -> ARM64 linker.
        // vcvarsall's `Platform` would become an MSBuild property, so it is dropped.
        let mut command = toolchain.command("dotnet");
        command.env_remove("Platform");
        command
    } else {
        Command::new("dotnet")
    };
    // Each form gets its own artifacts directory: restore and incremental state differ
    // between self-contained, single-file and AOT builds of the same project.
    run(prepare(command.arg("publish"), layout)
        // Avalonia.BuildServices reports build telemetry unless opted out.
        .env("AVALONIA_TELEMETRY_OPTOUT", "1")
        .args([project, "-c", "Release", "-f", version.tfm()])
        .args(if form.portable() {
            vec![format!("-p:AppHostRuntimeIdentifier={}", arch.rid())]
        } else {
            vec!["-r".to_owned(), arch.rid().to_owned()]
        })
        .arg("-o")
        .arg(&out)
        .arg(format!(
            "-p:ArtifactsPath={}",
            layout.obj(arch).join(dir).display()
        ))
        .args(properties(form))
        .args(aot.then_some("-p:IlcUseEnvironmentalTools=true")))
}

/// Sets up `command`, a `dotnet` build command after its verb or an `MSBuild` command, as every
/// build of the samples runs: in the samples directory, without telemetry or the banner, and
/// with build servers disabled so no `MSBuild` or compiler process outlives the build.
pub(super) fn prepare<'c>(command: &'c mut Command, layout: &Layout) -> &'c mut Command {
    command
        .current_dir(&layout.samples)
        .env("DOTNET_CLI_TELEMETRY_OPTOUT", "1")
        .env("DOTNET_NOLOGO", "1")
        .args(["-nodeReuse:false", "-p:UseSharedCompilation=false"])
}
