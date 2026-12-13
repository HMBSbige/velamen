use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use anyhow::{Context as _, Result};
use clap::{Args, ValueEnum};

use super::{Arch, Dotnet, DotnetArg, Layout, Sample};

mod dotnet;
mod interop;
mod msvc;
mod native;

#[derive(Debug, Args)]
pub(crate) struct BuildArgs {
    /// Target architecture.
    #[arg(long, value_enum, default_value_t = ArchArg::All)]
    arch: ArchArg,
    /// .NET major version of the .NET samples.
    #[arg(long, value_enum, default_value_t = DotnetArg::All)]
    dotnet: DotnetArg,
    /// Build only these samples (repeatable); all by default.
    #[arg(long, value_enum)]
    sample: Vec<Sample>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ArchArg {
    X64,
    Arm64,
    All,
}

pub(crate) fn build(root: &Path, args: &BuildArgs) -> Result<()> {
    let layout = Layout::new(root)?;
    let archs: &[Arch] = match args.arch {
        ArchArg::X64 => &[Arch::X64],
        ArchArg::Arm64 => &[Arch::Arm64],
        ArchArg::All => &Arch::ALL,
    };
    let versions = args.dotnet.versions();
    let samples = Sample::value_variants()
        .iter()
        .filter(|sample| args.sample.is_empty() || args.sample.contains(sample));

    for &arch in archs {
        // Native modules and NativeAOT's linker step both need the MSVC environment.
        let toolchain = msvc::Toolchain::locate(arch)?;
        for &sample in samples.clone() {
            if sample.x64_only() && arch != Arch::X64 {
                println!("{} is x64 only; skipped for {}", sample.name(), arch.name());
                continue;
            }
            match sample {
                Sample::Avalonia => {
                    for &version in versions {
                        dotnet::publish_avalonia(&layout, &toolchain, arch, version)?;
                    }
                }
                Sample::Driver => build_driver(&layout, &toolchain, arch, versions)?,
                Sample::Viewer => native::build_viewer(&layout, &toolchain, arch)?,
                Sample::Interop => interop::build(&layout, &toolchain, versions)?,
            }
        }
    }
    println!("samples written to {}", layout.target.display());
    Ok(())
}

fn build_driver(
    layout: &Layout,
    toolchain: &msvc::Toolchain,
    arch: Arch,
    versions: &[Dotnet],
) -> Result<()> {
    let plugin = native::build_plugin(layout, toolchain, arch)?;
    for &version in versions {
        let out = dotnet::publish_driver(layout, toolchain, arch, version)?;
        for module in &plugin {
            copy_into(module, &out)?;
        }
    }
    Ok(())
}

fn recreate_dir(dir: &Path) -> Result<()> {
    if let Err(error) = fs::remove_dir_all(dir)
        && error.kind() != ErrorKind::NotFound
    {
        return Err(error).with_context(|| format!("removing {}", dir.display()));
    }
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))
}

fn copy_into(file: &Path, dir: &Path) -> Result<()> {
    let name = file
        .file_name()
        .with_context(|| format!("{} has no file name", file.display()))?;
    fs::create_dir_all(dir)?;
    fs::copy(file, dir.join(name))
        .with_context(|| format!("copying {} to {}", file.display(), dir.display()))?;
    Ok(())
}

fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from).with_context(|| format!("reading {}", from.display()))? {
        let entry = entry?;
        let dest = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree(&entry.path(), &dest)?;
        } else {
            fs::copy(entry.path(), &dest)
                .with_context(|| format!("copying {}", entry.path().display()))?;
        }
    }
    Ok(())
}
