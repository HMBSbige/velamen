use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use clap::Args;

use super::entry::{Entry, EntryArg, Expectations, Run, execute};
use super::{Arch, DotnetArg, Form, Layout};

#[derive(Debug, Args)]
pub(crate) struct BaselineArgs {
    /// Architecture of the samples to run.
    #[arg(long, value_enum, default_value_t = Arch::X64)]
    arch: Arch,
    /// Sample to run.
    #[arg(long, value_enum, default_value_t = EntryArg::Avalonia)]
    sample: EntryArg,
    /// .NET major version; a native sample has one deployment for all.
    #[arg(long, value_enum, default_value_t = DotnetArg::All)]
    dotnet: DotnetArg,
    /// Publish forms (repeatable) of a sample published in several: by default
    /// `singlefile-scd` and `aot` of the Avalonia probe and all of the interop sample.
    #[arg(long, value_enum)]
    form: Vec<Form>,
    /// Parent for a new run directory; `<target>/samples/baseline/<arch>/` by default, or
    /// `<target>/samples/baseline/x64-on-arm64/` for x64 under emulation. Must lie outside
    /// the sample deployments.
    #[arg(long)]
    out: Option<PathBuf>,
}

pub(crate) fn baseline(root: &Path, args: &BaselineArgs) -> Result<()> {
    ensure!(
        cfg!(windows),
        "the baseline runs the Windows samples and needs Windows"
    );
    let name = baseline_name(Arch::host()?, args.arch)?;
    let layout = Layout::new(root)?;
    let entry = args.sample.entry();
    ensure!(
        args.arch == Arch::X64 || !entry.sample.x64_only(),
        "the {} sample is x64 only",
        entry.sample.name()
    );
    let forms = if args.form.is_empty() {
        entry.default_forms()
    } else {
        entry.choose(&args.form)?
    };
    let runs = entry.runs(&layout, args.arch, args.dotnet.versions(), &forms);
    entry.ensure_built(&runs)?;
    let expectations = (entry.expectations)(&layout.samples)?;

    let parent = match &args.out {
        Some(dir) => std::path::absolute(dir)?,
        None => layout.target.join("baseline").join(name),
    };
    let out = layout.create_run_dir(&parent)?;
    println!("{name} directory baseline -> {}", out.display());
    let mut failed = Vec::new();
    for run in &runs {
        let label = run.label();
        let dir = out.join(run.results());
        fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let result = dir.join(format!("{}.json", run.name));
        let pending = result.with_extension("pending");
        let problems = check(entry, &*expectations, run, &pending)?;
        if problems.is_empty() {
            fs::rename(&pending, &result)?;
            println!("ok    {label} -> {}", result.display());
        } else {
            if pending.try_exists()? {
                fs::rename(&pending, result.with_extension("rejected.json"))?;
            }
            println!("FAIL  {label}");
            for problem in &problems {
                println!("      {problem}");
            }
            failed.push(label);
        }
    }
    println!("directory baseline only: unpacked samples ran in place");
    ensure!(failed.is_empty(), "baseline failed: {}", failed.join(", "));
    Ok(())
}

/// x64 under emulation on ARM64 is the reference for x64 products there: keep it apart from
/// native x64 runs.
fn baseline_name(host: Arch, target: Arch) -> Result<&'static str> {
    match (host, target) {
        (Arch::X64, Arch::X64) | (Arch::Arm64, Arch::Arm64) => Ok(target.name()),
        (Arch::Arm64, Arch::X64) => Ok("x64-on-arm64"),
        (Arch::X64, Arch::Arm64) => bail!(
            "arm64 samples cannot run on this x64 host; run the arm64 baseline on Windows 11 ARM64"
        ),
    }
}

fn check(
    entry: &Entry,
    expectations: &dyn Expectations,
    run: &Run,
    pending: &Path,
) -> Result<Vec<String>> {
    if let Err(error) = expectations.check_files(run) {
        return Ok(vec![format!("{error:#}")]);
    }
    let outcome = execute(&mut entry.command(run), pending)?;
    Ok(outcome.checked(expectations, run).1)
}

#[cfg(test)]
mod tests {
    use super::baseline_name;
    use crate::samples::Arch;

    #[test]
    fn runs_samples_only_where_windows_can() {
        assert_eq!(baseline_name(Arch::X64, Arch::X64).unwrap(), "x64");
        assert_eq!(baseline_name(Arch::Arm64, Arch::Arm64).unwrap(), "arm64");
        assert_eq!(
            baseline_name(Arch::Arm64, Arch::X64).unwrap(),
            "x64-on-arm64"
        );
        assert!(baseline_name(Arch::X64, Arch::Arm64).is_err());
    }
}
