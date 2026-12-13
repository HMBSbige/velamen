//! Build orchestration for the Velamen workspace, run as `cargo xtask <command>`.
#![forbid(unsafe_code)]

use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::path::{self, Path, PathBuf};
use std::process::Command as Process;

use anyhow::{Context as _, Result, ensure};
use clap::{Parser, Subcommand};

mod check;
mod runtime;
mod samples;
mod system_modules;
mod upcase;

#[derive(Debug, Parser)]
#[command(name = "cargo xtask", about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run every check a change must pass: rustfmt, clippy (also for ARM64 on Windows),
    /// the tests and the documentation.
    Check {
        /// Pass `--locked` to cargo.
        #[arg(long)]
        locked: bool,
    },
    /// Build the distributable x64 CLI and the runtime image it embeds.
    Build {
        /// Use the release profile.
        #[arg(long)]
        release: bool,
        /// Pass `--locked` to cargo.
        #[arg(long)]
        locked: bool,
    },
    /// Regenerate the uppercase table of velamen-path from the pinned UnicodeData.txt.
    GenUpcase {
        /// Local copy of Unicode 5.1.0 UnicodeData.txt; downloaded when omitted.
        unicode_data: Option<PathBuf>,
    },
    /// Regenerate the packer's list of system modules from this machine, which must be a
    /// clean installation of the reference Windows build.
    GenSystemModules,
    /// Build and run the samples in `samples/`.
    Samples {
        #[command(subcommand)]
        command: SamplesCommand,
    },
}

#[derive(Debug, Subcommand)]
enum SamplesCommand {
    /// Build the samples into `<target>/samples/<arch>/`.
    Build(samples::BuildArgs),
    /// Run compiled samples of one architecture in place as plain directory deployments and
    /// check their results: the reference for products.
    Baseline(samples::BaselineArgs),
    /// Run a trusted x64 product of one sample deployment and the directory version it was
    /// packed from on a native x64 host, after checking that they pair, and compare their
    /// observations.
    Candidate(samples::CandidateArgs),
}

fn main() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap_or_else(|| Path::new("."));
    match Cli::parse().command {
        Command::Check { locked } => check::run_all(root, locked),
        Command::Build { release, locked } => runtime::run(root, release, locked),
        Command::GenUpcase { unicode_data } => upcase::run(root, unicode_data.as_deref()),
        Command::GenSystemModules => system_modules::run(root),
        Command::Samples {
            command: SamplesCommand::Build(args),
        } => samples::build(root, &args),
        Command::Samples {
            command: SamplesCommand::Baseline(args),
        } => samples::baseline(root, &args),
        Command::Samples {
            command: SamplesCommand::Candidate(args),
        } => samples::candidate(root, &args),
    }
}

fn run(command: &mut Process) -> Result<()> {
    let program = command.get_program().to_string_lossy().into_owned();
    let args: Vec<_> = command.get_args().map(OsStr::to_string_lossy).collect();
    println!("> {program} {}", args.join(" "));
    let status = command
        .status()
        .with_context(|| format!("starting {program}"))?;
    ensure!(status.success(), "{program} failed: {status}");
    Ok(())
}

/// The standard output of `command`, which must succeed.
fn output(command: &mut Process) -> Result<Vec<u8>> {
    let program = command.get_program().to_string_lossy().into_owned();
    let output = command
        .output()
        .with_context(|| format!("running {program}"))?;
    ensure!(
        output.status.success(),
        "{program} failed ({}): {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

fn cargo() -> Process {
    Process::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
}

fn hex(bytes: &[u8]) -> impl fmt::Display {
    fmt::from_fn(move |f| bytes.iter().try_for_each(|byte| write!(f, "{byte:02x}")))
}

fn target_dir(root: &Path) -> Result<PathBuf> {
    Ok(match env::var_os("CARGO_TARGET_DIR") {
        Some(dir) => path::absolute(dir)?,
        None => root.join("target"),
    })
}
