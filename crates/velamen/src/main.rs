//! The `velamen` command line; it only parses arguments and prints results, the commands live
//! in `velamen-pack`.
#![forbid(unsafe_code)]

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use serde::Serialize;
use velamen_pack::{
    ErrorCategory, PackError, PackMode, PackReport, Runtimes, Verification, Warning,
};

mod render;
mod runtimes {
    include!(concat!(env!("OUT_DIR"), "/runtimes.rs"));
}

const CHECK_FAILED: u8 = 1;
const USAGE: u8 = 2;

#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Pack the application a manifest (velamen.toml) describes into one EXE.
    Pack {
        /// The manifest.
        manifest: PathBuf,
        /// The product to write; an existing file is replaced only on success.
        #[arg(long, value_name = "PRODUCT")]
        out: PathBuf,
        /// Embed this runtime image instead of the one built into velamen (development).
        #[arg(long, value_name = "FILE", conflicts_with = "layout_only")]
        runtime: Option<PathBuf>,
        /// Write a layout-only product without a runtime, for offline layout and format
        /// tests: it starts as the bare entry EXE and is not for distribution.
        #[arg(long)]
        layout_only: bool,
        /// Record file times later than this, in seconds since the Unix epoch, as this, so
        /// that the product does not depend on when the inputs were checked out or copied.
        #[arg(long, env = "SOURCE_DATE_EPOCH", value_name = "SECONDS")]
        source_date_epoch: Option<u64>,
    },
    /// List a product's architecture, package, files, packaged DLLs and .NET recognition.
    Inspect {
        /// The product.
        product: PathBuf,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
    /// Check a product's structure, references and content digests.
    Verify {
        /// The product.
        product: PathBuf,
        /// Print JSON.
        #[arg(long)]
        json: bool,
    },
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::Pack {
            manifest,
            out,
            runtime,
            layout_only,
            source_date_epoch,
        } => pack(
            &manifest,
            &out,
            runtime.as_deref(),
            layout_only,
            source_date_epoch,
        ),
        Command::Inspect { product, json } => inspect(&product, json),
        Command::Verify { product, json } => verify(&product, json),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(Failure(code, message)) => {
            eprintln!("error: {message}");
            ExitCode::from(code)
        }
    }
}

struct Failure(u8, String);

fn print_json(value: &impl Serialize) -> Result<(), Failure> {
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, value)
        .map_err(io::Error::from)
        .and_then(|()| writeln!(out))
        .map_err(|error| Failure(USAGE, format!("writing output: {error}")))
}

fn print_warnings(warnings: &[Warning]) {
    for warning in warnings {
        eprintln!("{}", render::warning(warning));
    }
}

fn pack(
    manifest: &Path,
    out: &Path,
    runtime: Option<&Path>,
    layout_only: bool,
    source_date_epoch: Option<u64>,
) -> Result<u8, Failure> {
    let latest_time = source_date_epoch
        .map(|seconds| {
            UNIX_EPOCH
                .checked_add(Duration::from_secs(seconds))
                .ok_or_else(|| {
                    Failure(
                        USAGE,
                        format!("source date epoch {seconds} is out of range"),
                    )
                })
        })
        .transpose()?;
    let mode = match runtime {
        _ if layout_only => PackMode::LayoutOnly,
        Some(path) => PackMode::RuntimeFile(path),
        None => PackMode::Runtime(Runtimes {
            x64: runtimes::RUNTIME_X64,
            arm64: runtimes::RUNTIME_ARM64,
        }),
    };
    match velamen_pack::pack(manifest, out, &mode, latest_time) {
        Ok(report) => {
            print_warnings(&report.warnings);
            print_report(&report);
            Ok(0)
        }
        Err(PackError::Rejected { problems, warnings }) => {
            print_warnings(&warnings);
            for problem in &problems {
                eprintln!("error: {problem}");
            }
            Err(Failure(
                CHECK_FAILED,
                format!("{} rejected; nothing was written", manifest.display()),
            ))
        }
        Err(error) => {
            let code = exit_code(error.category());
            let mut message = error.to_string();
            if matches!(
                error,
                PackError::RuntimeMissing(_) | PackError::RuntimeWithoutEntry(_)
            ) {
                message.push_str(
                    "\nnote: `--layout-only` writes a product without a runtime for layout and \
                     format tests; it is not for distribution",
                );
            }
            Err(Failure(code, message))
        }
    }
}

fn print_report(report: &PackReport) {
    println!("packed {}", report.output.display());
    let runtime = if report.starts_runtime {
        "with runtime"
    } else {
        "layout only, no runtime"
    };
    println!(
        "  {} product, {runtime}, {} entries ({} packaged DLLs)",
        report.architecture, report.entries, report.modules
    );
    println!(
        "  package {} bytes, product {} bytes",
        report.package_len, report.product_len
    );
    if let Some(dotnet) = &report.dotnet {
        println!("  {}", render::dotnet_summary(dotnet));
    }
}

fn exit_code(category: ErrorCategory) -> u8 {
    match category {
        ErrorCategory::Input => CHECK_FAILED,
        ErrorCategory::Usage => USAGE,
    }
}

fn inspect(path: &Path, json: bool) -> Result<u8, Failure> {
    let inspection = velamen_pack::inspect_file(path).map_err(|error| {
        Failure(
            exit_code(error.category()),
            format!("{}: {error}", path.display()),
        )
    })?;
    if json {
        print_json(&inspection)?;
    } else {
        render::inspection(path, &inspection);
    }
    Ok(if inspection.problems.is_empty() {
        0
    } else {
        CHECK_FAILED
    })
}

#[derive(Serialize)]
struct VerifyReport<'a> {
    product: &'a Path,
    #[serde(flatten)]
    verification: &'a Verification,
}

fn verify(path: &Path, json: bool) -> Result<u8, Failure> {
    let result = velamen_pack::verify(path)
        .map_err(|error| Failure(USAGE, format!("{}: {error}", path.display())))?;
    if json {
        print_json(&VerifyReport {
            product: path,
            verification: &result,
        })?;
    } else {
        for finding in &result.findings {
            eprintln!("error: {finding} ({})", finding.kind().name());
        }
        if result.ok {
            println!(
                "{}: ok ({} entries, {} files, package {} bytes)",
                path.display(),
                result.entries,
                result.files,
                result.package_len
            );
        }
    }
    Ok(if result.ok { 0 } else { CHECK_FAILED })
}
