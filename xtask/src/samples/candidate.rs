//! The product is trusted by the operator who names it: nothing is searched for, and a file
//! marked as downloaded never runs. Nothing runs and no directory is created unless the
//! product passes `verify`, starts a runtime (a layout-only product would start as its bare
//! entry EXE), is x64 and of the deployment's publish form, and pairs with the deployment file
//! by file, digests included. That keeps deployments from being mixed up; it authenticates
//! nothing.
//!
//! The product runs only after the directory version passes, from a new directory that holds
//! nothing but the product. Both runs have only the Windows directories on `PATH`. Passing
//! means only that both behaved alike on this machine.

use std::env;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{self, Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, bail, ensure};
use clap::Args;
use serde_json::Value;

use self::isolation::sole_product;
use self::pair::{Pairing, pair};
use self::product::{Product, check_product};
use super::entry::{Entry, EntryArg, Outcome, Run, execute, form_names, push_key, shown};
use super::{Arch, Dotnet, Form, Layout};

#[cfg(test)]
mod fixture;
mod isolation;
mod pair;
mod product;

#[derive(Debug, Args)]
pub(crate) struct CandidateArgs {
    /// The product, packed by the operator from the deployment below and trusted by them.
    /// It is never searched for, and it does not run when marked as downloaded.
    #[arg(long)]
    product: PathBuf,
    /// Sample of the deployment.
    #[arg(long, value_enum)]
    sample: EntryArg,
    /// .NET major version of the deployment; not for the native Viewer.
    #[arg(long, value_enum)]
    dotnet: Option<Dotnet>,
    /// Publish form of the deployment, for a sample published in several: the Avalonia probe
    /// has seven, the C# entry of the interop sample four.
    #[arg(long, value_enum)]
    form: Option<Form>,
    /// Parent for a new run directory; `<target>/samples/candidate/x64/` by default. Must
    /// lie outside the sample deployments.
    #[arg(long)]
    out: Option<PathBuf>,
}

/// Result lines shown of a failed comparison; the result files hold everything.
const SHOWN: usize = 20;

pub(crate) fn candidate(root: &Path, args: &CandidateArgs) -> Result<()> {
    ensure!(
        cfg!(windows),
        "the candidate comparison runs the Windows samples and needs Windows"
    );
    let host = Arch::host()?;
    ensure!(
        host == Arch::X64,
        "the candidate comparison runs only on native x64 Windows, not on \
         this {} host",
        host.name()
    );
    let layout = Layout::new(root)?;
    let entry = args.sample.entry();
    let run = deployment(entry, &layout, args)?;
    let expectations = (entry.expectations)(&layout.samples)?;
    let path = path::absolute(&args.product)?;
    // Held until the copy that runs is written: everything below checks these bytes.
    let mut product = Product::open(&path)?;
    ensure!(
        !downloaded(&path)?,
        "{} is marked as downloaded (Zone.Identifier) and never runs",
        path.display()
    );
    let name = path.file_name().unwrap_or_default();
    let (mut refusals, package) = check_product(&mut product, &name.to_string_lossy(), &run);
    let pairing = pair(
        entry,
        &*expectations,
        &mut product,
        package.as_ref(),
        name,
        &run,
    );
    let Pairing {
        problems,
        directories,
    } = pairing.unwrap_or_else(|error| Pairing {
        problems: vec![format!("{error:#}")],
        ..Pairing::default()
    });
    refusals.extend(problems);
    ensure!(
        refusals.is_empty(),
        "refused {}; nothing ran:\n  {}",
        path.display(),
        refusals.join("\n  ")
    );

    let parent = match &args.out {
        Some(dir) => path::absolute(dir)?,
        None => layout.target.join("candidate").join(Arch::X64.name()),
    };
    let system_path = system_path()?;
    let out = layout.create_run_dir(&parent)?;
    let label = run.label();
    println!("x64 candidate comparison of {label} -> {}", out.display());
    println!("      directory version {}", run.dir.display());
    println!(
        "      candidate {}, paired with it by structure (not authenticated)",
        path.display()
    );

    let result = out.join("directory.json");
    let mut command = entry.command(&run);
    let directory_run = execute(command.env("PATH", &system_path), &result)?;
    let (directory, problems) = directory_run.checked(&*expectations, &run);
    let Some(directory) = directory.filter(|_| problems.is_empty()) else {
        status(
            "FAIL",
            "directory",
            "failed the baseline checks:",
            &problems,
        );
        bail!("the directory version of {label} failed; the candidate did not run");
    };
    let what = format!("passed the baseline checks: {}", result.display());
    status("ok", "directory", &what, &[]);

    let app = out.join("app");
    fs::create_dir(&app).with_context(|| format!("creating {}", app.display()))?;
    let exe = app.join(entry.exe);
    File::create_new(&exe)
        .and_then(|mut file| product.copy_to(&mut file))
        .with_context(|| format!("writing {}", exe.display()))?;
    drop(product);
    let staged = sole_product(&exe, &directories)?;
    let result = out.join("candidate.json");
    let mut command = Command::new(&exe);
    let candidate_run = execute(command.current_dir(&app).env("PATH", &system_path), &result)?;
    let verdict = Verdict::of(entry.error, directory, &candidate_run);
    verdict.show(&result);
    println!(
        "same-machine comparison only: writes to disk are not checked, and this machine is no \
         clean environment"
    );
    ensure!(
        sole_product(&exe, &directories)? == staged,
        "the staged executable was replaced in the isolated run directory"
    );
    ensure!(
        verdict.passed(),
        "the candidate of {label} does not behave like its directory version"
    );
    Ok(())
}

fn deployment(entry: &Entry, layout: &Layout, args: &CandidateArgs) -> Result<Run> {
    let versions = match args.dotnet {
        Some(_) if entry.native() => {
            bail!("{} is a native sample: omit --dotnet", entry.sample.name())
        }
        Some(version) => vec![version],
        None if entry.native() => Vec::new(),
        None => bail!("a comparison is of one deployment: choose --dotnet 10 or 11"),
    };
    let forms = entry.forms();
    ensure!(
        args.form.is_some() || forms.is_empty(),
        "{} has deployments of the forms {}: choose one with --form",
        entry.exe,
        form_names(&forms)
    );
    let forms = entry.choose(args.form.as_slice())?;
    let mut runs = entry.runs(layout, Arch::X64, &versions, &forms).into_iter();
    match (runs.next(), runs.next()) {
        (Some(run), None) => Ok(run),
        _ => bail!("a comparison is of one deployment"),
    }
}

fn downloaded(path: &Path) -> Result<bool> {
    let mut stream = path.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    match fs::metadata(&stream) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => {
            Err(error).with_context(|| format!("checking {} for a mark of the web", path.display()))
        }
    }
}

/// Only the Windows directories, so that no DLL comes from the deployment, the candidate's
/// source or any other directory by chance.
fn system_path() -> Result<OsString> {
    let windows = PathBuf::from(env::var_os("SystemRoot").context("SystemRoot is not set")?);
    let system32 = windows.join("System32");
    env::join_paths([&system32, &windows, &system32.join("Wbem")])
        .context("SystemRoot cannot be on PATH")
}

#[derive(Debug)]
struct Verdict {
    incomplete: Vec<String>,
    /// `None` without an error-free result to compare.
    differences: Option<Vec<String>>,
}

impl Verdict {
    fn of(error_pointer: &str, directory: &Value, outcome: &Outcome) -> Self {
        let (json, mut incomplete) = outcome.result();
        let error = json.and_then(|json| json.pointer(error_pointer));
        if let Some(error) = error {
            incomplete.push(format!("the sample reported an error: {error}"));
        }
        let differences = json.filter(|_| error.is_none()).map(|json| {
            let mut differences = Vec::new();
            let mut pointer = String::new();
            differ(directory, json, &mut pointer, &mut differences);
            differences
        });
        Self {
            incomplete,
            differences,
        }
    }

    fn passed(&self) -> bool {
        self.incomplete.is_empty() && self.differences.as_ref().is_some_and(Vec::is_empty)
    }

    fn show(&self, result: &Path) {
        if self.incomplete.is_empty() {
            let what = format!("exited with 0 and wrote {}", result.display());
            status("ok", "candidate", &what, &[]);
        } else {
            status("FAIL", "candidate", "did not complete:", &self.incomplete);
        }
        match self.differences.as_deref() {
            None => status(
                "--",
                "candidate",
                "observations not compared: no result without an error",
                &[],
            ),
            Some([]) => status(
                "ok",
                "candidate",
                "observations equal the directory version's",
                &[],
            ),
            Some(differences) => status(
                "FAIL",
                "candidate",
                "observations differ from the directory version's:",
                differences,
            ),
        }
    }
}

fn status(status: &str, run: &str, what: &str, details: &[String]) {
    println!("{status:<5} {run:<9} {what}");
    for detail in details.iter().take(SHOWN) {
        println!("      {detail}");
    }
    if let Some(more) = details.len().checked_sub(SHOWN).filter(|&more| more > 0) {
        println!("      and {more} more");
    }
}

fn differ(
    directory: &Value,
    candidate: &Value,
    pointer: &mut String,
    differences: &mut Vec<String>,
) {
    let (Value::Object(directory), Value::Object(candidate)) = (directory, candidate) else {
        if directory != candidate {
            differences.push(format!(
                "{pointer}: directory {directory}, candidate {candidate}"
            ));
        }
        return;
    };
    let added = candidate.keys().filter(|key| !directory.contains_key(*key));
    for key in directory.keys().chain(added) {
        let len = pointer.len();
        push_key(pointer, key);
        match (directory.get(key), candidate.get(key)) {
            (Some(directory), Some(candidate)) => {
                differ(directory, candidate, pointer, differences);
            }
            (directory, candidate) => differences.push(format!(
                "{pointer}: directory {}, candidate {}",
                shown(directory),
                shown(candidate)
            )),
        }
        pointer.truncate(len);
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use serde_json::{Value, json};

    use super::Verdict;
    use crate::samples::entry::{EntryArg, Outcome, Run, Runtime, Start};
    use crate::samples::{Arch, Dotnet, Form};

    fn driver_error() -> &'static str {
        EntryArg::Driver.entry().error
    }

    /// The .NET 10 x64 directory version of the driver as Windows produced it.
    fn report() -> Value {
        serde_json::from_str(include_str!("entry/testdata/driver.json")).unwrap()
    }

    fn exited(code: i32, json: Value) -> Outcome {
        Outcome::Exited {
            code: Some(code),
            result: Ok(json),
        }
    }

    fn without_result(code: i32, problem: &str) -> Outcome {
        Outcome::Exited {
            code: Some(code),
            result: Err(problem.into()),
        }
    }

    #[test]
    fn exit_code_0_alone_does_not_pass() {
        let mut threw = report();
        threw["modules"] = json!({ "exception": "System.EntryPointNotFoundException" });
        for outcome in [
            Outcome::TimedOut,
            without_result(0, "no result file"),
            without_result(0, "result file is not JSON: EOF while parsing"),
            exited(0, threw.clone()),
        ] {
            let verdict = Verdict::of(driver_error(), &report(), &outcome);
            assert!(!verdict.incomplete.is_empty(), "{outcome:?}");
            assert!(verdict.differences.is_none(), "{outcome:?}");
            assert!(!verdict.passed());
        }
        // Equal observations do not make up for a failed exit, such as the start-up
        // failure codes 220 and 221.
        for code in [1, 220, 221] {
            let verdict = Verdict::of(driver_error(), &report(), &exited(code, report()));
            assert_eq!(verdict.incomplete, [format!("exit code {code}")]);
            assert_eq!(verdict.differences, Some(Vec::new()));
            assert!(!verdict.passed());
        }

        // The directory version, which the candidate is compared with, is checked in full.
        let run = Run {
            arch: Arch::X64,
            runtime: Runtime::Dotnet(Dotnet::Net10, Start::Published(Form::Aot)),
            name: "driver",
            dir: PathBuf::new(),
        };
        let expectations = (EntryArg::Driver.entry().expectations)(Path::new("")).unwrap();
        let problems = |outcome: &Outcome| outcome.checked(&*expectations, &run).1;
        assert_eq!(problems(&exited(0, report())), Vec::<String>::new());
        assert_eq!(
            problems(&without_result(0, "no result file")),
            ["no result file"]
        );
        let threw = problems(&exited(0, threw));
        assert!(threw[0].starts_with("the module checks threw"), "{threw:?}");
        let empty = problems(&exited(0, json!({})));
        assert!(empty.contains(&"/sample: expected \"driver\", got nothing".to_owned()));
        assert_eq!(
            problems(&Outcome::TimedOut),
            ["no exit within 120 s; killed"]
        );
    }

    #[test]
    fn initialization_resource_and_path_differences_fail() {
        let load_reversed = json!([
            "plugin:construct",
            "plugin:attach",
            "plugin_core:construct",
            "plugin_core:attach"
        ]);
        let cases = [
            ("/modules/load/events", load_reversed.clone()),
            ("/modules/lifetime/events_after_reload", load_reversed),
            (
                "/modules/data_files/datafile/events",
                json!(["plugin:attach"]),
            ),
            ("/modules/pin/events_after_free", json!(["plugin:detach"])),
            ("/initial_events", json!(["plugin_core:construct"])),
            ("/modules/data_files/image_resource/rcdata", Value::Null),
            ("/modules/resources/string", json!("Velamen")),
            ("/modules/resources/string_loaded_by_plugin", Value::Null),
            ("/modules/tls/early_thread_initial", json!(0)),
            ("/modules/exports/shared_core_ids", json!([1, 1, 2])),
            ("/modules/search/missing_name/error", json!(2)),
            // Paths compare as the machine returned them: the directory version kept the
            // `.DLL` the loader appended.
            (
                "/modules/search/no_extension/file",
                json!("plugin_core.dll"),
            ),
            ("/modules/identity/plugin_file", json!("PLUGIN.dll")),
            ("/ansi_code_page", json!(65001)),
        ];
        for (pointer, value) in cases {
            let mut candidate = report();
            *candidate.pointer_mut(pointer).unwrap() = value;
            let verdict = Verdict::of(driver_error(), &report(), &exited(0, candidate));
            assert!(verdict.incomplete.is_empty(), "{pointer}: {verdict:?}");
            let differences = verdict.differences.unwrap();
            assert_eq!(differences.len(), 1, "{pointer}: {differences:?}");
            assert!(differences[0].starts_with(pointer), "{differences:?}");
        }

        let mut candidate = report();
        candidate["modules"].as_object_mut().unwrap().remove("pin");
        candidate["modules"]["extra"] = json!(true);
        let verdict = Verdict::of(driver_error(), &report(), &exited(0, candidate));
        let differences = verdict.differences.unwrap();
        assert_eq!(differences.len(), 2, "{differences:?}");
        assert!(
            differences[0].starts_with("/modules/pin: directory {\"events_after_free\"")
                && differences[0].ends_with("}, candidate nothing"),
            "{differences:?}"
        );
        assert_eq!(
            differences[1],
            "/modules/extra: directory nothing, candidate true"
        );
    }

    #[test]
    fn avalonia_results_compare_whole() {
        let location = |path: &str| json!({ "relative_to": "deployment_root", "path": path });
        let directory = json!({
            "sample": "avalonia",
            "runtime": { "framework": ".NET 10.0.15", "architecture": "X64", "dynamic_code": false },
            "renderer": { "skia": true, "gpu": true },
            "base_directory": location("."),
            "config": { "exists": true, "greeting": "你好" },
            "data": { "files": ["readme.txt", "主题.json"], "directories": ["nested"] },
            "native_libraries": {
                "libSkiaSharp.dll": { "loaded": true, "location": location("libSkiaSharp.dll") },
                "av_libglesv2.dll": { "loaded": true, "location": location("av_libglesv2.DLL") },
            },
        });
        let verdict = Verdict::of(
            EntryArg::Avalonia.entry().error,
            &directory,
            &exited(0, directory.clone()),
        );
        assert!(verdict.passed(), "{verdict:?}");

        let mut candidate = directory.clone();
        *candidate.pointer_mut("/renderer/gpu").unwrap() = json!(false);
        let verdict = Verdict::of(
            EntryArg::Avalonia.entry().error,
            &directory,
            &exited(0, candidate),
        );
        let differences = verdict.differences.unwrap();
        assert_eq!(differences.len(), 1, "{differences:?}");
        assert!(
            differences[0].starts_with("/renderer/gpu"),
            "{differences:?}"
        );

        let error = json!({ "error": "no frame rendered within 60 s" });
        let verdict = Verdict::of(
            EntryArg::Avalonia.entry().error,
            &directory,
            &exited(0, error),
        );
        assert_eq!(
            verdict.incomplete,
            ["the sample reported an error: \"no frame rendered within 60 s\""]
        );
        assert!(verdict.differences.is_none());
    }
}
