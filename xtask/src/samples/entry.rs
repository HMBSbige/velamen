use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use clap::ValueEnum;
use serde_json::Value;

use super::{Arch, Dotnet, Form, Layout, Sample, is_dll, wait_bounded};

mod avalonia;
mod check;
mod driver;
mod interop;
mod viewer;

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(super) enum EntryArg {
    /// Avalonia probe.
    Avalonia,
    /// AOT test driver loading the C++ test plugin.
    Driver,
    /// The C# entry of the C++/CLI interop sample, in its four publish forms.
    Interop,
    /// The native entry of the C++/CLI interop sample.
    InteropHost,
    /// The native entry of the interop sample that loads a `NativeAOT` DLL and starts .NET
    /// through hostfxr.
    InteropLauncher,
    /// The native Viewer and its modules.
    Viewer,
}

impl EntryArg {
    pub(super) fn entry(self) -> &'static Entry {
        match self {
            Self::Avalonia => &avalonia::ENTRY,
            Self::Driver => &driver::ENTRY,
            Self::Interop => &interop::ENTRY,
            Self::InteropHost => &interop::HOST,
            Self::InteropLauncher => &interop::LAUNCHER,
            Self::Viewer => &viewer::ENTRY,
        }
    }
}

/// Runs in place as `<EXE> <result.json>` from the root of each of its deployments.
#[derive(Debug)]
pub(super) struct Entry {
    pub(super) sample: Sample,
    pub(super) exe: &'static str,
    /// Paths relative to where the deployment keeps its native libraries, mapped to deployment
    /// paths by [`Run::native_library`].
    pub(super) modules: &'static [&'static str],
    pub(super) deployments: Deployments,
    /// JSON pointer to an error the program reports in its result file.
    pub(super) error: &'static str,
    /// Reads the expectations from the sources in `samples/`.
    pub(super) expectations: fn(&Path) -> Result<Box<dyn Expectations>>,
}

#[derive(Debug)]
pub(super) enum Deployments {
    /// One deployment: the sample's directory.
    Native,
    /// One deployment per .NET version, in `<tfm>/` or, given a `dir`, `<tfm>/<dir>/`.
    Dotnet {
        dir: Option<&'static str>,
        start: Start,
    },
    /// In `<tfm>/<form>/` for each form that does not extract itself; `baseline` runs those
    /// of `default` unless told otherwise.
    Forms { default: &'static [Form] },
}

impl Entry {
    /// In the sample's order; empty unless published in several forms.
    pub(super) fn forms(&self) -> Vec<Form> {
        match self.deployments {
            Deployments::Forms { .. } => self
                .sample
                .forms()
                .iter()
                .copied()
                .filter(|form| !form.extracts())
                .collect(),
            Deployments::Native | Deployments::Dotnet { .. } => Vec::new(),
        }
    }

    pub(super) fn default_forms(&self) -> Vec<Form> {
        match self.deployments {
            Deployments::Forms { default } => default.to_vec(),
            Deployments::Native | Deployments::Dotnet { .. } => Vec::new(),
        }
    }

    /// `chosen` in the sample's order, each once.
    pub(super) fn choose(&self, chosen: &[Form]) -> Result<Vec<Form>> {
        let forms = self.forms();
        ensure!(
            !forms.is_empty() || chosen.is_empty(),
            "{} is not published in several forms: omit --form",
            self.exe
        );
        if let Some(form) = chosen.iter().find(|form| !forms.contains(form)) {
            bail!(
                "{} has no {} deployment; its forms are {}",
                self.exe,
                form.name(),
                form_names(&forms)
            );
        }
        Ok(forms
            .into_iter()
            .filter(|form| chosen.contains(form))
            .collect())
    }

    pub(super) fn native(&self) -> bool {
        matches!(self.deployments, Deployments::Native)
    }

    /// A native entry ignores `versions`; only an entry published in several forms uses
    /// `forms`.
    pub(super) fn runs(
        &self,
        layout: &Layout,
        arch: Arch,
        versions: &[Dotnet],
        forms: &[Form],
    ) -> Vec<Run> {
        let root = layout.out(arch).join(self.sample.name());
        let run = |runtime, name, dir| Run {
            arch,
            runtime,
            name,
            dir,
        };
        match self.deployments {
            Deployments::Native => vec![run(Runtime::Native, self.sample.name(), root)],
            Deployments::Dotnet { dir, start } => versions
                .iter()
                .map(|&version| {
                    let tfm = root.join(version.tfm());
                    let deployment = match dir {
                        Some(dir) => tfm.join(dir),
                        None => tfm,
                    };
                    let name = dir.unwrap_or(self.sample.name());
                    run(Runtime::Dotnet(version, start), name, deployment)
                })
                .collect(),
            Deployments::Forms { .. } => versions
                .iter()
                .flat_map(|&version| forms.iter().map(move |&form| (version, form)))
                .map(|(version, form)| {
                    let runtime = Runtime::Dotnet(version, Start::Published(form));
                    let dir = root.join(version.tfm()).join(form.name());
                    run(runtime, form.name(), dir)
                })
                .collect(),
        }
    }

    pub(super) fn ensure_built(&self, runs: &[Run]) -> Result<()> {
        let missing: Vec<_> = runs
            .iter()
            .map(|run| (run, run.dir.join(self.exe)))
            .filter(|(_, exe)| !exe.is_file())
            .collect();
        let Some((first, _)) = missing.first() else {
            return Ok(());
        };
        // Without a version, the command builds them for every version.
        let version = first
            .dotnet()
            .filter(|&version| missing.iter().all(|(run, _)| run.dotnet() == Some(version)));
        let exes: Vec<_> = missing
            .iter()
            .map(|(_, exe)| exe.display().to_string())
            .collect();
        bail!(
            "missing samples:\n  {}\nbuild them with `{}`",
            exes.join("\n  "),
            self.build_command(first.arch, version)
        );
    }

    pub(super) fn build_command(&self, arch: Arch, version: Option<Dotnet>) -> String {
        let dotnet = version.map_or_else(String::new, |version| {
            format!(" --dotnet {}", version.major())
        });
        format!(
            "cargo xtask samples build --sample {} --arch {}{dotnet}",
            self.sample.name(),
            arch.name()
        )
    }

    pub(super) fn command(&self, run: &Run) -> Command {
        let mut command = Command::new(run.dir.join(self.exe));
        command.current_dir(&run.dir);
        command
    }

    pub(super) fn module_paths(&self, run: &Run) -> impl Iterator<Item = String> {
        self.modules.iter().map(|name| run.native_library(name))
    }
}

pub(super) fn form_names(forms: &[Form]) -> String {
    forms
        .iter()
        .map(|form| form.name())
        .collect::<Vec<_>>()
        .join(", ")
}

pub(super) trait Expectations {
    /// Called before the deployment runs.
    fn check_files(&self, run: &Run) -> Result<()>;
    /// Pushes mismatches to `problems`; fails for a deployment of another runtime than the
    /// entry's.
    fn check_result(&self, run: &Run, json: &Value, problems: &mut Vec<String>) -> Result<()>;
}

#[derive(Debug)]
pub(super) struct Run {
    pub(super) arch: Arch,
    pub(super) runtime: Runtime,
    /// Stem of the result file in the run's [`Self::results`] directory.
    pub(super) name: &'static str,
    pub(super) dir: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Runtime {
    Native,
    Dotnet(Dotnet, Start),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Start {
    Published(Form),
    /// A native EXE that starts the installed .NET through the `Ijwhost.dll` of a C++/CLI
    /// DLL, or through `nethost.dll` and hostfxr.
    Host,
}

impl Run {
    pub(super) fn results(&self) -> &'static str {
        match self.runtime {
            Runtime::Native => "native",
            Runtime::Dotnet(version, _) => version.tfm(),
        }
    }

    pub(super) fn label(&self) -> String {
        format!("{}/{}", self.results(), self.name)
    }

    pub(super) fn dotnet(&self) -> Option<Dotnet> {
        match self.runtime {
            Runtime::Native => None,
            Runtime::Dotnet(version, _) => Some(version),
        }
    }

    pub(super) fn published(&self) -> Result<(Dotnet, Form)> {
        match self.runtime {
            Runtime::Dotnet(version, Start::Published(form)) => Ok((version, form)),
            Runtime::Native | Runtime::Dotnet(_, Start::Host) => {
                bail!("{}: not a .NET deployment of a publish form", self.label())
            }
        }
    }

    fn framework_dependent(&self) -> bool {
        match self.runtime {
            Runtime::Dotnet(_, Start::Published(form)) => form.framework_dependent(),
            Runtime::Dotnet(_, Start::Host) => true,
            Runtime::Native => false,
        }
    }

    /// A portable publish has its native libraries in the runtime identifier's folder, from
    /// which .NET loads them.
    pub(super) fn native_library(&self, name: &str) -> String {
        match self.runtime {
            Runtime::Dotnet(_, Start::Published(form)) if form.portable() => {
                format!("runtimes\\{}\\native\\{name}", self.arch.rid())
            }
            _ => name.to_owned(),
        }
    }

    /// Every DLL the process can load is a package module of a product: the native libraries
    /// and, multi-file, the managed assemblies and the runtime's own DLLs; but not the native
    /// libraries a portable publish carries for other platforms.
    pub(super) fn is_module(&self, path: &str) -> bool {
        let foreign = match path.split('\\').collect::<Vec<_>>()[..] {
            [runtimes, rid, native, _] => {
                runtimes.eq_ignore_ascii_case("runtimes")
                    && native.eq_ignore_ascii_case("native")
                    && !rid.eq_ignore_ascii_case(self.arch.rid())
            }
            _ => false,
        };
        is_dll(path) && !foreign
    }
}

/// Bounds a sample that hangs; the Avalonia probe gives up by itself 60 s after start
/// without a frame, every other entry needs seconds.
const TIMEOUT: Duration = Duration::from_secs(120);

/// A value inherited from the caller would pass for events of the run.
const EVENTS: &str = "VELAMEN_SAMPLE_EVENTS";

#[derive(Debug)]
pub(super) enum Outcome {
    TimedOut,
    /// `result` is the JSON, or what is wrong with the result file.
    Exited {
        code: Option<i32>,
        result: Result<Value, String>,
    },
}

impl Outcome {
    /// The result, and why the run does not count whatever the result holds.
    pub(super) fn result(&self) -> (Option<&Value>, Vec<String>) {
        let (code, result) = match self {
            Self::TimedOut => {
                let killed = format!("no exit within {} s; killed", TIMEOUT.as_secs());
                return (None, vec![killed]);
            }
            Self::Exited { code, result } => (*code, result),
        };
        let mut problems = Vec::new();
        match code {
            Some(0) => {}
            Some(code @ 0..=255) => problems.push(format!("exit code {code}")),
            Some(code) => problems.push(format!("exit code {:#010x}", code.cast_unsigned())),
            None => problems.push("no exit code".into()),
        }
        match result {
            Ok(json) => (Some(json), problems),
            Err(error) => {
                problems.push(error.clone());
                (None, problems)
            }
        }
    }

    /// The problems of [`Self::result`], then those `expectations` find in the result.
    pub(super) fn checked(
        &self,
        expectations: &dyn Expectations,
        run: &Run,
    ) -> (Option<&Value>, Vec<String>) {
        let (json, mut problems) = self.result();
        if let Some(json) = json
            && let Err(error) = expectations.check_result(run, json, &mut problems)
        {
            problems.push(format!("{error:#}"));
        }
        (json, problems)
    }
}

pub(super) fn execute(command: &mut Command, result: &Path) -> Result<Outcome> {
    let child = command
        .arg(result)
        .env_remove(EVENTS)
        .stdin(Stdio::null())
        .spawn()
        .with_context(|| format!("starting {}", command.get_program().display()))?;
    let Some(status) = wait_bounded(child, TIMEOUT)? else {
        return Ok(Outcome::TimedOut);
    };
    let result = match fs::read(result) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|error| format!("result file is not JSON: {error}")),
        Err(error) if error.kind() == ErrorKind::NotFound => Err("no result file".into()),
        Err(error) => return Err(error).with_context(|| format!("reading {}", result.display())),
    };
    Ok(Outcome::Exited {
        code: status.code(),
        result,
    })
}

pub(super) fn shown(value: Option<&Value>) -> String {
    value.map_or_else(|| "nothing".to_owned(), Value::to_string)
}

/// Appends `key` to the JSON `pointer` as one reference token.
pub(super) fn push_key(pointer: &mut String, key: &str) {
    pointer.push('/');
    for c in key.chars() {
        match c {
            '~' => pointer.push_str("~0"),
            '/' => pointer.push_str("~1"),
            c => pointer.push(c),
        }
    }
}
