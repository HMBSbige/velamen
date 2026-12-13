use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{process, thread};

use anyhow::{Context as _, Result, bail, ensure};
use clap::ValueEnum;
use velamen_path::eq_ignore_case;

use crate::target_dir;

pub(crate) use baseline::{BaselineArgs, baseline};
pub(crate) use build::{BuildArgs, build};
pub(crate) use candidate::{CandidateArgs, candidate};

mod baseline;
mod build;
mod candidate;
mod entry;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Sample {
    /// Avalonia probe.
    Avalonia,
    /// AOT test driver with the C++ test plugin.
    Driver,
    /// Native Viewer.
    Viewer,
    /// Native and .NET interop, x64 only: a C# and a native entry over C++/CLI, and a native
    /// entry that hosts .NET.
    Interop,
}

impl Sample {
    /// Its directory under `samples/` and `<target>/samples/<arch>/`.
    const fn name(self) -> &'static str {
        match self {
            Self::Avalonia => "avalonia",
            Self::Driver => "driver",
            Self::Viewer => "viewer",
            Self::Interop => "interop",
        }
    }

    fn x64_only(self) -> bool {
        self == Self::Interop
    }

    /// Each is built into `<tfm>/<form>/` for each .NET version.
    const fn forms(self) -> &'static [Form] {
        match self {
            Self::Avalonia => &[
                Form::SinglefileScd,
                Form::Aot,
                Form::SinglefileFdd,
                Form::MultifileFdd,
                Form::MultifileScd,
                Form::MultifileFddR2r,
                Form::MultifilePortable,
                Form::SinglefileScdExtractNative,
                Form::SinglefileScdExtractAll,
            ],
            // `PublishAot` cannot compile C++/CLI.
            Self::Interop => &[
                Form::MultifileFdd,
                Form::MultifileScd,
                Form::SinglefileFdd,
                Form::SinglefileScd,
            ],
            Self::Driver | Self::Viewer => &[],
        }
    }
}

/// `Host.exe` beside the output of `Bridge.vcxproj`: framework-dependent, like every C++/CLI
/// project.
const INTEROP_HOST: &str = "host";

/// `Launcher.exe` with `AotLib.dll` and `Probe.dll`, which it runs on the installed .NET
/// through `nethost.dll`.
const INTEROP_LAUNCHER: &str = "launcher";

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Dotnet {
    #[value(name = "10")]
    Net10,
    #[value(name = "11")]
    Net11,
}

impl Dotnet {
    /// Also the directory of a sample's deployments for it.
    fn tfm(self) -> &'static str {
        match self {
            Self::Net10 => "net10.0",
            Self::Net11 => "net11.0",
        }
    }

    fn major(self) -> u32 {
        match self {
            Self::Net10 => 10,
            Self::Net11 => 11,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum DotnetArg {
    #[value(name = "10")]
    Net10,
    #[value(name = "11")]
    Net11,
    All,
}

impl DotnetArg {
    fn versions(self) -> &'static [Dotnet] {
        match self {
            Self::Net10 => &[Dotnet::Net10],
            Self::Net11 => &[Dotnet::Net11],
            Self::All => &[Dotnet::Net10, Dotnet::Net11],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Form {
    /// Self-contained `PublishSingleFile` without self-extraction.
    SinglefileScd,
    /// `PublishAot`.
    Aot,
    /// Framework-dependent `PublishSingleFile`.
    SinglefileFdd,
    /// Framework-dependent default multi-file publish.
    MultifileFdd,
    /// Self-contained default multi-file publish.
    MultifileScd,
    /// Framework-dependent multi-file publish with `PublishReadyToRun`: the assemblies carry
    /// native code.
    MultifileFddR2r,
    /// Framework-dependent multi-file publish without a runtime identifier.
    MultifilePortable,
    /// Self-contained `PublishSingleFile` that extracts its native libraries when run.
    #[value(skip)]
    SinglefileScdExtractNative,
    /// Self-contained `PublishSingleFile` that extracts all its content when run.
    #[value(skip)]
    SinglefileScdExtractAll,
}

impl Form {
    /// Its deployment directory, and its `--form` value unless it extracts itself.
    fn name(self) -> &'static str {
        match self {
            Self::SinglefileScd => "singlefile-scd",
            Self::Aot => "aot",
            Self::SinglefileFdd => "singlefile-fdd",
            Self::MultifileFdd => "multifile-fdd",
            Self::MultifileScd => "multifile-scd",
            Self::MultifileFddR2r => "multifile-fdd-r2r",
            Self::MultifilePortable => "multifile-portable",
            Self::SinglefileScdExtractNative => "singlefile-scd-extract-native",
            Self::SinglefileScdExtractAll => "singlefile-scd-extract-all",
        }
    }

    fn model(self) -> Model {
        match self {
            Self::Aot => Model::Aot,
            Self::SinglefileScd
            | Self::SinglefileFdd
            | Self::SinglefileScdExtractNative
            | Self::SinglefileScdExtractAll => Model::SingleFile,
            Self::MultifileFdd
            | Self::MultifileScd
            | Self::MultifileFddR2r
            | Self::MultifilePortable => Model::MultiFile,
        }
    }

    fn framework_dependent(self) -> bool {
        matches!(
            self,
            Self::SinglefileFdd
                | Self::MultifileFdd
                | Self::MultifileFddR2r
                | Self::MultifilePortable
        )
    }

    fn ready_to_run(self) -> bool {
        self == Self::MultifileFddR2r
    }

    /// Without a runtime identifier the native libraries of every platform lie under
    /// `runtimes`, and only the apphost is of the target architecture.
    fn portable(self) -> bool {
        self == Self::MultifilePortable
    }

    fn extracts(self) -> bool {
        matches!(
            self,
            Self::SinglefileScdExtractNative | Self::SinglefileScdExtractAll
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Model {
    SingleFile,
    MultiFile,
    Aot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Arch {
    X64,
    Arm64,
}

impl Arch {
    const ALL: [Self; 2] = [Self::X64, Self::Arm64];

    /// The native architecture of this machine, whatever this process runs as.
    fn host() -> Result<Self> {
        use velamen_pe::Machine;

        let machine =
            velamen_host::native_machine().context("querying the native Windows architecture")?;
        match Machine(machine) {
            Machine::AMD64 => Ok(Self::X64),
            Machine::ARM64 => Ok(Self::Arm64),
            other => bail!("unsupported host architecture {other:?}"),
        }
    }

    /// Directory name, MSVC and `vcvarsall` spelling.
    fn name(self) -> &'static str {
        match self {
            Self::X64 => "x64",
            Self::Arm64 => "arm64",
        }
    }

    fn rid(self) -> &'static str {
        match self {
            Self::X64 => "win-x64",
            Self::Arm64 => "win-arm64",
        }
    }

    fn pe(self) -> velamen_pe::Architecture {
        match self {
            Self::X64 => velamen_pe::Architecture::X64,
            Self::Arm64 => velamen_pe::Architecture::Arm64,
        }
    }

    /// Also the machine of `ReadyToRun` code.
    fn pe_machine(self) -> velamen_pe::Machine {
        match self {
            Self::X64 => velamen_pe::Machine::AMD64,
            Self::Arm64 => velamen_pe::Machine::ARM64,
        }
    }

    /// `RuntimeInformation.ProcessArchitecture` of a .NET process of this target.
    fn dotnet(self) -> &'static str {
        match self {
            Self::X64 => "X64",
            Self::Arm64 => "Arm64",
        }
    }
}

#[derive(Debug)]
struct Layout {
    samples: PathBuf,
    target: PathBuf,
}

impl Layout {
    fn new(root: &Path) -> Result<Self> {
        Ok(Self {
            samples: root.join("samples"),
            target: target_dir(root)?.join("samples"),
        })
    }

    fn out(&self, arch: Arch) -> PathBuf {
        self.target.join(arch.name())
    }

    fn obj(&self, arch: Arch) -> PathBuf {
        self.target.join("obj").join(arch.name())
    }

    /// Creates a uniquely named run directory under the absolute `parent`. Fails closed when
    /// it would resolve, through any case, link or missing component, inside the sample
    /// deployments of any architecture.
    fn create_run_dir(&self, parent: &Path) -> Result<PathBuf> {
        self.ensure_outside_deployments(parent)?;
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = parent.join(format!("run-{stamp}-{}", process::id()));
        fs::create_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
        // Checked again in case a link changed meanwhile; the empty directory is this run's own.
        if let Err(error) = self.ensure_outside_deployments(&dir) {
            fs::remove_dir(&dir).with_context(|| format!("removing {}", dir.display()))?;
            return Err(error);
        }
        Ok(dir)
    }

    fn ensure_outside_deployments(&self, path: &Path) -> Result<()> {
        let resolved = resolve(path)?;
        for arch in Arch::ALL {
            let deployments = self.out(arch);
            ensure!(
                !within(&resolved, &resolve(&deployments)?),
                "{} lies inside the sample deployments under {}",
                path.display(),
                deployments.display()
            );
        }
        Ok(())
    }
}

/// The absolute `path` as the file system resolves it once created: its nearest existing
/// ancestor canonicalized (case, links, short names), then the components not there yet.
fn resolve(path: &Path) -> Result<PathBuf> {
    let mut existing = path;
    let mut missing = Vec::new();
    while !existing
        .try_exists()
        .with_context(|| format!("checking {}", existing.display()))?
    {
        // A `..` after a missing directory resolves only once that exists: refuse it.
        missing.push(
            existing
                .file_name()
                .with_context(|| format!("cannot resolve {}", path.display()))?,
        );
        existing = existing
            .parent()
            .with_context(|| format!("{} has no existing ancestor", path.display()))?;
    }
    let mut resolved =
        fs::canonicalize(existing).with_context(|| format!("resolving {}", existing.display()))?;
    resolved.extend(missing.iter().rev());
    Ok(resolved)
}

/// Names compare ignoring case even on a case-sensitive file system, so the check errs
/// towards refusing.
fn within(path: &Path, dir: &Path) -> bool {
    #[cfg(windows)]
    fn units(name: &OsStr) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt as _;
        name.encode_wide().collect()
    }
    #[cfg(not(windows))]
    fn units(name: &OsStr) -> Vec<u16> {
        name.to_string_lossy().encode_utf16().collect()
    }

    let mut path = path.components();
    dir.components().all(|dir| {
        path.next().is_some_and(|name| {
            let (name, dir) = (name.as_os_str(), dir.as_os_str());
            name == dir || eq_ignore_case(&units(name), &units(dir))
        })
    })
}

/// `None` when `child` was killed after `timeout`.
fn wait_bounded(mut child: Child, timeout: Duration) -> Result<Option<ExitStatus>> {
    const POLL: Duration = Duration::from_millis(100);
    let deadline = Instant::now() + timeout;
    let result = loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(Some(status)),
            Err(error) => break Err(error),
            Ok(None) if Instant::now() >= deadline => break Ok(None),
            Ok(None) => thread::sleep(POLL),
        }
    };
    if let Err(error) = child.kill()
        && child.try_wait()?.is_none()
    {
        return Err(error).context("terminating the child process");
    }
    child.wait().context("reaping the child process")?;
    result.context("waiting for the child process")
}

fn is_dll(name: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("dll"))
}

/// Windows paths relative to `base`, with each file's length and `None` for directories.
fn walk(base: &Path, dir: &Path, entries: &mut Vec<(String, Option<u64>)>) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let path = entry.path();
        let relative = path
            .strip_prefix(base)?
            .to_str()
            .with_context(|| format!("{} is not a Unicode path", path.display()))?
            .replace(std::path::MAIN_SEPARATOR, "\\");
        let metadata = entry.metadata()?;
        if metadata.is_dir() {
            entries.push((relative, None));
            walk(base, &path, entries)?;
        } else {
            entries.push((relative, Some(metadata.len())));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use velamen_testkit::Scratch;

    use super::{Arch, Layout};

    /// The refusals are tested through `cargo xtask samples baseline`.
    #[test]
    fn a_run_directory_beside_the_deployments_is_created() {
        let scratch = Scratch::new("run-dir");
        let layout = Layout {
            samples: scratch.join("sources"),
            target: scratch.join("samples"),
        };
        fs::create_dir_all(layout.out(Arch::X64)).unwrap();
        // A name that only starts like a deployment directory is outside of it.
        let beside = layout.target.join("x64-results");
        let run = layout.create_run_dir(&beside).unwrap();
        let runs: Vec<_> = fs::read_dir(&beside)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(runs, [run]);
    }
}
