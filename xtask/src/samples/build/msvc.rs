use std::process::Command;

use anyhow::Result;

use crate::samples::Arch;

#[derive(Debug)]
pub(super) struct Toolchain {
    env: Vec<(String, String)>,
}

impl Toolchain {
    /// `program` is looked up on the toolchain's `PATH`.
    pub(super) fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .envs(self.env.iter().map(|(k, v)| (k, v)));
        command
    }

    pub(super) fn var(&self, name: &str) -> Option<&str> {
        self.env
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

#[cfg(windows)]
impl Toolchain {
    /// Running `vcvarsall.bat` rather than assembling paths by hand keeps the result
    /// identical to a Developer Command Prompt across Visual Studio versions.
    pub(super) fn locate(arch: Arch) -> Result<Self> {
        use std::env;
        use std::os::windows::process::CommandExt as _;
        use std::path::PathBuf;

        use anyhow::{Context as _, bail, ensure};

        let program_files =
            env::var_os("ProgramFiles(x86)").context("ProgramFiles(x86) is not set")?;
        let vswhere =
            PathBuf::from(program_files).join(r"Microsoft Visual Studio\Installer\vswhere.exe");
        let component = match arch {
            Arch::X64 => "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
            Arch::Arm64 => "Microsoft.VisualStudio.Component.VC.Tools.ARM64",
        };
        let output = Command::new(&vswhere)
            .args(["-latest", "-products", "*", "-requires", component])
            .args(["-property", "installationPath", "-utf8"])
            .output()
            .with_context(|| format!("running {}", vswhere.display()))?;
        let stdout = String::from_utf8(output.stdout)?;
        let Some(install) = stdout.lines().next().filter(|line| !line.is_empty()) else {
            bail!("no Visual Studio installation has {component}");
        };
        let vcvarsall = PathBuf::from(install).join(r"VC\Auxiliary\Build\vcvarsall.bat");

        let host = match env::consts::ARCH {
            "x86_64" => "x64",
            "aarch64" => "arm64",
            other => bail!("unsupported host architecture {other}"),
        };
        let spec = if host == arch.name() {
            host.to_owned()
        } else {
            format!("{host}_{}", arch.name())
        };
        // `/u` makes `set` write UTF-16 so non-ASCII paths survive; vcvarsall's own output
        // goes to stderr because the tools it calls write in the OEM code page.
        let output = Command::new("cmd")
            .args(["/d", "/u", "/s", "/c"])
            .raw_arg(format!(
                "\"call \"{}\" {spec} 1>&2 && set\"",
                vcvarsall.display()
            ))
            .output()
            .context("running vcvarsall.bat")?;
        ensure!(
            output.status.success(),
            "{} {spec} failed: {}",
            vcvarsall.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        let units: Vec<u16> = output
            .stdout
            .as_chunks()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        let toolchain = Self {
            env: String::from_utf16(&units)?
                .lines()
                .filter_map(|line| line.split_once('='))
                .filter(|(name, _)| !name.is_empty())
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .collect(),
        };
        ensure!(
            toolchain.var("VSCMD_ARG_TGT_ARCH") == Some(arch.name()),
            "{} {spec} did not set up a {} environment: {}",
            vcvarsall.display(),
            arch.name(),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(toolchain)
    }
}

#[cfg(not(windows))]
impl Toolchain {
    pub(super) fn locate(_arch: Arch) -> Result<Self> {
        anyhow::bail!("building the samples requires Windows with Visual Studio")
    }
}
