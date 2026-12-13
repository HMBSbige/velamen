use std::fs;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use serde_json::Value;
use velamen_pe::{NativeHeader, PeFile, TargetOs};

use super::check::{check_exe, expect, expect_prefix, read};
use super::{Deployments, Entry, Expectations, Run, shown};
use crate::hex;
use crate::samples::{Form, Model, Sample, walk};

pub(super) const ENTRY: Entry = Entry {
    sample: Sample::Avalonia,
    exe: EXE,
    modules: &[SKIA, HARFBUZZ, ANGLE],
    deployments: Deployments::Forms {
        default: &[Form::SinglefileScd, Form::Aot],
    },
    error: ERROR,
    expectations: |samples| Ok(Box::new(Avalonia::read(samples)?)),
};

const EXE: &str = "AvaloniaProbe.exe";
const ERROR: &str = "/error";

/// Skia and `HarfBuzz` must be loaded; ANGLE only when the first frame had a GPU context.
const SKIA: &str = "libSkiaSharp.dll";
const HARFBUZZ: &str = "libHarfBuzzSharp.dll";
const ANGLE: &str = "av_libglesv2.dll";

const ASSEMBLY: &str = "AvaloniaProbe.dll";

const HOSTFXR: &str = "hostfxr.dll";
const HOSTPOLICY: &str = "hostpolicy.dll";
const CORECLR: &str = "coreclr.dll";

#[derive(Debug)]
struct Avalonia {
    config_text: String,
    config_len: u64,
    config_tail: String,
    greeting: String,
    files: Vec<String>,
    directories: Vec<String>,
    file_sizes: Vec<String>,
}

impl Expectations for Avalonia {
    fn check_files(&self, run: &Run) -> Result<()> {
        check_exe(run, EXE).context(EXE)?;
        let (_, form) = run.published()?;
        if form.model() == Model::MultiFile {
            check_ready_to_run(run, form.ready_to_run()).context(ASSEMBLY)?;
        }
        Ok(())
    }

    fn check_result(&self, run: &Run, json: &Value, problems: &mut Vec<String>) -> Result<()> {
        let (version, form) = run.published()?;
        let mut check = |pointer: &str, want: Value| expect(json, pointer, &want, problems);
        check("/sample", "avalonia".into());
        check("/runtime/architecture", run.arch.dotnet().into());
        check("/runtime/dynamic_code", (form.model() != Model::Aot).into());
        check("/renderer/skia", true.into());
        check("/base_directory/relative_to", "deployment_root".into());
        check("/base_directory/path", ".".into());
        check("/config/exists", true.into());
        check("/config/text", self.config_text.as_str().into());
        check("/config/stream_length", self.config_len.into());
        check("/config/stream_tail", self.config_tail.as_str().into());
        check("/config/greeting", self.greeting.as_str().into());
        check("/data/files", self.files.clone().into());
        check("/data/directories", self.directories.clone().into());
        check("/data/file_sizes", self.file_sizes.clone().into());

        if let Some(error) = json.pointer(ERROR) {
            problems.push(format!("the probe reported an error: {error}"));
        }
        let prefix = format!(".NET {}.", version.major());
        expect_prefix(json, "/runtime/framework", &prefix, problems);
        let gpu = json.pointer("/renderer/gpu").and_then(Value::as_bool);
        if gpu.is_none() {
            problems.push("/renderer/gpu: expected a boolean for a Skia frame".into());
        }
        let gpu = gpu == Some(true);
        for (name, required) in [(SKIA, true), (HARFBUZZ, true), (ANGLE, gpu)] {
            let base = format!("/native_libraries/{name}");
            let path = run.native_library(name);
            check_library(run, json, &base, &path, required, problems);
        }
        check_runtime_modules(run, form, json, problems);
        Ok(())
    }
}

fn check_ready_to_run(run: &Run, want: bool) -> Result<()> {
    let bytes = read(run, ASSEMBLY)?;
    let pe = PeFile::parse(&bytes)?;
    let cli = pe.cli_header()?.context("no CLI header")?;
    let got = match pe.native_header(&cli)? {
        NativeHeader::ReadyToRun(header) => header.target.is_some_and(|target| {
            target.os == TargetOs::Windows && target.machine == run.arch.pe_machine()
        }),
        NativeHeader::None | NativeHeader::Unrecognized => false,
    };
    ensure!(
        got == want,
        "expected ReadyToRun code for {}: {want}, got {got}",
        run.arch.name()
    );
    Ok(())
}

fn check_library(
    run: &Run,
    json: &Value,
    base: &str,
    name: &str,
    required: bool,
    problems: &mut Vec<String>,
) {
    match json.pointer(&format!("{base}/loaded")) {
        Some(Value::Bool(true)) => {}
        Some(Value::Bool(false)) if !required => return,
        other => {
            problems.push(format!("{base}/loaded: expected true, got {other:?}"));
            return;
        }
    }
    let relative_to = json.pointer(&format!("{base}/location/relative_to"));
    let path = json
        .pointer(&format!("{base}/location/path"))
        .and_then(Value::as_str);
    // The loader may change the extension's case.
    let beside_exe = relative_to == Some(&Value::from("deployment_root"))
        && path.is_some_and(|path| path.eq_ignore_ascii_case(name) && run.dir.join(path).is_file());
    if !beside_exe {
        problems.push(format!(
            "{base}/location: expected {name} in the deployment, got {}",
            shown(json.pointer(&format!("{base}/location")))
        ));
    }
}

/// A framework-dependent apphost loads hostfxr from the machine's .NET installation, and
/// hostfxr loads hostpolicy and coreclr from the shared framework it resolved, so hostpolicy's
/// version is the framework's. A self-contained multi-file app loads all three from its
/// deployment root; a self-contained single-file host links them in and `PublishAot` has none.
fn check_runtime_modules(run: &Run, form: Form, json: &Value, problems: &mut Vec<String>) {
    if !form.framework_dependent() && form.model() == Model::MultiFile {
        for name in [HOSTFXR, HOSTPOLICY, CORECLR] {
            check_library(
                run,
                json,
                &format!("/runtime/modules/{name}"),
                name,
                true,
                problems,
            );
        }
        return;
    }
    if !form.framework_dependent() {
        for name in [HOSTFXR, HOSTPOLICY, CORECLR] {
            let pointer = format!("/runtime/modules/{name}/loaded");
            expect(json, &pointer, &false.into(), problems);
        }
        return;
    }
    installed(json, HOSTFXR, problems);
    let hostpolicy = installed(json, HOSTPOLICY, problems);
    let coreclr = installed(json, CORECLR, problems);
    let (Some(hostpolicy), Some(coreclr)) = (hostpolicy, coreclr) else {
        return;
    };
    if hostpolicy.directory != coreclr.directory {
        problems.push(format!(
            "{HOSTPOLICY} and {CORECLR} come from different directories: {} and {}",
            hostpolicy.path, coreclr.path
        ));
    }
    let framework = json.pointer("/runtime/framework").and_then(Value::as_str);
    let version = hostpolicy.version.split(' ').next();
    if framework.and_then(|text| text.strip_prefix(".NET ")) != version {
        problems.push(format!(
            "{HOSTPOLICY} {} is not of the runtime's version {}",
            hostpolicy.version,
            shown(json.pointer("/runtime/framework"))
        ));
    }
}

/// A host or runtime module loaded from outside the deployment and the extraction directory.
struct Installed<'a> {
    path: &'a str,
    directory: &'a str,
    version: &'a str,
}

fn installed<'a>(json: &'a Value, name: &str, problems: &mut Vec<String>) -> Option<Installed<'a>> {
    let base = format!("/runtime/modules/{name}");
    let module = json.pointer(&base);
    let field = |field: &str| module.and_then(|module| module.pointer(field));
    let installed = (
        field("/loaded"),
        field("/location/relative_to"),
        field("/location/path"),
        field("/product_version"),
    );
    if let (
        Some(Value::Bool(true)),
        Some(Value::Null),
        Some(Value::String(path)),
        Some(Value::String(version)),
    ) = installed
        && !version.trim().is_empty()
        && let Some((directory, file)) = path.rsplit_once('\\')
        && !directory.is_empty()
        && file.eq_ignore_ascii_case(name)
    {
        return Some(Installed {
            path,
            directory,
            version,
        });
    }
    problems.push(format!(
        "{base}: expected a module loaded from the .NET installation with a version, got {}",
        shown(module)
    ));
    None
}

impl Avalonia {
    fn read(samples: &Path) -> Result<Self> {
        let source = samples.join(ENTRY.sample.name());
        let config_path = source.join("appsettings.json");
        let config =
            fs::read(&config_path).with_context(|| format!("reading {}", config_path.display()))?;
        let text = str::from_utf8(&config)
            .with_context(|| format!("{} is not UTF-8", config_path.display()))?;
        // `File.ReadAllText` drops a byte order mark.
        let config_text = text.strip_prefix('\u{feff}').unwrap_or(text).to_owned();
        let greeting = serde_json::from_str::<Value>(&config_text)?
            .get("Greeting")
            .and_then(Value::as_str)
            .with_context(|| format!("{} has no Greeting", config_path.display()))?
            .to_owned();
        let (_, tail) = config.split_at(config.len().saturating_sub(16));
        let config_tail = hex(tail).to_string();

        let data = source.join("data");
        let mut entries = Vec::new();
        walk(&data, &data, &mut entries)?;
        // `StringComparer.Ordinal` compares UTF-16 code units.
        entries.sort_by_cached_key(|(path, _)| path.encode_utf16().collect::<Vec<_>>());
        let mut expected = Self {
            config_text,
            config_len: config.len().try_into()?,
            config_tail,
            greeting,
            files: Vec::new(),
            directories: Vec::new(),
            file_sizes: Vec::new(),
        };
        for (path, len) in entries {
            match len {
                Some(len) => {
                    expected.file_sizes.push(format!("{path}:{len}"));
                    expected.files.push(path);
                }
                None => expected.directories.push(path),
            }
        }
        // The probe sorts the formatted "path:length" values, not just their paths.
        expected
            .file_sizes
            .sort_by_cached_key(|value| value.encode_utf16().collect::<Vec<_>>());
        Ok(expected)
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use serde_json::{Value, json};

    use super::check_runtime_modules;
    use crate::samples::entry::{Run, Runtime, Start};
    use crate::samples::{Arch, Dotnet, Form};

    fn problems(form: Form, json: &Value) -> Vec<String> {
        let run = Run {
            arch: Arch::X64,
            runtime: Runtime::Dotnet(Dotnet::Net10, Start::Published(form)),
            name: form.name(),
            dir: PathBuf::new(),
        };
        let mut problems = Vec::new();
        check_runtime_modules(&run, form, json, &mut problems);
        problems
    }

    /// The modules of the .NET 10 x64 framework-dependent single file as Windows reported
    /// them: hostfxr of the newest installed host, hostpolicy and coreclr of the framework.
    fn framework_dependent() -> Value {
        let module = |path: &str, version: &str| {
            json!({
                "loaded": true,
                "location": { "relative_to": null, "path": path },
                "product_version": version,
            })
        };
        let shared = r"C:\Program Files\dotnet\shared\Microsoft.NETCore.App\10.0.15";
        let commit = "8e0f8ed2312954727f8919d7d1c2f78b483b4ee7";
        json!({ "runtime": {
            "framework": ".NET 10.0.15",
            "modules": {
                "hostfxr.dll": module(
                    r"C:\Program Files\dotnet\host\fxr\11.0.0\hostfxr.dll",
                    "11.0.0 @Commit: 297acf930fb0f5c07fd4e51d78e521b4ad2e5d1f",
                ),
                "hostpolicy.dll": module(
                    &format!(r"{shared}\hostpolicy.dll"),
                    &format!("10.0.15 @Commit: {commit}"),
                ),
                "coreclr.dll": module(
                    &format!(r"{shared}\coreclr.dll"),
                    &format!("10,0,1526,53008 @Commit: {commit}"),
                ),
            },
        }})
    }

    #[test]
    fn runtime_modules_match_the_publish_form() {
        let observed = framework_dependent();
        assert_eq!(
            problems(Form::SinglefileFdd, &observed),
            Vec::<String>::new()
        );

        let cases = [
            (
                "/runtime/modules/hostfxr.dll/product_version",
                json!(" "),
                "/runtime/modules/hostfxr.dll: expected a module loaded from",
            ),
            (
                "/runtime/modules/hostfxr.dll/location/path",
                json!(r"C:\dotnet\wrong.dll"),
                "/runtime/modules/hostfxr.dll: expected a module loaded from",
            ),
            (
                "/runtime/modules/hostfxr.dll/location/relative_to",
                json!("deployment_root"),
                "/runtime/modules/hostfxr.dll: expected a module loaded from",
            ),
            (
                "/runtime/modules/hostfxr.dll",
                json!({ "loaded": false }),
                "/runtime/modules/hostfxr.dll: expected a module loaded from",
            ),
            (
                "/runtime/modules/coreclr.dll/product_version",
                Value::Null,
                "/runtime/modules/coreclr.dll: expected a module loaded from",
            ),
            (
                "/runtime/modules/coreclr.dll/location/path",
                json!(r"C:\Program Files\dotnet\shared\Microsoft.NETCore.App\10.0.14\coreclr.dll"),
                "hostpolicy.dll and coreclr.dll come from different directories",
            ),
            (
                "/runtime/framework",
                json!(".NET 10.0.14"),
                "hostpolicy.dll 10.0.15 @Commit",
            ),
        ];
        for (pointer, value, problem) in cases {
            let mut json = observed.clone();
            *json.pointer_mut(pointer).unwrap() = value;
            let found = problems(Form::SinglefileFdd, &json);
            assert!(
                matches!(found.as_slice(), [only] if only.starts_with(problem)),
                "{pointer}: {found:?}"
            );
        }

        // A self-contained form must not use the machine's .NET.
        assert_eq!(problems(Form::SinglefileScd, &observed).len(), 3);
        let none = json!({ "loaded": false });
        let linked_in = json!({ "runtime": { "modules": {
            "hostfxr.dll": none, "hostpolicy.dll": none, "coreclr.dll": none,
        }}});
        for form in [Form::SinglefileScd, Form::Aot] {
            assert_eq!(problems(form, &linked_in), Vec::<String>::new());
        }
        assert_eq!(problems(Form::SinglefileFdd, &linked_in).len(), 3);
    }
}
