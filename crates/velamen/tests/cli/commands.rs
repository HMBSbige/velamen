use std::ffi::OsStr;
use std::fs::{self, File};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, SystemTime};

use velamen_pack::{Arch, encode_runtime_image};
use velamen_testkit::Scratch;
use velamen_testkit::pe::{ARM64, Pe};

struct App(Scratch);

impl App {
    fn new(name: &str) -> Self {
        let scratch = Self(Scratch::new(name));
        fs::create_dir_all(scratch.path("app/data")).unwrap();
        fs::write(scratch.path("app/app.exe"), Pe::exe().build()).unwrap();
        fs::write(
            scratch.path("app/lib.dll"),
            Pe::dll().exports(&["f"]).build(),
        )
        .unwrap();
        fs::write(scratch.path("app/data/config.json"), b"{}").unwrap();
        fs::write(
            scratch.path("velamen.toml"),
            "entry = \"app/app.exe\"\nfiles = [\".\"]\n",
        )
        .unwrap();
        scratch
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.0.join(relative)
    }

    fn pack_with(&self, out: &str, options: &[&OsStr]) -> Output {
        let (manifest, out) = (self.path("velamen.toml"), self.path(out));
        let mut args = vec![
            "pack".as_ref(),
            manifest.as_os_str(),
            "--out".as_ref(),
            out.as_os_str(),
        ];
        args.extend_from_slice(options);
        velamen(&args)
    }

    fn pack(&self, out: &str) -> Output {
        self.pack_with(out, &["--layout-only".as_ref()])
    }

    fn pack_runtime(&self, out: &str, image: &[u8]) -> Output {
        let path = self.path("runtime.bin");
        fs::write(&path, image).unwrap();
        self.pack_with(out, &["--runtime".as_ref(), path.as_os_str()])
    }
}

fn velamen(args: &[&OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_velamen"))
        .args(args)
        .output()
        .unwrap()
}

fn run(args: &[&str]) -> Output {
    let args: Vec<&OsStr> = args.iter().map(AsRef::as_ref).collect();
    velamen(&args)
}

fn code(output: &Output) -> i32 {
    output.status.code().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn product_arg(scratch: &App) -> String {
    scratch.path("dist/app.exe").to_str().unwrap().to_owned()
}

/// std has no stable `UnixListener` on Windows, so .NET holds a real socket across the CLI
/// call.
#[cfg(windows)]
#[test]
#[ignore = "requires PowerShell 7 to create a Windows Unix-domain socket"]
fn a_windows_socket_is_not_an_output_file() {
    let scratch = App::new("socket");
    let script = r#"
        $ErrorActionPreference = 'Stop'
        $s = [Net.Sockets.Socket]::new('Unix', 'Stream', 'Unspecified')
        try {
            $s.Bind([Net.Sockets.UnixDomainSocketEndPoint]::new('out.sock'))
            & $env:VELAMEN_TEST_CLI pack velamen.toml --layout-only --out out.sock
            if ($LASTEXITCODE -ne 2) { throw "unexpected pack exit $LASTEXITCODE" }
            if (-not [IO.File]::GetAttributes('out.sock').HasFlag([IO.FileAttributes]::ReparsePoint)) {
                throw 'pack replaced the socket'
            }
        } finally { $s.Dispose() }"#;
    let result = Command::new("pwsh")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .current_dir(&*scratch.0)
        .env("VELAMEN_TEST_CLI", env!("CARGO_BIN_EXE_velamen"))
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
}

#[test]
fn pack_inspect_verify() {
    let scratch = App::new("round-trip");
    let packed = scratch.pack("dist/app.exe");
    assert_eq!(code(&packed), 0, "{}", text(&packed.stderr));
    let stdout = text(&packed.stdout);
    assert!(stdout.contains("packed"), "{stdout}");
    assert!(stdout.contains("layout only, no runtime"), "{stdout}");
    let stderr = text(&packed.stderr);
    assert!(stderr.contains("warning[layout-only]: "), "{stderr}");
    assert!(!stderr.contains("architecture-not-verified"), "{stderr}");
    let product = product_arg(&scratch);

    let inspected = run(&["inspect", &product]);
    assert_eq!(code(&inspected), 0);
    let out = text(&inspected.stdout);
    assert!(out.contains("architecture: x64"), "{out}");
    assert!(out.contains("runtime: none; layout-only product"), "{out}");
    assert!(out.contains("warning[layout-only]: "), "{out}");
    assert!(out.contains("lib.dll"), "{out}");

    let json = run(&["inspect", &product, "--json"]);
    assert_eq!(code(&json), 0);
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["architecture"], "x64");
    assert_eq!(value["package"]["entries"], 3);
    assert_eq!(value["runtime"]["entry"], false);
    assert_eq!(value.get("verified"), Some(&serde_json::Value::Null));
    assert_eq!(value["warnings"][0]["code"], "layout-only");

    let verified = run(&["verify", &product]);
    assert_eq!(code(&verified), 0, "{}", text(&verified.stderr));
    assert!(text(&verified.stdout).contains("ok"));
    let json = run(&["verify", &product, "--json"]);
    let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "entries",
            "files",
            "findings",
            "ok",
            "package_len",
            "product"
        ]
    );
    assert_eq!(value["product"], product.as_str());
    assert_eq!(value["ok"], true);
    assert_eq!(value["entries"], 3);
    assert_eq!(value["files"], 2);
    assert!(value["package_len"].as_u64().unwrap() > 0);
    assert_eq!(value["findings"], serde_json::json!([]));
}

#[test]
fn source_date_epoch_clamps_file_times() {
    let scratch = App::new("source-date-epoch");
    let pack = |out: &str, epoch: &str| {
        Command::new(env!("CARGO_BIN_EXE_velamen"))
            .arg("pack")
            .arg(scratch.path("velamen.toml"))
            .args(["--layout-only", "--out"])
            .arg(scratch.path(out))
            .env("SOURCE_DATE_EPOCH", epoch)
            .output()
            .unwrap()
    };
    let packed = pack("one.exe", "1000000000");
    assert_eq!(code(&packed), 0, "{}", text(&packed.stderr));
    File::options()
        .write(true)
        .open(scratch.path("app/data/config.json"))
        .unwrap()
        .set_modified(SystemTime::now() + Duration::from_secs(3600))
        .unwrap();
    assert_eq!(code(&pack("two.exe", "1000000000")), 0);
    assert_eq!(
        fs::read(scratch.path("one.exe")).unwrap(),
        fs::read(scratch.path("two.exe")).unwrap()
    );
    assert_eq!(code(&pack("three.exe", "soon")), 2);

    let flagged = Command::new(env!("CARGO_BIN_EXE_velamen"))
        .arg("pack")
        .arg(scratch.path("velamen.toml"))
        .args([
            "--layout-only",
            "--source-date-epoch",
            "1000000000",
            "--out",
        ])
        .arg(scratch.path("four.exe"))
        .env("SOURCE_DATE_EPOCH", "soon")
        .output()
        .unwrap();
    assert_eq!(code(&flagged), 0, "{}", text(&flagged.stderr));
    assert_eq!(
        fs::read(scratch.path("one.exe")).unwrap(),
        fs::read(scratch.path("four.exe")).unwrap()
    );
}

#[test]
fn corrupted_products_fail_verification() {
    let scratch = App::new("corrupt");
    assert_eq!(code(&scratch.pack("dist/app.exe")), 0);
    let path = scratch.path("dist/app.exe");
    let good = fs::read(&path).unwrap();
    let located = velamen_pack::locate(&good).unwrap();
    let package = usize::try_from(located.descriptor.package_offset).unwrap();

    let mut damaged_index = good.clone();
    damaged_index[package + 64] ^= 0xFF;
    fs::write(&path, &damaged_index).unwrap();
    let result = run(&["verify", path.to_str().unwrap(), "--json"]);
    assert_eq!(code(&result), 1);
    let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(value["ok"], false);
    assert_eq!(value["findings"][0]["kind"], "structure");

    fs::write(&path, &good[..package + 100]).unwrap();
    let result = run(&["verify", path.to_str().unwrap()]);
    assert_eq!(code(&result), 1);
    assert_eq!(code(&run(&["inspect", path.to_str().unwrap()])), 1);

    let mut flipped = good;
    flipped[package + 0x1_0000] ^= 1;
    fs::write(&path, &flipped).unwrap();
    let result = run(&["verify", path.to_str().unwrap()]);
    assert_eq!(code(&result), 1);
    assert!(
        text(&result.stderr).contains("does not match its digest"),
        "{}",
        text(&result.stderr)
    );
    flipped[package + 0x1_0000 - 1] = 1;
    fs::write(&path, &flipped).unwrap();
    let result = run(&["verify", path.to_str().unwrap(), "--json"]);
    assert_eq!(code(&result), 1);
    let value: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let findings = value["findings"].as_array().unwrap();
    let kinds: Vec<&str> = findings
        .iter()
        .map(|f| f["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["content", "content"]);
    assert_eq!(
        findings[0]["message"],
        format!("non-zero padding at package offset {:#x}", 0x1_0000 - 1)
    );
    assert!(
        findings[1]["message"]
            .as_str()
            .unwrap()
            .ends_with(": content does not match its digest")
    );
    assert_eq!(value["ok"], false);
    assert_eq!(value["entries"], 3);

    let result = run(&["inspect", scratch.path("app/lib.dll").to_str().unwrap()]);
    assert_eq!(code(&result), 1);
    let result = run(&["verify", scratch.path("app/lib.dll").to_str().unwrap()]);
    assert_eq!(code(&result), 1);
}

#[test]
fn rejected_input_exits_with_1_and_names_the_path() {
    let scratch = App::new("rejected");
    fs::write(
        scratch.path("app/arm.dll"),
        Pe::dll().machine(ARM64).hybrid().build(),
    )
    .unwrap();
    let result = scratch.pack("dist/app.exe");
    assert_eq!(code(&result), 1);
    let stderr = text(&result.stderr);
    assert!(
        stderr.contains("arm.dll") && stderr.contains("ARM64"),
        "{stderr}"
    );
    assert!(!scratch.path("dist/app.exe").exists());
}

#[test]
fn usage_and_io_errors_exit_with_2() {
    let scratch = App::new("usage");
    assert_eq!(code(&run(&["pack", "velamen.toml"])), 2);
    assert_eq!(code(&run(&["frobnicate"])), 2);
    assert_eq!(code(&run(&["inspect"])), 2);
    let missing = scratch.path("absent.exe");
    assert_eq!(code(&run(&["verify", missing.to_str().unwrap()])), 2);
    assert_eq!(code(&run(&["inspect", missing.to_str().unwrap()])), 2);
    let manifest = scratch.path("absent.toml");
    let out = scratch.path("x.exe");
    assert_eq!(
        code(&run(&[
            "pack",
            manifest.to_str().unwrap(),
            "--out",
            out.to_str().unwrap()
        ])),
        2
    );
    let result = scratch.pack_runtime("dist/app.exe", b"junk");
    assert_eq!(code(&result), 2);
    let stderr = text(&result.stderr);
    assert!(
        stderr.contains("runtime.bin: runtime image is truncated"),
        "{stderr}"
    );
    assert_eq!(code(&scratch.pack("app/app.exe")), 2);
    let image = encode_runtime_image(Arch::X64, Some(0), None, b"code").unwrap();
    assert_eq!(code(&scratch.pack_runtime("runtime.bin", &image)), 2);
    assert_eq!(fs::read(scratch.path("runtime.bin")).unwrap(), image);
    assert_eq!(code(&run(&["--help"])), 0);
}

#[test]
fn products_need_a_runtime_that_starts() {
    let scratch = App::new("runtime");
    let target = scratch.path("dist/app.exe");
    fs::create_dir_all(target.parent().unwrap()).unwrap();
    fs::write(&target, b"previous product").unwrap();
    if option_env!("VELAMEN_RUNTIME_X64").is_none() {
        let result = scratch.pack_with("dist/app.exe", &[]);
        assert_eq!(code(&result), 2);
        let stderr = text(&result.stderr);
        assert!(stderr.contains("carries no x64 runtime"), "{stderr}");
        assert!(stderr.contains("--layout-only"), "{stderr}");
    }
    let empty = encode_runtime_image(Arch::X64, None, None, &[]).unwrap();
    let result = scratch.pack_runtime("dist/app.exe", &empty);
    assert_eq!(code(&result), 2);
    assert!(text(&result.stderr).contains("has no entry"));
    let result = scratch.pack_with(
        "dist/app.exe",
        &[
            "--layout-only".as_ref(),
            "--runtime".as_ref(),
            scratch.path("runtime.bin").as_os_str(),
        ],
    );
    assert_eq!(code(&result), 2);
    assert_eq!(fs::read(&target).unwrap(), b"previous product");
}
