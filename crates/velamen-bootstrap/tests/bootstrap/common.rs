use std::env;
use std::ffi::OsString;
use std::fs;
use std::mem::transmute;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use velamen_bootstrap::BootstrapArgs;
use velamen_testkit::child::Child;
use velamen_testkit::pe::{AMD64, Image};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW, LoadLibraryW,
};

pub(crate) struct Artifacts {
    pub bootstrap: PathBuf,
    pub rust_inner: Vec<u8>,
    pub rust_inner_path: PathBuf,
    pub cpp_inner: Option<PathBuf>,
    pub cfg_host: Option<PathBuf>,
}

const BOOTSTRAP_PATH: &str = "VELAMEN_TEST_BOOTSTRAP";
const INNER_PATH: &str = "VELAMEN_TEST_INNER";

pub(crate) type BootstrapFn = unsafe extern "system" fn(*const BootstrapArgs) -> u32;

static ARTIFACTS: LazyLock<Result<Artifacts, String>> = LazyLock::new(build_artifacts);
static BOOTSTRAP: LazyLock<Result<BootstrapFn, String>> =
    LazyLock::new(|| load_bootstrap(&artifacts()?.bootstrap));
static CALL_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn artifacts() -> Result<&'static Artifacts, String> {
    ARTIFACTS.as_ref().map_err(String::clone)
}

pub(crate) fn test_artifacts() -> &'static Artifacts {
    artifacts().unwrap_or_else(|error| panic!("building the test artifacts failed: {error}"))
}

pub(crate) fn skip(reason: &str) {
    eprintln!("skipping this test: {reason}");
}

pub(crate) struct Outcome {
    pub(crate) value: u32,
    pub(crate) inner_base: usize,
    pub(crate) last_error: u32,
}

/// Calls the bootstrap in this process, for a call that leaves no module loaded: a loaded
/// module keeps its placeholder directory, which a case in a child leaves to the parent.
pub(crate) fn call(inner: &[u8], logical: &str, flags: u32) -> Outcome {
    let _guard = lock();
    let function = bootstrap().expect("the bootstrap DLL must load");
    invoke(function, inner, logical, flags, main_image_base())
}

pub(crate) fn invoke(
    function: BootstrapFn,
    inner: &[u8],
    logical: &str,
    flags: u32,
    main_base: usize,
) -> Outcome {
    let logical: Vec<u16> = logical.encode_utf16().collect();
    let mut inner_base = 0usize;
    let mut last_error = 0u32;
    let args = BootstrapArgs {
        size: u32::try_from(size_of::<BootstrapArgs>()).unwrap(),
        flags,
        main_image_base: main_base,
        inner_bytes: inner.as_ptr(),
        inner_length: inner.len(),
        logical_name: logical.as_ptr(),
        logical_name_len: logical.len(),
        inner_base_out: &raw mut inner_base,
        last_error_out: &raw mut last_error,
        first_tls_slot: ptr::null_mut(),
    };
    // SAFETY: every pointer in `args` names a live buffer for the duration of the call.
    let value = unsafe { function(&raw const args) };
    Outcome {
        value,
        inner_base,
        last_error,
    }
}

fn lock() -> MutexGuard<'static, ()> {
    CALL_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

fn bootstrap() -> Result<BootstrapFn, String> {
    BOOTSTRAP.as_ref().copied().map_err(String::clone)
}

pub(crate) fn load_bootstrap(path: &Path) -> Result<BootstrapFn, String> {
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: `path` is NUL-terminated and lives for the call.
    let module = unsafe { LoadLibraryW(path.as_ptr()) };
    if module.is_null() {
        return Err(format!(
            "LoadLibraryW(bootstrap) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: the name is NUL-terminated.
    let address = unsafe { GetProcAddress(module, c"velamen_bootstrap".as_ptr().cast()) };
    let Some(address) = address else {
        return Err(format!(
            "GetProcAddress(velamen_bootstrap) failed: {}",
            std::io::Error::last_os_error()
        ));
    };
    // SAFETY: the export has the ABI declared by BootstrapFn.
    Ok(unsafe { transmute::<unsafe extern "system" fn() -> isize, BootstrapFn>(address) })
}

/// `child` with `temp` as its temporary directory and the paths of the test artifacts.
pub(crate) fn with_artifacts(child: Child, temp: &Path) -> Child {
    with_artifact_paths(child)
        .env("TMP", temp)
        .env("TEMP", temp)
}

/// `child` with the paths of the test artifacts, which it reads rather than builds: this
/// process has the bootstrap loaded and its files in use.
fn with_artifact_paths(child: Child) -> Child {
    let artifacts = test_artifacts();
    child
        .env(BOOTSTRAP_PATH, &artifacts.bootstrap)
        .env(INNER_PATH, &artifacts.rust_inner_path)
}

/// Runs `case` in a child with the paths of the test artifacts, for a case that loads an inner
/// module: its placeholder directory stays while the module is loaded, and goes with the
/// child's temporary directory.
pub(crate) fn run_in_child(case: &str) {
    with_artifact_paths(Child::new(case)).run();
}

/// In a child started [`with_artifacts`] or [`run_in_child`]: the bootstrap's entry and the
/// Rust inner module.
pub(crate) fn child_artifacts() -> (BootstrapFn, Vec<u8>) {
    let function = load_bootstrap(Path::new(&env::var_os(BOOTSTRAP_PATH).unwrap())).unwrap();
    let inner = fs::read(env::var_os(INNER_PATH).unwrap()).unwrap();
    (function, inner)
}

pub(crate) fn main_image_base() -> usize {
    // SAFETY: GetModuleHandleW(null) returns this process's main image.
    unsafe { GetModuleHandleW(ptr::null()) }.addr()
}

pub(crate) fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(*bytes[offset..].first_chunk().unwrap())
}

pub(crate) fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(*bytes[offset..].first_chunk().unwrap())
}

pub(crate) fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(*bytes[offset..].first_chunk().unwrap())
}

pub(crate) fn nt_offset(bytes: &[u8]) -> usize {
    u32_at(bytes, 0x3C) as usize
}

pub(crate) fn put(bytes: &mut [u8], offset: usize, data: &[u8]) {
    bytes[offset..offset + data.len()].copy_from_slice(data);
}

/// Loads a module the sample imports, so that the placeholder's import binding can find it.
pub(crate) fn preload(path: &Path) -> bool {
    let path: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: `path` is NUL-terminated and the flags only select search directories.
    let module = unsafe {
        LoadLibraryExW(
            path.as_ptr(),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    !module.is_null()
}

fn target_root() -> PathBuf {
    if let Some(root) = env::var_os("CARGO_TARGET_DIR") {
        return PathBuf::from(root);
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
}

fn build_artifacts() -> Result<Artifacts, String> {
    let out = target_root().join("bootstrap-tests");
    fs::create_dir_all(&out).map_err(|error| format!("creating {}: {error}", out.display()))?;
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let rustc = rustc();

    let bootstrap = out.join("velamen_bootstrap.dll");
    run(
        Command::new(&rustc)
            .args([
                "--edition",
                "2024",
                "--crate-type",
                "cdylib",
                "--crate-name",
                "velamen_bootstrap",
                "--target",
                "x86_64-pc-windows-msvc",
                "-C",
                "panic=abort",
                "-C",
                "opt-level=2",
                "--cfg",
                "feature=\"cdylib-nocrt\"",
                "--cfg",
                "feature=\"test-hooks\"",
                "-C",
                "link-arg=/NODEFAULTLIB",
                "-C",
                "link-arg=/NOENTRY",
            ])
            .arg(manifest.join("src").join("lib.rs"))
            .arg("-o")
            .arg(&bootstrap),
        "building the bootstrap cdylib",
    )?;

    let rust_inner_path = out.join("inner_rust.dll");
    run(
        Command::new(&rustc)
            .args([
                "--edition",
                "2024",
                "--crate-type",
                "cdylib",
                "--target",
                "x86_64-pc-windows-msvc",
                "-C",
                "opt-level=2",
                "-C",
                "target-feature=+crt-static",
            ])
            .arg(manifest.join("tests").join("fixtures").join("inner.rs"))
            .arg("-o")
            .arg(&rust_inner_path),
        "building the Rust inner module",
    )?;
    let rust_inner =
        fs::read(&rust_inner_path).map_err(|error| format!("reading the Rust inner: {error}"))?;

    let (cpp_inner, cfg_host) = match build_cpp(manifest, &out) {
        Ok((inner, host)) => (Some(inner), Some(host)),
        Err(error) => {
            eprintln!("the C++ fixtures are not built: {error}");
            (None, None)
        }
    };
    Ok(Artifacts {
        bootstrap,
        rust_inner,
        rust_inner_path,
        cpp_inner,
        cfg_host,
    })
}

pub(crate) fn rustc() -> OsString {
    env::var_os("RUSTC").unwrap_or_else(|| "rustc".into())
}

fn build_cpp(manifest: &Path, out: &Path) -> Result<(PathBuf, PathBuf), String> {
    let vcvars = vcvars64().ok_or("vcvars64.bat was not found")?;
    let fixtures = manifest.join("tests").join("fixtures");
    let cl = |options: &str, source: &str, name: &str| {
        let command = format!(
            "\"{}\" >nul && cl /nologo {options} \"{}\" /link /NOLOGO /OUT:{name}",
            vcvars.display(),
            fixtures.join(source).display(),
        );
        run(
            Command::new("cmd")
                .current_dir(out)
                .args(["/d", "/s", "/c"])
                .raw_arg(format!("\"{command}\"")),
            &format!("building {name}"),
        )
        .map(|()| out.join(name))
    };
    let inner = cl(
        "/LD /MT /O2 /EHsc /guard:cf",
        "inner_cpp.cpp",
        "inner_cpp.dll",
    )?;
    let host = cl("/MT /O2 /guard:cf", "host_cfg.cpp", "host_cfg.exe")?;
    Ok((inner, host))
}

fn vcvars64() -> Option<PathBuf> {
    if let Some(path) = env::var_os("VCVARS64") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    let vswhere = Path::new(&env::var_os("ProgramFiles(x86)")?)
        .join(r"Microsoft Visual Studio\Installer\vswhere.exe");
    let output = Command::new(vswhere)
        .args(["-latest", "-products", "*", "-requires"])
        .arg("Microsoft.VisualStudio.Component.VC.Tools.x86.x64")
        .args(["-property", "installationPath", "-utf8"])
        .output()
        .ok()?;
    let install = String::from_utf8(output.stdout).ok()?;
    let install = install.lines().next().filter(|line| !line.is_empty())?;
    let path = Path::new(install).join(r"VC\Auxiliary\Build\vcvars64.bat");
    path.is_file().then_some(path)
}

fn run(command: &mut Command, what: &str) -> Result<(), String> {
    let output = command
        .output()
        .map_err(|error| format!("{what} could not start: {error}"))?;
    if output.status.success() {
        return Ok(());
    }
    Err(format!(
        "{what} failed with {}:\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    ))
}

/// A main image in memory that is no module the loader knows; it is never executed.
pub(crate) fn fake_main_image() -> Vec<u8> {
    let mut image = Image::new(AMD64).build();
    // `SizeOfImage`: the headers' page.
    image.resize(0x1000, 0);
    image
}
