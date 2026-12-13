//! `GetFileVersionInfo` of files named as a data-file load finds them, by a product whose files
//! are only in its package, against the same deployment on disk. Each runs with a current
//! directory outside the deployment, so only the search finds the application directory.
//! The image adds a user directory from a TLS callback, before the runtime starts: on disk in
//! both deployments, it holds the product's DLLs only in its package. The deployment has a
//! `comctl32.dll` of its own, which the activation context overrides.

use std::env;
use std::ffi::c_void;
use std::fs;
use std::path::{Path, PathBuf};

use velamen_testkit::child::Child;
use velamen_testkit::{Scratch, last_error, wide_z, write};
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
    ACTCTXW, ActivateActCtx, CreateActCtxW, DeactivateActCtx, ReleaseActCtx,
};
use windows_sys::Win32::System::LibraryLoader::{
    AddDllDirectory, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_SYSTEM32,
    LOAD_LIBRARY_SEARCH_USER_DIRS, SetDefaultDllDirectories,
};
use windows_sys::Win32::System::SystemServices::DLL_PROCESS_ATTACH;

use crate::common::{add_dll_directory, assert_same_lines, marked_lines, set_dll_directory};
use crate::loader::{load, load_library, module_file_name, module_handle, module_path};
use crate::product::{product, start};
use crate::version_info::{describe, described, file_version};

/// Which deployment a child runs in: `disk` or `product`; the driver has none.
const ROLE: &str = "VELAMEN_TEST_VERSION_SEARCH";
const OUTSIDE: &str = "VELAMEN_TEST_VERSION_SEARCH_OUTSIDE";
const EARLY: &str = "VELAMEN_TEST_VERSION_SEARCH_EARLY";
const MARK: &str = "version-search ";
/// Names Common Controls 6, which the system redirects `comctl32.dll` to.
const V6_MANIFEST: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0"
        processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
</assembly>
"#;
/// Names the activation context redirects, and one it does not.
const COMCTL32: [&str; 4] = ["comctl32", "comctl32.dll", "COMCTL32.DLL", "comctl32."];

/// Runs before `main`, so before the runtime's hooks, as a product's own TLS callback does.
#[used]
#[unsafe(link_section = ".CRT$XLV")]
static ADD_EARLY: unsafe extern "system" fn(*mut c_void, u32, *mut c_void) = add_early;

unsafe extern "system" fn add_early(_module: *mut c_void, reason: u32, _reserved: *mut c_void) {
    if reason != DLL_PROCESS_ATTACH {
        return;
    }
    if let Ok(directory) = env::var(EARLY) {
        // SAFETY: the path is NUL-terminated. A failure shows as the lookups it changes.
        unsafe { AddDllDirectory(wide_z(&directory).as_ptr()) };
    }
}

pub(crate) fn like_disk() {
    match env::var(ROLE).as_deref() {
        Ok("disk") => report(),
        Ok("product") => {
            assert_eq!(start(), 0);
            report();
        }
        _ => drive(),
    }
}

fn deployment() -> Vec<(String, Vec<u8>)> {
    [
        ("bareonly.dll", "app bareonly"),
        ("sub/bareonly.dll", "app sub bareonly"),
        ("twin.dll", "app twin"),
        ("noext", "app noext"),
        ("ext.bin.dll", "app ext.bin.dll"),
        ("loaded.dll", "app loaded"),
        ("module.dll", "app module"),
        ("userdir/user.dll", "app user"),
        ("userdir/both.dll", "app user both"),
        ("early/early.dll", "app early"),
        ("early/both.dll", "app early both"),
        ("dlldir/set.dll", "app set"),
        ("comctl32.dll", "app comctl32"),
    ]
    .into_iter()
    .map(|(path, description)| (path.to_owned(), described(description)))
    .chain([("dirx.dll/inside.txt".to_owned(), b"a directory".to_vec())])
    .collect()
}

fn outside() -> Vec<(String, Vec<u8>)> {
    [
        ("cwd/twin.dll", "cwd twin"),
        ("cwd/dirx.dll", "cwd dirx"),
        ("cwd/cwdonly.dll", "cwd only"),
        ("cwd/ext.bin.dll", "cwd ext.bin.dll"),
        ("elsewhere/loaded.dll", "elsewhere loaded"),
    ]
    .into_iter()
    .map(|(path, description)| (path.to_owned(), described(description)))
    .collect()
}

fn report_comctl32(phase: &str, path: &str) {
    for name in COMCTL32 {
        println!("{MARK}{phase} {name}: {}", file_version(name));
    }
    println!("{MARK}{phase} by path: {}", file_version(path));
}

/// `path` names the deployment's own `comctl32.dll`.
fn report_activation_context(manifest: &Path, path: &str) {
    let manifest = wide_z(manifest.to_str().unwrap());
    let request = ACTCTXW {
        cbSize: u32::try_from(size_of::<ACTCTXW>()).unwrap(),
        lpSource: manifest.as_ptr(),
        ..ACTCTXW::default()
    };
    // SAFETY: the request is complete and its source NUL-terminated.
    let context = unsafe { CreateActCtxW(&raw const request) };
    assert_ne!(context, INVALID_HANDLE_VALUE, "{}", last_error());
    let in_v6 = |phase: &str| {
        let mut cookie = 0;
        // SAFETY: the context is live and the cookie writable.
        let activated = unsafe { ActivateActCtx(context, &raw mut cookie) };
        assert_ne!(activated, 0, "{}", last_error());
        report_comctl32(phase, path);
        // SAFETY: the cookie is this thread's latest activation.
        let deactivated = unsafe { DeactivateActCtx(0, cookie) };
        assert_ne!(deactivated, 0, "{}", last_error());
    };

    assert!(module_handle("comctl32.dll").is_null());
    report_comctl32("default context", path);
    in_v6("v6 context");
    let loaded = load(&wide_z("comctl32.dll"));
    println!("{MARK}comctl32 loaded: {}", module_file_name(loaded));
    report_comctl32("default context, loaded", path);
    in_v6("v6 context, loaded");
    // SAFETY: the context is released once, after its last activation ended.
    unsafe { ReleaseActCtx(context) };
}

fn report_names(phase: &str, names: &[&str]) {
    for name in names {
        println!("{MARK}{phase} {name}: {}", describe(name, None));
    }
}

fn report() {
    let app = env::current_exe().unwrap().parent().unwrap().to_owned();
    let outside = PathBuf::from(env::var(OUTSIDE).unwrap());
    let up = |name: &str| format!(r"..\{}\{name}", app.file_name().unwrap().to_str().unwrap());
    report_names(
        "plain",
        &[
            "bareonly",
            "bareonly.dll",
            "BAREONLY.DLL",
            r"sub\bareonly",
            r"sub\bareonly.dll",
            r".\bareonly.dll",
            "twin.dll",
            r".\twin.dll",
            "cwdonly",
            "noext.",
            "noext",
            "ext.bin",
            r".\ext.bin",
            "dirx.dll",
            "dirx",
            "loaded",
            "app.exe",
            "missing.dll",
            "",
        ],
    );
    let absolute = |relative: &str| app.join(relative).to_str().unwrap().to_owned();
    for (label, name) in [
        ("absolute", absolute("bareonly")),
        ("absolute extensionless", absolute("noext")),
        ("parent-relative", up("bareonly")),
    ] {
        println!("{MARK}{label}: {}", describe(&name, None));
    }
    report_activation_context(&outside.join("v6.manifest"), &up("comctl32.dll"));

    let elsewhere = outside.join(r"elsewhere\loaded.dll");
    load(&wide_z(elsewhere.to_str().unwrap()));
    load(&wide_z("module.dll"));
    report_names(
        "loaded",
        &[
            "loaded",
            "loaded.dll",
            "LOADED.DLL",
            "loaded.",
            r".\loaded.dll",
            "module",
        ],
    );

    set_dll_directory(Some(&absolute("dlldir")));
    report_names("dll directory", &["set", "cwdonly", "bareonly"]);
    set_dll_directory(Some(""));
    report_names("empty dll directory", &["set", "cwdonly", "bareonly"]);
    set_dll_directory(None);
    report_names("no dll directory", &["set", "cwdonly"]);

    add_dll_directory(&absolute("userdir"));
    report_names("user directory", &["user", "early", "bareonly"]);
    for (label, flags) in [
        ("user directories", LOAD_LIBRARY_SEARCH_USER_DIRS),
        ("default directories", LOAD_LIBRARY_SEARCH_DEFAULT_DIRS),
        ("system32", LOAD_LIBRARY_SEARCH_SYSTEM32),
    ] {
        // SAFETY: only sets the process's search flags.
        let set = unsafe { SetDefaultDllDirectories(flags) };
        assert_ne!(set, 0, "{}", last_error());
        report_names(
            label,
            &[
                "user",
                "early",
                "both",
                "bareonly",
                "cwdonly",
                "loaded",
                "module",
                "version.dll",
            ],
        );
    }

    // SAFETY: only sets the process's search flags.
    let set = unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_USER_DIRS) };
    assert_ne!(set, 0, "{}", last_error());
    for name in ["early.dll", "both.dll"] {
        let module = load_library(&wide_z(name));
        let loaded = if module.is_null() {
            format!("error {}", last_error())
        } else {
            let path = module_path(module);
            format!("{:?}", path.strip_prefix(&app).ok())
        };
        println!("{MARK}load {name}: {loaded}");
    }
}

fn drive() {
    let scratch = Scratch::new("version-search");
    for (path, bytes) in outside() {
        write(&scratch.path(path), &bytes);
    }
    write(&scratch.path("v6.manifest"), V6_MANIFEST.as_bytes());
    let image = fs::read(env::current_exe().unwrap()).unwrap();
    let files = deployment();

    let disk = scratch.path("disk");
    write(&disk.join("app.exe"), &image);
    for (path, bytes) in &files {
        write(&disk.join(path), bytes);
    }
    let on_disk = report_of(&disk.join("app.exe"), "disk", &scratch);
    for (name, found) in [
        ("plain bareonly", "Some(\"app bareonly\")"),
        ("plain twin.dll", "Some(\"app twin\")"),
        ("plain dirx.dll", "error 1812"),
        ("loaded loaded", "Some(\"elsewhere loaded\")"),
        ("user directories user", "Some(\"app user\")"),
        ("user directories early", "Some(\"app early\")"),
        ("user directories both", "Some(\"app user both\")"),
        ("load early.dll", r#"Some("early\\early.dll")"#),
        ("load both.dll", r#"Some("userdir\\both.dll")"#),
        ("default context comctl32", "5.82"),
        ("default context COMCTL32.DLL", "5.82"),
        ("v6 context comctl32.dll", "6.10"),
        ("default context by path", "1.2"),
        ("v6 context, loaded comctl32", "6.10"),
    ] {
        let start = format!("{MARK}{name}: ");
        assert!(
            on_disk
                .iter()
                .any(|line| line.starts_with(&start) && line.ends_with(found)),
            "{name}: {on_disk:#?}"
        );
    }

    let product = product(&scratch, &image, &files);
    fs::create_dir(product.with_file_name("early")).unwrap();
    let packaged = report_of(&product, "product", &scratch);
    assert_same_lines(&packaged, &on_disk, "version search");
}

fn report_of(exe: &Path, role: &str, scratch: &Scratch) -> Vec<String> {
    let mut child = Child::of(exe, "version_search")
        .env(ROLE, role)
        .env(OUTSIDE, scratch.path(""))
        .env(EARLY, exe.with_file_name("early"));
    child.command().current_dir(scratch.path("cwd"));
    marked_lines(child, MARK)
}
