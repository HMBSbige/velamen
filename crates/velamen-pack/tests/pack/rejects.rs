use std::fs;

use velamen_pack::{Arch, PackError, PackMode, Problem};
use velamen_testkit::Scratch;
use velamen_testkit::pe::{ARM64, ExportDef, I386, Pe, Sym, sign};

use crate::common::{
    OwnedRuntimes, assert_rejects, codes, manifest, pack, pack_with, read, rejection, runtime_image,
};

fn app(name: &str, files: &[&str]) -> Scratch {
    let scratch = Scratch::new(name);
    scratch.write("app/app.exe", &Pe::exe().build());
    manifest(&scratch, "app.exe", files);
    scratch
}

#[test]
fn manifest_errors() {
    let scratch = app("manifest", &["../outside"]);
    let problems = assert_rejects(pack(&scratch), "manifest");
    assert!(problems[0].to_string().contains("../outside"));
}

#[test]
fn missing_declared_inputs() {
    let scratch = app("missing", &["data/none.txt"]);
    let problems = assert_rejects(pack(&scratch), "missing-input");
    assert!(problems[0].to_string().contains(r"data\none.txt"));

    let scratch = Scratch::new("missing-entry");
    manifest(&scratch, "app.exe", &["."]);
    scratch.dir("app");
    assert_rejects(pack(&scratch), "missing-input");
}

#[test]
fn invalid_pe() {
    // A file that merely starts with MZ is data, whatever its name.
    let scratch = app("mz-data", &["."]);
    scratch.write("app/notes.dll", b"MZ notes");
    assert_eq!(pack(&scratch).unwrap().modules, 0);

    let scratch = Scratch::new("entry-garbage");
    scratch.write("app/app.exe", b"not an executable");
    manifest(&scratch, "app.exe", &[]);
    assert_rejects(pack(&scratch), "invalid-pe");
}

#[test]
fn unsupported_entries() {
    let cases: [(Vec<u8>, &str); 4] = [
        (Pe::dll().build(), "entry-not-executable"),
        (Pe::exe().machine(I386).build(), "unsupported-architecture"),
        (Pe::exe().subsystem(1).build(), "unsupported-subsystem"),
        (Pe::exe().managed(true).build(), "managed-entry"),
    ];
    for (image, code) in cases {
        let scratch = Scratch::new(code);
        scratch.write("app/app.exe", &image);
        manifest(&scratch, "app.exe", &[]);
        assert_rejects(pack(&scratch), code);
    }
}

#[test]
fn hybrid_binaries() {
    let scratch = Scratch::new("hybrid-entry");
    scratch.write("app/app.exe", &Pe::exe().hybrid().build());
    manifest(&scratch, "app.exe", &[]);
    let problems = assert_rejects(pack(&scratch), "hybrid-binary");
    assert!(problems[0].to_string().contains("ARM64EC"));

    let scratch = Scratch::new("hybrid-arm64x");
    scratch.write("app/app.exe", &Pe::exe().machine(ARM64).hybrid().build());
    manifest(&scratch, "app.exe", &[]);
    let problems = assert_rejects(pack(&scratch), "hybrid-binary");
    assert!(problems[0].to_string().contains("ARM64X"));

    let scratch = app("hybrid-module", &["ec.dll"]);
    scratch.write("app/ec.dll", &Pe::dll().hybrid().build());
    assert_rejects(pack(&scratch), "hybrid-binary");
}

#[test]
fn architecture_mismatch() {
    // Native images the process cannot load, such as a portable publish's libraries for
    // other architectures, are plain files.
    let scratch = app("arch", &["."]);
    scratch.write(
        r"app/runtimes/win-arm64/native/lib.dll",
        &Pe::dll().machine(ARM64).build(),
    );
    scratch.write("app/runtimes/win-x64/native/lib.dll", &Pe::dll().build());
    let report = pack(&scratch).unwrap();
    assert_eq!(report.modules, 1);
    let foreign: Vec<String> = report
        .warnings
        .iter()
        .filter(|w| w.code() == "foreign-architecture")
        .map(ToString::to_string)
        .collect();
    assert_eq!(foreign.len(), 1, "{:?}", report.warnings);
    assert!(foreign[0].contains(r"runtimes\win-arm64\native\lib.dll"));

    let scratch = app("arch-r2r", &["."]);
    scratch.write(
        "app/a.dll",
        &Pe::dll()
            .managed(true)
            .ready_to_run()
            .machine(ARM64)
            .build(),
    );
    assert_rejects(pack(&scratch), "architecture-mismatch");

    // IL-only assemblies are not checked, whatever their machine.
    let scratch = app("arch-il", &["."]);
    scratch.write("app/il.dll", &Pe::dll().managed(true).machine(I386).build());
    pack(&scratch).unwrap();
}

#[test]
fn mixed_mode_assemblies() {
    let scratch = app("mixed", &["."]);
    scratch.write("app/cli.dll", &Pe::dll().managed(false).build());
    assert_eq!(pack(&scratch).unwrap().modules, 1);

    // Unlike IL-only code, C++/CLI native code must match the product.
    let scratch = app("mixed-x86", &["."]);
    scratch.write(
        "app/cli.dll",
        &Pe::dll().managed(false).machine(I386).build(),
    );
    assert_rejects(pack(&scratch), "architecture-mismatch");
}

#[test]
fn path_conflicts_and_names() {
    let scratch = app("entry-listed", &["app.exe"]);
    assert_rejects(pack(&scratch), "entry-listed");

    let scratch = app("shadow", &["."]);
    scratch.write("app/out.exe", b"data named like the product");
    assert_rejects(
        pack_with(&scratch, &OwnedRuntimes::LayoutOnly, "dist/OUT.exe"),
        "shadows-product",
    );
}

#[cfg(not(any(windows, target_os = "macos")))]
#[test]
fn case_conflicts_on_case_sensitive_hosts() {
    let scratch = app("case", &["."]);
    scratch.write("app/Data.txt", b"1");
    scratch.write("app/data.txt", b"2");
    assert_rejects(pack(&scratch), "path-conflict");
}

#[cfg(unix)]
#[test]
fn names_windows_cannot_hold() {
    for name in ["nul.txt", "a:b", "trailing.", "a*b"] {
        let scratch = app("names", &["."]);
        scratch.write(format!("app/{name}"), b"x");
        let problems = assert_rejects(pack(&scratch), "invalid-name");
        assert!(problems[0].to_string().contains(name));
    }
}

/// A junction on Windows, which needs no privilege.
fn link_dir(scratch: &Scratch, target: &str, link: &str) {
    velamen_testkit::link_dir(&scratch.path(target), &scratch.path(link));
}

/// `false` where this process may not create a symbolic link (Windows without the privilege
/// or developer mode).
fn link_file(scratch: &Scratch, target: &str, link: &str) -> bool {
    let (target, link) = (scratch.path(target), scratch.path(link));
    #[cfg(unix)]
    let result = std::os::unix::fs::symlink(target, link);
    #[cfg(windows)]
    let result = std::os::windows::fs::symlink_file(target, link);
    match result {
        Ok(()) => true,
        // ERROR_PRIVILEGE_NOT_HELD
        Err(error) if cfg!(windows) && error.raw_os_error() == Some(1314) => {
            eprintln!("skipped: no privilege to create symbolic links");
            false
        }
        Err(error) => panic!("{error}"),
    }
}

const PREVIOUS: &[u8] = b"previous product";

fn rejects_keeping_output(scratch: &Scratch, code: &str) -> Vec<Problem> {
    let output = scratch.write("dist/app.exe", PREVIOUS);
    let problems = assert_rejects(pack(scratch), code);
    assert_eq!(read(&output), PREVIOUS);
    problems
}

#[test]
fn reparse_points_are_not_followed() {
    let scratch = app("linked-walked", &["."]);
    scratch.write("real/a.txt", b"a");
    link_dir(&scratch, "real", "app/linked");
    let problems = rejects_keeping_output(&scratch, "reparse-point");
    assert!(problems[0].to_string().contains("linked"));

    let scratch = app("linked-declared", &["linked/a.txt"]);
    scratch.write("real/a.txt", b"a");
    link_dir(&scratch, "real", "app/linked");
    let problems = rejects_keeping_output(&scratch, "reparse-point");
    assert!(problems[0].to_string().contains("linked"));
}

#[test]
fn the_entry_is_not_followed() {
    // `"."` leaves the entry out of the walk, so it is checked on its own.
    for files in [&["."][..], &[]] {
        let scratch = Scratch::new("linked-entry");
        scratch.write("real/app.exe", &Pe::exe().build());
        scratch.dir("app");
        manifest(&scratch, "app.exe", files);
        if !link_file(&scratch, "real/app.exe", "app/app.exe") {
            return;
        }
        let problems = rejects_keeping_output(&scratch, "reparse-point");
        assert!(problems[0].to_string().contains("app.exe"));
    }
}

#[test]
fn the_entry_must_be_a_file() {
    let scratch = Scratch::new("entry-dir");
    scratch.write("app/app.exe/a.txt", b"a");
    manifest(&scratch, "app.exe", &["."]);
    let problems = rejects_keeping_output(&scratch, "entry-not-a-file");
    assert!(problems[0].to_string().contains("app.exe"));
}

#[test]
fn including_the_whole_directory_must_not_hide_a_case_distinct_sibling_of_the_entry() {
    let scratch = app("entry-case-conflict", &["."]);
    match fs::File::create_new(scratch.path("app/APP.EXE")) {
        Ok(_) => {}
        // The host can't represent the conflicting pair in this directory.
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => return,
        Err(error) => panic!("{error}"),
    }
    rejects_keeping_output(&scratch, "path-conflict");
}

#[cfg(unix)]
#[test]
fn special_files_are_not_opened() {
    use std::sync::mpsc;
    use std::time::Duration;
    let fifo = |scratch: &Scratch, relative: &str| {
        let status = std::process::Command::new("mkfifo")
            .arg(scratch.path(relative))
            .status()
            .unwrap();
        assert!(status.success());
    };
    let entry = Scratch::new("fifo-entry");
    entry.dir("app");
    fifo(&entry, "app/app.exe");
    manifest(&entry, "app.exe", &["."]);
    let member = app("fifo-member", &["."]);
    fifo(&member, "app/pipe");
    for scratch in [entry, member] {
        let output = scratch.write("dist/app.exe", PREVIOUS);
        let (done, result) = mpsc::channel();
        // Opening a FIFO waits for a writer: if pack opens it, the test fails instead of
        // hanging.
        std::thread::spawn(move || {
            let result = pack(&scratch);
            let _ = done.send((result, scratch));
        });
        let (result, _scratch) = result
            .recv_timeout(Duration::from_secs(60))
            .expect("pack waited on a FIFO");
        let problems = assert_rejects(result, "unsupported-file-type");
        assert!(problems[0].to_string().contains("app"));
        assert_eq!(read(&output), PREVIOUS);
    }
}

#[test]
fn the_deployment_root_may_be_reached_through_a_link() {
    let scratch = Scratch::new("linked-root");
    scratch.write("real/app.exe", &Pe::exe().build());
    scratch.write("real/data/a.txt", b"a");
    link_dir(&scratch, "real", "app");
    manifest(&scratch, "app.exe", &["."]);
    assert_eq!(pack(&scratch).unwrap().entries, 2);
}

#[test]
fn same_named_dlls_are_modules() {
    let scratch = app("same-names", &["."]);
    scratch.write("app/a/x.dll", &Pe::dll().build());
    scratch.write("app/b/X.dll", &Pe::dll().build());
    scratch.write(
        "app/de/r.dll",
        &Pe::dll().managed(true).machine(I386).build(),
    );
    scratch.write(
        "app/fr/r.dll",
        &Pe::dll().managed(true).machine(I386).build(),
    );
    let report = pack(&scratch).unwrap();
    assert_eq!(report.modules, 4);
    assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
}

/// Windows loads its own module for these names, never the package's.
#[test]
fn dlls_named_like_windows_modules_are_not_modules() {
    for name in ["kernel32.dll", "api-ms-win-core-file-l1-2-0.dll"] {
        let scratch = app("system-name", &["."]);
        scratch.write(format!("app/{name}"), &Pe::dll().build());
        let report = pack(&scratch).unwrap();
        assert_eq!(report.modules, 0);
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.code() == "system-module-name" && w.to_string().contains(name)),
            "{:?}",
            report.warnings
        );
    }
}

fn entry_depending_on(identity: &str) -> Vec<u8> {
    let manifest = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency><dependentAssembly><assemblyIdentity type="win32" {identity}/></dependentAssembly></dependency>
</assembly>"#
    );
    Pe::exe().manifest(&manifest).build()
}

#[test]
fn private_side_by_side_assemblies() {
    let scratch = Scratch::new("private-sxs");
    scratch.write(
        "app/app.exe",
        &entry_depending_on(r#"name="Vendor.Private" version="1.0.0.0""#),
    );
    scratch.write("app/Vendor.Private/Vendor.Private.manifest", b"<assembly/>");
    manifest(&scratch, "app.exe", &["."]);
    let problems = assert_rejects(pack(&scratch), "private-assembly");
    assert!(
        problems[0]
            .to_string()
            .contains(r"Vendor.Private\Vendor.Private.manifest")
    );

    // An assembly with a public key token may be installed, which Windows prefers.
    let scratch = Scratch::new("shared-sxs-copy");
    scratch.write(
        "app/app.exe",
        &entry_depending_on(
            r#"name="Microsoft.VC90.CRT" version="9.0.21022.8" publicKeyToken="1fc8b3b9a1e18e3b""#,
        ),
    );
    scratch.write("app/Microsoft.VC90.CRT.manifest", b"<assembly/>");
    manifest(&scratch, "app.exe", &["."]);
    let report = pack(&scratch).unwrap();
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code() == "private-assembly-copy"),
        "{:?}",
        report.warnings
    );

    // A system assembly has no copy in the package.
    let scratch = Scratch::new("system-sxs");
    scratch.write(
        "app/app.exe",
        &entry_depending_on(
            r#"name="Microsoft.Windows.Common-Controls" version="6.0.0.0" publicKeyToken="6595b64144ccf1df""#,
        ),
    );
    manifest(&scratch, "app.exe", &["."]);
    assert_eq!(pack(&scratch).unwrap().warnings.len(), 1);
}

/// An external manifest only in the package is not read; with an embedded one, Windows
/// ignores it anyway.
#[test]
fn external_manifests_in_the_package_warn() {
    let warned = |entry: Vec<u8>| {
        let scratch = Scratch::new("external-manifest");
        scratch.write("app/app.exe", &entry);
        scratch.write("app/APP.EXE.manifest", b"<assembly/>");
        manifest(&scratch, "app.exe", &["."]);
        let report = pack(&scratch).unwrap();
        report
            .warnings
            .iter()
            .find(|w| w.code() == "external-manifest")
            .map(ToString::to_string)
    };
    let warning = warned(Pe::exe().build()).unwrap();
    assert!(warning.contains("APP.EXE.manifest"), "{warning}");
    assert_eq!(
        warned(entry_depending_on(
            r#"name="Microsoft.Windows.Common-Controls" version="6.0.0.0" publicKeyToken="6595b64144ccf1df""#
        )),
        None
    );
}

fn importing_entry(name: &str, dll: &[u8]) -> Scratch {
    let scratch = Scratch::new(name);
    scratch.write(
        "app/app.exe",
        &Pe::exe().import("a.dll", &[Sym::Name("f")]).build(),
    );
    scratch.write("app/a.dll", dll);
    manifest(&scratch, "app.exe", &["."]);
    scratch
}

#[test]
fn unsatisfiable_imports_of_the_entry_report_the_chain() {
    let scratch = importing_entry(
        "chain",
        &Pe::dll()
            .exports(&["f"])
            .import("core.dll", &[Sym::Name("init")])
            .build(),
    );
    scratch.write(
        "app/core.dll",
        &Pe::dll()
            .exports(&["init"])
            .import("helper.dll", &[Sym::Name("help")])
            .build(),
    );
    let problems = assert_rejects(pack(&scratch), "missing-module");
    let text = problems[0].to_string();
    assert!(
        text.contains("app.exe -> a.dll -> core.dll") && text.contains("helper.dll"),
        "{text}"
    );

    // Not satisfied from the build machine either: a DLL Windows does not ship.
    let scratch = importing_entry(
        "vcruntime",
        &Pe::dll()
            .exports(&["f"])
            .import("VCRUNTIME140.dll", &[Sym::Name("memcpy")])
            .build(),
    );
    assert_rejects(pack(&scratch), "missing-module");

    let scratch = importing_entry(
        "export",
        &Pe::dll()
            .exports(&["f"])
            .import("b.dll", &[Sym::Name("absent")])
            .build(),
    );
    scratch.write("app/b.dll", &Pe::dll().exports(&["present"]).build());
    let problems = assert_rejects(pack(&scratch), "missing-export");
    assert!(problems[0].to_string().contains("absent"));

    let scratch = importing_entry(
        "forwarder",
        &Pe::dll()
            .exports(&["f"])
            .import("b.dll", &[Sym::Name("g")])
            .build(),
    );
    scratch.write(
        "app/b.dll",
        &Pe::dll()
            .export(ExportDef::Forward("g", "k\u{e9}rnel.h"))
            .build(),
    );
    let problems = assert_rejects(pack(&scratch), "non-ascii-forwarder");
    assert!(problems[0].to_string().contains("in b.dll"));

    let scratch = importing_entry(
        "delay",
        &Pe::dll()
            .exports(&["f"])
            .delay_import("gone.dll", &[Sym::Ordinal(1)])
            .build(),
    );
    assert_rejects(pack(&scratch), "missing-module");
}

/// A module the entry does not import is loaded, if ever, on request, where a failure is
/// the application's to handle, as from disk.
#[test]
fn unsatisfiable_imports_of_other_modules_are_warnings() {
    let scratch = app("unimported", &["."]);
    scratch.write(
        "app/p.dll",
        &Pe::dll()
            .import("VCRUNTIME140.dll", &[Sym::Name("memcpy")])
            .build(),
    );
    let report = pack(&scratch).unwrap();
    assert_eq!(report.modules, 1);
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.code() == "module-import" && w.to_string().contains("VCRUNTIME140.dll")),
        "{:?}",
        report.warnings
    );
}

/// The main module has the product's name at run time, so an import of the entry's own name
/// breaks in a renamed product, even in a module loaded on request.
#[test]
fn imports_of_the_entry_need_the_product_named_like_it() {
    let scratch = app("renamed", &["."]);
    scratch.write(
        "app/plugin.dll",
        &Pe::dll().import("APP.exe", &[Sym::Name("host")]).build(),
    );
    let runtimes = OwnedRuntimes::LayoutOnly;
    let Err(PackError::Rejected { problems, warnings }) =
        pack_with(&scratch, &runtimes, "dist/other.exe")
    else {
        panic!("a product named otherwise than the entry was written");
    };
    assert_eq!(codes(&problems), ["renamed-entry-import"]);
    assert_eq!(
        problems[0].to_string(),
        "plugin.dll: static import APP.exe would not find the entry, which runs as other.exe; \
         name the product like the entry"
    );
    assert!(
        warnings.iter().all(|w| w.code() != "module-import"),
        "{warnings:?}"
    );

    let report = pack_with(&scratch, &runtimes, "dist/App.exe").unwrap();
    assert!(
        report.warnings.iter().all(|w| w.code() != "module-import"),
        "{:?}",
        report.warnings
    );
}

#[test]
fn layouts_that_would_move_data() {
    let entry = Pe::exe().image();
    let mut no_slot = entry.build();
    no_slot[entry.section_table_end()] = 1;
    let scratch = Scratch::new("no-slot");
    scratch.write("app/app.exe", &no_slot);
    manifest(&scratch, "app.exe", &[]);
    assert_rejects(pack(&scratch), "no-free-section-slot");

    let mut misplaced = Pe::exe().build();
    sign(&mut misplaced, b"PKCS7 signature stand-in");
    misplaced.extend_from_slice(b"after the certificate");
    let scratch = Scratch::new("cert");
    scratch.write("app/app.exe", &misplaced);
    manifest(&scratch, "app.exe", &[]);
    assert_rejects(pack(&scratch), "certificate-not-at-end");
}

#[test]
fn products_must_stay_below_4_gib() {
    let scratch = app("huge", &["."]);
    let file = fs::File::create(scratch.path("app/huge.bin")).unwrap();
    // Sparse where the file system allows; nothing reads it before the size check.
    file.set_len(4 << 30).unwrap();
    drop(file);
    let problems = rejection(pack(&scratch));
    assert_eq!(codes(&problems), ["too-large"]);
}

#[test]
fn every_problem_is_reported_at_once() {
    let scratch = app("many", &["arm.dll", "ec.dll", "absent.dll"]);
    scratch.write(
        "app/arm.dll",
        &Pe::dll()
            .managed(true)
            .ready_to_run()
            .machine(ARM64)
            .build(),
    );
    scratch.write("app/ec.dll", &Pe::dll().hybrid().build());
    let problems = rejection(pack(&scratch));
    let mut found = codes(&problems);
    found.sort_unstable();
    assert_eq!(
        found,
        ["architecture-mismatch", "hybrid-binary", "missing-input"]
    );
}

#[test]
fn outputs_that_alias_inputs() {
    let scratch = app("alias", &["."]);
    let runtimes = OwnedRuntimes::LayoutOnly;
    assert!(matches!(
        pack_with(&scratch, &runtimes, "app/app.exe"),
        Err(PackError::OutputIsInput { .. })
    ));
    assert!(matches!(
        pack_with(&scratch, &runtimes, "velamen.toml"),
        Err(PackError::OutputIsInput { .. })
    ));
    assert!(matches!(
        pack_with(&scratch, &runtimes, "app/sub/x.exe"),
        Err(PackError::OutputInsideInput { .. })
    ));
    assert!(matches!(
        pack_with(&scratch, &runtimes, "app/../app/./APP.EXE"),
        Err(PackError::OutputIsInput { .. } | PackError::OutputInsideInput { .. })
    ));
}

#[test]
fn outputs_that_alias_the_runtime_image() {
    let scratch = app("runtime-file", &["."]);
    let image = runtime_image(Arch::X64);
    let file = scratch.write("runtime.bin", &image);
    let mode = PackMode::RuntimeFile(&file);
    let link = scratch.path("dist/app.exe");
    scratch.dir("dist");
    fs::hard_link(&file, &link).unwrap();
    for output in [&file, &link] {
        let result = velamen_pack::pack(&scratch.path("velamen.toml"), output, &mode, None);
        assert!(
            matches!(result, Err(PackError::OutputIsInput { .. })),
            "{output:?}: {result:?}"
        );
    }
    assert_eq!(read(&file), image);
    assert_eq!(read(&link), image);
}

#[test]
fn outputs_that_are_not_regular_files() {
    // Short names keep the socket path within the limit of `sockaddr_un`.
    let scratch = app("sock", &["."]);
    let runtimes = OwnedRuntimes::LayoutOnly;
    let output = scratch.dir("out.exe");
    let result = pack_with(&scratch, &runtimes, "out.exe");
    assert!(
        matches!(result, Err(PackError::InvalidOutput { .. })),
        "{result:?}"
    );
    assert!(output.is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        use std::os::unix::net::UnixListener;

        fs::remove_dir(&output).unwrap();
        let _socket = UnixListener::bind(&output).unwrap();
        let result = pack_with(&scratch, &runtimes, "out.exe");
        assert!(
            matches!(result, Err(PackError::InvalidOutput { .. })),
            "{result:?}"
        );
        let kind = fs::symlink_metadata(&output).unwrap().file_type();
        assert!(kind.is_socket(), "{kind:?}");
    }
}

#[cfg(any(windows, unix))]
#[test]
fn outputs_hard_linked_to_inputs() {
    let lib = Pe::dll().exports(&["f"]).build();
    for (files, input) in [
        (&["."][..], "app/marker.txt"),
        (&["marker.txt"], "app/marker.txt"),
        (&["data"], "app/data/sub/marker.txt"),
        (&["lib.dll"], "app/lib.dll"),
        (&["."], "app/lib.dll"),
        (&[], "app/app.exe"),
        (&[], "velamen.toml"),
    ] {
        let scratch = app("hard-link", files);
        scratch.write("app/marker.txt", b"marker");
        scratch.write("app/data/sub/marker.txt", b"marker");
        scratch.write("app/lib.dll", &lib);
        let input = scratch.path(input);
        let before = read(&input);
        scratch.dir("dist");
        let output = scratch.path("dist/app.exe");
        fs::hard_link(&input, &output).unwrap();
        let result = pack(&scratch);
        assert!(
            matches!(result, Err(PackError::OutputIsInput { .. })),
            "{input:?}: {result:?}"
        );
        assert_eq!(read(&output), before);
        assert_eq!(read(&input), before);
        // The output must still be a link, not a restored copy of the original bytes.
        fs::write(&output, b"still linked").unwrap();
        assert_eq!(read(&input), b"still linked");
    }
}

#[cfg(any(windows, unix))]
#[test]
fn outputs_that_only_resemble_inputs() {
    let scratch = app("resemble", &["."]);
    let input = scratch.write("app/marker.txt", b"marker");
    scratch.write("unpacked.txt", b"unpacked");
    let output = scratch.path("dist/app.exe");
    scratch.dir("dist");
    fs::copy(&input, &output).unwrap();
    let modified = fs::metadata(&input).unwrap().modified().unwrap();
    fs::File::options()
        .write(true)
        .open(&output)
        .unwrap()
        .set_modified(modified)
        .unwrap();
    pack(&scratch).unwrap();
    assert_eq!(read(&input), b"marker");

    fs::remove_file(&output).unwrap();
    fs::hard_link(scratch.path("unpacked.txt"), &output).unwrap();
    pack(&scratch).unwrap();
    assert_eq!(read(&scratch.path("unpacked.txt")), b"unpacked");
    assert_ne!(read(&output), b"unpacked");
}
