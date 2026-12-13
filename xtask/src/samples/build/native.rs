use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;

use super::msvc::Toolchain;
use super::{copy_tree, recreate_dir};
use crate::run;
use crate::samples::{Arch, Layout, is_dll};

#[derive(Debug)]
struct Module<'a> {
    /// `.dll` builds a DLL, anything else a console EXE.
    name: &'a str,
    /// Relative to the deployment root.
    subdir: &'a str,
    source: &'a str,
    def: Option<&'a str>,
    rc: Option<&'a str>,
    /// Linked through their import libraries in the intermediate directory.
    imports: &'a [&'a str],
    /// Like `imports`, but through the MSVC delay-load helper.
    delay_imports: &'a [&'a str],
}

impl<'a> Module<'a> {
    const fn new(name: &'a str, source: &'a str) -> Self {
        Self {
            name,
            subdir: "",
            source,
            def: None,
            rc: None,
            imports: &[],
            delay_imports: &[],
        }
    }
}

const PLUGIN: &[Module<'_>] = &[
    Module {
        def: Some("plugin_core.def"),
        ..Module::new("plugin_core.dll", "plugin_core.cpp")
    },
    Module {
        def: Some("plugin.def"),
        rc: Some("plugin.rc"),
        imports: &["plugin_core.dll"],
        ..Module::new("plugin.dll", "plugin.cpp")
    },
];

const VIEWER: &[Module<'_>] = &[
    Module::new("base.dll", "base.cpp"),
    Module::new("effects.dll", "effects.cpp"),
    Module {
        imports: &["base.dll"],
        delay_imports: &["effects.dll"],
        ..Module::new("engine.dll", "engine.cpp")
    },
    Module {
        subdir: "plugins",
        imports: &["base.dll"],
        ..Module::new("codec.dll", "codec.cpp")
    },
    Module {
        imports: &["engine.dll"],
        ..Module::new("Viewer.exe", "viewer.cpp")
    },
];

const CALC: Module<'_> = Module::new("calc.dll", "calc.cpp");

const HOST: Module<'_> = Module {
    imports: &["calc.dll", "Bridge.dll"],
    ..Module::new("Host.exe", "Host.cpp")
};

const LAUNCHER: Module<'_> = Module {
    imports: &["calc.dll", "nethost.dll"],
    ..Module::new("Launcher.exe", "Launcher.cpp")
};

pub(super) fn build_plugin(
    layout: &Layout,
    toolchain: &Toolchain,
    arch: Arch,
) -> Result<Vec<PathBuf>> {
    let obj = layout.obj(arch).join("plugin");
    let out = obj.join("out");
    recreate_dir(&out)?;
    let src = layout.samples.join("plugin");
    PLUGIN
        .iter()
        .map(|module| build_module(layout, toolchain, &src, &obj, &out, module, None))
        .collect()
}

pub(super) fn build_viewer(layout: &Layout, toolchain: &Toolchain, arch: Arch) -> Result<()> {
    let obj = layout.obj(arch).join("viewer");
    let out = layout.out(arch).join("viewer");
    recreate_dir(&out)?;
    let src = layout.samples.join("viewer");
    for module in VIEWER {
        build_module(layout, toolchain, &src, &obj, &out, module, None)?;
    }
    copy_tree(&src.join("assets"), &out.join("assets"))
}

pub(super) fn build_calc(layout: &Layout, toolchain: &Toolchain, obj: &Path) -> Result<PathBuf> {
    recreate_dir(obj)?;
    let src = layout.samples.join("interop");
    build_module(layout, toolchain, &src, obj, obj, &CALC, None)
}

/// `obj` must hold `calc.lib` and `Bridge.lib`.
pub(super) fn build_host(
    layout: &Layout,
    toolchain: &Toolchain,
    obj: &Path,
    out: &Path,
) -> Result<()> {
    let src = layout.samples.join("interop");
    build_module(layout, toolchain, &src, obj, out, &HOST, None).map(drop)
}

/// `obj` must hold `calc.lib` and `nethost.lib`; `host_pack` has the native hosting headers.
pub(super) fn build_launcher(
    layout: &Layout,
    toolchain: &Toolchain,
    obj: &Path,
    out: &Path,
    host_pack: &Path,
) -> Result<()> {
    let src = layout.samples.join("interop");
    build_module(
        layout,
        toolchain,
        &src,
        obj,
        out,
        &LAUNCHER,
        Some(host_pack),
    )
    .map(drop)
}

fn build_module(
    layout: &Layout,
    toolchain: &Toolchain,
    src: &Path,
    obj: &Path,
    out: &Path,
    module: &Module<'_>,
    include: Option<&Path>,
) -> Result<PathBuf> {
    let module_obj = obj.join(Path::new(module.name).file_stem().unwrap_or_default());
    recreate_dir(&module_obj)?;

    // /MT links the CRT statically so target machines need no VC++ redistributable;
    // /Brepro keeps the images byte-identical across builds.
    run(toolchain
        .command("cl")
        .current_dir(src)
        .args([
            "/nologo",
            "/c",
            "/O2",
            "/MT",
            "/EHsc",
            "/W4",
            "/WX",
            "/permissive-",
        ])
        .args(["/std:c++20", "/utf-8", "/Brepro", "/DUNICODE", "/D_UNICODE"])
        .arg(format!("/I{}", layout.samples.join("common").display()))
        .args(include.map(|dir| format!("/I{}", dir.display())))
        .arg(format!("/Fo{}\\", module_obj.display()))
        .arg(module.source))?;

    let mut inputs = vec![module_obj.join(Path::new(module.source).with_extension("obj"))];
    if let Some(rc) = module.rc {
        let res = module_obj.join(Path::new(rc).with_extension("res"));
        run(toolchain
            .command("rc")
            .current_dir(src)
            .args(["/nologo", "/fo"])
            .arg(&res)
            .arg(rc))?;
        inputs.push(res);
    }

    let dir = out.join(module.subdir);
    fs::create_dir_all(&dir)?;
    let output = dir.join(module.name);
    let mut link = toolchain.command("link");
    link.current_dir(src)
        .args(["/nologo", "/Brepro", "/MANIFEST:EMBED"])
        .arg(format!("/OUT:{}", output.display()))
        .args(&inputs);
    if is_dll(module.name) {
        let implib = obj.join(Path::new(module.name).with_extension("lib"));
        link.arg("/DLL")
            .arg(format!("/IMPLIB:{}", implib.display()));
    } else {
        link.arg("/SUBSYSTEM:CONSOLE");
    }
    if let Some(def) = module.def {
        link.arg(format!("/DEF:{def}"));
    }
    for import in module.imports.iter().chain(module.delay_imports) {
        link.arg(obj.join(Path::new(import).with_extension("lib")));
    }
    for import in module.delay_imports {
        link.arg(format!("/DELAYLOAD:{import}"));
    }
    if !module.delay_imports.is_empty() {
        link.arg("delayimp.lib");
    }
    run(&mut link)?;
    Ok(output)
}
