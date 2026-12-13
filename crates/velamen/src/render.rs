use std::path::Path;

use velamen_pack::dotnet::json::Framework;
use velamen_pack::dotnet::{AppModel, Deployment, DotnetInfo, Extraction};
use velamen_pack::{FileClass, FileKind, ImportInfo, Inspection, Warning};

fn frameworks(list: &[Framework]) -> String {
    list.iter()
        .map(|f| format!("{} {}", f.name, f.version))
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn dotnet_summary(info: &DotnetInfo) -> String {
    let model = match info.model {
        AppModel::SingleFile => "single-file",
        AppModel::MultiFile => "multi-file",
        AppModel::NativeAot => "NativeAOT",
    };
    let version = info
        .major_version
        .map_or_else(|| "unknown version".to_owned(), |v| format!(".NET {v}"));
    let deployment = match &info.deployment {
        Some(Deployment::FrameworkDependent { frameworks: list }) => {
            format!("framework-dependent on {}", frameworks(list))
        }
        Some(Deployment::SelfContained { frameworks: list }) => {
            format!("self-contained with {}", frameworks(list))
        }
        None => "deployment mode unknown".to_owned(),
    };
    let extraction = match info.extraction {
        Some(Extraction::Yes) => ", extracts itself",
        Some(Extraction::No) => ", does not extract itself",
        Some(Extraction::Undetermined) => ", self-extraction undetermined",
        None => "",
    };
    format!("{model} .NET application, {version}, {deployment}{extraction}")
}

fn class_name(class: FileClass) -> &'static str {
    match class {
        FileClass::Data => "data",
        FileClass::Native { dll: true } => "native DLL",
        FileClass::Native { dll: false } => "native EXE",
        FileClass::Managed { ready_to_run: true } => "managed (ReadyToRun)",
        FileClass::Managed {
            ready_to_run: false,
        } => "managed (IL)",
    }
}

fn import_line(import: &ImportInfo) -> String {
    let redirected = if import.redirected {
        ", redirected"
    } else {
        ""
    };
    format!(
        "{} ({}{redirected}) -> {}",
        import.name, import.binding, import.target
    )
}

pub(crate) fn warning(warning: &Warning) -> String {
    format!("warning[{}]: {warning}", warning.code())
}

pub(crate) fn inspection(path: &Path, inspection: &Inspection) {
    println!("product: {}", path.display());
    let verified = match inspection.verified {
        Some(true) => ", verified",
        Some(false) => ", not verified",
        None => "",
    };
    println!(
        "architecture: {} ({}){verified}",
        inspection.architecture, inspection.subsystem
    );
    if inspection.runtime.entry {
        println!(
            "runtime: {} bytes of code, runs before the entry point",
            inspection.runtime.code_len
        );
    } else {
        println!("runtime: none; layout-only product, starts as the bare entry EXE");
    }
    let package = &inspection.package;
    println!(
        "package: format {}, {} entries, {} bytes at offset {:#x}",
        package.format_version, package.entries, package.len, package.offset
    );
    println!("signed: {}", if inspection.signed { "yes" } else { "no" });
    if let Some(dotnet) = &inspection.dotnet {
        println!(".NET: {}", dotnet_summary(dotnet));
        if let Some(bundle) = &dotnet.bundle {
            println!(
                "bundle: format {}.{}, id {}, {} entries",
                bundle.version.0,
                bundle.version.1,
                bundle.bundle_id,
                bundle.entries.len()
            );
            for entry in &bundle.entries {
                let extracted = if bundle.needs_extraction(entry) {
                    ", extracted"
                } else {
                    ""
                };
                println!(
                    "  {} ({:?}, {} bytes{extracted})",
                    entry.path, entry.file_type, entry.size
                );
            }
        }
    }
    println!("files:");
    for file in &inspection.files {
        match file.kind {
            FileKind::Directory => println!("  {}\\", file.path),
            FileKind::File => println!(
                "  {}  {} bytes, {}{}",
                file.path,
                file.size,
                class_name(file.class),
                if file.module { ", packaged DLL" } else { "" }
            ),
        }
    }
    println!("entry imports:");
    for import in &inspection.entry_imports {
        println!("  {}", import_line(import));
    }
    println!("packaged DLLs:");
    for module in &inspection.modules {
        println!("  {} ({})", module.path, module.kind);
        for import in &module.imports {
            println!("    {}", import_line(import));
        }
    }
    for item in &inspection.warnings {
        println!("{}", warning(item));
    }
    for problem in &inspection.problems {
        println!("problem: {problem}");
    }
}
