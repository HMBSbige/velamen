//! Expected values come from the sources in `samples/driver/` and `samples/plugin/` and
//! from documented Windows behavior, not from earlier runs.

use anyhow::{Context as _, Result};
use serde_json::{Value, json};

use super::check::{check_exe, check_native, expect_leaves, expect_module, expect_prefix};
use super::{Deployments, Entry, Expectations, Run, Start};
use crate::samples::{Arch, Dotnet, Form, Sample};

pub(super) const ENTRY: Entry = Entry {
    sample: Sample::Driver,
    exe: EXE,
    modules: &[PLUGIN, CORE],
    deployments: Deployments::Dotnet {
        dir: None,
        start: Start::Published(Form::Aot),
    },
    error: ERROR,
    expectations: |_| Ok(Box::new(Driver)),
};

const EXE: &str = "Driver.exe";
const ERROR: &str = "/modules/exception";

#[derive(Debug)]
struct Driver;

impl Expectations for Driver {
    fn check_files(&self, run: &Run) -> Result<()> {
        check_exe(run, EXE).context(EXE)?;
        check_native(run, CORE, &[], &[])?;
        check_native(run, PLUGIN, &[CORE], &[])
    }

    fn check_result(&self, run: &Run, json: &Value, problems: &mut Vec<String>) -> Result<()> {
        let version = run.dotnet().context("the driver runs on .NET")?;
        check_report(json, run.arch, version, problems);
        Ok(())
    }
}

const PLUGIN: &str = "plugin.dll";
const CORE: &str = "plugin_core.dll";

/// A DLL's CRT constructs its globals before `DllMain` sees `DLL_PROCESS_ATTACH` and destroys
/// them after `DLL_PROCESS_DETACH`; the loader initializes `plugin_core.dll` before its
/// importer `plugin.dll` and cleans up in reverse order.
const CORE_LOAD: [&str; 2] = ["plugin_core:construct", "plugin_core:attach"];
const CORE_UNLOAD: [&str; 2] = ["plugin_core:detach", "plugin_core:destruct"];
const LOAD: [&str; 4] = [
    "plugin_core:construct",
    "plugin_core:attach",
    "plugin:construct",
    "plugin:attach",
];
const UNLOAD: [&str; 4] = [
    "plugin:detach",
    "plugin:destruct",
    "plugin_core:detach",
    "plugin_core:destruct",
];

/// From `plugin.rc`; a string in RCDATA has no terminator.
const STRING: &str = "Velamen 测试插件";
const RCDATA: &str = "velamen-plugin-resource";
const VERSION: i32 = 0x0001_0000;
const CORE_ORDINAL_VALUE: i32 = 0x0C0DE;
/// Must match `ModuleChecks.cs` and `plugin.cpp`.
const TLS_THREADS: i32 = 8;
const TLS_INITIAL: i32 = 7;
/// `GetLastError` values: `LoadLibrary*` finds no module; `GetProcAddress` finds no such
/// name, or an ordinal outside the export table (`STATUS_ORDINAL_NOT_FOUND`).
const ERROR_MOD_NOT_FOUND: u32 = 126;
const ERROR_PROC_NOT_FOUND: u32 = 127;
const ERROR_INVALID_ORDINAL: u32 = 182;

/// Relative to the deployment root.
const FILES: [(&str, &str); 7] = [
    ("/modules/identity/plugin_file", PLUGIN),
    ("/modules/identity/core_file", CORE),
    ("/modules/search/no_extension/file", CORE),
    ("/modules/search/flags_zero_bare_name/file", PLUGIN),
    ("/modules/search/altered_search_path/file", PLUGIN),
    ("/modules/search/search_application_dir/file", PLUGIN),
    ("/modules/search/search_default_dirs/file", PLUGIN),
];

fn check_report(json: &Value, arch: Arch, version: Dotnet, problems: &mut Vec<String>) {
    if let Some(exception) = json.pointer(ERROR) {
        problems.push(format!("the module checks threw: {exception}"));
    }
    expect_leaves(json, &expected(arch), problems);
    let prefix = format!(".NET {}.", version.major());
    expect_prefix(json, "/runtime", &prefix, problems);
    for (pointer, name) in FILES {
        expect_module(json, pointer, name, problems);
    }
}

fn expected(arch: Arch) -> Value {
    let data_file = json!({
        "loaded": true,
        "rcdata": RCDATA,
        "string": STRING,
        "freed": true,
        "events": [],
    });
    let plugin =
        json!({ "loaded": true, "events": LOAD, "freed": true, "events_after_free": UNLOAD });
    let not_found = json!({ "loaded": false, "error": ERROR_MOD_NOT_FOUND, "events": [] });
    json!({
        "sample": "driver",
        "architecture": arch.dotnet(),
        // Before the plugin is loaded.
        "initial_events": [],
        "modules": {
            "events_before_plugin": [],
            // Loaded as data or image resource, the plugin provides its resources and runs
            // no initialization.
            "data_files": {
                "datafile": data_file,
                "datafile_exclusive": data_file,
                "image_resource": data_file,
                "image_resource_datafile": data_file,
            },
            "load": { "loaded": true, "error": 0, "events": LOAD },
            "identity": {
                "handle_by_name": true,
                "handle_by_upper_case_name": true,
                // GetModuleHandle appends ".dll" to a name without extension.
                "handle_by_name_without_extension": true,
                "handle_by_full_path": true,
                "core_loaded": true,
            },
            "exports": {
                "version_by_name": VERSION,
                "version_name_and_ordinal_agree": true,
                "sum_2_3": 5,
                "plugin_ordinal_only": CORE_ORDINAL_VALUE,
                "plugin_ordinal_only_by_name": { "found": false, "error": ERROR_PROC_NOT_FOUND },
                "core_ordinal_only": CORE_ORDINAL_VALUE,
                "missing_name": { "found": false, "error": ERROR_PROC_NOT_FOUND },
                "missing_ordinal": { "found": false, "error": ERROR_INVALID_ORDINAL },
                // One counter in plugin_core.dll: through plugin.dll, directly, through
                // plugin.dll again.
                "shared_core_ids": [1, 2, 3],
            },
            "resources": { "rcdata": RCDATA, "string": STRING, "string_loaded_by_plugin": STRING },
            "tls": {
                "threads_started": TLS_THREADS,
                "threads_passed": TLS_THREADS,
                // Threads that existed before the load see the initial value as well.
                "main_thread_initial": TLS_INITIAL,
                "main_thread_stored": 42,
                "early_thread_initial": TLS_INITIAL,
            },
            "exceptions": {
                "cpp_thrown_in_core_caught_in_plugin": true,
                "cpp_unwinds_through_core": true,
                "seh_raised_in_core_caught_in_plugin": true,
            },
            "events_after_calls": [],
            // Loaded and freed twice: initialized once, cleaned up on the last free, and
            // initialized again with fresh state on reload.
            "lifetime": {
                "second_load_same_handle": true,
                "events_after_second_load": [],
                "first_free": true,
                "loaded_after_first_free": true,
                "events_after_first_free": [],
                "second_free": true,
                "loaded_after_second_free": false,
                "core_loaded_after_second_free": false,
                "events_after_second_free": UNLOAD,
                "reloaded": true,
                "events_after_reload": LOAD,
                "core_id_after_reload": 1,
                "final_free": true,
                "events_after_final_free": UNLOAD,
            },
            "search": {
                // ".DLL" is appended to a name without extension; a trailing dot prevents it.
                "no_extension": {
                    "loaded": true,
                    "events": CORE_LOAD,
                    "freed": true,
                    "events_after_free": CORE_UNLOAD,
                },
                "trailing_dot": not_found,
                "missing_name": not_found,
                "missing_full_path": not_found,
                "flags_zero_bare_name": plugin,
                "altered_search_path": plugin,
                "search_application_dir": plugin,
                "search_default_dirs": plugin,
                "search_system32_only": not_found,
            },
            // FreeLibrary leaves a pinned module loaded until the process ends.
            "pin": {
                "loaded": true,
                "events_after_load": LOAD,
                "pinned": true,
                "loaded_after_free": true,
                "events_after_free": [],
            },
        },
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{CORE_LOAD, LOAD, UNLOAD, check_report};
    use crate::samples::{Arch, Dotnet};

    /// The .NET 10 x64 directory version as Windows produced it; its
    /// `search.no_extension.file` keeps the `.DLL` the loader appended.
    fn report() -> Value {
        serde_json::from_str(include_str!("testdata/driver.json")).unwrap()
    }

    fn problems(report: &Value, version: Dotnet) -> Vec<String> {
        problems_of(report, Arch::X64, version)
    }

    fn problems_of(report: &Value, arch: Arch, version: Dotnet) -> Vec<String> {
        let mut problems = Vec::new();
        check_report(report, arch, version, &mut problems);
        problems
    }

    fn assert_rejected(report: &Value, pointer: &str) {
        let problems = problems(report, Dotnet::Net10);
        assert!(
            problems.iter().any(|problem| problem.starts_with(pointer)),
            "{pointer} not reported: {problems:?}"
        );
    }

    #[test]
    fn accepts_the_directory_version() {
        assert_eq!(problems(&report(), Dotnet::Net10), Vec::<String>::new());
    }

    #[test]
    fn rejects_another_dotnet_version() {
        assert_eq!(
            problems(&report(), Dotnet::Net11),
            ["/runtime: expected \".NET 11.*\", got \".NET 10.0.15\""]
        );
    }

    /// The process reports its own architecture: an x64 driver under emulation on ARM64
    /// says `X64`, so it passes for no ARM64 run, and an ARM64 one for no x64 run.
    #[test]
    fn checks_the_architecture_of_the_run() {
        assert_eq!(
            problems_of(&report(), Arch::Arm64, Dotnet::Net10),
            ["/architecture: expected \"Arm64\", got \"X64\""]
        );
        let mut arm64 = report();
        arm64["architecture"] = json!("Arm64");
        assert_eq!(
            problems_of(&arm64, Arch::Arm64, Dotnet::Net10),
            Vec::<String>::new()
        );
        assert_eq!(
            problems(&arm64, Dotnet::Net10),
            ["/architecture: expected \"X64\", got \"Arm64\""]
        );
    }

    #[test]
    fn rejects_tampered_results() {
        let core_first_reversed = json!([
            "plugin:construct",
            "plugin:attach",
            "plugin_core:construct",
            "plugin_core:attach"
        ]);
        let cases = [
            ("/sample", json!("avalonia")),
            ("/architecture", json!("Arm64")),
            ("/initial_events", json!(CORE_LOAD)),
            ("/modules/events_before_plugin", json!(LOAD)),
            ("/modules/data_files/datafile/events", json!(LOAD)),
            ("/modules/data_files/image_resource/rcdata", Value::Null),
            ("/modules/load/events", core_first_reversed),
            (
                "/modules/identity/core_file",
                json!(r"..\other\plugin_core.dll"),
            ),
            (
                "/modules/identity/handle_by_name_without_extension",
                json!(false),
            ),
            ("/modules/exports/plugin_ordinal_only", Value::Null),
            ("/modules/exports/missing_ordinal/error", json!(127)),
            ("/modules/exports/shared_core_ids", json!([1, 1, 2])),
            ("/modules/resources/string_loaded_by_plugin", Value::Null),
            ("/modules/tls/threads_passed", json!(7)),
            ("/modules/tls/early_thread_initial", json!(0)),
            (
                "/modules/exceptions/seh_raised_in_core_caught_in_plugin",
                json!(false),
            ),
            ("/modules/events_after_calls", json!(["plugin:detach"])),
            ("/modules/lifetime/events_after_first_free", json!(UNLOAD)),
            ("/modules/lifetime/events_after_reload", json!([])),
            ("/modules/lifetime/core_id_after_reload", json!(4)),
            ("/modules/search/no_extension/file", json!("plugin.dll")),
            ("/modules/search/trailing_dot/loaded", json!(true)),
            ("/modules/search/missing_name/error", json!(2)),
            ("/modules/search/search_system32_only/error", json!(0)),
            ("/modules/pin/events_after_free", json!(UNLOAD)),
        ];
        for (pointer, value) in cases {
            let mut report = report();
            *report.pointer_mut(pointer).unwrap() = value;
            assert_rejected(&report, pointer);
        }
    }

    #[test]
    fn rejects_missing_results() {
        let pointers = [
            "/runtime",
            "/initial_events",
            "/modules/data_files/datafile_exclusive",
            "/modules/load/events",
            "/modules/exports/missing_name/error",
            "/modules/lifetime/events_after_final_free",
            "/modules/search/search_default_dirs/file",
            "/modules/pin",
        ];
        for pointer in pointers {
            let mut report = report();
            let (parent, key) = pointer.rsplit_once('/').unwrap();
            let parent = report.pointer_mut(parent).unwrap();
            parent.as_object_mut().unwrap().remove(key).unwrap();
            assert_rejected(&report, pointer);
        }
    }

    #[test]
    fn reports_failed_module_checks() {
        let mut report = report();
        report["modules"] = json!({ "exception": "System.EntryPointNotFoundException" });
        let problems = problems(&report, Dotnet::Net10);
        assert!(
            problems[0].contains("EntryPointNotFoundException"),
            "{problems:?}"
        );
    }
}
