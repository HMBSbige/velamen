//! Expected values come from the sources in `samples/viewer/` and from documented Windows
//! behavior, not from earlier runs.

use std::fs;
use std::path::Path;

use anyhow::{Context as _, Result};
use serde_json::{Value, json};

use super::check::{check_exe, check_native, expect_leaves, expect_module};
use super::{Deployments, Entry, Expectations, Run, shown};
use crate::samples::{Sample, walk};

pub(super) const ENTRY: Entry = Entry {
    sample: Sample::Viewer,
    exe: EXE,
    modules: &[ENGINE, BASE, EFFECTS, CODEC],
    deployments: Deployments::Native,
    error: "/error",
    expectations: |samples| Ok(Box::new(Viewer::read(samples)?)),
};

const EXE: &str = "Viewer.exe";
const ENGINE: &str = "engine.dll";
const BASE: &str = "base.dll";
const EFFECTS: &str = "effects.dll";
const CODEC: &str = r"plugins\codec.dll";

#[derive(Debug)]
struct Viewer {
    marker: String,
    /// Sorted by name.
    assets: Vec<Value>,
    palette: Value,
}

impl Expectations for Viewer {
    fn check_files(&self, run: &Run) -> Result<()> {
        check_exe(run, EXE).context(EXE)?;
        check_native(run, EXE, &[ENGINE], &[])?;
        check_native(run, ENGINE, &[BASE], &[EFFECTS])?;
        check_native(run, BASE, &[], &[])?;
        check_native(run, EFFECTS, &[], &[])?;
        check_native(run, CODEC, &[BASE], &[])
    }

    fn check_result(&self, _: &Run, json: &Value, problems: &mut Vec<String>) -> Result<()> {
        let want = json!({
            "sample": "viewer",
            // A callback put in the entry's slot runs for the thread started after.
            "tls_callback": {
                "ran": true,
                "error": 0,
                "marker": self.marker,
                "replaced_thread_attaches": 1,
            },
            "exports": { "engine_frame": 1, "engine_apply_effect": 16 },
            // Before the plugin is loaded.
            "modules": { "codec.dll": null },
            "plugin": {
                "load_error": 0,
                "decode": self.palette,
                // The plugin shares the entry's base.dll.
                "next_base_id": 2,
                "freed": true,
            },
            "events": {
                // The loader initializes imports before their importer, and the entry's TLS
                // callback before its main.
                "at_main": [
                    "base:construct",
                    "base:attach",
                    "engine:construct",
                    "engine:attach",
                    "Viewer:tls-callback",
                    "Viewer:main",
                ],
                "engine_call": [],
                // effects.dll initializes at its first delay-loaded call, not before.
                "delay_load": ["effects:construct", "effects:attach"],
                "before_plugin": [],
                "plugin_load": ["codec:construct", "codec:attach"],
                "plugin_free": ["codec:detach", "codec:destruct"],
            },
        });
        expect_leaves(json, &want, problems);
        for (pointer, path) in [
            ("/modules/engine.dll", ENGINE),
            ("/modules/base.dll", BASE),
            ("/modules/effects.dll", EFFECTS),
            ("/plugin/module", CODEC),
        ] {
            expect_module(json, pointer, path, problems);
        }
        // The enumeration order is the file system's; compare by name.
        let mut assets = json
            .pointer("/assets")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        assets.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        if assets != self.assets {
            problems.push(format!(
                "/assets: expected {}, got {}",
                Value::from(self.assets.clone()),
                shown(json.pointer("/assets"))
            ));
        }
        Ok(())
    }
}

impl Viewer {
    fn read(samples: &Path) -> Result<Self> {
        let source = samples.join(ENTRY.sample.name());
        let assets = source.join("assets");
        let mut entries = Vec::new();
        walk(&source, &assets, &mut entries)?;
        let mut files = Vec::new();
        for (name, len) in entries {
            if len.is_some() {
                let bytes = fs::read(source.join(&name))
                    .with_context(|| format!("reading {name} of the Viewer"))?;
                files.push((name, bytes));
            }
        }
        files.sort_by(|a, b| a.0.cmp(&b.0));
        let hash = |bytes: &[u8]| format!("{:016x}", fnv1a64(bytes));
        let find = |suffix: &str| {
            files
                .iter()
                .find(|(name, _)| name.ends_with(suffix))
                .map(|(_, bytes)| bytes.as_slice())
                .with_context(|| format!("the Viewer has no assets {suffix}"))
        };
        let marker = String::from_utf8(find("marker.txt")?.to_vec())?;
        let palette = find("palette.json")?;
        let palette = json!({ "error": 0, "size": palette.len(), "fnv1a64": hash(palette) });
        let assets = files
            .iter()
            .map(|(name, bytes)| {
                json!({ "name": name, "size": bytes.len(), "fnv1a64": hash(bytes), "error": 0 })
            })
            .collect();
        Ok(Self {
            marker,
            assets,
            palette,
        })
    }
}

/// Must match `samples/common/events.h`.
fn fnv1a64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}
