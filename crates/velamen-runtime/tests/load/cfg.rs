use std::fs;
use std::path::Path;

use velamen_pe::{DirectoryIndex, PeFile};
use velamen_runtime::load::{CfgError, PlaceholderError, PlaceholderSet, install};
use velamen_testkit::{Scratch, samples};
use windows_sys::Win32::Foundation::FreeLibrary;

use super::common;

const GUARD_TABLE_OFFSET: usize = 0x80;
const GUARD_COUNT_OFFSET: usize = 0x88;

struct TableOffsets {
    load_config: usize,
    guard_table: usize,
    image_base: u64,
    size_of_image: u32,
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(*bytes[at..].first_chunk().expect("eight bytes"))
}

fn table_offsets(bytes: &[u8]) -> TableOffsets {
    let file = PeFile::parse(bytes).expect("the fixture is a PE image");
    let directory = file
        .directory(DirectoryIndex::LoadConfig)
        .expect("the fixture has a load configuration");
    let load_config = file
        .rva_to_offset(directory.virtual_address)
        .expect("the load configuration is file-backed");
    let table_va = u64_at(bytes, load_config + GUARD_TABLE_OFFSET);
    let image_base = file.optional_header().image_base;
    let within_image = u32::try_from(table_va - image_base).expect("a guard table RVA");
    let guard_table = file
        .rva_to_offset(within_image)
        .expect("the guard table is file-backed");
    TableOffsets {
        load_config,
        guard_table,
        image_base,
        size_of_image: file.optional_header().size_of_image,
    }
}

fn rejection(bytes: &[u8], edit: impl FnOnce(&mut [u8], &TableOffsets)) -> CfgError {
    let offsets = table_offsets(bytes);
    let mut patched = bytes.to_vec();
    edit(&mut patched, &offsets);
    let scratch = Scratch::new("load-cfg-bad");
    let path = scratch.write("bad.dll", &patched);
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let error = placeholders
        .add(Path::new("bad.dll"), &path)
        .expect_err("a malformed CFG table must be rejected");
    assert!(
        placeholders.path(Path::new("bad.dll")).is_none(),
        "a placeholder must not be written before CFG parsing succeeds"
    );
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
    match error {
        PlaceholderError::Cfg(error) => error,
        other => panic!("expected a CFG error, got {other}"),
    }
}

/// Runs the child `case` for `dll`, whose invalid indirect call must fail fast.
fn assert_fails_fast(case: &str, dll: &Path) {
    let output = super::cfg_child(case, dll, None).output();
    assert_eq!(
        output.status.code().map(i32::cast_unsigned),
        Some(0xC000_0409),
        "an invalid indirect call must fast-fail\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_cfg_module_restores_its_targets_after_loading() {
    let (_scratch, dll) = common::cfg_dll();
    let _lock = super::load_lock();
    install().expect("installing the NtMapViewOfSection hook failed");
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    placeholders
        .add(Path::new("cfg.dll"), &dll)
        .expect("creating the CFG placeholder failed");
    let module = placeholders
        .load(Path::new("cfg.dll"))
        .expect("loading the CFG placeholder failed");
    assert_eq!(common::call0(module, c"cfg_target"), 42);
    // SAFETY: this is the single load reference returned by `PlaceholderSet::load`.
    unsafe { FreeLibrary(module) };
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");

    super::cfg_child("valid", &dll, None).run();
    assert_fails_fast("illegal", &dll);
}

#[test]
fn a_cfg_module_aligned_to_two_pages_restores_its_targets() {
    let (_scratch, dll) = common::aligned_cfg_dll();
    super::cfg_child("valid", &dll, None).run();
    assert_fails_fast("illegal", &dll);
}

/// Windows enforces the targets of such a module loaded from disk too (measured on build 26300).
#[test]
fn a_cfg_module_aligned_below_a_page_restores_its_targets() {
    let (_scratch, dll) = common::cfg_dll_aligned_below_a_page();
    super::cfg_child("valid", &dll, None).run();
    assert_fails_fast("illegal", &dll);
}

/// Windows keeps the image of a module whose `DllMain` failed while something holds it, and
/// registered its targets when it mapped it.
#[test]
fn a_failed_load_restores_the_targets_of_an_image_windows_keeps() {
    let (_scratch, dll) = common::held_cfg_dll();
    super::cfg_child("held_valid", &dll, None).run();
    assert_fails_fast("held_illegal", &dll);
}

#[test]
#[ignore = "needs the built x64 driver sample: cargo xtask samples build --arch x64 --sample driver --dotnet 10"]
fn a_module_without_cfg_loads_normally() {
    let driver = common::driver();
    let _lock = super::load_lock();
    install().expect("installing the NtMapViewOfSection hook failed");
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    placeholders
        .add(Path::new("plugin.dll"), &driver.plugin)
        .expect("creating the plugin placeholder failed");
    placeholders
        .add(Path::new("plugin_core.dll"), &driver.core)
        .expect("creating the core placeholder failed");
    let module = placeholders
        .load(Path::new("plugin.dll"))
        .expect("loading a module without CFG failed");
    assert_eq!(common::call0(module, c"plugin_version"), 0x0001_0000);
    // SAFETY: this is the single load reference returned by `PlaceholderSet::load`.
    unsafe { FreeLibrary(module) };
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");

    super::cfg_child("skip", &driver.plugin, Some(&driver.core)).run();
}

#[test]
fn malformed_cfg_tables_are_rejected_before_a_placeholder_is_written() {
    let (_scratch, dll) = common::cfg_dll();
    let bytes = fs::read(&dll).expect("reading the CFG fixture failed");

    let offsets = table_offsets(&bytes);
    let mut patched = bytes.clone();
    patched[offsets.guard_table] |= 1;
    let scratch = Scratch::new("load-cfg-unaligned");
    let path = scratch.write("unaligned.dll", &patched);
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    placeholders
        .add(Path::new("unaligned.dll"), &path)
        .expect("unaligned CFG entries are legal");
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
    let error = rejection(&bytes, |patched, offsets| {
        patched[offsets.guard_table..offsets.guard_table + 4]
            .copy_from_slice(&offsets.size_of_image.to_le_bytes());
    });
    assert!(matches!(error, CfgError::EntryOutOfImage(_)), "{error}");

    let error = rejection(&bytes, |patched, offsets| {
        patched[offsets.load_config + GUARD_COUNT_OFFSET
            ..offsets.load_config + GUARD_COUNT_OFFSET + 8]
            .copy_from_slice(&u64::MAX.to_le_bytes());
    });
    assert!(matches!(error, CfgError::GuardTable(_)), "{error}");

    let error = rejection(&bytes, |patched, offsets| {
        let table = offsets.image_base + u64::from(offsets.size_of_image) + 0x1000;
        patched[offsets.load_config + GUARD_TABLE_OFFSET
            ..offsets.load_config + GUARD_TABLE_OFFSET + 8]
            .copy_from_slice(&table.to_le_bytes());
    });
    assert!(matches!(error, CfgError::GuardTable(_)), "{error}");
}

#[test]
#[ignore = "needs the built x64 Avalonia sample: cargo xtask samples build --arch x64 --sample avalonia --dotnet 10"]
fn a_real_skia_module_registers_its_targets() {
    let skia = samples::require("x64/avalonia/net10.0/singlefile-scd/libSkiaSharp.dll");
    let (_scratch, caller) = common::cfg_dll();
    super::cfg_child("skia", &skia, Some(&caller)).run();
}
