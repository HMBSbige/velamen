use std::fs;
use std::path::Path;

use velamen_bootstrap::protocol::MARKER;
use velamen_pe::{Machine, OptionalHeaderKind, PeFile};
use velamen_runtime::load::{PlaceholderError, PlaceholderSet};

use super::common::check_placeholder_shape;

#[test]
fn placeholders_carry_the_marker_section_and_the_real_image_geometry() {
    let (_scratch, dll) = super::common::minimal_dll();
    let _lock = super::load_lock();
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let root = placeholders.root().to_path_buf();
    let plugin = placeholders
        .add(Path::new("plugin.dll"), &dll)
        .expect("creating the plugin placeholder failed");
    let core = placeholders
        .add(Path::new("plugin_core.dll"), &dll)
        .expect("creating the core placeholder failed");

    assert_eq!(plugin.parent(), core.parent());
    assert_eq!(plugin.parent().and_then(Path::parent), Some(root.as_path()));
    let bytes = fs::read(&plugin).expect("reading the placeholder failed");
    assert_eq!(bytes.len(), 1536, "the placeholder must be 1,536 bytes");
    let file = PeFile::parse(&bytes).expect("the placeholder is not a PE image");
    assert_eq!(file.optional_header().loader_flags, MARKER);
    let real = fs::read(&dll).expect("reading the real module failed");
    let real = PeFile::parse(&real).expect("the real module is not a PE image");
    check_placeholder_shape(&plugin, &real, Machine::AMD64, OptionalHeaderKind::Pe32Plus);

    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
    assert!(!root.exists());
}

#[test]
fn the_first_spelling_and_logical_directories_are_kept() {
    let (_scratch, dll) = super::common::minimal_dll();
    let _lock = super::load_lock();
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let first = placeholders
        .add(Path::new("Plugin.DLL"), &dll)
        .expect("creating the placeholder failed");
    let again = placeholders
        .add(Path::new("plugin.dll"), &dll)
        .expect("the second request failed");
    assert_eq!(
        first, again,
        "case-insensitive names must reuse the first file"
    );
    assert!(
        first
            .file_name()
            .is_some_and(|name| name.to_string_lossy() == "Plugin.DLL")
    );

    let nested = placeholders
        .add(Path::new("sub/Extra.DLL"), &dll)
        .expect("creating a nested placeholder failed");
    let sibling = placeholders
        .add(Path::new(r"SUB\sibling.dll"), &dll)
        .expect("creating a sibling placeholder failed");
    let elsewhere = placeholders
        .add(Path::new(r"other\Extra.DLL"), &dll)
        .expect("creating a same-named placeholder failed");
    assert_eq!(
        nested.file_name().and_then(|name| name.to_str()),
        Some("Extra.DLL")
    );
    assert!(nested.is_file());
    assert_eq!(
        nested.parent(),
        sibling.parent(),
        "a logical directory has one placeholder directory"
    );
    assert_eq!(elsewhere.file_name(), nested.file_name());
    assert_ne!(
        elsewhere.parent(),
        nested.parent(),
        "same-named modules of different logical directories must stay apart"
    );
    assert_ne!(nested.parent(), first.parent());

    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
}

#[test]
fn a_placeholder_path_does_not_grow_with_the_logical_directory() {
    let (_scratch, dll) = super::common::minimal_dll();
    let _lock = super::load_lock();
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    let root = placeholders.root().to_path_buf();
    let logical = format!(r"{}\{}\deep.dll", "a".repeat(250), "b".repeat(250));
    let placeholder = placeholders
        .add(Path::new(&logical), &dll)
        .expect("creating a deep placeholder failed");
    let relative = placeholder
        .strip_prefix(&root)
        .expect("the placeholder is outside its directory");
    assert_eq!(relative.components().count(), 2, "{}", relative.display());
    assert!(placeholder.ends_with("deep.dll"));
    assert!(placeholder.is_file());

    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
}

#[test]
fn absolute_and_parent_paths_are_rejected() {
    let (_scratch, dll) = super::common::minimal_dll();
    let _lock = super::load_lock();
    let placeholders = PlaceholderSet::new().expect("creating the placeholder directory failed");
    for name in ["../escape.dll", r"C:\escape.dll", r"\escape.dll", "a/b/"] {
        let error = placeholders
            .add(Path::new(name), &dll)
            .expect_err("the logical name must be rejected");
        assert!(
            matches!(error, PlaceholderError::Logical(_)),
            "{name}: {error}"
        );
    }
    placeholders
        .remove()
        .expect("removing the placeholder directory failed");
}
