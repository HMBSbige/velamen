//! This check cannot see transient files or writes elsewhere, so it does not show that a
//! product writes nothing to disk.
//!
//! The runtime makes a package directory a directory on disk when a request needs one there, so
//! the run directory may also hold the package's directories, each holding nothing but others of
//! them.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use velamen_host::FileId;

/// Identifies the sole file without following other entries in the run directory, beside which
/// only `directories`, the package's directories by their paths in it, may stand.
pub(super) fn sole_product(exe: &Path, directories: &BTreeSet<String>) -> Result<FileId> {
    let dir = exe
        .parent()
        .context("the candidate needs a run directory")?;
    let mut product = None;
    let mut pending = vec![(dir.to_path_buf(), None)];
    while let Some((directory, parent)) = pending.pop() {
        let entries =
            fs::read_dir(&directory).with_context(|| format!("reading {}", directory.display()))?;
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)?;
            let name = entry.file_name();
            if parent.is_none() && Some(name.as_os_str()) == exe.file_name() && metadata.is_file() {
                product = Some(match FileId::from_metadata(&metadata) {
                    Some(id) => id,
                    None => FileId::of_path(&path)?,
                });
                continue;
            }
            let package_path = name.to_str().map(|name| match &parent {
                Some(parent) => format!(r"{parent}\{name}"),
                None => name.to_owned(),
            });
            ensure!(
                metadata.is_dir()
                    && package_path
                        .as_ref()
                        .is_some_and(|package_path| directories.contains(package_path)),
                "the isolated run directory contains an unexpected entry: {}",
                path.display()
            );
            pending.push((path, package_path));
        }
    }
    product.with_context(|| format!("the isolated run directory is missing {}", exe.display()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use velamen_testkit::Scratch;

    use super::{fs, sole_product};

    #[test]
    fn only_the_original_executable_may_remain() {
        let none = BTreeSet::new();
        let scratch = Scratch::new("isolation");
        let app = scratch.join("app");
        fs::create_dir(&app).unwrap();
        let exe = app.join("sample.exe");
        assert!(sole_product(&exe, &none).is_err());
        fs::write(&exe, b"sample").unwrap();
        let id = sole_product(&exe, &none).unwrap();

        let sidecar = app.join("payload");
        fs::write(&sidecar, b"").unwrap();
        assert!(sole_product(&exe, &none).is_err());
        fs::remove_file(&sidecar).unwrap();
        fs::create_dir(&sidecar).unwrap();
        assert!(sole_product(&exe, &none).is_err());
        fs::remove_dir(&sidecar).unwrap();
        assert_eq!(id, sole_product(&exe, &none).unwrap());

        // Keeping the old file alive rules out file ID reuse.
        fs::rename(&exe, scratch.join("original")).unwrap();
        fs::write(&exe, b"replacement").unwrap();
        assert_ne!(id, sole_product(&exe, &none).unwrap());
    }

    #[test]
    fn package_directories_may_be_made_on_disk() {
        let directories = BTreeSet::from(["data".to_owned(), r"data\空目录".to_owned()]);
        let scratch = Scratch::new("isolation");
        let app = scratch.join("app");
        let exe = app.join("sample.exe");
        fs::create_dir_all(app.join(r"data\空目录")).unwrap();
        fs::write(&exe, b"sample").unwrap();
        sole_product(&exe, &directories).unwrap();

        for entry in [r"data\空目录\file", r"data\file", "file"] {
            fs::write(app.join(entry), b"").unwrap();
            assert!(sole_product(&exe, &directories).is_err(), "{entry}");
            fs::remove_file(app.join(entry)).unwrap();
        }
        for entry in [r"data\other", "other", r"data\空目录\data"] {
            fs::create_dir(app.join(entry)).unwrap();
            assert!(sole_product(&exe, &directories).is_err(), "{entry}");
            fs::remove_dir(app.join(entry)).unwrap();
        }
        // A directory in the product's place is no product, though the package has one so
        // named.
        fs::remove_file(&exe).unwrap();
        fs::create_dir(&exe).unwrap();
        let named = BTreeSet::from(["sample.exe".to_owned()]);
        assert!(sole_product(&exe, &named).is_err());
    }
}
