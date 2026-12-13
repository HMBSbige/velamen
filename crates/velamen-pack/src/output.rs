//! File identities are compared only when a regular file is at the output already, since
//! only then can it be another name of an input, such as a hard link.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::fs::{self, Metadata};
use std::io;
use std::path::{Component, Path, PathBuf, Prefix};

use velamen_host::FileId;
use velamen_path::LogicalPath;

use crate::error::{PackError, io_at};
use crate::host_file;
use crate::manifest::{FileSpec, Manifest};

/// Canonicalizes the longest existing prefix, so that two spellings of one location compare
/// equal.
pub(crate) fn resolved(path: &Path) -> io::Result<PathBuf> {
    let absolute = host_file::absolute(path)?;
    let mut existing = absolute.as_path();
    let mut rest = Vec::new();
    loop {
        if let Ok(mut canonical) = fs::canonicalize(existing) {
            canonical.extend(rest.into_iter().rev());
            return Ok(canonical);
        }
        let (Some(parent), Some(name)) = (existing.parent(), existing.file_name()) else {
            return Ok(absolute);
        };
        rest.push(name);
        existing = parent;
    }
}

/// Windows and macOS file systems compare names ignoring case by default.
fn same_component(a: &OsStr, b: &OsStr) -> bool {
    if a == b {
        true
    } else if cfg!(any(windows, target_os = "macos")) {
        a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
    } else {
        false
    }
}

/// The volume (a drive letter, however the prefix spells it, or a UNC share) and the names.
fn names(path: &Path) -> Vec<Cow<'_, OsStr>> {
    path.components()
        .filter_map(|component| match component {
            Component::Prefix(prefix) => Some(Cow::Owned(match prefix.kind() {
                Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                    format!("{}:", char::from(drive)).into()
                }
                Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                    let mut unc = OsStr::new(r"\\").to_owned();
                    unc.push(server);
                    unc.push(r"\");
                    unc.push(share);
                    unc
                }
                _ => prefix.as_os_str().to_owned(),
            })),
            Component::Normal(name) => Some(Cow::Borrowed(name)),
            _ => None,
        })
        .collect()
}

/// How many names `path` has below `dir`, if it is `dir` or lies within it.
fn depth_within(path: &Path, dir: &Path) -> Option<usize> {
    let (path, dir) = (names(path), names(dir));
    let depth = path.len().checked_sub(dir.len())?;
    path.iter()
        .zip(&dir)
        .all(|(a, b)| same_component(a, b))
        .then_some(depth)
}

fn same_location(a: &Path, b: &Path) -> bool {
    depth_within(a, b) == Some(0)
}

fn identity(path: &Path, metadata: &Metadata) -> io::Result<FileId> {
    FileId::from_metadata(metadata).map_or_else(|| FileId::of_path(path), Ok)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Inputs<'a> {
    pub(crate) manifest_path: &'a Path,
    pub(crate) manifest: &'a Manifest,
    pub(crate) entry_dir: &'a Path,
    /// Not following links.
    pub(crate) entry: &'a Metadata,
    /// The resolved path of the development runtime image file, and its metadata.
    pub(crate) runtime_file: Option<(&'a Path, &'a Metadata)>,
}

#[derive(Debug)]
pub(crate) struct OutputGuard<'o> {
    /// As given, for errors.
    path: &'o Path,
    /// Resolved.
    target: PathBuf,
    existing: Option<FileId>,
}

impl<'o> OutputGuard<'o> {
    /// Checks `output` against every input by path, and against the manifest, runtime image
    /// file and entry by identity; [`Self::check_file`] covers packed files as collection
    /// meets them.
    pub(crate) fn new(output: &'o Path, inputs: &Inputs<'_>) -> Result<Self, PackError> {
        let invalid = || PackError::InvalidOutput {
            path: output.to_owned(),
        };
        if output.file_name().is_none() {
            return Err(invalid());
        }
        let target = resolved(output).map_err(|error| {
            if error.kind() == io::ErrorKind::InvalidInput {
                invalid()
            } else {
                io_at(output)(error)
            }
        })?;
        // Publishing replaces the directory entry at `target` itself. Only a regular file is
        // opened to query its identity, since opening a pipe or device may block or have
        // side effects.
        let existing = match fs::symlink_metadata(&target) {
            Ok(metadata) if host_file::is_regular_file(&metadata) => {
                Some(identity(&target, &metadata).map_err(io_at(output))?)
            }
            Ok(_) => return Err(invalid()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(io_at(output)(error)),
        };
        let guard = Self {
            path: output,
            target,
            existing,
        };
        guard.check_paths(inputs)?;
        if let Some(existing) = existing {
            let manifest = resolved(inputs.manifest_path)
                .and_then(|path| FileId::of_path(&path))
                .map_err(io_at(inputs.manifest_path))?;
            if manifest == existing {
                return Err(guard.is_input());
            }
        }
        if let Some((path, metadata)) = inputs.runtime_file {
            guard.check_file(path, metadata)?;
        }
        guard.check_file(&inputs.manifest.entry, inputs.entry)?;
        Ok(guard)
    }

    pub(crate) fn target(&self) -> &Path {
        &self.target
    }

    /// Fails when the existing output is the file at `path` under another name, such as a
    /// hard link.
    pub(crate) fn check_file(&self, path: &Path, metadata: &Metadata) -> Result<(), PackError> {
        let Some(existing) = self.existing else {
            return Ok(());
        };
        if identity(path, metadata).map_err(io_at(path))? == existing {
            Err(self.is_input())
        } else {
            Ok(())
        }
    }

    fn is_input(&self) -> PackError {
        PackError::OutputIsInput {
            path: self.path.to_owned(),
        }
    }

    fn check_paths(&self, inputs: &Inputs<'_>) -> Result<(), PackError> {
        let Inputs {
            manifest_path,
            manifest,
            entry_dir,
            runtime_file,
            ..
        } = *inputs;
        let host = |path: &LogicalPath| {
            path.components().fold(entry_dir.to_owned(), |p, c| {
                p.join(String::from_utf16_lossy(c))
            })
        };
        // The manifest is read through links, so its resolved path names the file read, as
        // the runtime image file's path does.
        for input in [manifest_path, &manifest.entry] {
            if same_location(&self.target, &resolved(input).map_err(io_at(input))?) {
                return Err(self.is_input());
            }
        }
        if runtime_file.is_some_and(|(path, _)| same_location(&self.target, path)) {
            return Err(self.is_input());
        }
        for spec in &manifest.files {
            let packed = match spec {
                FileSpec::All => entry_dir.to_owned(),
                FileSpec::Path(path) => host(path),
            };
            let packed = resolved(&packed).map_err(io_at(&packed))?;
            match depth_within(&self.target, &packed) {
                Some(0) => return Err(self.is_input()),
                Some(_) => {
                    return Err(PackError::OutputInsideInput {
                        path: self.path.to_owned(),
                        directory: packed,
                    });
                }
                None => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn locations_compare_volumes_and_names() {
        let same = |a: &str, b: &str| same_location(Path::new(a), Path::new(b));
        assert!(same(r"\\?\C:\Apps\App.exe", r"c:\apps\app.exe"));
        assert!(!same(r"C:\apps\app.exe", r"D:\apps\app.exe"));
        assert!(same(r"\\?\UNC\server\share\a", r"\\SERVER\share\A"));
        assert!(!same(r"\\server\one\a", r"\\server\two\a"));
        assert_eq!(
            depth_within(Path::new(r"C:\apps\dist\x.exe"), Path::new(r"\\?\C:\Apps")),
            Some(2)
        );
        assert_eq!(
            depth_within(Path::new(r"C:\apps2\x.exe"), Path::new(r"C:\apps")),
            None
        );
    }

    #[test]
    fn within_compares_components() {
        assert_eq!(
            depth_within(Path::new("/a/b/c"), Path::new("/a/b")),
            Some(1)
        );
        assert_eq!(depth_within(Path::new("/a/bc"), Path::new("/a/b")), None);
        assert_eq!(depth_within(Path::new("/a"), Path::new("/a/b")), None);
        assert!(same_location(Path::new("/a/./b"), Path::new("/a/b")));
    }
}
