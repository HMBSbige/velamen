//! Reparse points in the input tree are reported rather than followed or skipped: skipping
//! one would leave out files the application expects.

use std::collections::HashMap;
use std::collections::hash_map::Entry as MapEntry;
use std::ffi::OsStr;
use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use velamen_format::attributes;
use velamen_path::units::BACKSLASH;
use velamen_path::{LogicalPath, upcase_units, validate_component};

use crate::diagnostics::Problem;
use crate::error::{PackError, io_at};
use crate::host_file::is_reparse_point;
use crate::manifest::{FileSpec, Manifest};
use crate::output::OutputGuard;

const UNIX_EPOCH_FILETIME: u64 = 116_444_736_000_000_000;
/// 1980-01-01, recorded as the creation time where the platform keeps none.
const NO_CREATION_TIME: u64 = UNIX_EPOCH_FILETIME + 315_532_800 * 10_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ItemKind {
    File { size: u64 },
    Directory,
}

#[derive(Debug, Clone)]
pub(crate) struct Item {
    pub(crate) path: LogicalPath,
    pub(crate) source: PathBuf,
    pub(crate) kind: ItemKind,
    pub(crate) attributes: u32,
    /// The creation time as a `FILETIME`.
    pub(crate) creation_time: u64,
    /// The last write time as a `FILETIME`.
    pub(crate) last_write_time: u64,
}

#[cfg(windows)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the signature is shared with hosts whose names need not be Unicode"
)]
pub(crate) fn name_units(name: &OsStr) -> Option<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    Some(name.encode_wide().collect())
}

#[cfg(not(windows))]
pub(crate) fn name_units(name: &OsStr) -> Option<Vec<u16>> {
    name.to_str().map(|s| s.encode_utf16().collect())
}

#[cfg(windows)]
fn host_component(units: &[u16]) -> PathBuf {
    use std::os::windows::ffi::OsStringExt;
    PathBuf::from(std::ffi::OsString::from_wide(units))
}

#[cfg(not(windows))]
fn host_component(units: &[u16]) -> PathBuf {
    // Logical paths from the manifest come from `str`, so they are valid UTF-16.
    PathBuf::from(String::from_utf16_lossy(units))
}

fn filetime(time: SystemTime) -> u64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => {
            let ticks = after.as_nanos() / 100;
            u64::try_from(ticks)
                .ok()
                .and_then(|t| t.checked_add(UNIX_EPOCH_FILETIME))
                .unwrap_or(u64::MAX)
        }
        Err(before) => {
            let ticks = before.duration().as_nanos() / 100;
            UNIX_EPOCH_FILETIME.saturating_sub(u64::try_from(ticks).unwrap_or(u64::MAX))
        }
    }
}

#[cfg(windows)]
fn entry_attributes(metadata: &Metadata) -> u32 {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & attributes::ALLOWED
}

#[cfg(not(windows))]
fn entry_attributes(metadata: &Metadata) -> u32 {
    if metadata.permissions().readonly() {
        attributes::READONLY
    } else {
        0
    }
}

fn unusable(host: &Path, metadata: &Metadata) -> Option<Problem> {
    if is_reparse_point(metadata) {
        Some(Problem::ReparsePoint {
            path: host.to_owned(),
        })
    } else if !metadata.is_dir() && !metadata.is_file() {
        Some(Problem::UnsupportedFileType {
            path: host.to_owned(),
        })
    } else {
        None
    }
}

pub(crate) struct EntryFile<'a> {
    pub(crate) dir: &'a Path,
    pub(crate) name: &'a OsStr,
    /// Of the entry itself, not following links.
    pub(crate) metadata: Metadata,
    pub(crate) bytes: Vec<u8>,
}

/// Only the entry itself, not its directory, must not be a reparse point. Nothing is opened before
/// the check, since opening a FIFO or device could block or have side effects.
pub(crate) fn read_entry(entry: &Path) -> Result<EntryFile<'_>, PackError> {
    let rejected = |problem| PackError::Rejected {
        problems: vec![problem],
        warnings: Vec::new(),
    };
    // A path ending in `..` names a directory.
    let name = entry.file_name().ok_or_else(|| {
        rejected(Problem::EntryNotAFile {
            path: entry.to_owned(),
        })
    })?;
    let dir = entry
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let problem = match fs::symlink_metadata(entry) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Problem::MissingEntry {
            path: entry.to_owned(),
        },
        Err(error) => return Err(io_at(entry)(error)),
        Ok(metadata) => match unusable(entry, &metadata) {
            Some(problem) => problem,
            None if metadata.is_dir() => Problem::EntryNotAFile {
                path: entry.to_owned(),
            },
            None => {
                let bytes = fs::read(entry).map_err(io_at(entry))?;
                return Ok(EntryFile {
                    dir,
                    name,
                    metadata,
                    bytes,
                });
            }
        },
    };
    Err(rejected(problem))
}

struct Collector<'a> {
    entry_dir: &'a Path,
    entry_name: &'a [u16],
    output: &'a OutputGuard<'a>,
    items: Vec<Item>,
    by_key: HashMap<Vec<u16>, usize>,
    problems: &'a mut Vec<Problem>,
    latest_time: u64,
}

impl Collector<'_> {
    fn add(
        &mut self,
        path: LogicalPath,
        source: PathBuf,
        metadata: &Metadata,
    ) -> Result<(), PackError> {
        if metadata.is_file() {
            self.output.check_file(&source, metadata)?;
        }
        let item = self.item(path, source, metadata)?;
        let key = upcase_units(item.path.as_units()).collect();
        match self.by_key.entry(key) {
            MapEntry::Occupied(slot) => {
                if let Some(existing) = self.items.get(*slot.get())
                    && existing.path != item.path
                {
                    self.problems.push(Problem::PathConflict {
                        path: existing.path.clone(),
                        other: item.path,
                    });
                }
            }
            MapEntry::Vacant(slot) => {
                slot.insert(self.items.len());
                self.items.push(item);
            }
        }
        Ok(())
    }

    fn item(
        &self,
        path: LogicalPath,
        source: PathBuf,
        metadata: &Metadata,
    ) -> Result<Item, PackError> {
        let last_write_time = filetime(metadata.modified().map_err(io_at(&source))?);
        let creation_time = metadata.created().map_or(NO_CREATION_TIME, filetime);
        let kind = if metadata.is_dir() {
            ItemKind::Directory
        } else {
            ItemKind::File {
                size: metadata.len(),
            }
        };
        Ok(Item {
            path,
            source,
            kind,
            attributes: entry_attributes(metadata),
            creation_time: creation_time.min(self.latest_time),
            last_write_time: last_write_time.min(self.latest_time),
        })
    }

    fn inspect(&mut self, host: &Path) -> Result<Option<Metadata>, PackError> {
        let metadata = fs::symlink_metadata(host).map_err(io_at(host))?;
        Ok(self.usable(host, metadata))
    }

    fn usable(&mut self, host: &Path, metadata: Metadata) -> Option<Metadata> {
        match unusable(host, &metadata) {
            Some(problem) => {
                self.problems.push(problem);
                None
            }
            None => Some(metadata),
        }
    }

    fn is_entry(&self, path: &LogicalPath) -> bool {
        velamen_path::eq_ignore_case(path.as_units(), self.entry_name)
    }

    fn walk(&mut self, dir: &Path, prefix: Option<&LogicalPath>) -> Result<(), PackError> {
        let mut children: Vec<_> = fs::read_dir(dir)
            .map_err(io_at(dir))?
            .map(|entry| entry.map(|e| (e.file_name(), e.path())))
            .collect::<Result<_, _>>()
            .map_err(io_at(dir))?;
        children.sort();
        let mut excluded_entry: Option<LogicalPath> = None;
        for (name, host) in children {
            let Some(units) = name_units(&name) else {
                self.problems.push(Problem::NonUnicodeName { path: host });
                continue;
            };
            if let Err(error) = validate_component(&units) {
                self.problems
                    .push(Problem::InvalidName { path: host, error });
                continue;
            }
            let full = match prefix {
                Some(prefix) => [prefix.as_units(), &[BACKSLASH], &units].concat(),
                None => units,
            };
            let path = match LogicalPath::new(&full) {
                Ok(path) => path,
                Err(error) => {
                    self.problems
                        .push(Problem::InvalidName { path: host, error });
                    continue;
                }
            };
            if prefix.is_none() && self.is_entry(&path) {
                // "." excludes one actual file, not every case variant on a
                // case-sensitive host.
                if let Some(first) = &excluded_entry {
                    self.problems.push(Problem::PathConflict {
                        path: first.clone(),
                        other: path,
                    });
                } else {
                    excluded_entry = Some(path);
                }
                continue;
            }
            if let Some(metadata) = self.inspect(&host)? {
                self.add_tree(&path, &host, &metadata)?;
            }
        }
        Ok(())
    }

    fn add_tree(
        &mut self,
        path: &LogicalPath,
        host: &Path,
        metadata: &Metadata,
    ) -> Result<(), PackError> {
        self.add(path.clone(), host.to_owned(), metadata)?;
        if metadata.is_dir() {
            self.walk(host, Some(path))?;
        }
        Ok(())
    }

    /// Also adds the ancestors of `path` as directories.
    fn declared(&mut self, path: &LogicalPath) -> Result<Option<(PathBuf, Metadata)>, PackError> {
        let mut components = path.components().peekable();
        let mut host = self.entry_dir.to_owned();
        let mut logical: Vec<u16> = Vec::new();
        while let Some(component) = components.next() {
            host.push(host_component(component));
            if !logical.is_empty() {
                logical.push(BACKSLASH);
            }
            logical.extend_from_slice(component);
            let metadata = match fs::symlink_metadata(&host) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    self.problems
                        .push(Problem::MissingInput { path: path.clone() });
                    return Ok(None);
                }
                Err(error) => return Err(io_at(&host)(error)),
                Ok(metadata) => metadata,
            };
            let Some(metadata) = self.usable(&host, metadata) else {
                return Ok(None);
            };
            if components.peek().is_none() {
                return Ok(Some((host, metadata)));
            }
            if !metadata.is_dir() {
                self.problems
                    .push(Problem::MissingInput { path: path.clone() });
                return Ok(None);
            }
            if let Ok(ancestor) = LogicalPath::new(&logical) {
                self.add(ancestor, host.clone(), &metadata)?;
            }
        }
        Ok(None)
    }
}

/// Times later than `latest_time` are recorded as `latest_time`.
pub(crate) fn collect(
    manifest: &Manifest,
    entry_dir: &Path,
    entry_name: &[u16],
    output: &OutputGuard<'_>,
    latest_time: Option<SystemTime>,
    problems: &mut Vec<Problem>,
) -> Result<Vec<Item>, PackError> {
    let mut collector = Collector {
        entry_dir,
        entry_name,
        output,
        items: Vec::new(),
        by_key: HashMap::new(),
        problems,
        latest_time: latest_time.map_or(u64::MAX, filetime),
    };
    for spec in &manifest.files {
        match spec {
            FileSpec::All => collector.walk(entry_dir, None)?,
            FileSpec::Path(path) => {
                if collector.is_entry(path) {
                    collector
                        .problems
                        .push(Problem::EntryListed { path: path.clone() });
                    continue;
                }
                if let Some((host, metadata)) = collector.declared(path)? {
                    collector.add_tree(path, &host, &metadata)?;
                }
            }
        }
    }
    Ok(collector.items)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_conversion() {
        assert_eq!(filetime(UNIX_EPOCH), UNIX_EPOCH_FILETIME);
        assert_eq!(
            filetime(UNIX_EPOCH + std::time::Duration::from_secs(1)),
            UNIX_EPOCH_FILETIME + 10_000_000
        );
        assert_eq!(
            filetime(UNIX_EPOCH - std::time::Duration::from_secs(1)),
            UNIX_EPOCH_FILETIME - 10_000_000
        );
    }
}
