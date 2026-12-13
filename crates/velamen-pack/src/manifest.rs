use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use velamen_path::units::BACKSLASH;
use velamen_path::{LogicalNameError, LogicalPath, compare_ignore_case, upcase_units};

/// One element of `files`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FileSpec {
    /// `"."`: everything in the entry directory except the entry EXE.
    All,
    /// A file or directory, relative to the entry directory; also its logical path.
    Path(LogicalPath),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Manifest {
    /// The entry EXE: `entry` resolved against the manifest's directory.
    pub(crate) entry: PathBuf,
    /// `files`, in manifest order.
    pub(crate) files: Vec<FileSpec>,
}

/// Why a manifest is rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    /// Not valid TOML, a missing `entry`, a value of the wrong type or an unknown key.
    Syntax(String),
    /// `entry` is empty.
    EmptyEntry,
    /// An element of `files` is not a valid relative path.
    InvalidPath {
        /// The value as written.
        value: String,
        /// What is wrong with it.
        error: LogicalNameError,
    },
    /// An element is listed twice (paths compare ignoring case).
    Duplicate {
        /// The value as written.
        value: String,
    },
    /// An element of `files` lies inside a directory that `files` already covers.
    Overlap {
        /// The value as written.
        value: String,
        /// The covering element.
        covered_by: String,
    },
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(message) => f.write_str(message.trim_end()),
            Self::EmptyEntry => f.write_str("`entry` is empty"),
            Self::InvalidPath { value, error } => {
                write!(
                    f,
                    "`files` element {value:?} is not a valid relative path: {error}"
                )
            }
            Self::Duplicate { value } => write!(f, "`files` lists {value:?} twice"),
            Self::Overlap { value, covered_by } => write!(
                f,
                "`files` element {value:?} is already included by {covered_by:?}"
            ),
        }
    }
}

impl std::error::Error for ManifestError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    entry: String,
    #[serde(default)]
    files: Vec<String>,
}

impl Manifest {
    /// A relative `entry` resolves against `base`, the directory holding the manifest.
    pub(crate) fn parse(text: &str, base: &Path) -> Result<Self, ManifestError> {
        let raw: Raw = toml::from_str(text).map_err(|e| ManifestError::Syntax(e.to_string()))?;
        if raw.entry.is_empty() {
            return Err(ManifestError::EmptyEntry);
        }
        let mut files = Vec::with_capacity(raw.files.len());
        let mut written: Vec<&str> = Vec::with_capacity(raw.files.len());
        for value in &raw.files {
            let spec = if value == "." {
                FileSpec::All
            } else {
                FileSpec::Path(logical(value)?)
            };
            for (other, earlier) in files.iter().zip(&written) {
                if let Some(error) = overlap(&spec, other, value, earlier) {
                    return Err(error);
                }
            }
            files.push(spec);
            written.push(value);
        }
        Ok(Self {
            entry: base.join(&raw.entry),
            files,
        })
    }
}

fn logical(value: &str) -> Result<LogicalPath, ManifestError> {
    let units: Vec<u16> = value.encode_utf16().collect();
    LogicalPath::new(&units).map_err(|error| ManifestError::InvalidPath {
        value: value.to_owned(),
        error,
    })
}

fn same(a: &LogicalPath, b: &LogicalPath) -> bool {
    compare_ignore_case(a.as_units(), b.as_units()).is_eq()
}

/// Whether `inner` names `outer` or something below it, ignoring case.
fn is_within(inner: &LogicalPath, outer: &LogicalPath) -> bool {
    let (inner, outer) = (inner.as_units(), outer.as_units());
    let prefix = inner.get(..outer.len()).unwrap_or_default();
    upcase_units(prefix).eq(upcase_units(outer))
        && matches!(inner.get(outer.len()), None | Some(&BACKSLASH))
}

fn overlap(spec: &FileSpec, other: &FileSpec, value: &str, earlier: &str) -> Option<ManifestError> {
    let duplicate = || ManifestError::Duplicate {
        value: value.to_owned(),
    };
    let covered = |value: &str, by: &str| ManifestError::Overlap {
        value: value.to_owned(),
        covered_by: by.to_owned(),
    };
    match (spec, other) {
        (FileSpec::All, FileSpec::All) => Some(duplicate()),
        (FileSpec::All, FileSpec::Path(_)) => Some(covered(earlier, value)),
        (FileSpec::Path(_), FileSpec::All) => Some(covered(value, earlier)),
        (FileSpec::Path(a), FileSpec::Path(b)) if same(a, b) => Some(duplicate()),
        (FileSpec::Path(a), FileSpec::Path(b)) if is_within(a, b) => Some(covered(value, earlier)),
        (FileSpec::Path(a), FileSpec::Path(b)) if is_within(b, a) => Some(covered(earlier, value)),
        (FileSpec::Path(_), FileSpec::Path(_)) => None,
    }
}

#[cfg(test)]
mod tests {
    use velamen_testkit::utf16;

    use super::*;

    fn parse(text: &str) -> Result<Manifest, ManifestError> {
        Manifest::parse(text, Path::new("base"))
    }

    fn lp(s: &str) -> LogicalPath {
        LogicalPath::new(&utf16(s)).unwrap()
    }

    #[test]
    fn parses_an_entry_with_all_its_files() {
        let manifest = parse(
            r#"
            entry = "publish/AvaloniaApp.exe"
            files = ["."]
            "#,
        )
        .unwrap();
        assert_eq!(
            manifest.entry,
            Path::new("base").join("publish/AvaloniaApp.exe")
        );
        assert_eq!(manifest.files, [FileSpec::All]);
    }

    #[test]
    fn slashes_become_backslashes() {
        let manifest = parse("entry = 'a.exe'\nfiles = ['data/x.txt', 'Data2']").unwrap();
        assert_eq!(
            manifest.files,
            [
                FileSpec::Path(lp(r"data\x.txt")),
                FileSpec::Path(lp("Data2"))
            ]
        );
    }

    #[test]
    fn rejects_bad_manifests() {
        assert!(matches!(parse("files = []"), Err(ManifestError::Syntax(_))));
        assert!(matches!(
            parse("entry = 'a'\nextra = 1"),
            Err(ManifestError::Syntax(_))
        ));
        assert!(matches!(parse("entry = 1"), Err(ManifestError::Syntax(_))));
        assert_eq!(parse("entry = ''"), Err(ManifestError::EmptyEntry));
        assert!(matches!(
            parse("entry = 'a'\nfiles = ['../x']"),
            Err(ManifestError::InvalidPath {
                error: LogicalNameError::DotComponent,
                ..
            })
        ));
        assert!(matches!(
            parse("entry = 'a'\nfiles = ['C:/x.dll']"),
            Err(ManifestError::InvalidPath {
                error: LogicalNameError::Absolute,
                ..
            })
        ));
        assert!(matches!(
            parse("entry = 'a'\nfiles = ['data/*.json']"),
            Err(ManifestError::InvalidPath { .. })
        ));
        assert!(matches!(
            parse("entry = 'a'\nfiles = ['a', 'A']"),
            Err(ManifestError::Duplicate { .. })
        ));
        assert!(matches!(
            parse("entry = 'a'\nfiles = ['.', '.']"),
            Err(ManifestError::Duplicate { .. })
        ));
        assert_eq!(
            parse("entry = 'a'\nfiles = ['data/x', 'DATA']"),
            Err(ManifestError::Overlap {
                value: "data/x".into(),
                covered_by: "DATA".into()
            })
        );
        assert_eq!(
            parse("entry = 'a'\nfiles = ['data', '.']"),
            Err(ManifestError::Overlap {
                value: "data".into(),
                covered_by: ".".into()
            })
        );
        assert!(parse("entry = 'a'\nfiles = ['data', 'database']").is_ok());
    }

    #[test]
    fn within_compares_whole_components() {
        assert!(is_within(&lp(r"a\b"), &lp("A")));
        assert!(is_within(&lp("a"), &lp("a")));
        assert!(!is_within(&lp("ab"), &lp("a")));
        assert!(!is_within(&lp("a"), &lp(r"a\b")));
    }
}
