//! [`full_path`] reproduces what `CreateFileW` does to a path before it reaches the object
//! manager (`RtlDosPathNameToNtPathName_U`): verbatim `\\?\` and `\??\` paths pass through, every
//! other form is resolved and collapsed like `GetFullPathNameW`. Device paths such as `\\.\C:\dir`
//! reach the object manager as `\??\C:\dir`, so once collapsed they are classified by what follows
//! the prefix. Checked against both functions on Windows 11 build 26300.

use std::borrow::Cow;
use std::fmt;

use crate::case::upcase;
use crate::device;
use crate::units::{
    BACKSLASH, COLON, DOT, NUL, QUESTION, SPACE, ascii, backslash_separators, eq_ascii_ignore_case,
    is_separator, trim_end,
};

/// Longest path, in UTF-16 code units, Win32 file APIs accept or produce: a `UNICODE_STRING`
/// holds at most 32,767 units including the terminator.
pub const MAX_PATH_UNITS: usize = 32_766;

/// The syntactic form of a Win32 path, following `RtlDetermineDosPathNameType_U` with
/// verbatim paths split out because `CreateFileW` does not normalize them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    /// `C:\dir`; any code unit before the colon counts as the drive.
    DriveAbsolute,
    /// `C:dir`, relative to the current directory of drive `C:`.
    DriveRelative,
    /// `\dir`, relative to the root of the current directory.
    Rooted,
    /// `dir`, relative to the current directory.
    Relative,
    /// `\\server\share\dir`.
    Unc,
    /// `\\.\device`, also `\\.`, `\\?` and `\\?\` spelled with any forward slash; these
    /// are normalized like other paths.
    LocalDevice,
    /// `\\?\` or `\??\` written with backslashes, passed to the object manager as is.
    Verbatim,
}

impl PathKind {
    /// Classifies `path` without resolving it.
    #[must_use]
    pub fn of(path: &[u16]) -> Self {
        // `\??\` alone is an ordinary rooted path; only a longer one is passed through.
        if path.starts_with(&VERBATIM_PREFIX)
            || (path.len() > 4 && path.starts_with(&[BACKSLASH, QUESTION, QUESTION, BACKSLASH]))
        {
            return Self::Verbatim;
        }
        match path {
            [a, b, rest @ ..] if is_separator(*a) && is_separator(*b) => match rest {
                [DOT | QUESTION] => Self::LocalDevice,
                [DOT | QUESTION, c, ..] if is_separator(*c) => Self::LocalDevice,
                _ => Self::Unc,
            },
            [a, ..] if is_separator(*a) => Self::Rooted,
            [_, COLON, c, ..] if is_separator(*c) => Self::DriveAbsolute,
            [_, COLON, ..] => Self::DriveRelative,
            _ => Self::Relative,
        }
    }
}

/// Where a resolved path points.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Namespace {
    /// A path on a drive letter: `C:\dir`, or `\\?\C:\dir`, `\\.\C:\dir` and their
    /// forward-slash spellings. `\\.\C:` without a separator is the volume, a
    /// [`Device`](Self::Device).
    Drive,
    /// A network path: `\\server\share`, or `\\?\UNC\server\share`,
    /// `\\.\UNC\server\share` and their forward-slash spellings.
    Unc,
    /// A named pipe: `\\.\pipe\name` or `\\?\pipe\name`.
    NamedPipe,
    /// Any other device or object path, including DOS device names such as `NUL`.
    Device,
}

/// Reasons a path cannot be resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathError {
    /// The path is empty.
    Empty,
    /// The path or its full form exceeds [`MAX_PATH_UNITS`].
    TooLong,
    /// The path contains a NUL code unit, which Win32 APIs treat as its end.
    EmbeddedNul,
    /// The current directory needed to resolve the path is not a full path.
    InvalidCurrentDirectory,
    /// Windows resolves this path against this current directory in a way not modelled (a rooted
    /// path under `\\?\` or `\\.\`, any relative path under `\\.\`); leave it to Windows.
    UnsupportedCurrentDirectory,
    /// A relative path made only of spaces, which Windows rejects as an invalid name.
    Blank,
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "path is empty",
            Self::TooLong => "path exceeds the Win32 length limit",
            Self::EmbeddedNul => "path contains a NUL character",
            Self::Blank => "path consists only of spaces",
            Self::InvalidCurrentDirectory => "current directory is not a full path",
            Self::UnsupportedCurrentDirectory => {
                "path cannot be resolved against this kind of current directory"
            }
        })
    }
}

impl std::error::Error for PathError {}

/// Current directories a relative path is resolved against.
pub trait CurrentDirectories {
    /// The process current directory, as `GetCurrentDirectoryW` reports it.
    fn process(&self) -> &[u16];

    /// The current directory of the uppercased `drive` for `D:dir` when the process current
    /// directory is on another drive. Windows takes it from the `=D:` environment variable only if
    /// that directory exists; otherwise, and for `None` or a value not on `drive`, the drive root
    /// is used.
    fn drive(&self, drive: u16) -> Option<Cow<'_, [u16]>>;
}

/// No current directory at all, for paths that are already full.
#[derive(Debug, Clone, Copy)]
pub struct NoCurrentDirectory;

impl CurrentDirectories for NoCurrentDirectory {
    fn process(&self) -> &[u16] {
        &[]
    }

    fn drive(&self, _: u16) -> Option<Cow<'_, [u16]>> {
        None
    }
}

/// A fully resolved Win32 path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullPath {
    units: Vec<u16>,
    root_len: usize,
    namespace: Namespace,
    /// Taken as written, without collapsing `.`, `..`, separators or trailing dots and spaces.
    verbatim: bool,
}

impl FullPath {
    /// The path text: a full DOS path, or the verbatim input for `\\?\` and `\??\` paths.
    #[must_use]
    pub fn as_units(&self) -> &[u16] {
        &self.units
    }

    /// Where the path points.
    #[must_use]
    pub fn namespace(&self) -> Namespace {
        self.namespace
    }

    /// The drive designator of a [`Namespace::Drive`] path, as written.
    #[must_use]
    pub fn drive(&self) -> Option<u16> {
        let index = if self.units.first() == Some(&BACKSLASH) {
            4
        } else {
            0
        };
        (self.namespace == Namespace::Drive)
            .then(|| self.units.get(index).copied())
            .flatten()
    }

    /// The root, such as `C:\`, `\\server\share` or the device prefix `\\.\`. A UNC root built on
    /// a UNC current directory keeps the separator after the share.
    #[must_use]
    pub fn root(&self) -> &[u16] {
        self.units.get(..self.root_len).unwrap_or_default()
    }

    /// The server and share names of a [`Namespace::Unc`] path, as written. Either may be
    /// empty: `\\server` has no share, and in `\\server\\dir` the share is empty.
    #[must_use]
    pub fn unc_share(&self) -> Option<(&[u16], &[u16])> {
        if self.namespace != Namespace::Unc {
            return None;
        }
        let root = self.root();
        let start = match PathKind::of(root) {
            PathKind::LocalDevice | PathKind::Verbatim => UNC_DEVICE_PREFIX_LEN,
            _ => 2,
        };
        let names = root.get(start..).unwrap_or_default();
        let names = names.strip_suffix(&[BACKSLASH]).unwrap_or(names);
        let mut parts = names.splitn(2, |&unit| unit == BACKSLASH);
        Some((
            parts.next().unwrap_or_default(),
            parts.next().unwrap_or_default(),
        ))
    }

    /// Whether the path ends with a separator after its root, which Windows reads as
    /// "must be a directory".
    #[must_use]
    pub fn has_trailing_separator(&self) -> bool {
        self.body().2
    }

    /// The components after the root. Verbatim paths may yield empty, `.` or `..`
    /// components, which no file system entry matches.
    pub fn components(&self) -> impl Iterator<Item = &[u16]> {
        let (start, end, _) = self.body();
        split_components(self.units.get(start..end).unwrap_or_default())
    }

    /// The path in a form Win32 file APIs take at any length: a drive or UNC path gets the `\\?\`
    /// or `\\?\UNC\` prefix, and a path already in a device form is kept.
    #[must_use]
    pub fn to_extended_length(&self) -> Vec<u16> {
        const UNC: [u16; 4] = ascii(br"UNC\");
        let units = self.as_units();
        // Collapsed device forms such as `\\.\C:\...` are not verbatim but are already
        // object-manager paths; prefixing them again would corrupt them.
        if self.verbatim || units.starts_with(&DEVICE_PREFIX) || units.starts_with(&VERBATIM_PREFIX)
        {
            return units.to_vec();
        }
        match self.namespace {
            Namespace::Drive => [&VERBATIM_PREFIX, units].concat(),
            Namespace::Unc => [
                &VERBATIM_PREFIX[..],
                &UNC,
                units.get(2..).unwrap_or_default(),
            ]
            .concat(),
            Namespace::NamedPipe | Namespace::Device => units.to_vec(),
        }
    }

    /// The path without its last component, or `None` at the root.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        let (start, end, _) = self.body();
        let body = self.units.get(start..end)?;
        if body.is_empty() {
            return None;
        }
        let cut = body
            .iter()
            .rposition(|&unit| unit == BACKSLASH)
            .map_or(self.root_len, |i| start + i);
        Some(Self {
            units: self.units.get(..cut)?.to_vec(),
            ..*self
        })
    }

    /// The path's first `end` units, which must not end inside its root.
    pub(crate) fn prefix(&self, end: usize) -> Self {
        Self {
            units: self
                .units
                .get(..end.max(self.root_len))
                .unwrap_or(&self.units)
                .to_vec(),
            ..*self
        }
    }

    /// Start and end of the components after the root, and whether a trailing separator
    /// follows them.
    pub(crate) fn body(&self) -> (usize, usize, bool) {
        let root_has_separator = self.root().last() == Some(&BACKSLASH);
        let mut start = self.root_len;
        if !root_has_separator && self.units.get(start) == Some(&BACKSLASH) {
            start += 1;
        }
        let end = self.units.len();
        if end > start && self.units.last() == Some(&BACKSLASH) {
            (start, end - 1, true)
        } else {
            (start, end.max(start), false)
        }
    }
}

pub(crate) fn split_components(body: &[u16]) -> impl Iterator<Item = &[u16]> {
    (!body.is_empty())
        .then(|| body.split(|&unit| unit == BACKSLASH))
        .into_iter()
        .flatten()
}

/// Resolves `path` the way `CreateFileW` does before opening it.
///
/// # Errors
///
/// Returns [`PathError`] for empty, over-long or NUL-containing input, and when the
/// current directories cannot be used to resolve a relative path.
pub fn full_path(path: &[u16], dirs: &impl CurrentDirectories) -> Result<FullPath, PathError> {
    if path.is_empty() {
        return Err(PathError::Empty);
    }
    if path.len() > MAX_PATH_UNITS {
        return Err(PathError::TooLong);
    }
    if path.contains(&NUL) {
        return Err(PathError::EmbeddedNul);
    }
    let kind = PathKind::of(path);
    if let Some(device) = dos_device(path, kind) {
        return Ok(device);
    }
    let (joined, form) = match kind {
        PathKind::Verbatim => return Ok(classify_prefixed(path.to_vec(), true)),
        PathKind::DriveAbsolute | PathKind::Unc => (path.to_vec(), Form::Dos),
        PathKind::LocalDevice => (path.to_vec(), Form::Device),
        PathKind::DriveRelative => (drive_relative(path, dirs)?, Form::Dos),
        PathKind::Rooted => rooted(path, dirs.process())?,
        PathKind::Relative => relative(path, dirs.process())?,
    };
    let resolved = normalize(joined, form);
    if resolved.units.len() > MAX_PATH_UNITS {
        return Err(PathError::TooLong);
    }
    Ok(resolved)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Dos,
    /// A `\\.\` path, or one built on a `\\?\` current directory. The root is the four-unit
    /// prefix, so `..` can climb out of a drive or share.
    Device,
    /// Built on a UNC current directory, which Windows stores with a trailing separator: the
    /// separator after the share belongs to the root.
    UncBase,
}

fn dos_device(path: &[u16], kind: PathKind) -> Option<FullPath> {
    let after_drive = match kind {
        PathKind::DriveAbsolute | PathKind::DriveRelative => 2,
        PathKind::Rooted | PathKind::Relative => 0,
        PathKind::Unc | PathKind::LocalDevice | PathKind::Verbatim => return None,
    };
    let tail = path.get(after_drive..)?;
    let start = tail
        .iter()
        .rposition(|&unit| is_separator(unit))
        .map_or(0, |i| i + 1);
    let bare = kind == PathKind::Relative && start == 0;
    let name = device::dos_device(tail.get(start..)?, bare)?;
    Some(FullPath {
        units: [&DEVICE_PREFIX, name].concat(),
        root_len: DEVICE_PREFIX.len(),
        namespace: Namespace::Device,
        verbatim: false,
    })
}

const DEVICE_PREFIX: [u16; 4] = [BACKSLASH, BACKSLASH, DOT, BACKSLASH];
const VERBATIM_PREFIX: [u16; 4] = [BACKSLASH, BACKSLASH, QUESTION, BACKSLASH];

fn join(base: &[u16], tail: &[u16]) -> Vec<u16> {
    if tail.is_empty() {
        // `C:` names the directory itself, without the separator a stored current
        // directory may end with; a drive root keeps it.
        return match base.split_last() {
            Some((&last, init)) if is_separator(last) && base.len() > 3 => init.to_vec(),
            _ => base.to_vec(),
        };
    }
    let separator: &[u16] = if base.last().is_none_or(|&unit| !is_separator(unit)) {
        &[BACKSLASH]
    } else {
        &[]
    };
    [base, separator, tail].concat()
}

fn drive_relative(path: &[u16], dirs: &impl CurrentDirectories) -> Result<Vec<u16>, PathError> {
    let [drive, _colon, tail @ ..] = path else {
        return Err(PathError::Empty);
    };
    let drive = upcase(*drive);
    let on_drive = |dir: &[u16]| {
        PathKind::of(dir) == PathKind::DriveAbsolute
            && dir.first().is_some_and(|&unit| upcase(unit) == drive)
    };
    let process = dirs.process();
    if on_drive(process) {
        return Ok(join(process, tail));
    }
    if let Some(dir) = dirs.drive(drive)
        && on_drive(&dir)
    {
        return Ok(join(&dir, tail));
    }
    Ok(join(&[drive, COLON, BACKSLASH], tail))
}

/// End of the UNC root whose server starts at `start`, in uncollapsed backslash text. Like
/// Windows, the share is whatever follows the first separator after the server, so the root of
/// `\\srv\\share` is `\\srv\`.
fn unc_root_end(units: &[u16], start: usize) -> usize {
    let name_end = |from: usize| {
        from + units
            .get(from..)
            .unwrap_or_default()
            .iter()
            .take_while(|&&unit| unit != BACKSLASH)
            .count()
    };
    let server_end = name_end(start);
    if units.get(server_end) == Some(&BACKSLASH) {
        name_end(server_end + 1)
    } else {
        server_end
    }
}

fn rooted(path: &[u16], cwd: &[u16]) -> Result<(Vec<u16>, Form), PathError> {
    let (mut joined, form) = match PathKind::of(cwd) {
        PathKind::DriveAbsolute => (cwd.get(..2).unwrap_or_default().to_vec(), Form::Dos),
        PathKind::Unc => {
            let mut root = cwd.to_vec();
            backslash_separators(&mut root);
            root.truncate(unc_root_end(&root, 2));
            (root, Form::UncBase)
        }
        PathKind::Verbatim | PathKind::LocalDevice => {
            return Err(PathError::UnsupportedCurrentDirectory);
        }
        PathKind::DriveRelative | PathKind::Rooted | PathKind::Relative => {
            return Err(PathError::InvalidCurrentDirectory);
        }
    };
    joined.extend_from_slice(path);
    Ok((joined, form))
}

fn relative(path: &[u16], cwd: &[u16]) -> Result<(Vec<u16>, Form), PathError> {
    if path.iter().all(|&unit| unit == SPACE) {
        return Err(PathError::Blank);
    }
    match PathKind::of(cwd) {
        PathKind::DriveAbsolute => Ok((join(cwd, path), Form::Dos)),
        PathKind::Unc => Ok((join(cwd, path), Form::UncBase)),
        PathKind::Verbatim if cwd.starts_with(&[BACKSLASH, BACKSLASH]) => {
            Ok((join(cwd, path), Form::Device))
        }
        PathKind::Verbatim | PathKind::LocalDevice => Err(PathError::UnsupportedCurrentDirectory),
        PathKind::DriveRelative | PathKind::Rooted | PathKind::Relative => {
            Err(PathError::InvalidCurrentDirectory)
        }
    }
}

/// Normalizes a full path the way `GetFullPathNameW` does: `..` never drops the root (for UNC,
/// the server and share taken from the uncollapsed text); a component followed by a separator
/// loses one trailing dot unless it follows another dot; and unless the path ends with a
/// separator, trailing dots and spaces are removed, reaching into a UNC root.
fn normalize(mut units: Vec<u16>, form: Form) -> FullPath {
    backslash_separators(&mut units);
    if form == Form::Device && units.len() == 3 {
        // `\\.` and `\\?` resolve to the device root.
        units.push(BACKSLASH);
    }
    let unc = form == Form::UncBase || (form == Form::Dos && PathKind::of(&units) == PathKind::Unc);
    let (root_end, floor) = match form {
        Form::Device => (4, 4),
        Form::UncBase => (unc_root_end(&units, 2) + 1, 2),
        Form::Dos if unc => (unc_root_end(&units, 2), 2),
        Form::Dos => (3, 3),
    };
    let (root, rest) = units.split_at(root_end.min(units.len()));
    let trailing = rest.last() == Some(&BACKSLASH);
    let mut pieces = rest
        .split(|&unit| unit == BACKSLASH)
        .filter(|piece| !piece.is_empty())
        .peekable();
    let mut kept = Vec::new();
    while let Some(piece) = pieces.next() {
        let followed_by_separator = pieces.peek().is_some() || trailing;
        match piece {
            [DOT] => {}
            [DOT, DOT] => {
                kept.pop();
            }
            [stem @ .., DOT]
                if followed_by_separator && stem.last().is_some_and(|&unit| unit != DOT) =>
            {
                kept.push(stem);
            }
            _ => kept.push(piece),
        }
    }

    let mut out = Vec::with_capacity(units.len());
    out.extend_from_slice(root);
    for piece in kept {
        if out.last() != Some(&BACKSLASH) {
            out.push(BACKSLASH);
        }
        out.extend_from_slice(piece);
    }
    if trailing && out.last() != Some(&BACKSLASH) {
        out.push(BACKSLASH);
    }
    let keep = trim_end(&out, |unit| unit == DOT || unit == SPACE)
        .len()
        .max(floor);
    out.truncate(keep);

    let root_len = root.len().min(out.len());
    let namespace = match form {
        Form::Device => return classify_prefixed(out, false),
        Form::UncBase => Namespace::Unc,
        Form::Dos if unc => Namespace::Unc,
        Form::Dos => Namespace::Drive,
    };
    FullPath {
        units: out,
        root_len,
        namespace,
        verbatim: false,
    }
}

fn is_pipe(after_prefix: &[u16]) -> bool {
    let name = after_prefix
        .split(|&unit| unit == BACKSLASH)
        .next()
        .unwrap_or_default();
    eq_ascii_ignore_case(name, "pipe")
}

/// Length of `\\?\UNC\`.
const UNC_DEVICE_PREFIX_LEN: usize = 8;

/// Classifies a path after its `\\?\`, `\\.\` or `\??\` prefix, all of which Windows maps to
/// `\??\`. Only backslashes separate components here, as in the NT namespace.
fn classify_prefixed(units: Vec<u16>, verbatim: bool) -> FullPath {
    let after = units.get(4..).unwrap_or_default();
    let (namespace, root_len) = match after {
        [_, COLON, BACKSLASH, ..] => (Namespace::Drive, 7),
        [u, n, c, BACKSLASH, ..] if eq_ascii_ignore_case(&[*u, *n, *c], "UNC") => {
            (Namespace::Unc, unc_root_end(&units, UNC_DEVICE_PREFIX_LEN))
        }
        _ if is_pipe(after) => (Namespace::NamedPipe, 4),
        _ => (Namespace::Device, 4),
    };
    FullPath {
        units,
        root_len,
        namespace,
        verbatim,
    }
}

#[cfg(test)]
mod tests {
    use velamen_testkit::utf16;

    use super::*;

    #[test]
    fn classifies_like_rtl_determine_dos_path_name_type() {
        let cases = [
            (r"C:\a", PathKind::DriveAbsolute),
            ("C:/a", PathKind::DriveAbsolute),
            ("C:a", PathKind::DriveRelative),
            ("C:", PathKind::DriveRelative),
            (r"\a", PathKind::Rooted),
            ("/a", PathKind::Rooted),
            (r"\??\C:\a", PathKind::Verbatim),
            ("a", PathKind::Relative),
            ("", PathKind::Relative),
            (r"\\srv\share", PathKind::Unc),
            ("//srv/share", PathKind::Unc),
            (r"\\", PathKind::Unc),
            (r"\\.\COM1", PathKind::LocalDevice),
            ("//?/C:/a", PathKind::LocalDevice),
            (r"\\?/C:\a", PathKind::LocalDevice),
            (r"/\?\C:\a", PathKind::LocalDevice),
            (r"\\.", PathKind::LocalDevice),
            (r"\\?", PathKind::LocalDevice),
            (r"\\.x", PathKind::Unc),
            (r"\\?\C:\a", PathKind::Verbatim),
            (r"\\?\", PathKind::Verbatim),
            (r"\??\", PathKind::Rooted),
            (r"\??\x", PathKind::Verbatim),
            (r"\?\x", PathKind::Rooted),
        ];
        for (path, kind) in cases {
            assert_eq!(PathKind::of(&utf16(path)), kind, "{path}");
        }
    }

    #[test]
    fn unc_root_takes_the_share_after_the_first_separator() {
        for (path, root) in [
            (r"\\srv\share\a", r"\\srv\share"),
            (r"\\srv\share", r"\\srv\share"),
            (r"\\srv\share\", r"\\srv\share"),
            (r"\\srv\\share", r"\\srv\"),
            (r"\\\srv\share", r"\\\srv"),
            (r"\\srv\", r"\\srv\"),
            (r"\\srv", r"\\srv"),
            (r"\\", r"\\"),
        ] {
            let units = utf16(path);
            assert_eq!(
                &units[..unc_root_end(&units, 2)],
                utf16(root).as_slice(),
                "{path}"
            );
        }
    }
}
