//! Package entry paths: relative to the virtual root and creatable as ordinary NTFS files through
//! Win32.

use std::fmt::{self, Write as _};

use crate::device::is_reserved_name;
use crate::full_path::{MAX_PATH_UNITS, split_components};
use crate::units::{COLON, DOT, SPACE, backslash_separators, is_invalid_in_name, is_separator};

/// Longest file name component NTFS stores, in UTF-16 code units.
pub const MAX_COMPONENT_UNITS: usize = 255;

/// Reasons a logical path is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogicalNameError {
    /// The path is empty.
    Empty,
    /// The path is longer than any Win32 path can be.
    TooLong,
    /// The path is absolute or drive-relative (`\a`, `C:a`, `\\server`).
    Absolute,
    /// The path has an empty component (`a\\b`, a trailing separator).
    EmptyComponent,
    /// A component is `.` or `..`.
    DotComponent,
    /// A component is longer than [`MAX_COMPONENT_UNITS`].
    ComponentTooLong,
    /// A component contains `:`, which names an alternate data stream.
    AlternateDataStream,
    /// A component contains a control character or one of `< > " | ? *`.
    InvalidCharacter(u16),
    /// A component ends with a dot or a space, which Win32 path resolution strips.
    TrailingDotOrSpace,
    /// A component is a DOS device name, alone or with an extension (`CON`, `nul.txt`).
    ReservedName,
}

impl fmt::Display for LogicalNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("logical path is empty"),
            Self::TooLong => f.write_str("logical path is too long"),
            Self::Absolute => f.write_str("logical path is not relative to the root"),
            Self::EmptyComponent => f.write_str("logical path has an empty component"),
            Self::DotComponent => f.write_str("logical path has a `.` or `..` component"),
            Self::ComponentTooLong => {
                write!(f, "component exceeds {MAX_COMPONENT_UNITS} UTF-16 units")
            }
            Self::AlternateDataStream => f.write_str("component names an alternate data stream"),
            Self::InvalidCharacter(unit) => {
                write!(f, "component contains invalid character U+{unit:04X}")
            }
            Self::TrailingDotOrSpace => f.write_str("component ends with a dot or a space"),
            Self::ReservedName => f.write_str("component is a reserved device name"),
        }
    }
}

impl std::error::Error for LogicalNameError {}

/// A validated logical path, stored with backslash separators and the original spelling.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LogicalPath {
    units: Vec<u16>,
}

impl LogicalPath {
    /// Validates a relative path whose components are separated by `\` or `/`.
    ///
    /// # Errors
    ///
    /// Returns the first [`LogicalNameError`] that applies.
    pub fn new(path: &[u16]) -> Result<Self, LogicalNameError> {
        match path {
            [] => return Err(LogicalNameError::Empty),
            _ if path.len() > MAX_PATH_UNITS => return Err(LogicalNameError::TooLong),
            [first, ..] if is_separator(*first) => return Err(LogicalNameError::Absolute),
            [_, COLON, ..] => return Err(LogicalNameError::Absolute),
            _ => {}
        }
        for component in path.split(|&unit| is_separator(unit)) {
            validate_component(component)?;
        }
        let mut units = path.to_vec();
        backslash_separators(&mut units);
        Ok(Self { units })
    }

    /// The path with backslash separators.
    #[must_use]
    pub fn as_units(&self) -> &[u16] {
        &self.units
    }

    /// The components in order.
    pub fn components(&self) -> impl Iterator<Item = &[u16]> {
        split_components(&self.units)
    }
}

impl fmt::Display for LogicalPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        char::decode_utf16(self.units.iter().copied())
            .try_for_each(|c| f.write_char(c.unwrap_or(char::REPLACEMENT_CHARACTER)))
    }
}

/// Validates one file or directory name of a logical path.
///
/// # Errors
///
/// Returns the first [`LogicalNameError`] that applies.
pub fn validate_component(name: &[u16]) -> Result<(), LogicalNameError> {
    match name {
        [] => return Err(LogicalNameError::EmptyComponent),
        [DOT] | [DOT, DOT] => return Err(LogicalNameError::DotComponent),
        _ if name.len() > MAX_COMPONENT_UNITS => return Err(LogicalNameError::ComponentTooLong),
        _ => {}
    }
    for &unit in name {
        match unit {
            COLON => return Err(LogicalNameError::AlternateDataStream),
            _ if is_invalid_in_name(unit) => {
                return Err(LogicalNameError::InvalidCharacter(unit));
            }
            _ => {}
        }
    }
    if matches!(name.last(), Some(&(DOT | SPACE))) {
        return Err(LogicalNameError::TrailingDotOrSpace);
    }
    if is_reserved_name(name) {
        return Err(LogicalNameError::ReservedName);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use velamen_testkit::utf16;

    use super::*;

    fn check(path: &str) -> Result<Vec<u16>, LogicalNameError> {
        LogicalPath::new(&utf16(path)).map(|path| path.as_units().to_vec())
    }

    #[test]
    fn accepts_relative_paths_and_normalizes_separators() {
        assert_eq!(check("data/主题.json"), Ok(utf16(r"data\主题.json")));
        for path in [
            "a",
            ".hidden",
            "a.b.c",
            " leading space",
            "...a",
            "a..b",
            "CONSOLE",
            "COM0",
            "😀.txt",
            "dir\\sub\\file",
        ] {
            assert_eq!(check(path), Ok(utf16(path)), "{path}");
        }
    }

    #[test]
    fn accepts_lone_surrogates_like_ntfs() {
        let path = [0x61, 0xD800, 0x5C, 0xDC00];
        assert_eq!(
            LogicalPath::new(&path).map(|p| p.as_units().to_vec()),
            Ok(path.to_vec())
        );
    }

    #[test]
    fn displays_lone_surrogates_as_replacement_characters() {
        let text = LogicalPath::new(&[0x61, 0xD800, 0x5C, 0xDC00]).map(|path| path.to_string());
        assert_eq!(text.as_deref(), Ok("a\u{FFFD}\\\u{FFFD}"));
    }

    #[test]
    fn rejects_each_rule() {
        let cases = [
            ("", LogicalNameError::Empty),
            (r"\a", LogicalNameError::Absolute),
            ("/a", LogicalNameError::Absolute),
            (r"\\srv\share", LogicalNameError::Absolute),
            (r"C:\a", LogicalNameError::Absolute),
            ("C:a", LogicalNameError::Absolute),
            (r"a\\b", LogicalNameError::EmptyComponent),
            ("a/", LogicalNameError::EmptyComponent),
            (r"..\a", LogicalNameError::DotComponent),
            (r"a\..\b", LogicalNameError::DotComponent),
            (r"a\.", LogicalNameError::DotComponent),
            ("a:stream", LogicalNameError::Absolute),
            ("ab:stream", LogicalNameError::AlternateDataStream),
            (r"dir\file::$DATA", LogicalNameError::AlternateDataStream),
            ("a*b", LogicalNameError::InvalidCharacter(0x2A)),
            ("a?", LogicalNameError::InvalidCharacter(0x3F)),
            ("a|b", LogicalNameError::InvalidCharacter(0x7C)),
            ("a<b>", LogicalNameError::InvalidCharacter(0x3C)),
            ("\"a\"", LogicalNameError::InvalidCharacter(0x22)),
            ("a\tb", LogicalNameError::InvalidCharacter(0x09)),
            ("a\u{1F}", LogicalNameError::InvalidCharacter(0x1F)),
            ("a\0", LogicalNameError::InvalidCharacter(0)),
            ("a.", LogicalNameError::TrailingDotOrSpace),
            ("a ", LogicalNameError::TrailingDotOrSpace),
            (r"dir.\a", LogicalNameError::TrailingDotOrSpace),
            ("...", LogicalNameError::TrailingDotOrSpace),
            ("CON", LogicalNameError::ReservedName),
            (r"data\nul.txt", LogicalNameError::ReservedName),
            ("Aux.tar.gz", LogicalNameError::ReservedName),
            ("com1", LogicalNameError::ReservedName),
            ("LPT¹.log", LogicalNameError::ReservedName),
            ("CON .txt", LogicalNameError::ReservedName),
            ("conin$", LogicalNameError::ReservedName),
        ];
        for (path, error) in cases {
            assert_eq!(check(path), Err(error), "{path:?}");
        }
    }

    #[test]
    fn enforces_length_limits() {
        let name = "a".repeat(MAX_COMPONENT_UNITS);
        assert!(check(&name).is_ok());
        assert_eq!(
            check(&format!("{name}a")),
            Err(LogicalNameError::ComponentTooLong)
        );
        let longest: Vec<u16> = [utf16("ab"), utf16(r"\a").repeat(MAX_PATH_UNITS / 2 - 1)].concat();
        assert_eq!(longest.len(), MAX_PATH_UNITS);
        assert!(LogicalPath::new(&longest).is_ok());
        let too_long = [utf16("c"), longest].concat();
        assert_eq!(LogicalPath::new(&too_long), Err(LogicalNameError::TooLong));
    }
}
