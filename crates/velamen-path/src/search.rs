//! The names ntdll's path searches look for, in order: `RtlDosSearchPath_U` and
//! `RtlDosSearchPath_Ustr`, which `SearchPathW` calls. Measured on Windows 11 build 26300.
//!
//! A relative name is joined to each directory of the search path, which is split at `;`; an
//! empty directory stands for the name alone, relative to the current directory, and a trailing
//! `;` adds none. The default extension is appended unless the name already has one.

use crate::components::file_name;
use crate::full_path::PathKind;
use crate::units::{BACKSLASH, DOT, SEMICOLON, is_separator};

/// Which of ntdll's searches the rules are for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchForm {
    /// `RtlDosSearchPath_U`: an empty search path searches the current directory, a `.`
    /// anywhere in the name keeps the default extension off, and only `\` ends a directory.
    Terminated,
    /// `RtlDosSearchPath_Ustr`: an empty search path searches nothing, and only a `.` in the
    /// name's last component keeps the default extension off.
    Counted,
}

impl SearchForm {
    /// The directories of `path`, in the order they are searched.
    pub fn directories(self, path: &[u16]) -> impl Iterator<Item = &[u16]> {
        let searched = self == Self::Terminated || !path.is_empty();
        let path = path.strip_suffix(&[SEMICOLON]).unwrap_or(path);
        searched
            .then(|| path.split(|&unit| unit == SEMICOLON))
            .into_iter()
            .flatten()
    }

    /// Whether the search appends a default extension to `name`.
    #[must_use]
    pub fn takes_extension(self, name: &[u16]) -> bool {
        let checked = match self {
            Self::Terminated => name,
            Self::Counted => file_name(name),
        };
        !checked.contains(&DOT)
    }

    /// The name looked up in `directory`: `name` and `extension` after the directory, joined
    /// with `\` unless the directory is empty or already ends with a separator.
    #[must_use]
    pub fn candidate(self, directory: &[u16], name: &[u16], extension: &[u16]) -> Vec<u16> {
        let ends_directory = |unit: u16| match self {
            Self::Terminated => unit == BACKSLASH,
            Self::Counted => is_separator(unit),
        };
        let separator: &[u16] = match directory.last() {
            Some(&last) if !ends_directory(last) => &[BACKSLASH],
            _ => &[],
        };
        [directory, separator, name, extension].concat()
    }
}

/// Whether a search looks `name` up in the directories of its search path; otherwise only
/// `name` itself is looked up. `RtlDosSearchPath_Ustr` asked to skip a dot-relative name
/// (`.\` or `..\`) looks it up as is too.
#[must_use]
pub fn is_searched(name: &[u16], skip_dot_relative: bool) -> bool {
    let is_dot_relative = matches!(name, [DOT, second, ..] if is_separator(*second))
        || matches!(name, [DOT, DOT, third, ..] if is_separator(*third));
    PathKind::of(name) == PathKind::Relative && !(skip_dot_relative && is_dot_relative)
}

#[cfg(test)]
mod tests {
    use velamen_testkit::utf16;

    use super::*;

    fn directories(form: SearchForm, path: &str) -> Vec<String> {
        form.directories(&utf16(path))
            .map(String::from_utf16_lossy)
            .collect()
    }

    #[test]
    fn a_search_path_splits_at_semicolons_without_a_trailing_empty_directory() {
        for form in [SearchForm::Terminated, SearchForm::Counted] {
            assert_eq!(directories(form, r"C:\a;C:\b"), [r"C:\a", r"C:\b"]);
            assert_eq!(directories(form, r";C:\a"), ["", r"C:\a"]);
            assert_eq!(directories(form, r"C:\a;"), [r"C:\a"]);
            assert_eq!(directories(form, r"C:\a;;C:\b"), [r"C:\a", "", r"C:\b"]);
            assert_eq!(directories(form, r"C:\a;;"), [r"C:\a", ""]);
            assert_eq!(directories(form, ";"), [""]);
        }
        assert_eq!(directories(SearchForm::Terminated, ""), [""]);
        assert_eq!(directories(SearchForm::Counted, ""), [] as [String; 0]);
    }

    #[test]
    fn an_extension_in_the_name_keeps_the_default_off() {
        let takes = |form: SearchForm, name: &str| form.takes_extension(&utf16(name));
        assert!(takes(SearchForm::Terminated, "leaf"));
        assert!(!takes(SearchForm::Terminated, "leaf."));
        assert!(!takes(SearchForm::Terminated, r"a.b\leaf"));
        assert!(takes(SearchForm::Counted, r"a.b\leaf"));
        assert!(takes(SearchForm::Counted, "a.b/leaf"));
        assert!(!takes(SearchForm::Counted, r"sub\leaf.txt"));
    }

    #[test]
    fn a_candidate_joins_the_directory_unless_it_ends_with_a_separator() {
        let candidate = |form: SearchForm, directory: &str| {
            String::from_utf16_lossy(&form.candidate(
                &utf16(directory),
                &utf16("leaf"),
                &utf16(".txt"),
            ))
        };
        assert_eq!(candidate(SearchForm::Counted, r"C:\a"), r"C:\a\leaf.txt");
        assert_eq!(candidate(SearchForm::Counted, r"C:\a\"), r"C:\a\leaf.txt");
        assert_eq!(candidate(SearchForm::Counted, "C:/a/"), "C:/a/leaf.txt");
        assert_eq!(
            candidate(SearchForm::Terminated, "C:/a/"),
            r"C:/a/\leaf.txt"
        );
        assert_eq!(candidate(SearchForm::Terminated, ""), "leaf.txt");
    }

    #[test]
    fn only_a_relative_name_is_searched() {
        let searched = |name: &str, skip| is_searched(&utf16(name), skip);
        assert!(searched("leaf", true));
        assert!(searched(r"sub\leaf", true));
        assert!(searched(r".\leaf", false));
        assert!(!searched(r".\leaf", true));
        assert!(!searched("../leaf", true));
        assert!(searched("..leaf", true));
        assert!(searched("..", true));
        assert!(!searched(r"\leaf", false));
        assert!(!searched(r"C:\leaf", false));
        assert!(!searched("C:leaf", false));
    }
}
