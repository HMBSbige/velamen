//! Recognizing the temporary files `pack` creates next to its output.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::Path;

const MARKER: &str = ".velamen-";
const SUFFIX: &str = ".tmp";

/// Whether `name` is one of the temporary names `pack` creates for `target`.
fn is_temporary(name: &OsStr, target: &OsStr) -> bool {
    let name = name.to_string_lossy();
    let target = target.to_string_lossy();
    let prefix = format!(".{target}{MARKER}");
    let Some((head, rest)) = name.split_at_checked(prefix.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(&prefix) {
        return false;
    }
    let Some(stem) = strip_suffix_ignore_case(rest, SUFFIX) else {
        return false;
    };
    let Some((pid, attempt)) = stem.split_once('-') else {
        return false;
    };
    [pid, attempt]
        .iter()
        .all(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
}

/// The temporary pack files left in `dir` for the output named `target`, sorted.
pub fn leftovers(dir: &Path, target: &OsStr) -> Vec<OsString> {
    let mut found: Vec<OsString> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| is_temporary(name, target))
        .collect();
    found.sort();
    found
}

fn strip_suffix_ignore_case<'a>(text: &'a str, suffix: &str) -> Option<&'a str> {
    let (stem, end) = text.split_at_checked(text.len().checked_sub(suffix.len())?)?;
    end.eq_ignore_ascii_case(suffix).then_some(stem)
}

#[cfg(test)]
mod tests {
    use super::is_temporary;
    use std::ffi::OsStr;

    #[test]
    fn only_the_packers_own_names_are_temporary() {
        for (name, temporary) in [
            (".app.exe.velamen-1234-0.tmp", true),
            (".app.exe.velamen-1234-17.tmp", true),
            (".APP.EXE.VELAMEN-1234-0.TMP", true),
            // A virus scanner's copy of a temporary file has an extra `.tmp`.
            (".APP.EXE.VELAMEN-1234-0.TMP.tmp", false),
            ("app.exe", false),
            (".app.exe.velamen-1234.tmp", false),
            (".app.exe.velamen--1-0.tmp", false),
            (".other.exe.velamen-1-0.tmp", false),
        ] {
            assert_eq!(
                is_temporary(OsStr::new(name), OsStr::new("app.exe")),
                temporary,
                "{name}"
            );
        }
    }
}
