use crate::case::eq_ignore_case;
use crate::units::{BACKSLASH, COLON, is_separator};

/// The part after the last `\` or `/`.
#[must_use]
pub fn file_name(path: &[u16]) -> &[u16] {
    path.rsplit(|&unit| is_separator(unit))
        .next()
        .unwrap_or_default()
}

/// `name` appended to `directory` as an open relative to a directory handle resolves it: a
/// trailing `\` is dropped, an empty `name` is `directory` itself and one starting with `:` a
/// stream or attribute of it.
#[must_use]
pub fn join(directory: &[u16], name: &[u16]) -> Vec<u16> {
    let name = name.strip_suffix(&[BACKSLASH]).unwrap_or(name);
    if name.is_empty() {
        return directory.to_vec();
    }
    let separator: &[u16] = if directory.last() == Some(&BACKSLASH) || name.first() == Some(&COLON)
    {
        &[]
    } else {
        &[BACKSLASH]
    };
    [directory, separator, name].concat()
}

/// The part before the last component, without the separator, or `None` for a bare name.
#[must_use]
pub fn directory_part(path: &[u16]) -> Option<&[u16]> {
    let separator = path.iter().rposition(|&unit| is_separator(unit))?;
    path.get(..separator)
}

/// Whether `path` names an entry inside `directory`, compared ordinally ignoring case.
#[must_use]
pub fn is_under(path: &[u16], directory: &[u16]) -> bool {
    path.split_at_checked(directory.len())
        .is_some_and(|(prefix, rest)| {
            rest.first() == Some(&BACKSLASH) && eq_ignore_case(prefix, directory)
        })
}
