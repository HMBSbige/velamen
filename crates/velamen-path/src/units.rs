//! UTF-16 code units of the path grammar.

/// `\`.
pub const BACKSLASH: u16 = 0x5C;
/// `.`.
pub const DOT: u16 = 0x2E;
/// `:`.
pub const COLON: u16 = 0x3A;
/// ` `.
pub const SPACE: u16 = 0x20;
/// `?`.
pub const QUESTION: u16 = 0x3F;
/// `*`.
pub const STAR: u16 = 0x2A;
/// `;`, which separates the directories of a search path.
pub const SEMICOLON: u16 = 0x3B;
pub(crate) const NUL: u16 = 0;
const SLASH: u16 = 0x2F;

/// The code units of the ASCII text `text`, for constants such as `ascii(b".dll")`.
///
/// # Panics
///
/// If `text` is not ASCII, which fails the build of a constant.
#[must_use]
#[expect(clippy::indexing_slicing, reason = "the index stays below `N`")]
pub const fn ascii<const N: usize>(text: &[u8; N]) -> [u16; N] {
    let mut units = [0; N];
    let mut index = 0;
    while index < N {
        assert!(text[index].is_ascii(), "the text is not ASCII");
        units[index] = text[index] as u16;
        index += 1;
    }
    units
}

/// Whether `unit` is `\` or `/`.
#[must_use]
pub fn is_separator(unit: u16) -> bool {
    unit == BACKSLASH || unit == SLASH
}

pub(crate) fn backslash_separators(units: &mut [u16]) {
    for unit in units.iter_mut().filter(|unit| **unit == SLASH) {
        *unit = BACKSLASH;
    }
}

/// Whether NTFS rejects `unit` in a file name. The colon is left to the caller, since in a path
/// it introduces a stream name.
#[must_use]
pub fn is_invalid_in_name(unit: u16) -> bool {
    unit < 0x20
        || matches!(
            u8::try_from(unit),
            Ok(b'"' | b'*' | b'/' | b'<' | b'>' | b'?' | b'\\' | b'|')
        )
}

/// Windows matches keywords such as `UNC`, `pipe` and device names ASCII-only, without the NLS
/// table.
pub(crate) fn eq_ascii_ignore_case(units: &[u16], keyword: &str) -> bool {
    units.len() == keyword.len()
        && units.iter().zip(keyword.bytes()).all(|(&unit, byte)| {
            u8::try_from(unit).is_ok_and(|unit| unit.eq_ignore_ascii_case(&byte))
        })
}

pub(crate) fn trim_end(mut units: &[u16], strip: impl Fn(u16) -> bool) -> &[u16] {
    while let Some((&last, init)) = units.split_last()
        && strip(last)
    {
        units = init;
    }
    units
}
