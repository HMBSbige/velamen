use std::cmp::Ordering;
use std::fmt;

use velamen_path::{upcase, upcase_units};

/// The name of an entry as stored: unaligned UTF-16LE units, possibly with unpaired
/// surrogates.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Name<'a> {
    bytes: &'a [u8],
}

impl<'a> Name<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Length in UTF-16 code units.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len() / 2
    }

    /// Whether the name is empty; never true for an entry of a parsed index.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.bytes.len() < 2
    }

    /// The UTF-16 code units of the name.
    pub fn units(&self) -> impl DoubleEndedIterator<Item = u16> + ExactSizeIterator + use<'a> {
        self.bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
    }

    /// The UTF-16 code units of the name, collected.
    #[must_use]
    pub fn to_units(&self) -> Vec<u16> {
        self.units().collect()
    }

    /// Orders the name against `other` like `CompareStringOrdinal` with `bIgnoreCase`.
    #[must_use]
    pub fn cmp_ignore_case(&self, other: &[u16]) -> Ordering {
        self.units().map(upcase).cmp(upcase_units(other))
    }

    pub(crate) fn cmp_name_ignore_case(&self, other: Name<'_>) -> Ordering {
        self.units().map(upcase).cmp(other.units().map(upcase))
    }
}

impl PartialEq<[u16]> for Name<'_> {
    fn eq(&self, other: &[u16]) -> bool {
        self.units().eq(other.iter().copied())
    }
}

impl fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        char::decode_utf16(self.units())
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .try_for_each(|c| fmt::Write::write_char(f, c))
    }
}

impl fmt::Debug for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.to_string(), f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn le(units: &[u16]) -> Vec<u8> {
        units.iter().flat_map(|u| u.to_le_bytes()).collect()
    }

    #[test]
    fn decodes_units_and_compares_ignoring_case() {
        let stored = le(&"Ärger.TXT".encode_utf16().collect::<Vec<_>>());
        let name = Name::new(&stored);
        let query: Vec<u16> = "ärger.txt".encode_utf16().collect();
        assert_eq!(name.len(), 9);
        assert_eq!(name.cmp_ignore_case(&query), Ordering::Equal);
        assert_ne!(name, *query.as_slice());
        assert_eq!(name.to_string(), "Ärger.TXT");
    }

    #[test]
    fn keeps_unpaired_surrogates() {
        let units = [0x61, 0xD800, 0x62];
        let stored = le(&units);
        let name = Name::new(&stored);
        assert_eq!(name.to_units(), units);
        assert_eq!(name.cmp_ignore_case(&[0x41, 0xD800, 0x42]), Ordering::Equal);
        assert_eq!(name.cmp_ignore_case(&[0x41, 0xDC00, 0x42]), Ordering::Less);
        assert_eq!(name.to_string(), "a\u{FFFD}b");
    }
}
