//! `CompareStringOrdinal(..., bIgnoreCase = TRUE)`: each UTF-16 code unit is uppercased alone
//! through the NLS table and compared unsigned; no normalization, locale or supplementary folding.

use std::cmp::Ordering;

mod table;

/// Uppercases one UTF-16 code unit with the Windows NLS uppercase table.
#[must_use]
pub fn upcase(unit: u16) -> u16 {
    // Every lookup is in bounds; `get` keeps the function free of panic paths at no cost.
    let [high, low] = unit.to_be_bytes();
    let delta = table::BLOCK_INDEX
        .get(usize::from(high))
        .and_then(|&block| table::BLOCKS.get(usize::from(block)))
        .and_then(|block| block.get(usize::from(low)));
    unit.wrapping_add(delta.copied().unwrap_or_default())
}

/// Uppercases every code unit of `units`, the key on which [`compare_ignore_case`] orders.
pub fn upcase_units(units: &[u16]) -> impl Iterator<Item = u16> + '_ {
    units.iter().map(|&unit| upcase(unit))
}

/// Orders two UTF-16 strings the way `CompareStringOrdinal` does with `bIgnoreCase`.
#[must_use]
pub fn compare_ignore_case(a: &[u16], b: &[u16]) -> Ordering {
    upcase_units(a).cmp(upcase_units(b))
}

/// Tests two UTF-16 strings for equality under [`compare_ignore_case`].
#[must_use]
pub fn eq_ignore_case(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(&x, &y)| x == y || upcase(x) == upcase(y))
}

#[cfg(test)]
mod tests {
    use velamen_testkit::utf16;

    use super::*;

    fn up(c: char) -> char {
        let mut buf = [0; 2];
        let encoded = c.encode_utf16(&mut buf);
        assert_eq!(encoded.len(), 1, "BMP only");
        char::from_u32(u32::from(upcase(encoded[0]))).unwrap()
    }

    // Measured with RtlUpcaseUnicodeChar and CompareStringOrdinal on Windows 11 build 26300.
    #[test]
    fn maps_cased_letters_across_scripts() {
        let pairs = [
            ('a', 'A'),
            ('z', 'Z'),
            ('é', 'É'),
            ('ÿ', 'Ÿ'),
            ('ā', 'Ā'),
            ('ǆ', 'Ǆ'),
            ('α', 'Α'),
            ('ω', 'Ω'),
            ('ά', 'Ά'),
            ('я', 'Я'),
            ('ё', 'Ё'),
            ('ա', 'Ա'),
            ('ⴀ', 'Ⴀ'),
            ('ɐ', 'Ɐ'),
            ('ⓐ', 'Ⓐ'),
            ('ａ', 'Ａ'),
            ('ⅰ', 'Ⅰ'),
            ('ᾳ', 'ᾼ'),
            ('ꞁ', 'Ꞁ'),
            ('i', 'I'),
        ];
        for (lower, upper) in pairs {
            assert_eq!(up(lower), upper, "{lower}");
            assert_eq!(up(upper), upper, "{upper}");
        }
    }

    #[test]
    fn leaves_non_round_trip_and_later_mappings_alone() {
        // Non-round-trip mappings and characters added after Unicode 5.1 have no NLS mapping.
        for c in ['ı', 'İ', 'ſ', 'ς', 'ß', 'ẞ', 'ǅ', '\u{345}', 'ꭰ', 'ა', 'ⴧ'] {
            assert_eq!(up(c), c, "{c}");
        }
        assert_eq!(up('ǲ'), 'ǲ');
        assert_eq!(up('µ'), 'µ');
    }

    #[test]
    fn surrogates_and_supplementary_characters_are_not_folded() {
        for unit in 0xD800..=0xDFFF {
            assert_eq!(upcase(unit), unit);
        }
        assert!(!eq_ignore_case(&utf16("𐐨"), &utf16("𐐀")));
    }

    #[test]
    fn table_is_idempotent_and_has_expected_size() {
        // RtlUpcaseUnicodeChar changes 973 units.
        assert_eq!((0..=u16::MAX).filter(|&u| upcase(u) != u).count(), 973);
        assert!((0..=u16::MAX).all(|u| upcase(upcase(u)) == upcase(u)));
    }

    #[test]
    fn compares_like_compare_string_ordinal() {
        assert_eq!(
            compare_ignore_case(&utf16("data"), &utf16("DATA")),
            Ordering::Equal
        );
        assert_eq!(
            compare_ignore_case(&utf16("Straße"), &utf16("STRASSE")),
            Ordering::Greater
        );
        assert_eq!(
            compare_ignore_case(&utf16("ı"), &utf16("I")),
            Ordering::Greater
        );
        assert_eq!(
            compare_ignore_case(&utf16("a"), &utf16("ab")),
            Ordering::Less
        );
        assert_eq!(compare_ignore_case(&[], &[]), Ordering::Equal);
        // Code unit order, not code point order: U+FF21 sorts after a surrogate pair.
        assert_eq!(
            compare_ignore_case(&utf16("Ａ"), &utf16("😀")),
            Ordering::Greater
        );
        // Uppercased, not lowercased: '_' (0x5F) sorts after 'A'.
        assert_eq!(
            compare_ignore_case(&utf16("_"), &utf16("a")),
            Ordering::Greater
        );
        assert!(eq_ignore_case(&utf16("ΣΊΣΥΦΟΣ"), &utf16("σίσυφοσ")));
        assert!(!eq_ignore_case(&utf16("ΣΊΣΥΦΟΣ"), &utf16("σίσυφος")));
        assert!(eq_ignore_case(&[0xD800, 0x61], &[0xD800, 0x41]));
        assert!(!eq_ignore_case(&[0xD800], &[0xDC00]));
    }
}
