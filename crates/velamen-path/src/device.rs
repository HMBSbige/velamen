use crate::units::{COLON, DOT, SPACE, eq_ascii_ignore_case, trim_end};

/// Superscript digits Windows accepts in `COM#` and `LPT#` ("Naming Files, Paths, and
/// Namespaces").
const SUPERSCRIPT_DIGITS: [u16; 3] = [0xB9, 0xB2, 0xB3];

pub(crate) fn is_device_name(name: &[u16]) -> bool {
    match name {
        [_, _, _] => ["CON", "PRN", "AUX", "NUL"]
            .iter()
            .any(|keyword| eq_ascii_ignore_case(name, keyword)),
        [prefix @ .., digit] if prefix.len() == 3 => {
            (eq_ascii_ignore_case(prefix, "COM") || eq_ascii_ignore_case(prefix, "LPT"))
                && ((0x31..=0x39).contains(digit) || SUPERSCRIPT_DIGITS.contains(digit))
        }
        _ => eq_ascii_ignore_case(name, "CONIN$") || eq_ascii_ignore_case(name, "CONOUT$"),
    }
}

/// The device the final component `last` designates as Windows 11 resolves it, ignoring
/// trailing spaces, dots and colons; `bare` says `last` is the whole path. Inside a directory or
/// after a drive only `NUL` is a device; earlier Windows also matched other names there and names
/// with an extension, which [`is_reserved_name`] keeps for package entries.
pub(crate) fn dos_device(last: &[u16], bare: bool) -> Option<&[u16]> {
    let name = trim_end(last, |unit| matches!(unit, SPACE | DOT | COLON));
    let matches = if bare {
        is_device_name(name)
    } else {
        eq_ascii_ignore_case(name, "NUL")
    };
    matches.then_some(name)
}

/// Whether `name` is a device name on any supported Windows version (`CON.txt`, `AUX .log`).
pub(crate) fn is_reserved_name(name: &[u16]) -> bool {
    let base = name.split(|&unit| unit == DOT).next().unwrap_or(name);
    is_device_name(trim_end(base, |unit| unit == SPACE))
}

#[cfg(test)]
mod tests {
    use velamen_testkit::utf16;

    use super::*;

    #[test]
    fn device_names() {
        for name in [
            "CON", "con", "Prn", "aux", "NUL", "COM1", "com9", "LPT1", "lpt9", "COM¹", "LPT³",
            "CONIN$", "conout$",
        ] {
            assert!(is_device_name(&utf16(name)), "{name}");
        }
        for name in [
            "COM0",
            "LPT0",
            "COM10",
            "COM⁴",
            "CONx",
            "CO",
            "CLOCK$",
            "ＣＯＮ",
            "NUL ",
            "",
        ] {
            assert!(!is_device_name(&utf16(name)), "{name}");
        }
    }

    // Measured with RtlIsDosDeviceName_U and GetFullPathNameW on Windows 11 build 26300.
    #[test]
    fn bare_device_ignores_trailing_spaces_dots_and_colons() {
        for name in [
            "CON", "NUL.", "NUL ", "CON:", "CON::", "CON. :", "COM¹.", "CONIN$:",
        ] {
            let units = utf16(name);
            assert!(dos_device(&units, true).is_some(), "{name}");
        }
        for name in [
            "CON.txt",
            "nul .txt",
            "NUL:x",
            "conout$.txt",
            "COM².txt",
            "COM0",
            " NUL",
            "NUL\t",
        ] {
            assert_eq!(dos_device(&utf16(name), true), None, "{name}");
        }
        assert_eq!(
            dos_device(&utf16("con. "), true),
            Some(utf16("con").as_slice())
        );
    }

    #[test]
    fn only_nul_is_a_device_inside_a_directory() {
        for name in ["NUL", "nul.", "NUL::", "NUL. ", "nul  "] {
            assert!(dos_device(&utf16(name), false).is_some(), "{name}");
        }
        for name in ["CON", "COM1", "CONIN$", "nul.txt", "NUL.txt."] {
            assert_eq!(dos_device(&utf16(name), false), None, "{name}");
        }
    }

    #[test]
    fn reserved_names_include_extensions() {
        for name in [
            "CON",
            "con.txt",
            "NUL.tar.gz",
            "AUX .log",
            "COM1.",
            "LPT²",
            "lpt9.dat",
            "CONOUT$.x",
        ] {
            assert!(is_reserved_name(&utf16(name)), "{name}");
        }
        for name in [
            "CONSOLE",
            "COM0.txt",
            "NULL",
            ".CON",
            " CON",
            "con_",
            "COM10.txt",
        ] {
            assert!(!is_reserved_name(&utf16(name)), "{name}");
        }
    }
}
