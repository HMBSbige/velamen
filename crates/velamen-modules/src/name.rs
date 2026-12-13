//! Measured with `LoadLibraryExW` and `GetModuleHandleW` on Windows 11 build 26300:
//!
//! - `LoadLibraryEx` drops trailing spaces; `GetModuleHandle` does not, and drops only trailing
//!   dots, so a name that then ends in a space finds no module.
//! - An image load appends `.DLL` when the last path component has no dot, for bare, relative
//!   and absolute names alike. A trailing dot counts as a dot and is then removed by path
//!   normalization, so `a.` loads the file `a`.
//! - Data and resource loads complete names `SearchPath`-style instead (see
//!   [`Resolver`](crate::Resolver)).

use std::borrow::Cow;
use std::cmp::Ordering;
use std::fmt::{self, Write as _};

use velamen_path::units::{DOT, SPACE, ascii, is_separator};
use velamen_path::{PathKind, compare_ignore_case, eq_ignore_case, file_name};

/// Spelled as Windows spells it in the module path.
const DEFAULT_EXTENSION: &[u16] = &ascii(b".DLL");

pub(crate) fn trim_request(mut name: &[u16]) -> &[u16] {
    while let [rest @ .., SPACE] = name {
        name = rest;
    }
    name
}

/// A module name as the loader looks it up: `.DLL` appended when its last path component has
/// no dot. Equality compares spellings; [`ModuleKey`] compares as the loader does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleName<'a>(Cow<'a, [u16]>);

impl<'a> ModuleName<'a> {
    /// `name` as the image loader completes it.
    #[must_use]
    pub fn new(name: &'a [u16]) -> Self {
        if needs_default_extension(name) {
            Self(Cow::Owned([name, DEFAULT_EXTENSION].concat()))
        } else {
            Self(Cow::Borrowed(name))
        }
    }

    /// An import's or forwarder's module name as the loader completes it; `None` when not
    /// ASCII, since the loader converts it through the target machine's ANSI code page.
    #[must_use]
    pub fn from_import(name: &[u8]) -> Option<ModuleName<'static>> {
        if !name.is_ascii() {
            return None;
        }
        let mut units = Vec::with_capacity(name.len() + DEFAULT_EXTENSION.len());
        units.extend(name.iter().map(|&byte| u16::from(byte)));
        if needs_default_extension(&units) {
            units.extend_from_slice(DEFAULT_EXTENSION);
        }
        Some(ModuleName(Cow::Owned(units)))
    }

    /// The UTF-16 code units.
    #[must_use]
    pub fn as_units(&self) -> &[u16] {
        &self.0
    }

    /// Whether the name has no directory part and no drive.
    #[must_use]
    pub fn is_bare(&self) -> bool {
        PathKind::of(&self.0) == PathKind::Relative
            && !self.0.iter().any(|&unit| is_separator(unit))
    }

    /// The key a load compares a bare name under against loaded modules and `KnownDLLs`: the
    /// name without the trailing dots and spaces that path normalization removes.
    #[must_use]
    pub fn key(&self) -> ModuleKey<'_> {
        let mut key: &[u16] = &self.0;
        while let [rest @ .., DOT | SPACE] = key {
            key = rest;
        }
        ModuleKey(key)
    }

    /// The key `GetModuleHandle` compares a bare name under against loaded modules: the name
    /// without its trailing dots.
    #[must_use]
    pub fn handle_key(&self) -> ModuleKey<'_> {
        let mut key: &[u16] = &self.0;
        while let [rest @ .., DOT] = key {
            key = rest;
        }
        ModuleKey(key)
    }

    /// The API set contract a bare name asks for. The caller still checks the schema: Windows
    /// searches a name not in it like any DLL (measured: `api-ms-win-fake-l1-1-0.dll` loads from
    /// the application directory).
    ///
    /// Measured on Windows 11 build 26300: the loader drops the extension (from the last dot)
    /// and requires an `api-` or `ext-` prefix and a final hyphen followed by a decimal version
    /// up to 65535, leading zeros allowed; the contract is what precedes that hyphen.
    #[must_use]
    pub fn api_set_contract(&self) -> Option<&[u16]> {
        const HYPHEN: u16 = b'-' as u16;
        let name: &[u16] = &self.0;
        let stem = match name.iter().rposition(|&unit| unit == DOT) {
            Some(dot) => name.get(..dot)?,
            None => name,
        };
        let prefixed = |prefix: &[u8; 4]| {
            stem.get(..prefix.len()).is_some_and(|start| {
                start.iter().zip(prefix).all(|(&unit, &byte)| {
                    u8::try_from(unit).is_ok_and(|unit| unit.eq_ignore_ascii_case(&byte))
                })
            })
        };
        if !(prefixed(b"api-") || prefixed(b"ext-")) {
            return None;
        }
        let hyphen = stem.iter().rposition(|&unit| unit == HYPHEN)?;
        let version = stem.get(hyphen + 1..)?;
        let decimal = !version.is_empty()
            && version
                .iter()
                .try_fold(0_u16, |value, &unit| {
                    let digit = u8::try_from(unit).ok().filter(u8::is_ascii_digit)? - b'0';
                    value.checked_mul(10)?.checked_add(digit.into())
                })
                .is_some();
        stem.get(..hyphen).filter(|_| decimal)
    }

    /// The name with its own copy of the units.
    #[must_use]
    pub fn into_owned(self) -> ModuleName<'static> {
        ModuleName(Cow::Owned(self.0.into_owned()))
    }
}

impl fmt::Display for ModuleName<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        char::decode_utf16(self.0.iter().copied())
            .try_for_each(|c| f.write_char(c.unwrap_or(char::REPLACEMENT_CHARACTER)))
    }
}

fn needs_default_extension(name: &[u16]) -> bool {
    !file_name(name).contains(&DOT)
}

/// A module name as the loader compares it with loaded modules' base names and `KnownDLLs`:
/// as `CompareStringOrdinal` with `bIgnoreCase`, each unit through the Windows uppercase table
/// of [`velamen_path::upcase`], without folding or normalization.
#[derive(Debug, Clone, Copy)]
pub struct ModuleKey<'a>(&'a [u16]);

impl<'a> ModuleKey<'a> {
    pub(crate) const fn new(base_name: &'a [u16]) -> Self {
        Self(base_name)
    }

    /// The UTF-16 code units.
    #[must_use]
    pub const fn as_units(self) -> &'a [u16] {
        self.0
    }
}

impl PartialEq for ModuleKey<'_> {
    fn eq(&self, other: &Self) -> bool {
        eq_ignore_case(self.0, other.0)
    }
}

impl Eq for ModuleKey<'_> {}

impl PartialOrd for ModuleKey<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ModuleKey<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        compare_ignore_case(self.0, other.0)
    }
}

/// How a report names the module an import or forwarder leads to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportName {
    /// The name a static or delay import stores, in the bytes the loader converts with the
    /// ANSI code page.
    Stored(Box<[u8]>),
    /// The module a forwarder names, as the loader completes it.
    Forwarded(ModuleName<'static>),
}

impl fmt::Display for ImportName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stored(bytes) => f.write_str(&String::from_utf8_lossy(bytes)),
            Self::Forwarded(name) => name.fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use velamen_testkit::utf16;

    use super::*;

    fn s(units: &[u16]) -> String {
        String::from_utf16_lossy(units)
    }

    #[test]
    fn completion_follows_the_measured_loader() {
        // Expected values from LoadLibraryExW(name, 0) on Windows 11 build 26300.
        for (name, completed) in [
            ("nc1", "nc1.DLL"),
            ("nc2.bar", "nc2.bar"),
            ("nc3.", "nc3."),
            ("nc4.exe", "nc4.exe"),
            ("nc1.dll.", "nc1.dll."),
            (r"sub\s1", r"sub\s1.DLL"),
            (r"dir.x\s1", r"dir.x\s1.DLL"),
            ("dir.x/s1", "dir.x/s1.DLL"),
            (r"C:\x\nc1", r"C:\x\nc1.DLL"),
            (r"C:\x\nc5.bar", r"C:\x\nc5.bar"),
        ] {
            let units = utf16(name);
            assert_eq!(ModuleName::new(&units).to_string(), completed, "{name}");
        }
        assert_eq!(
            ModuleName::from_import(b"KERNEL32"),
            Some(ModuleName::new(&utf16("KERNEL32.DLL")).into_owned())
        );
        assert_eq!(ModuleName::from_import(b"\xE4.dll"), None);
    }

    #[test]
    fn trailing_spaces_are_trimmed_but_not_dots() {
        assert_eq!(s(trim_request(&utf16("nc1.dll  "))), "nc1.dll");
        assert_eq!(s(trim_request(&utf16("nc1 "))), "nc1");
        assert_eq!(s(trim_request(&utf16("nc1."))), "nc1.");
        assert_eq!(s(trim_request(&utf16("   "))), "");
        assert_eq!(s(trim_request(&utf16(" a"))), " a");
    }

    #[test]
    fn keys_match_what_get_module_handle_finds() {
        // GetModuleHandle("nc1") and ("NC1.dll") find nc1.DLL; ("nc1.") looks for "nc1".
        let loaded = utf16("nc1.dll");
        let key = |name: &str| s(ModuleName::new(&utf16(name)).key().as_units());
        let handle_key = |name: &str| s(ModuleName::new(&utf16(name)).handle_key().as_units());
        assert_eq!(
            ModuleName::new(&utf16("nc1")).key(),
            ModuleKey::new(&loaded)
        );
        assert_eq!(
            ModuleName::new(&utf16("NC1.dll")).handle_key(),
            ModuleKey::new(&loaded)
        );
        assert_eq!(key("nc1."), "nc1");
        assert_eq!(key("nc1.dll. "), "nc1.dll");
        assert_eq!(handle_key("nc1.dll.."), "nc1.dll");
        assert_eq!(handle_key("nc1.dll "), "nc1.dll ");
        assert_eq!(handle_key("nc1.dll. "), "nc1.dll. ");
        assert_eq!(handle_key("nc1.dll ."), "nc1.dll ");
        assert!(ModuleKey::new(&utf16("a.dll")) < ModuleKey::new(&utf16("B.dll")));
    }

    #[test]
    fn bare_names_have_no_directory_or_drive() {
        let bare = |name: &str| ModuleName::new(&utf16(name)).is_bare();
        for name in ["a.dll", "a", ".hidden", "a b.dll"] {
            assert!(bare(name), "{name}");
        }
        for name in [
            r"sub\a.dll",
            "sub/a.dll",
            r".\a.dll",
            "C:a.dll",
            r"\a.dll",
            r"C:\a",
        ] {
            assert!(!bare(name), "{name}");
        }
    }

    #[test]
    fn api_set_contracts_follow_the_measured_loader() {
        // Expected values from LoadLibraryExW(name, 0) on Windows 11 build 26300: these
        // resolved to the contract's host.
        let contract = |name: &str| ModuleName::new(&utf16(name)).api_set_contract().map(s);
        for version in [
            "0.dll",
            "0",
            "0.",
            "0.foo",
            "00.dll",
            "65535.dll",
            "0000000000000.dll",
        ] {
            let name = format!("api-ms-win-core-file-l1-1-{version}");
            assert_eq!(
                contract(&name).as_deref(),
                Some("api-ms-win-core-file-l1-1")
            );
        }
        assert_eq!(
            contract("API-MS-WIN-CORE-FILE-L1-1-0.Dll").as_deref(),
            Some("API-MS-WIN-CORE-FILE-L1-1")
        );
        assert_eq!(
            contract("ext-ms-win-core-iuri-l1-1-0.dll").as_deref(),
            Some("ext-ms-win-core-iuri-l1-1")
        );
        // These were searched like other names.
        for name in [
            "api-ms-win-core-file-l1-1-0.dll.",
            "api-ms-win-core-file-l1-1-0..",
            "api-ms-win-core-file-l1-1-0.dll.dll",
            "api-ms-win-core-file-l1-1-0 .dll",
            "api-ms-win-core-file-l1-1-0x.dll",
            "api-ms-win-core-file-l1-1-x.dll",
            "api-ms-win-core-file-l1-1-.dll",
            "api-ms-win-core-file-l1-1-0.0.dll",
            "api-ms-win-core-file-l1-1-65536.dll",
            "api-ms-win-core-file-l1-1-4294967295.dll",
        ] {
            assert_eq!(contract(name), None, "{name}");
        }
        for name in ["api-", "apix-ms-1.dll", "kernel32.dll", "ap", ""] {
            assert_eq!(contract(name), None, "{name}");
        }
    }

    #[test]
    fn reports_show_names_as_text() {
        assert_eq!(
            ImportName::Stored(b"\xE4.dll"[..].into()).to_string(),
            "\u{FFFD}.dll"
        );
        let forwarded = ModuleName::from_import(b"user32").unwrap();
        assert_eq!(ImportName::Forwarded(forwarded).to_string(), "user32.DLL");
    }
}
