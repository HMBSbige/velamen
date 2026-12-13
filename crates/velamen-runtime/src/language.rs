use std::collections::TryReserveError;
use std::fmt;
use std::io;
use std::{ptr, slice};

use velamen_pe::ResourceLanguage;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, FALSE, TRUE};
use windows_sys::Win32::Globalization::{
    EnumUILanguagesW, GetLocaleInfoEx, GetThreadLocale, GetThreadPreferredUILanguages,
    LCIDToLocaleName, LOCALE_ALLOW_NEUTRAL_NAMES, LOCALE_SPARENT, LocaleNameToLCID,
    MUI_LANGUAGE_ID, MUI_LANGUAGE_NAME, MUI_MERGE_SYSTEM_FALLBACK, MUI_MERGE_USER_FALLBACK,
};
use windows_sys::Win32::System::SystemServices::LOCALE_NAME_MAX_LENGTH;
use windows_sys::core::{BOOL, PCWSTR};

/// `MUI_UI_FALLBACK`, documented to be "exactly the language list used by the resource loader".
const UI_FALLBACK: u32 = MUI_MERGE_SYSTEM_FALLBACK | MUI_MERGE_USER_FALLBACK;
/// The longest locale name with its terminator.
pub(crate) const NAME_LEN: usize = LOCALE_NAME_MAX_LENGTH as usize;
/// Windows locale chains are shorter; the bound stops a cycle.
const MAX_PARENTS: usize = 8;
/// Another thread can lengthen the UI language list between the size query and the read.
const ATTEMPTS: usize = 4;

/// The facts `FindResourceEx` consults for one requested language. Windows reads them from the
/// asking thread at each lookup, so query on that thread for that lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanguageFallback {
    requested: u16,
    facts: Facts,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Facts {
    Thread {
        ui_languages: Vec<u16>,
        locale: u16,
    },
    Parents {
        parents: [u16; MAX_PARENTS],
        len: usize,
    },
}

impl LanguageFallback {
    /// For a [neutral](ResourceLanguage::is_neutral) `language`, the thread's UI languages and
    /// locale; otherwise the parent locales of `language` (none for an unknown `LANGID`).
    ///
    /// # Errors
    ///
    /// Only for a neutral `language`.
    pub fn query(language: u16) -> Result<Self, LanguageError> {
        let facts = if ResourceLanguage::is_neutral(language) {
            Facts::Thread {
                ui_languages: {
                    let (text, count) = ui_languages(MUI_LANGUAGE_ID)?;
                    parse_languages(&text, count)?
                },
                locale: thread_locale(),
            }
        } else {
            let mut parents = [0; MAX_PARENTS];
            let len = parent_languages(language, &mut parents);
            Facts::Parents { parents, len }
        };
        Ok(Self {
            requested: language,
            facts,
        })
    }

    /// The language choice for a resource lookup.
    #[must_use]
    pub fn language(&self) -> ResourceLanguage<'_> {
        let requested = self.requested;
        match &self.facts {
            Facts::Thread {
                ui_languages,
                locale,
            } => ResourceLanguage::Neutral {
                requested,
                ui_languages,
                thread_locale: *locale,
            },
            Facts::Parents { parents, len } => ResourceLanguage::Specific {
                requested,
                parents: parents.get(..*len).unwrap_or_default(),
            },
        }
    }
}

/// Language names in the order the resource loader probes a module's satellite (MUI) files.
#[derive(Debug)]
pub(crate) struct LanguageNames {
    /// NUL-terminated names; the invariant locale's is empty.
    text: Vec<u16>,
    count: usize,
}

impl LanguageNames {
    /// The thread's UI languages, `zh-CN`, `zh-Hans`, `zh`, `en-US`, `en` for a Chinese UI:
    /// each neutral parent is probed, measured on build 26300.
    pub(crate) fn ui() -> Result<Self, LanguageError> {
        let (text, count) = ui_languages(MUI_LANGUAGE_NAME)?;
        let count = usize::try_from(count).map_err(|_| LanguageError::MalformedUiLanguages)?;
        Ok(Self { text, count })
    }

    /// The name of `language`, then those of its parents, nearest first; `None` when Windows
    /// has no name for `language`.
    pub(crate) fn of(language: u16) -> Option<Self> {
        let mut name = [0; NAME_LEN];
        let mut named = usize::try_from(locale_name(language, &mut name))
            .ok()
            .filter(|&named| named > 0)?;
        let mut chain = Self {
            text: Vec::new(),
            count: 0,
        };
        let mut parent = [0; NAME_LEN];
        for _ in 0..MAX_PARENTS {
            chain
                .text
                .extend_from_slice(name.get(..named).unwrap_or_default());
            chain.count += 1;
            // One is the empty name of the invariant locale, which has no parent.
            match usize::try_from(parent_name(&name, &mut parent)) {
                Ok(found) if found > 1 => named = found,
                _ => break,
            }
            (name, parent) = (parent, name);
        }
        Some(chain)
    }

    /// The installed UI languages, in the order `EnumUILanguages` reports them.
    pub(crate) fn installed() -> Result<Self, LanguageError> {
        let mut names: Vec<Vec<u16>> = Vec::new();
        // SAFETY: the callback receives `names`, which outlives the call.
        let listed = unsafe {
            EnumUILanguagesW(Some(add_name), MUI_LANGUAGE_NAME, (&raw mut names) as isize)
        };
        if listed == 0 {
            return Err(LanguageError::UiLanguages(io::Error::last_os_error()));
        }
        let mut text = Vec::new();
        text.try_reserve_exact(names.iter().map(|name| name.len() + 1).sum())?;
        for name in &names {
            text.extend_from_slice(name);
            text.push(0);
        }
        Ok(Self {
            text,
            count: names.len(),
        })
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &[u16]> {
        self.text.split(|&unit| unit == 0).take(self.count)
    }
}

unsafe extern "system" fn add_name(name: PCWSTR, names: isize) -> BOOL {
    // SAFETY: `installed` passes its list as the parameter.
    let names = unsafe { &mut *(names as *mut Vec<Vec<u16>>) };
    // SAFETY: Windows passes a terminated name, read up to its terminator.
    let len = (0..NAME_LEN)
        .take_while(|&at| unsafe { *name.wrapping_add(at) } != 0)
        .count();
    // SAFETY: as above, the name holds `len` units.
    let units = unsafe { slice::from_raw_parts(name, len) };
    let mut copy = Vec::new();
    if names.try_reserve(1).is_err() || copy.try_reserve_exact(len).is_err() {
        return FALSE;
    }
    copy.extend_from_slice(units);
    names.push(copy);
    TRUE
}

pub(crate) fn language_id(name: &[u16]) -> Option<u16> {
    let mut terminated = [0; NAME_LEN];
    terminated
        .get_mut(..name.len())
        .filter(|_| name.len() < NAME_LEN)?
        .copy_from_slice(name);
    // SAFETY: `terminated` holds the name and at least one terminator after it.
    let lcid = unsafe { LocaleNameToLCID(terminated.as_ptr(), LOCALE_ALLOW_NEUTRAL_NAMES) };
    (lcid != 0).then(|| langid_of(lcid))
}

/// The `LANGID` of an `LCID`, its low word.
fn langid_of(lcid: u32) -> u16 {
    let [lo, hi, ..] = lcid.to_le_bytes();
    u16::from_le_bytes([lo, hi])
}

/// Writes the terminated name of `language` and returns its length with the terminator, zero
/// when Windows has none.
fn locale_name(language: u16, name: &mut [u16; NAME_LEN]) -> i32 {
    // SAFETY: `name` holds `NAME_LEN` writable units.
    unsafe {
        LCIDToLocaleName(
            u32::from(language),
            name.as_mut_ptr(),
            len_i32(name),
            LOCALE_ALLOW_NEUTRAL_NAMES,
        )
    }
}

/// Writes the terminated name of the parent of the locale `name` names and returns its length
/// with the terminator, zero on failure.
fn parent_name(name: &[u16; NAME_LEN], parent: &mut [u16; NAME_LEN]) -> i32 {
    // SAFETY: `name` holds a terminated locale name, and `parent` holds `NAME_LEN` writable
    // units.
    unsafe {
        GetLocaleInfoEx(
            name.as_ptr(),
            LOCALE_SPARENT,
            parent.as_mut_ptr(),
            len_i32(parent),
        )
    }
}

fn len_i32(buffer: &[u16; NAME_LEN]) -> i32 {
    i32::try_from(buffer.len()).unwrap_or_default()
}

/// The list in the form `format` (`MUI_LANGUAGE_ID` or `MUI_LANGUAGE_NAME`) chooses, with the
/// number of languages.
fn ui_languages(format: u32) -> Result<(Vec<u16>, u32), LanguageError> {
    let mut text = Vec::new();
    for _ in 0..ATTEMPTS {
        let (mut count, mut len) = (0, 0);
        // SAFETY: with no buffer and a zero length, the call only writes the number of
        // languages and the length it needs through the two valid pointers.
        let sized = unsafe {
            GetThreadPreferredUILanguages(
                format | UI_FALLBACK,
                &raw mut count,
                ptr::null_mut(),
                &raw mut len,
            )
        };
        if sized == 0 {
            return Err(LanguageError::UiLanguages(io::Error::last_os_error()));
        }
        let units = usize::try_from(len).map_err(|_| LanguageError::OutOfMemory)?;
        text.clear();
        text.try_reserve_exact(units)?;
        text.resize(units, 0);
        // SAFETY: `text` holds `len` writable units, the length passed.
        let read = unsafe {
            GetThreadPreferredUILanguages(
                format | UI_FALLBACK,
                &raw mut count,
                text.as_mut_ptr(),
                &raw mut len,
            )
        };
        if read != 0 {
            return Ok((text, count));
        }
        let error = io::Error::last_os_error();
        let code = error
            .raw_os_error()
            .and_then(|code| u32::try_from(code).ok());
        if code != Some(ERROR_INSUFFICIENT_BUFFER) {
            return Err(LanguageError::UiLanguages(error));
        }
    }
    Err(LanguageError::UiLanguages(io::Error::other(
        "the UI languages kept changing while being read",
    )))
}

/// `text` holds NUL-separated four-digit hexadecimal `LANGID`s and ends at the first empty one.
fn parse_languages(text: &[u16], count: u32) -> Result<Vec<u16>, LanguageError> {
    let mut languages = Vec::new();
    languages.try_reserve_exact(usize::try_from(count).unwrap_or_default())?;
    for name in text
        .split(|&unit| unit == 0)
        .take_while(|name| !name.is_empty())
    {
        languages.push(langid(name).ok_or(LanguageError::MalformedUiLanguages)?);
    }
    Ok(languages)
}

fn langid(text: &[u16]) -> Option<u16> {
    let digits: &[u16; 4] = text.try_into().ok()?;
    digits.iter().try_fold(0, |value: u16, &unit| {
        let digit = char::from_u32(u32::from(unit))?.to_digit(16)?;
        Some(value << 4 | u16::try_from(digit).ok()?)
    })
}

fn thread_locale() -> u16 {
    // SAFETY: GetThreadLocale only reads the calling thread's locale.
    langid_of(unsafe { GetThreadLocale() })
}

/// Nearest parent first. The walk follows names, not identifiers: a parent without an
/// identifier of its own maps to a custom one such as `LOCALE_CUSTOM_UNSPECIFIED` (primary
/// language `LANG_NEUTRAL`), which Windows tries as the last parent, and `LCIDToLocaleName` names
/// it after whichever such locale the process last looked up.
fn parent_languages(language: u16, parents: &mut [u16; MAX_PARENTS]) -> usize {
    let mut name = [0; NAME_LEN];
    let mut parent = [0; NAME_LEN];
    // Zero is a failure and one the empty name of the invariant locale.
    if locale_name(language, &mut name) <= 1 {
        return 0;
    }
    let mut found = 0;
    for slot in parents {
        if parent_name(&name, &mut parent) <= 1 {
            break;
        }
        // SAFETY: `parent` holds the terminated name just written.
        let lcid = unsafe { LocaleNameToLCID(parent.as_ptr(), LOCALE_ALLOW_NEUTRAL_NAMES) };
        if lcid == 0 {
            break;
        }
        *slot = langid_of(lcid);
        found += 1;
        if ResourceLanguage::is_neutral(*slot) {
            break;
        }
        (name, parent) = (parent, name);
    }
    found
}

#[derive(Debug)]
pub enum LanguageError {
    /// Windows did not report the calling thread's UI languages.
    UiLanguages(io::Error),
    /// Windows reported a UI language that is not four hexadecimal digits.
    MalformedUiLanguages,
    /// The UI languages do not fit in memory.
    OutOfMemory,
}

impl fmt::Display for LanguageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UiLanguages(error) => {
                write!(f, "reading the thread's UI languages failed: {error}")
            }
            Self::MalformedUiLanguages => f.write_str("Windows reported a malformed UI language"),
            Self::OutOfMemory => f.write_str("not enough memory for the thread's UI languages"),
        }
    }
}

impl std::error::Error for LanguageError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::UiLanguages(error) => Some(error),
            Self::MalformedUiLanguages | Self::OutOfMemory => None,
        }
    }
}

impl From<TryReserveError> for LanguageError {
    fn from(_: TryReserveError) -> Self {
        Self::OutOfMemory
    }
}
