//! Where `RtlGetFileMUIPath` finds the language-specific files of a file, measured on build
//! 26300.
//!
//! The call goes through one list of languages and reports the next language whose file exists,
//! as a file or a directory, in the merged view: `<language>\<file>.mui` beside a
//! language-neutral file, `<language>\<file>` beside any other. It reads neither the files it
//! reports nor their configurations. A file is language-neutral when it has a resource
//! configuration, valid or not; `MUI_LANG_NEUTRAL_PE_FILE` and `MUI_NON_LANG_NEUTRAL_FILE` choose
//! the form instead.
//!
//! The list is the thread's UI languages by default, the installed UI languages with
//! `MUI_USE_INSTALLED_LANGUAGES`, and the subdirectories that name a locale, in directory order,
//! with `MUI_USE_SEARCH_ALL_LANGUAGES`, where an enumeration starts with the language the caller
//! names alone, and goes on after it only when its file exists. The enumerator holds the
//! position of the next language under a tag random per process; its encoding is this module's,
//! which callers do not read. A value it did not issue fails with `STATUS_INVALID_PARAMETER_MIX`
//! and changes nothing, as Windows rejects values it did not issue (measured: 1 and
//! `0x12345678`).

use std::ffi::OsString;
use std::hash::{BuildHasher, RandomState};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::sync::LazyLock;

use velamen_path::units::STAR;
use velamen_path::{MAX_COMPONENT_UNITS, compare_ignore_case, eq_ignore_case, full_path, join};
use velamen_vfs::Verdict;
use windows_sys::Win32::Foundation::{STATUS_INVALID_PARAMETER_MIX, STATUS_NO_MEMORY};
use windows_sys::Win32::Globalization::{
    MUI_LANG_NEUTRAL_PE_FILE, MUI_LANGUAGE_ID, MUI_LANGUAGE_NAME, MUI_NON_LANG_NEUTRAL_FILE,
    MUI_USE_INSTALLED_LANGUAGES, MUI_USE_SEARCH_ALL_LANGUAGES, MUI_USER_PREFERRED_UI_LANGUAGES,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FindExInfoBasic};
use windows_sys::core::NTSTATUS;

use super::{SATELLITE_SUFFIX, has_configuration};
use crate::language::{LanguageNames, language_id};
use crate::win::file_service::{FileService, WindowsDirectories};
use crate::win::outcome::Outcome;
use crate::win::query::meta;
use crate::win::sys;

const FORMATS: u32 = MUI_LANGUAGE_ID | MUI_LANGUAGE_NAME;
/// `LOCALE_CUSTOM_UNSPECIFIED`, the `LANGID` of a well-formed name Windows does not know.
const UNKNOWN: u16 = 0x1000;
const LISTS: u32 =
    MUI_USER_PREFERRED_UI_LANGUAGES | MUI_USE_INSTALLED_LANGUAGES | MUI_USE_SEARCH_ALL_LANGUAGES;
const FORMS: u32 = MUI_LANG_NEUTRAL_PE_FILE | MUI_NON_LANG_NEUTRAL_FILE;
/// The low half of an enumerator, which holds the position.
const POSITION: u64 = 0xFFFF_FFFF;

/// The high half of every enumerator this module issues, never zero.
static TAG: LazyLock<u64> = LazyLock::new(|| (RandomState::new().hash_one(()) | 1) << 32);

pub(crate) struct Next {
    /// The language, in the form the flags choose, and the path of its file; `None` past the
    /// last.
    pub(crate) found: Option<(Vec<u16>, Vec<u16>)>,
    pub(crate) enumerator: u64,
}

/// The next file of the file at `path` after `enumerator`; `named` is the language the caller
/// names. Windows answers for flags it rejects and for a file whose directory the package does
/// not hold, where no file of the package can be.
pub(crate) fn next(
    service: &FileService,
    flags: u32,
    path: &[u16],
    named: Option<&[u16]>,
    enumerator: u64,
) -> Outcome<Next, NTSTATUS> {
    if flags & FORMATS == FORMATS || (flags & LISTS).count_ones() > 1 || flags & FORMS == FORMS {
        return Outcome::PassThrough;
    }
    let Ok(full) = full_path(path, &WindowsDirectories::new()) else {
        return Outcome::PassThrough;
    };
    let (Some(directory), Some(name)) = (full.parent(), full.components().last()) else {
        return Outcome::PassThrough;
    };
    let directory = directory.as_units();
    if matches!(service.resolve(directory), Verdict::PassThrough) {
        return Outcome::PassThrough;
    }
    let resumed = match enumerator {
        0 => None,
        enumerator => match resume(enumerator) {
            Some(at) => Some(at),
            None => return Outcome::Fail(STATUS_INVALID_PARAMETER_MIX),
        },
    };
    let neutral = match flags & FORMS {
        MUI_LANG_NEUTRAL_PE_FILE => true,
        MUI_NON_LANG_NEUTRAL_FILE => false,
        _ => has_configuration(service, full.as_units()),
    };
    let file = if neutral {
        [name, &SATELLITE_SUFFIX].concat()
    } else {
        name.to_vec()
    };
    let languages = match flags & LISTS {
        MUI_USE_INSTALLED_LANGUAGES => LanguageNames::installed().map(|names| by_name(&names)),
        MUI_USE_SEARCH_ALL_LANGUAGES => Ok(subdirectories(service, directory)),
        _ => LanguageNames::ui().map(|names| owned(&names)),
    };
    let Ok(languages) = languages else {
        return Outcome::Fail(STATUS_NO_MEMORY);
    };
    let by_id = flags & MUI_LANGUAGE_ID != 0;
    // A named language is taken alone: without its file the enumeration ends.
    let (start, count) = match (resumed, named) {
        (Some(start), _) => (start, usize::MAX),
        (None, Some(named)) if flags & MUI_USE_SEARCH_ALL_LANGUAGES != 0 => {
            start_at(&languages, named, by_id).map_or((0, usize::MAX), |start| (start, 1))
        }
        (None, _) => (0, usize::MAX),
    };
    let found = languages
        .iter()
        .enumerate()
        .skip(start)
        .take(count)
        .find_map(|(at, language)| {
            let candidate = join(&join(directory, language), &file);
            exists(service, &candidate).then_some((at, language, candidate))
        });
    Outcome::Done(match found {
        Some((at, language, candidate)) => {
            let language = if by_id {
                let id = language_id(language).unwrap_or_default();
                format!("{id:04X}").encode_utf16().collect()
            } else {
                language.clone()
            };
            Next {
                found: Some((language, candidate)),
                enumerator: issue(at + 1),
            }
        }
        None => Next {
            found: None,
            enumerator: issue(languages.len()),
        },
    })
}

/// The `LANGID` of a locale Windows knows; it lists no subdirectory and starts at no language
/// it does not know, such as `zz-ZZ`, which maps to `LOCALE_CUSTOM_UNSPECIFIED`.
fn known(name: &[u16]) -> Option<u16> {
    language_id(name).filter(|&id| id != UNKNOWN)
}

fn owned(names: &LanguageNames) -> Vec<Vec<u16>> {
    names.iter().map(<[u16]>::to_vec).collect()
}

/// The installed languages ordered by name, as the call listed `en-US` and `zh-CN`, which
/// `EnumUILanguages` reports the other way round. Which order Windows follows is unknown: the
/// name order is an approximation that fits this one measurement.
fn by_name(names: &LanguageNames) -> Vec<Vec<u16>> {
    let mut names = owned(names);
    names.sort_by(|a, b| compare_ignore_case(a, b));
    names
}

fn issue(next: usize) -> u64 {
    *TAG | u64::try_from(next).map_or(POSITION, |next| next.min(POSITION))
}

fn resume(enumerator: u64) -> Option<usize> {
    (enumerator & !POSITION == *TAG)
        .then(|| usize::try_from(enumerator & POSITION).unwrap_or(usize::MAX))
}

/// Where in the subdirectories the language the caller names is, past them when none has its
/// name; `None` for a name that is no language's, which does not count.
fn start_at(languages: &[Vec<u16>], named: &[u16], by_id: bool) -> Option<usize> {
    let position = if by_id {
        let named = hexadecimal(named)?;
        languages
            .iter()
            .position(|language| language_id(language) == Some(named))
    } else {
        known(named)?;
        languages
            .iter()
            .position(|language| eq_ignore_case(language, named))
    };
    Some(position.unwrap_or(languages.len()))
}

/// The `LANGID` that hexadecimal digits spell, such as `0804` or `804`.
fn hexadecimal(units: &[u16]) -> Option<u16> {
    units.iter().try_fold(0_u16, |value, &unit| {
        let digit = char::from_u32(u32::from(unit))?.to_digit(16)?;
        value
            .checked_mul(16)?
            .checked_add(u16::try_from(digit).ok()?)
    })
}

/// The subdirectories of `directory` in the merged view that name a locale, in the order
/// a listing has them.
pub(crate) fn subdirectories(service: &FileService, directory: &[u16]) -> Vec<Vec<u16>> {
    let pattern = join(directory, &[STAR]);
    let mut search = match service.plan_find(&pattern, FindExInfoBasic, 0) {
        Outcome::Done(search) => search,
        Outcome::PassThrough => return disk_subdirectories(directory),
        Outcome::Fail(_) => return Vec::new(),
    };
    let mut names = Vec::new();
    let mut buffer = [0; MAX_COMPONENT_UNITS];
    while let Some(item) = search.peek() {
        let meta = meta(&item, &mut buffer);
        if meta.attributes & FILE_ATTRIBUTE_DIRECTORY != 0 && known(meta.name).is_some() {
            names.push(meta.name.to_vec());
        }
        search.advance();
    }
    names
}

fn disk_subdirectories(directory: &[u16]) -> Vec<Vec<u16>> {
    let Ok(entries) = sys::scoped(|| std::fs::read_dir(OsString::from_wide(directory))) else {
        return Vec::new();
    };
    sys::scoped(|| {
        entries
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .map(|entry| entry.file_name().encode_wide().collect::<Vec<u16>>())
            .filter(|name| known(name).is_some())
            .collect()
    })
}

fn exists(service: &FileService, path: &[u16]) -> bool {
    service.exists(path, false).unwrap_or_else(|| {
        let path = OsString::from_wide(path);
        sys::scoped(|| std::fs::exists(path).unwrap_or(false))
    })
}
