//! Which satellite a resource lookup takes, and what the loader keeps of the satellites it
//! probed for one module, measured on build 26300.
//!
//! A lookup in a neutral language probes the UI languages, then the ultimate fallback; one in
//! another language probes that language, then its parents. It takes the first satellite
//! Windows accepts. Windows probes each language once per module and keeps what it found: a
//! lookup without a satellite fails with `ERROR_MUI_FILE_NOT_FOUND` when the last language it
//! probed was new, with `ERROR_MUI_FILE_NOT_LOADED` when Windows had probed it before, and
//! with `ERROR_INVALID_PARAMETER` for a new language that has no name.
//!
//! The enumerations probe without keeping anything: in a particular language that language
//! alone ([`exact`]), and the languages of a resource every satellite ([`every`]): first those
//! of the installed UI languages, then the others in directory order. The thread's and the
//! process's UI languages play no part there (measured with satellites of eight languages and
//! zh-CN and en-US installed).

use std::sync::Arc;

use velamen_path::eq_ignore_case;
#[cfg(target_arch = "x86_64")]
use velamen_path::full_path;
use velamen_pe::ResourceLanguage;
use velamen_status::Win32Error;
use windows_sys::Win32::Foundation::{ERROR_MUI_FILE_NOT_FOUND, ERROR_MUI_FILE_NOT_LOADED};

#[cfg(target_arch = "x86_64")]
use super::paths::subdirectories;
use super::{Name, Neutral, Refusal, ResourceFile, open, satellite_path};
use crate::language::LanguageNames;
#[cfg(target_arch = "x86_64")]
use crate::language::language_id;
use crate::win::file_service::FileService;
#[cfg(target_arch = "x86_64")]
use crate::win::file_service::WindowsDirectories;

pub(crate) struct Satellite<'s> {
    /// Where it is in the merged view.
    pub(crate) path: Arc<[u16]>,
    pub(crate) file: ResourceFile<'s>,
}

/// The languages probed for one module, with the satellite taken for each.
#[derive(Debug, Default)]
pub(crate) struct Probes {
    probed: Vec<(Probe, Option<Arc<[u16]>>)>,
}

#[derive(Debug, PartialEq, Eq)]
enum Probe {
    Name(Vec<u16>),
    /// A `LANGID` Windows has no name for.
    Unnamed(u16),
}

impl Probes {
    /// The satellite of the language-neutral file at `path` that a lookup in `requested`
    /// takes. `fallback` is the configuration's ultimate fallback in a satellite; satellite
    /// configurations are found in the language `language` chooses.
    ///
    /// # Errors
    ///
    /// The loader's errors when no satellite is taken, as the module documentation describes.
    pub(crate) fn satellite<'s>(
        &mut self,
        service: &'s FileService,
        path: &[u16],
        neutral: &Neutral,
        fallback: Option<&Name>,
        requested: u16,
        language: ResourceLanguage<'_>,
    ) -> Result<Satellite<'s>, Win32Error> {
        let (names, fallback) = if ResourceLanguage::is_neutral(requested) {
            let names = LanguageNames::ui().map_err(|_| Win32Error::NOT_ENOUGH_MEMORY)?;
            (names, fallback)
        } else if let Some(names) = LanguageNames::of(requested) {
            (names, None)
        } else {
            return Err(self.unnamed(requested));
        };
        let mut failure = Win32Error(ERROR_MUI_FILE_NOT_FOUND);
        for name in names.iter().chain(fallback.map(Name::as_units)) {
            let known = self.probed.iter().find(|(probe, _)| match probe {
                Probe::Name(probed) => eq_ignore_case(probed, name),
                Probe::Unnamed(_) => false,
            });
            if let Some((_, known)) = known {
                let Some(path) = known else {
                    failure = Win32Error(ERROR_MUI_FILE_NOT_LOADED);
                    continue;
                };
                // Windows keeps the satellite mapped; one that is gone since fails.
                let file = open(service, path).ok_or(Win32Error(ERROR_MUI_FILE_NOT_LOADED))?;
                return Ok(Satellite {
                    path: Arc::clone(path),
                    file,
                });
            }
            let taken = exact(service, path, neutral, name, language).ok();
            self.probed.push((
                Probe::Name(name.to_vec()),
                taken.as_ref().map(|taken| Arc::clone(&taken.path)),
            ));
            match taken {
                Some(taken) => return Ok(taken),
                None => failure = Win32Error(ERROR_MUI_FILE_NOT_FOUND),
            }
        }
        Err(failure)
    }

    fn unnamed(&mut self, language: u16) -> Win32Error {
        let probe = Probe::Unnamed(language);
        if self.probed.iter().any(|(probed, _)| *probed == probe) {
            return Win32Error(ERROR_MUI_FILE_NOT_LOADED);
        }
        self.probed.push((probe, None));
        Win32Error::INVALID_PARAMETER
    }
}

#[cfg(target_arch = "x86_64")]
const EN_US: u16 = 0x0409;

/// The satellites [`every`] takes, each with its language.
#[cfg(target_arch = "x86_64")]
pub(crate) struct Every<'s> {
    pub(crate) satellites: Vec<(u16, Satellite<'s>)>,
    /// Whether a file was refused before the first satellite: an enumeration that then lists
    /// nothing fails with `ERROR_MUI_FILE_NOT_FOUND` (measured).
    pub(crate) refused: bool,
}

/// Every satellite of the file at `path`: those of the installed UI languages, in the order
/// [`LanguageNames::installed`] has them, then, unless `installed_only`, those of the other
/// subdirectories that name a locale, in directory order.
#[cfg(target_arch = "x86_64")]
pub(crate) fn every<'s>(
    service: &'s FileService,
    path: &[u16],
    neutral: &Neutral,
    language: ResourceLanguage<'_>,
    installed_only: bool,
) -> Result<Every<'s>, Win32Error> {
    let installed = LanguageNames::installed().map_err(|_| Win32Error::NOT_ENOUGH_MEMORY)?;
    let mut every = Every {
        satellites: Vec::new(),
        refused: false,
    };
    // Only a satellite of an installed language refused counts, and not one of en-US (measured
    // with zh-CN and en-US installed, whichever the UI language, and on Windows Server 2025 with
    // en-US alone).
    let mut take = |name: &[u16], installed: bool| {
        let Some(id) = language_id(name) else {
            return;
        };
        if every.satellites.iter().any(|&(known, _)| known == id) {
            return;
        }
        match exact(service, path, neutral, name, language) {
            Ok(satellite) => every.satellites.push((id, satellite)),
            Err(refusal) => {
                every.refused |= installed && id != EN_US && refusal == Refusal::Rejected;
            }
        }
    };
    for name in installed.iter() {
        take(name, true);
    }
    if !installed_only
        && let Some(directory) = full_path(path, &WindowsDirectories::new())
            .ok()
            .and_then(|full| full.parent())
    {
        for name in subdirectories(service, directory.as_units()) {
            take(&name, false);
        }
    }
    Ok(every)
}

/// The satellite at `<name>\<file>.mui` beside the file at `path`, when Windows takes it for
/// the language named `name`.
pub(crate) fn exact<'s>(
    service: &'s FileService,
    path: &[u16],
    neutral: &Neutral,
    name: &[u16],
    language: ResourceLanguage<'_>,
) -> Result<Satellite<'s>, Refusal> {
    let candidate = satellite_path(path, name).ok_or(Refusal::Absent)?;
    let file = neutral.satellite(service, &candidate, name, language)?;
    Ok(Satellite {
        path: candidate.into(),
        file,
    })
}
