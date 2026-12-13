//! `EnumResource{Types,Names,Languages}[Ex]` of the handles whose resources the service serves,
//! as Windows enumerates a file on disk and its satellites, measured on build 26300:
//!
//! - Flags 0 search the file (`RESOURCE_ENUM_LN`) and its satellites (`RESOURCE_ENUM_MUI`).
//!   `RESOURCE_ENUM_MODULE_EXACT` alone searches the file as a plain one. Languages with
//!   `RESOURCE_ENUM_MUI_SYSTEM` search the satellites of the installed UI languages alone, as
//!   `RESOURCE_ENUM_MUI` searches every satellite. Unknown flags, `RESOURCE_ENUM_MODULE_EXACT`
//!   with others, and `RESOURCE_ENUM_MUI_SYSTEM` for types, names, and languages with
//!   `RESOURCE_ENUM_MUI` fail with `ERROR_INVALID_PARAMETER`.
//! - A file without a configuration is searched as it is; the satellites alone fail with
//!   `ERROR_MUI_FILE_NOT_FOUND`. So do they for a language-neutral file whose file type does
//!   not have the enumerations look for satellites ([`Neutral::enumerates_satellites`]); the
//!   file itself is searched as language-neutral, without satellites.
//! - A language-neutral file contributes the types its configuration lists for it, and a
//!   satellite those it lists for satellites or, with the file searched, for the file, which
//!   need not hold them; names of a type come from a satellite only where it is listed for
//!   satellites. For the satellites alone, a type it does not list for them fails with
//!   `ERROR_RESOURCE_TYPE_NOT_FOUND` before any satellite is looked for.
//!   Types and names in a neutral language come from the satellite `FindResource` takes, which
//!   is probed as for `FindResource` ([`Probes`]); in another language from that language's
//!   satellite alone ([`mui::exact`]). Languages in a neutral language come from every
//!   satellite ([`mui::every`]), in another language from that language's alone. Each satellite
//!   lists its own language only, where a binary search of its languages finds it, and the file
//!   follows; nothing is kept of the probes.
//! - Without a satellite, the satellites alone fail with `ERROR_MUI_FILE_NOT_FOUND`; with the
//!   file as well, its types then include those listed for satellites, though not their names.
//! - Types and names merge in directory order; languages list the satellites' first, each once.
//!   Nothing found fails with `ERROR_RESOURCE_TYPE_NOT_FOUND`, except a name missing from a type
//!   the satellites alone, a plain file, or a file searched with its type listed for it have:
//!   `ERROR_RESOURCE_NAME_NOT_FOUND`, and a name the satellites alone have without their
//!   language: `ERROR_RESOURCE_LANG_NOT_FOUND`. A file without resources fails with
//!   `ERROR_RESOURCE_DATA_NOT_FOUND`.
//!
//! `RESOURCE_ENUM_VALIDATE`, with any other flags, fails a list of types or names that has a
//! name longer than [`MAX_NAME`] with `ERROR_BAD_EXE_FORMAT` before any callback; names of other
//! levels and types do not count. A list of a language-neutral file's types also ends before
//! the first type of a file searched that the configuration lists for no file searched, and the
//! enumeration fails with `ERROR_MUI_INVALID_RC_CONFIG` once the callbacks saw the types before
//! it, unless one stopped it first ([`Listing`]).
//!
//! [`Probes`]: crate::win::mui::Probes

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::sync::PoisonError;

use velamen_path::eq_ignore_case;
use velamen_pe::{ResourceId, ResourceKey, ResourceLanguage};
use velamen_status::Win32Error;
use windows_sys::Win32::Foundation::{
    ERROR_MUI_FILE_NOT_FOUND, ERROR_MUI_INVALID_RC_CONFIG, ERROR_RESOURCE_DATA_NOT_FOUND,
    ERROR_RESOURCE_LANG_NOT_FOUND, ERROR_RESOURCE_NAME_NOT_FOUND, ERROR_RESOURCE_TYPE_NOT_FOUND,
    HMODULE,
};
use windows_sys::Win32::System::LibraryLoader::{
    RESOURCE_ENUM_LN, RESOURCE_ENUM_MODULE_EXACT, RESOURCE_ENUM_MUI, RESOURCE_ENUM_MUI_SYSTEM,
    RESOURCE_ENUM_VALIDATE,
};

use super::ModuleService;
use super::resources::{Served, upper_key};
use crate::language::{LanguageFallback, LanguageNames};
use crate::resources::ImageResources;
use crate::win::mui::{self, Image, Neutral, Refusal};
use crate::win::outcome::Outcome;

const KNOWN_FLAGS: u32 = RESOURCE_ENUM_LN
    | RESOURCE_ENUM_MUI
    | RESOURCE_ENUM_MUI_SYSTEM
    | RESOURCE_ENUM_VALIDATE
    | RESOURCE_ENUM_MODULE_EXACT;
/// The longest name `RESOURCE_ENUM_VALIDATE` lets an enumeration list (measured: 261 units
/// fail).
const MAX_NAME: usize = 260;

/// The entries an enumeration passes to its callbacks, in order, and the error it fails with
/// once they saw them all (measured: an SDK file whose configuration lists `#99` instead of its
/// `#10` lists `MUI` and `#6`, then fails, for types with `RESOURCE_ENUM_VALIDATE`).
#[derive(Debug)]
pub(crate) struct Listing {
    pub(crate) entries: Vec<ResourceId>,
    pub(crate) end: Option<Win32Error>,
}

impl From<Vec<ResourceId>> for Listing {
    fn from(entries: Vec<ResourceId>) -> Self {
        Self { entries, end: None }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Level<'k> {
    Types,
    /// The names of a type.
    Names(ResourceKey<'k>),
    /// The languages of a type and name.
    Languages(ResourceKey<'k>, ResourceKey<'k>),
}

#[derive(Debug, Clone, Copy)]
enum Scope {
    /// The file as a plain one.
    Exact,
    Search {
        file: bool,
        satellites: bool,
        /// Only the satellites of the installed UI languages.
        installed_only: bool,
    },
}

impl Scope {
    /// `flags` without `RESOURCE_ENUM_VALIDATE`.
    fn of(level: Level<'_>, flags: u32) -> Result<Self, Win32Error> {
        if flags & !KNOWN_FLAGS != 0 {
            return Err(Win32Error::INVALID_PARAMETER);
        }
        if flags & RESOURCE_ENUM_MODULE_EXACT != 0 {
            return if flags == RESOURCE_ENUM_MODULE_EXACT {
                Ok(Self::Exact)
            } else {
                Err(Win32Error::INVALID_PARAMETER)
            };
        }
        if flags & RESOURCE_ENUM_MUI_SYSTEM != 0 {
            return match level {
                Level::Languages(..) if flags & RESOURCE_ENUM_MUI == 0 => Ok(Self::Search {
                    file: flags & RESOURCE_ENUM_LN != 0,
                    satellites: true,
                    installed_only: true,
                }),
                _ => Err(Win32Error::INVALID_PARAMETER),
            };
        }
        let flags = if flags == 0 {
            RESOURCE_ENUM_LN | RESOURCE_ENUM_MUI
        } else {
            flags
        };
        Ok(Self::Search {
            file: flags & RESOURCE_ENUM_LN != 0,
            satellites: flags & RESOURCE_ENUM_MUI != 0,
            installed_only: false,
        })
    }
}

fn malformed<T>(_: T) -> Win32Error {
    Win32Error::BAD_EXE_FORMAT
}

fn ids(
    image: &Image<'_, '_>,
    path: &[ResourceKey<'_>],
) -> Result<Option<Vec<ResourceId>>, Win32Error> {
    image.ids(path).map_err(malformed)
}

/// The languages among `ids`: Windows takes no named language entry.
fn languages(ids: Vec<ResourceId>) -> impl Iterator<Item = ResourceId> {
    ids.into_iter().filter(|id| matches!(id, ResourceId::Id(_)))
}

/// Whether `language` is among `ids` as the loader finds it: by a binary search of the
/// identifiers, which assumes them sorted (measured: a satellite of de-DE whose languages are
/// 0x409 then 0x407 does not have 0x407, one whose languages are 0x407 then 0x409 has it).
fn has_language(ids: &[ResourceId], language: u16) -> bool {
    let ids: Vec<u16> = ids
        .iter()
        .filter_map(|id| match id {
            ResourceId::Id(id) => Some(*id),
            ResourceId::Name(_) => None,
        })
        .collect();
    let (mut low, mut high) = (0, ids.len());
    while low < high {
        let middle = low + (high - low - 1) / 2;
        match ids.get(middle).map(|id| id.cmp(&language)) {
            Some(Ordering::Equal) => return true,
            Some(Ordering::Greater) => high = middle,
            _ => low = middle + 1,
        }
    }
    false
}

impl ModuleService {
    /// What `EnumResource*Ex(handle, level, flags, language)` lists, in its order.
    pub(crate) fn enumerate(
        &self,
        handle: HMODULE,
        level: Level<'_>,
        flags: u32,
        language: u16,
    ) -> Outcome<Listing, Win32Error> {
        let Some(served) = self.served(handle) else {
            return Outcome::PassThrough;
        };
        let scope = match Scope::of(level, flags & !RESOURCE_ENUM_VALIDATE) {
            Ok(scope) => scope,
            Err(error) => return Outcome::Fail(error),
        };
        let mut nt = Vec::new();
        let Some(Ok(main)) = mui::open(self.images.files, &served.path)
            .map(|file| ImageResources::read(file, &mut nt))
        else {
            return served.unreadable();
        };
        let (kind, name) = match level {
            Level::Types => (None, None),
            Level::Names(kind) => (Some(upper_key(kind)), None),
            Level::Languages(kind, name) => (Some(upper_key(kind)), Some(upper_key(name))),
        };
        let level = match (&kind, &name) {
            (Some(kind), Some(name)) => Level::Languages(kind.as_key(), name.as_key()),
            (Some(kind), None) => Level::Names(kind.as_key()),
            _ => Level::Types,
        };
        let validate = flags & RESOURCE_ENUM_VALIDATE != 0;
        let too_long =
            |id: &ResourceId| matches!(id, ResourceId::Name(name) if name.len() > MAX_NAME);
        match self.list(&served, &main, scope, level, (language, validate)) {
            Ok(listing) if validate && listing.entries.iter().any(too_long) => {
                Outcome::Fail(Win32Error::BAD_EXE_FORMAT)
            }
            Ok(listing) => Outcome::Done(listing),
            Err(error) => Outcome::Fail(error),
        }
    }

    fn list(
        &self,
        served: &Served,
        main: &Image<'_, 'static>,
        scope: Scope,
        level: Level<'_>,
        (language, validate): (u16, bool),
    ) -> Result<Listing, Win32Error> {
        if !main.has_resources() {
            return Err(Win32Error(ERROR_RESOURCE_DATA_NOT_FOUND));
        }
        let config = LanguageFallback::query(0).map_err(|_| Win32Error::NOT_ENOUGH_MEMORY)?;
        let neutral = match scope {
            Scope::Exact => None,
            Scope::Search { .. } => {
                Neutral::for_resources(main, config.language()).map_err(malformed)?
            }
        };
        match (scope, neutral) {
            (
                Scope::Search {
                    file,
                    satellites,
                    installed_only,
                },
                Some(neutral),
            ) if file || neutral.enumerates_satellites() => Search {
                service: self,
                served,
                main,
                neutral: &neutral,
                config: &config,
                language,
                file,
                satellites,
                installed_only,
            }
            .list(level, validate),
            (Scope::Search { file: false, .. }, _) => Err(Win32Error(ERROR_MUI_FILE_NOT_FOUND)),
            _ => plain(main, level).map(Listing::from),
        }
    }
}

fn plain(main: &Image<'_, '_>, level: Level<'_>) -> Result<Vec<ResourceId>, Win32Error> {
    match level {
        Level::Types => Ok(ids(main, &[])?.unwrap_or_default()),
        Level::Names(kind) => ids(main, &[kind])?.ok_or(Win32Error(ERROR_RESOURCE_TYPE_NOT_FOUND)),
        Level::Languages(kind, name) => match ids(main, &[kind, name])? {
            Some(found) => Ok(languages(found).collect()),
            None if ids(main, &[kind])?.is_some() => Err(Win32Error(ERROR_RESOURCE_NAME_NOT_FOUND)),
            None => Err(Win32Error(ERROR_RESOURCE_TYPE_NOT_FOUND)),
        },
    }
}

/// An enumeration of a language-neutral file and its satellites.
struct Search<'a> {
    service: &'a ModuleService,
    served: &'a Served,
    main: &'a Image<'a, 'static>,
    neutral: &'a Neutral,
    /// The fallback for a neutral language, in which configurations are found.
    config: &'a LanguageFallback,
    language: u16,
    file: bool,
    satellites: bool,
    installed_only: bool,
}

impl Search<'_> {
    fn list(&self, level: Level<'_>, validate: bool) -> Result<Listing, Win32Error> {
        match level {
            Level::Types => self.types(validate),
            Level::Names(kind) => self.names(kind).map(Listing::from),
            Level::Languages(kind, name) => self.languages(kind, name).map(Listing::from),
        }
    }

    fn in_main(&self, kind: ResourceKey<'_>) -> Result<bool, Win32Error> {
        self.neutral
            .lists_for_main(self.main, kind)
            .map_err(malformed)
    }

    fn in_satellites(&self, kind: ResourceKey<'_>) -> Result<bool, Win32Error> {
        self.neutral
            .in_satellites(self.main, kind)
            .map_err(malformed)
    }

    /// The satellite a type or name enumeration reads, passed to `read`; `None` when there is
    /// none, which fails for the satellites alone.
    fn with_satellite<T>(
        &self,
        read: impl FnOnce(Option<&Image<'_, 'static>>) -> Result<T, Win32Error>,
    ) -> Result<T, Win32Error> {
        let files = self.service.images.files;
        let path = &self.served.path;
        let satellite = if !self.neutral.enumerates_satellites() {
            None
        } else if ResourceLanguage::is_neutral(self.language) {
            let fallback = self.neutral.fallback(self.main).map_err(malformed)?;
            let taken = self
                .served
                .probes
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .satellite(
                    files,
                    path,
                    self.neutral,
                    fallback.as_ref(),
                    self.language,
                    self.config.language(),
                );
            match taken {
                Ok(satellite) => Some(satellite),
                Err(Win32Error::NOT_ENOUGH_MEMORY) => return Err(Win32Error::NOT_ENOUGH_MEMORY),
                // The enumeration reports any probe that failed as a missing satellite.
                Err(_) => None,
            }
        } else {
            self.exact().ok()
        };
        let Some(satellite) = satellite else {
            return if self.file {
                read(None)
            } else {
                Err(Win32Error(ERROR_MUI_FILE_NOT_FOUND))
            };
        };
        let mut nt = Vec::new();
        let image = ImageResources::read(satellite.file, &mut nt).map_err(malformed)?;
        read(Some(&image))
    }

    /// With `validate`, the list ends before the first type it leaves out as listed for no file
    /// searched.
    fn types(&self, validate: bool) -> Result<Listing, Win32Error> {
        let read = |satellite: Option<&Image<'_, 'static>>| {
            let mut types = BTreeSet::new();
            let mut unlisted = BTreeSet::new();
            if self.file {
                // Without a satellite, the file stands in for the types listed for them.
                let instead = self.satellites && satellite.is_none();
                for kind in ids(self.main, &[])?.unwrap_or_default() {
                    let in_satellites = self.in_satellites(kind.key())?;
                    if self.in_main(kind.key())? || (instead && in_satellites) {
                        types.insert(kind);
                    } else if !(self.satellites && in_satellites) {
                        unlisted.insert(kind);
                    }
                }
            }
            if let Some(satellite) = satellite {
                for kind in ids(satellite, &[])?.unwrap_or_default() {
                    let main = self.file && self.in_main(kind.key())?;
                    if main || self.in_satellites(kind.key())? {
                        types.insert(kind);
                    } else {
                        unlisted.insert(kind);
                    }
                }
            }
            Ok(match unlisted.pop_first().filter(|_| validate) {
                Some(unlisted) => Listing {
                    entries: types
                        .into_iter()
                        .take_while(|kind| *kind < unlisted)
                        .collect(),
                    end: Some(Win32Error(ERROR_MUI_INVALID_RC_CONFIG)),
                },
                None => Listing::from(types.into_iter().collect::<Vec<_>>()),
            })
        };
        if self.satellites {
            self.with_satellite(read)
        } else {
            read(None)
        }
    }

    fn names(&self, kind: ResourceKey<'_>) -> Result<Vec<ResourceId>, Win32Error> {
        let satellite_type = self.in_satellites(kind)?;
        if !self.file && !satellite_type {
            return Err(Win32Error(ERROR_RESOURCE_TYPE_NOT_FOUND));
        }
        let mut names = BTreeSet::new();
        if self.file && self.in_main(kind)? {
            names.extend(ids(self.main, &[kind])?.unwrap_or_default());
        }
        if self.satellites && satellite_type {
            self.with_satellite(|satellite| {
                if let Some(satellite) = satellite {
                    names.extend(ids(satellite, &[kind])?.unwrap_or_default());
                }
                Ok(())
            })?;
        }
        if names.is_empty() {
            return Err(Win32Error(ERROR_RESOURCE_TYPE_NOT_FOUND));
        }
        Ok(names.into_iter().collect())
    }

    fn languages(
        &self,
        kind: ResourceKey<'_>,
        name: ResourceKey<'_>,
    ) -> Result<Vec<ResourceId>, Win32Error> {
        let satellite_type = self.in_satellites(kind)?;
        if !self.file && !satellite_type {
            return Err(Win32Error(ERROR_RESOURCE_TYPE_NOT_FOUND));
        }
        if !self.satellites {
            return if self.in_main(kind)? {
                plain(self.main, Level::Languages(kind, name))
            } else {
                Err(Win32Error(ERROR_RESOURCE_TYPE_NOT_FOUND))
            };
        }
        let mut found: Vec<ResourceId> = Vec::new();
        let (mut has_type, mut has_name, mut refused) = (false, false, false);
        let mut main_type = false;
        if satellite_type && self.neutral.enumerates_satellites() {
            let satellites = if ResourceLanguage::is_neutral(self.language) {
                let every = mui::every(
                    self.service.images.files,
                    &self.served.path,
                    self.neutral,
                    self.config.language(),
                    self.installed_only,
                )?;
                refused = every.refused;
                every.satellites
            } else {
                match self.exact() {
                    Ok(satellite) => vec![(self.language, satellite)],
                    Err(refusal) => {
                        refused = refusal == Refusal::Rejected;
                        Vec::new()
                    }
                }
            };
            if satellites.is_empty() && !self.file {
                return Err(Win32Error(ERROR_MUI_FILE_NOT_FOUND));
            }
            for (language, satellite) in satellites {
                let mut nt = Vec::new();
                let image = ImageResources::read(satellite.file, &mut nt).map_err(malformed)?;
                has_type |= ids(&image, &[kind])?.is_some();
                let Some(listed) = ids(&image, &[kind, name])? else {
                    continue;
                };
                has_name = true;
                if has_language(&listed, language) {
                    found.push(ResourceId::Id(language));
                }
            }
        }
        if self.file && self.in_main(kind)? {
            main_type = ids(self.main, &[kind])?.is_some();
            for language in languages(ids(self.main, &[kind, name])?.unwrap_or_default()) {
                if !found.contains(&language) {
                    found.push(language);
                }
            }
        }
        if found.is_empty() {
            return Err(Win32Error(match (self.file, refused, has_type, has_name) {
                _ if main_type => ERROR_RESOURCE_NAME_NOT_FOUND,
                (false, true, ..) => ERROR_MUI_FILE_NOT_FOUND,
                (false, false, _, true) => ERROR_RESOURCE_LANG_NOT_FOUND,
                (false, false, true, false) => ERROR_RESOURCE_NAME_NOT_FOUND,
                _ => ERROR_RESOURCE_TYPE_NOT_FOUND,
            }));
        }
        Ok(found)
    }

    /// The satellite of the language asked for alone; none of a language not installed where
    /// only those count.
    fn exact(&self) -> Result<mui::Satellite<'static>, Refusal> {
        let names = LanguageNames::of(self.language).ok_or(Refusal::Absent)?;
        let name = names.iter().next().ok_or(Refusal::Absent)?;
        if self.installed_only {
            let installed = LanguageNames::installed().map_err(|_| Refusal::Absent)?;
            if !installed.iter().any(|known| eq_ignore_case(known, name)) {
                return Err(Refusal::Absent);
            }
        }
        mui::exact(
            self.service.images.files,
            &self.served.path,
            self.neutral,
            name,
            self.config.language(),
        )
    }
}
