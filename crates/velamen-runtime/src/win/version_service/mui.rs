//! The satellite (MUI) file whose `VS_VERSION_INFO` replaces a file's for
//! `FILE_VER_GET_LOCALISED`, probed for as the resource loader probes, measured on build 26300.
//!
//! A configuration Windows rejects fails the call. When the configuration lists `RT_VERSION`
//! among the types its satellites hold, Windows takes the first satellite a lookup in a neutral
//! language would probe ([`Probes`]) whose configuration the version functions take, which they
//! check more closely than the loader, then only that satellite's `RT_VERSION`, in its first
//! language. Without a satellite or that resource in it, Windows takes the file's own resource
//! only when the configuration lists `RT_VERSION` among the types the file holds.

use std::ops::Range;

use velamen_pe::{ResourceKey, ResourceLanguage, resource_type};
use velamen_status::Win32Error;
use windows_sys::Win32::Foundation::ERROR_RESOURCE_TYPE_NOT_FOUND;

use super::{Image, code_of, find_version};
use crate::resources::ImageResources;
use crate::win::file_service::FileService;
use crate::win::mui::{Configuration, Name, Neutral, Probes};

/// The satellite whose `RT_VERSION` replaces `main`'s, read into `nt`, with that resource's
/// range; `None` to take `main`'s.
///
/// # Errors
///
/// `ERROR_RESOURCE_TYPE_NOT_FOUND` for a configuration of `main` that Windows rejects or
/// that keeps `RT_VERSION` from `main` when no satellite has it, and the errors of reading
/// the configuration.
pub(super) fn satellite<'n, 's>(
    service: &'s FileService,
    path: &[u16],
    main: &Image<'_, 's>,
    language: ResourceLanguage<'_>,
    nt: &'n mut Vec<u8>,
) -> Result<Option<(Image<'n, 's>, Range<u64>)>, Win32Error> {
    let neutral =
        match Configuration::for_versions(main, language).map_err(|error| code_of(&error))? {
            Configuration::None => return Ok(None),
            Configuration::Rejected => return Err(Win32Error(ERROR_RESOURCE_TYPE_NOT_FOUND)),
            Configuration::Neutral(neutral) => neutral,
        };
    let version = ResourceKey::Id(resource_type::VERSION);
    if neutral
        .in_satellites(main, version)
        .map_err(|error| code_of(&error))?
    {
        let fallback = neutral.fallback(main).map_err(|error| code_of(&error))?;
        if let Some(found) = probe(service, path, &neutral, fallback.as_ref(), language, nt)? {
            return Ok(Some(found));
        }
    }
    if neutral
        .in_main(main, version)
        .map_err(|error| code_of(&error))?
    {
        Ok(None)
    } else {
        Err(Win32Error(ERROR_RESOURCE_TYPE_NOT_FOUND))
    }
}

/// The first satellite of the file at `path` that Windows takes, with its `RT_VERSION`.
fn probe<'n, 's>(
    service: &'s FileService,
    path: &[u16],
    neutral: &Neutral,
    fallback: Option<&Name>,
    language: ResourceLanguage<'_>,
    nt: &'n mut Vec<u8>,
) -> Result<Option<(Image<'n, 's>, Range<u64>)>, Win32Error> {
    // The version functions keep nothing of what they probe.
    let satellite = match Probes::default().satellite(service, path, neutral, fallback, 0, language)
    {
        Ok(satellite) => satellite,
        Err(Win32Error::NOT_ENOUGH_MEMORY) => return Err(Win32Error::NOT_ENOUGH_MEMORY),
        Err(_) => return Ok(None),
    };
    let Ok(image) = ImageResources::read(satellite.file, nt) else {
        return Ok(None);
    };
    Ok(match find_version(&image, ResourceLanguage::First) {
        Ok(Some(range)) => Some((image, range)),
        _ => None,
    })
}
