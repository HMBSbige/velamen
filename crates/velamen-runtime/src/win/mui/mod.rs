//! Language-neutral files and their satellites (MUI), as the resource loader reads them,
//! measured on build 26300.
//!
//! A file without a resource configuration (resource `MUI` 1) has no satellites. A file whose
//! configuration Windows accepts is language-neutral: its satellites hold the resources of the
//! types the configuration lists for them, at `<language>\<file>.mui` beside it, in the merged
//! view. Windows takes a satellite whose configuration carries the file's checksum and
//! names the language probed, compared ignoring case. The resource loader asks nothing else of
//! it but the signature; the version functions also check its size, version and file type
//! ([`Reader`]).

mod disk;
pub(crate) mod paths;
mod probes;

use std::fs::File;
use std::ops::Range;

use velamen_path::units::ascii;
use velamen_path::{eq_ignore_case, full_path, join};
use velamen_pe::{ResourceKey, ResourceLanguage};
use velamen_vfs::{Target, Verdict};

pub(crate) use self::disk::{DiskFile, DiskView};
pub(crate) use self::probes::Probes;
#[cfg(target_arch = "x86_64")]
pub(crate) use self::probes::{Satellite, every, exact};
use crate::LanguageFallback;
use crate::language::NAME_LEN;
use crate::resources::{EntryBytes, ImageFile, ImageResources, ResourceError};
use crate::win::file_service::{FileService, WindowsDirectories};

const CONFIG_KIND: [u16; 3] = ascii(b"MUI");
const CONFIG_NAME: u16 = 1;
const SATELLITE_SUFFIX: [u16; 4] = ascii(b".mui");

const SIGNATURE: u32 = 0xFECD_FECD;
const VERSION: u32 = 0x1_0000;
/// The `dwFileType`s the version functions take for a language-neutral file: those the SDK's
/// resource compiler writes for a system's (0x11) and an application's (0x21) file and for
/// their satellites (measured: 0x01, 0x02, 0x10, 0x13, 0x20, 0x23, 0x31, 0x41 and 0x121 are
/// rejected).
const MAIN_FILES: [u32; 4] = [0x11, 0x12, 0x21, 0x22];
/// The `dwFileType`s the version functions take for a satellite, a system's and an
/// application's (measured: 0x02, 0x10, 0x11, 0x13, 0x14, 0x20, 0x21, 0x24, 0x32 and 0x42 are
/// rejected).
const SATELLITE_FILES: [u32; 2] = [0x12, 0x22];
/// `dwUltimateFallbackLocation`: in the file itself or in a satellite; Windows rejects other
/// values.
const FALLBACK_INTERNAL: u32 = 1;
const FALLBACK_EXTERNAL: u32 = 2;

/// The fields through the fallback language's offset and size.
const HEADER_LEN: usize = 0x84;
const SIZE_FIELD: usize = 0x04;
const VERSION_FIELD: usize = 0x08;
const FILE_TYPE_FIELD: usize = 0x10;
const FALLBACK_LOCATION_FIELD: usize = 0x18;
const CHECKSUM_FIELD: Range<usize> = 0x2C..0x3C;
/// Offsets and sizes of the lists of resource types the file and its satellites hold: named
/// types as terminated names, then numbered ones as `DWORD`s.
const MAIN_TYPES_FIELDS: (usize, usize) = (0x54, 0x5C);
const SATELLITE_TYPES_FIELDS: (usize, usize) = (0x64, 0x6C);
/// Offset of a satellite's language name.
const LANGUAGE_FIELD: usize = 0x74;
const FALLBACK_LANGUAGE_FIELD: usize = 0x7C;

/// A file whose resources are read: a package file, or one on disk by its path or through a
/// caller's handle.
pub(crate) enum ResourceFile<'s> {
    Package(EntryBytes<'s, File>),
    Disk(DiskFile),
    View(DiskView),
}

impl ImageFile for ResourceFile<'_> {
    fn size(&self) -> u64 {
        match self {
            Self::Package(file) => file.size(),
            Self::Disk(file) => file.size(),
            Self::View(view) => view.size(),
        }
    }

    fn fill(&self, offset: u64, buf: &mut [u8]) -> Result<(), ResourceError> {
        match self {
            Self::Package(file) => file.fill(offset, buf),
            Self::Disk(file) => file.fill(offset, buf),
            Self::View(view) => view.fill(offset, buf),
        }
    }
}

pub(crate) type Image<'n, 's> = ImageResources<'n, ResourceFile<'s>>;

pub(crate) fn open<'s>(service: &'s FileService, path: &[u16]) -> Option<ResourceFile<'s>> {
    match service.resolve(path) {
        Verdict::Package(Target::File(entry)) => service
            .reader()
            .image_file(entry.id())
            .ok()
            .map(ResourceFile::Package),
        Verdict::PassThrough => DiskFile::open(path).map(ResourceFile::Disk),
        Verdict::Package(_) | Verdict::Fail(_) => None,
    }
}

/// Whether the package holds a file at `<language>\<file>.mui` beside the file at `path`, in a
/// subdirectory that names a locale, where only it can hold the file's satellite.
pub(crate) fn has_package_satellite(service: &FileService, path: &[u16]) -> bool {
    let Ok(full) = full_path(path, &WindowsDirectories::new()) else {
        return false;
    };
    let (Some(directory), Some(name)) = (full.parent(), full.components().last()) else {
        return false;
    };
    let directory = directory.as_units();
    if matches!(service.resolve(directory), Verdict::PassThrough) {
        return false;
    }
    let file = [name, &SATELLITE_SUFFIX].concat();
    paths::subdirectories(service, directory)
        .iter()
        .any(|language| {
            let satellite = join(&join(directory, language), &file);
            matches!(
                service.resolve(&satellite),
                Verdict::Package(Target::File(_))
            )
        })
}

/// Whether the file at `path` in the merged view has a resource configuration, valid or
/// not, as `RtlGetFileMUIPath` asks (measured).
fn has_configuration(service: &FileService, path: &[u16]) -> bool {
    let Some(file) = open(service, path) else {
        return false;
    };
    let mut nt = Vec::new();
    let (Ok(image), Ok(fallback)) = (
        ImageResources::read(file, &mut nt),
        LanguageFallback::query(0),
    ) else {
        return false;
    };
    matches!(Config::read(&image, fallback.language()), Ok(Some(_)))
}

/// Whether `kind` is the type of the resource configuration, which a lookup takes from the
/// file itself even when the configuration lists it for satellites, as `rc.exe` writes it
/// (measured).
pub(crate) fn is_configuration(kind: ResourceKey<'_>) -> bool {
    matches!(kind, ResourceKey::Name(name) if eq_ignore_case(name, &CONFIG_KIND))
}

pub(crate) fn satellite_path(path: &[u16], language: &[u16]) -> Option<Vec<u16>> {
    let full = full_path(path, &WindowsDirectories::new()).ok()?;
    let (directory, name) = (full.parent()?, full.components().last()?);
    Some(join(
        &join(directory.as_units(), language),
        &[name, &SATELLITE_SUFFIX].concat(),
    ))
}

pub(crate) enum Configuration {
    /// The file has none: it holds its own resources.
    None,
    Rejected,
    Neutral(Neutral),
}

impl Configuration {
    /// The configuration of `image` as the version functions take it, found in the language
    /// `language` chooses: they reject one that is not a language-neutral file's.
    pub(crate) fn for_versions<F: ImageFile>(
        image: &ImageResources<'_, F>,
        language: ResourceLanguage<'_>,
    ) -> Result<Self, ResourceError> {
        let Some(config) = Config::read(image, language)? else {
            return Ok(Self::None);
        };
        let location = config.field(FALLBACK_LOCATION_FIELD);
        Ok(
            if config.is_valid(&MAIN_FILES)
                && matches!(location, FALLBACK_INTERNAL | FALLBACK_EXTERNAL)
            {
                Self::Neutral(Neutral {
                    config,
                    reader: Reader::Versions,
                })
            } else {
                Self::Rejected
            },
        )
    }
}

/// What reads a language-neutral file, which decides the satellites it takes (measured).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reader {
    /// The resource loader, and the enumerations: a satellite's configuration needs only the
    /// signature, whatever its size, version and file type say.
    #[cfg(target_arch = "x86_64")]
    Loader,
    /// The version functions, which take a satellite only when they take its configuration as
    /// a satellite's.
    Versions,
}

/// The configuration of a language-neutral file, which Windows accepts.
pub(crate) struct Neutral {
    config: Config,
    reader: Reader,
}

impl Neutral {
    /// The configuration of `image` as the resource loader takes it, found in the language
    /// `language` chooses: one with the signature makes the file language-neutral, whatever
    /// its size, version, file type or fallback location say.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn for_resources<F: ImageFile>(
        image: &ImageResources<'_, F>,
        language: ResourceLanguage<'_>,
    ) -> Result<Option<Self>, ResourceError> {
        let config = Config::read(image, language)?;
        Ok(config
            .filter(|config| config.field(0) == SIGNATURE)
            .map(|config| Self {
                config,
                reader: Reader::Loader,
            }))
    }

    pub(crate) fn in_satellites<F: ImageFile>(
        &self,
        image: &ImageResources<'_, F>,
        kind: ResourceKey<'_>,
    ) -> Result<bool, ResourceError> {
        self.config.lists(image, SATELLITE_TYPES_FIELDS, kind)
    }

    /// Whether the file holds resources of type `kind` itself. It holds its configuration
    /// whether or not it lists it.
    pub(crate) fn in_main<F: ImageFile>(
        &self,
        image: &ImageResources<'_, F>,
        kind: ResourceKey<'_>,
    ) -> Result<bool, ResourceError> {
        if is_configuration(kind) {
            return Ok(true);
        }
        self.lists_for_main(image, kind)
    }

    /// Whether the enumerations look for its satellites: only when its file type has bit 0,
    /// which those of language-neutral files have, whichever satellites the resource loader
    /// and the version functions take (measured: 0x01, 0x11, 0x13, 0x21, 0x23, 0x31, 0x41 and
    /// 0x121 have them looked for, 0x00, 0x02, 0x10, 0x12, 0x20 and 0x22 not).
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn enumerates_satellites(&self) -> bool {
        self.config.field(FILE_TYPE_FIELD) & 1 != 0
    }

    /// Whether the configuration lists `kind` among the types the file holds itself, which
    /// is what an enumeration of the file lists.
    pub(crate) fn lists_for_main<F: ImageFile>(
        &self,
        image: &ImageResources<'_, F>,
        kind: ResourceKey<'_>,
    ) -> Result<bool, ResourceError> {
        self.config.lists(image, MAIN_TYPES_FIELDS, kind)
    }

    /// The ultimate fallback language, probed after the UI languages, when a satellite holds
    /// it.
    pub(crate) fn fallback<F: ImageFile>(
        &self,
        image: &ImageResources<'_, F>,
    ) -> Result<Option<Name>, ResourceError> {
        if self.config.field(FALLBACK_LOCATION_FIELD) != FALLBACK_EXTERNAL {
            return Ok(None);
        }
        self.config.name(image, FALLBACK_LANGUAGE_FIELD)
    }

    /// The file at `satellite` when Windows takes it as the satellite for the language named
    /// `probe`; its configuration is found in the language `language` chooses.
    fn satellite<'s>(
        &self,
        service: &'s FileService,
        satellite: &[u16],
        probe: &[u16],
        language: ResourceLanguage<'_>,
    ) -> Result<ResourceFile<'s>, Refusal> {
        let file = open(service, satellite).ok_or(Refusal::Absent)?;
        let mut nt = Vec::new();
        let image = ImageResources::read(file, &mut nt).map_err(|_| Refusal::Rejected)?;
        if self
            .config
            .is_satellite(&image, probe, language, self.reader)
        {
            Ok(image.into_file())
        } else {
            Err(Refusal::Rejected)
        }
    }
}

/// Why Windows takes no satellite at a path it probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    Absent,
    /// The file there is not this file's satellite for the language probed.
    Rejected,
}

/// A resource configuration: its fixed fields, and where it is for the rest.
struct Config {
    header: [u8; HEADER_LEN],
    range: Range<u64>,
}

impl Config {
    fn read<F: ImageFile>(
        image: &ImageResources<'_, F>,
        language: ResourceLanguage<'_>,
    ) -> Result<Option<Self>, ResourceError> {
        let found = image.find(
            ResourceKey::Name(&CONFIG_KIND),
            ResourceKey::Id(CONFIG_NAME),
            language,
        )?;
        let Some((_, range)) = found else {
            return Ok(None);
        };
        // A shorter configuration is not valid; its missing fields read as zero.
        let mut header = [0; HEADER_LEN];
        image.read_range(&range, 0, &mut header)?;
        Ok(Some(Self { header, range }))
    }

    fn field(&self, at: usize) -> u32 {
        self.header
            .get(at..)
            .and_then(<[u8]>::first_chunk)
            .map_or(0, |bytes| u32::from_le_bytes(*bytes))
    }

    fn len(&self) -> u64 {
        self.range.end - self.range.start
    }

    /// Whether the version functions take the configuration as one of a file of one of
    /// `file_types`. They check that the recorded size is the resource's exactly.
    fn is_valid(&self, file_types: &[u32]) -> bool {
        self.len() >= HEADER_LEN as u64
            && self.field(0) == SIGNATURE
            && u64::from(self.field(SIZE_FIELD)) == self.len()
            && self.field(VERSION_FIELD) == VERSION
            && file_types.contains(&self.field(FILE_TYPE_FIELD))
    }

    fn checksum(&self) -> &[u8] {
        self.header.get(CHECKSUM_FIELD).unwrap_or_default()
    }

    fn is_satellite<F: ImageFile>(
        &self,
        image: &ImageResources<'_, F>,
        probe: &[u16],
        language: ResourceLanguage<'_>,
        reader: Reader,
    ) -> bool {
        let Ok(Some(config)) = Self::read(image, language) else {
            return false;
        };
        let taken = match reader {
            #[cfg(target_arch = "x86_64")]
            Reader::Loader => config.field(0) == SIGNATURE,
            Reader::Versions => config.is_valid(&SATELLITE_FILES),
        };
        taken
            && config.checksum() == self.checksum()
            && config
                .name(image, LANGUAGE_FIELD)
                .ok()
                .flatten()
                .is_some_and(|name| eq_ignore_case(name.as_units(), probe))
    }

    fn lists<F: ImageFile>(
        &self,
        image: &ImageResources<'_, F>,
        (names, ids): (usize, usize),
        kind: ResourceKey<'_>,
    ) -> Result<bool, ResourceError> {
        match kind {
            ResourceKey::Id(id) => self.lists_id(image, ids, u32::from(id)),
            ResourceKey::Name(name) => self.lists_name(image, names, name),
        }
    }

    /// The range of the list whose offset and size are at `field`; a list that leaves the
    /// configuration is empty.
    fn list(&self, field: usize) -> Range<u64> {
        let start = u64::from(self.field(field));
        let end = start + u64::from(self.field(field + 4));
        if end > self.len() { 0..0 } else { start..end }
    }

    fn lists_id<F: ImageFile>(
        &self,
        image: &ImageResources<'_, F>,
        field: usize,
        id: u32,
    ) -> Result<bool, ResourceError> {
        for at in self.list(field).step_by(4) {
            let mut item = [0; 4];
            if image.read_range(&self.range, at, &mut item)? == item.len()
                && u32::from_le_bytes(item) == id
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Names compare ignoring case, as `FindResource` upper-cases the one it looks for.
    fn lists_name<F: ImageFile>(
        &self,
        image: &ImageResources<'_, F>,
        field: usize,
        name: &[u16],
    ) -> Result<bool, ResourceError> {
        let list = self.list(field);
        let len = usize::try_from(list.end - list.start).map_err(|_| ResourceError::OutOfMemory)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len)?;
        bytes.resize(len, 0);
        let read = image.read_range(&self.range, list.start, &mut bytes)?;
        let units: Vec<u16> = bytes
            .get(..read)
            .unwrap_or_default()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&pair| u16::from_le_bytes(pair))
            .collect();
        Ok(units
            .split(|&unit| unit == 0)
            .any(|listed| !listed.is_empty() && eq_ignore_case(listed, name)))
    }

    /// The terminated name at the offset `field` holds. Windows reads it up to its terminator,
    /// whatever the size beside the offset says.
    fn name<F: ImageFile>(
        &self,
        image: &ImageResources<'_, F>,
        field: usize,
    ) -> Result<Option<Name>, ResourceError> {
        let mut bytes = [0; NAME_LEN * 2];
        let read = image.read_range(&self.range, u64::from(self.field(field)), &mut bytes)?;
        let mut units = [0; NAME_LEN];
        let (pairs, _) = bytes.get(..read).unwrap_or_default().as_chunks::<2>();
        for (unit, pair) in units.iter_mut().zip(pairs) {
            *unit = u16::from_le_bytes(*pair);
        }
        let len = units.iter().take(pairs.len()).position(|&unit| unit == 0);
        Ok(len.map(|len| Name { units, len }))
    }
}

pub(crate) struct Name {
    units: [u16; NAME_LEN],
    len: usize,
}

impl Name {
    pub(crate) fn as_units(&self) -> &[u16] {
        self.units.get(..self.len).unwrap_or_default()
    }
}
