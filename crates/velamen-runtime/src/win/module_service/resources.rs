//! The resources the service serves: all of a data view's, and those a language-neutral image
//! keeps in its satellites, which Windows cannot find in the package. Windows serves the rest of
//! an image's from its mapping. The images are the package's and those Windows loads from disk in
//! the deployment's directories, the main image included: their satellites may be packaged.
//! Modules elsewhere, such as the system's, are Windows' alone.
//!
//! A language-neutral file ([`mui`]) has the types its configuration lists for satellites read
//! from the satellite the lookup takes ([`Probes`]), and the types it lists for itself from
//! itself; any other type is not found. A lookup takes a satellite's first language of the
//! resource, whatever language it asked for: the satellite is the choice. A type listed for
//! both is found in the file itself, in the language asked for, when no satellite is taken or
//! the satellite lacks the resource, or a message table there the message; the lookup then
//! fails as the satellite failed, unless the file has the name, whose failure it reports.
//! `FindResource` takes `RT_VERSION` and the configuration from the file itself whatever the
//! lists say: only the version functions redirect the version. Message tables
//! (`RtlFindMessage`) are found as `FindResourceEx` finds name 1 of their type. Measured on
//! build 26300.
//!
//! What the service keeps for an image lives until Windows unloads it ([`ViewMap`]).
//!
//! [`ViewMap`]: super::views::ViewMap

use std::collections::HashMap;
use std::ptr::{self, NonNull};
use std::sync::{Arc, Mutex, PoisonError};

use velamen_modules::{ImageSource, ModuleId};
use velamen_path::{Placement, full_path, upcase_units};
use velamen_pe::{
    PeFile, ResourceKey, ResourceLanguage, StringRange, message_entry, resource_type, string_block,
};
use velamen_status::Win32Error;
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_HANDLE, ERROR_MR_MID_NOT_FOUND, ERROR_RESOURCE_DATA_NOT_FOUND,
    ERROR_RESOURCE_LANG_NOT_FOUND, ERROR_RESOURCE_NAME_NOT_FOUND, ERROR_RESOURCE_TYPE_NOT_FOUND,
    HGLOBAL, HMODULE, HRSRC,
};

use super::ModuleService;
use super::views::ImageState;
use crate::language::LanguageFallback;
use crate::resources::{ImageFile, ImageResources, ResourceError};
use crate::win::dll_search::module_path;
use crate::win::file_service::WindowsDirectories;
use crate::win::mui::{self, Image, Neutral, Probes, ResourceFile};
use crate::win::outcome::Outcome;
use crate::win::sys::modules::GetModuleHandleW;

/// The name a message table has under its type.
const MESSAGE_TABLE: u16 = 1;

/// Its address is the `HRSRC`.
#[derive(Debug)]
pub(super) struct ResourceBlock {
    data: Box<[u8]>,
}

impl ResourceBlock {
    fn info(&self) -> HRSRC {
        (&raw const *self).cast_mut().cast()
    }
}

/// The file a resource is in.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum Source {
    Main,
    /// A satellite, by its path.
    Satellite(Arc<[u16]>),
}

/// What the service keeps for one handle. What it hands out stays in place until the handle is
/// freed, as Windows documents for `LockResource`. Each data entry is read once: Windows
/// returns the same `HRSRC` and data whenever a lookup chooses the same entry. Keys are the
/// file and the entry's offset.
#[derive(Debug)]
pub(super) struct HandleResources {
    /// The module's path in the merged view, beside which its satellites are.
    path: Arc<[u16]>,
    probes: Arc<Mutex<Probes>>,
    blocks: HashMap<(Source, u32), Box<ResourceBlock>>,
    /// `RT_STRING` blocks that `LoadStringW` points into.
    strings: HashMap<(Source, u32), Box<[u16]>>,
}

impl HandleResources {
    pub(super) fn new(path: Arc<[u16]>) -> Self {
        Self {
            path,
            probes: Arc::default(),
            blocks: HashMap::new(),
            strings: HashMap::new(),
        }
    }

    fn block(&self, info: *const ResourceBlock) -> Option<&ResourceBlock> {
        self.blocks
            .values()
            .map(Box::as_ref)
            .find(|&block| ptr::eq(block, info))
    }
}

/// What the service serves of a handle's resources.
pub(super) struct Served {
    /// The handle its lookups keep their blocks under: the main image's for `NULL`.
    pub(super) handle: HMODULE,
    /// The view's module; `None` for an image, whose own resources Windows serves.
    pub(super) view: Option<ModuleId>,
    pub(super) path: Arc<[u16]>,
    pub(super) probes: Arc<Mutex<Probes>>,
}

impl Served {
    fn new(handle: HMODULE, view: Option<ModuleId>, resources: &HandleResources) -> Self {
        Self {
            handle,
            view,
            path: Arc::clone(&resources.path),
            probes: Arc::clone(&resources.probes),
        }
    }

    /// The lookup for a file the service cannot read.
    pub(super) fn unreadable<T>(&self) -> Outcome<T, Win32Error> {
        if self.view.is_some() {
            Outcome::Fail(Win32Error::BAD_EXE_FORMAT)
        } else {
            Outcome::PassThrough
        }
    }
}

enum Choice {
    /// The file itself.
    Own,
    /// The satellite the lookup takes; then, when `own`, the file itself, which also holds the
    /// type.
    Satellites { neutral: Neutral, own: bool },
}

/// One lookup of resource `name` of type `kind` in the language `requested`.
struct Lookup<'a, 'n> {
    served: &'a Served,
    main: &'a Image<'n, 'static>,
    kind: ResourceKey<'a>,
    name: ResourceKey<'a>,
    requested: u16,
    /// The fallback for a neutral language, in which the configurations are found.
    config: &'a LanguageFallback,
    /// The language a lookup in the file itself takes.
    language: ResourceLanguage<'a>,
}

impl Lookup<'_, '_> {
    /// Whether the file itself has the name, whose failure a lookup there then reports.
    fn has_name(&self) -> bool {
        matches!(self.main.ids(&[self.kind, self.name]), Ok(Some(_)))
    }
}

/// Why a file gives a lookup nothing.
enum Miss {
    Resource,
    /// It has the resource, but not what the lookup looks for in it: a message table without
    /// the message, which fails with this error.
    Content(Win32Error),
    /// The lookup cannot go on.
    Error(Win32Error),
}

/// What a lookup passes each file it looks at, read, with the source and the language of the
/// resource to take there.
trait Read<T>:
    Fn(&Served, &Source, &Image<'_, 'static>, ResourceLanguage<'_>) -> Result<T, Miss>
{
}

impl<T, F> Read<T> for F where
    F: Fn(&Served, &Source, &Image<'_, 'static>, ResourceLanguage<'_>) -> Result<T, Miss>
{
}

/// Why a satellite gave a lookup nothing.
enum Missed {
    /// The file itself may give the answer instead; the lookup fails with this when it does not.
    Answer(Win32Error),
    Error(Win32Error),
}

/// Where a module the service did not load comes from.
enum Origin {
    /// The deployment's directories, by its path.
    Deployment(Arc<[u16]>),
    Elsewhere,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResourceMiss {
    /// The module has no resource directory.
    Directory,
    Type,
    Name,
    Language,
}

impl ResourceMiss {
    const fn code(self) -> Win32Error {
        Win32Error(match self {
            Self::Directory => ERROR_RESOURCE_DATA_NOT_FOUND,
            Self::Type => ERROR_RESOURCE_TYPE_NOT_FOUND,
            Self::Name => ERROR_RESOURCE_NAME_NOT_FOUND,
            Self::Language => ERROR_RESOURCE_LANG_NOT_FOUND,
        })
    }

    /// The level at which the image in `bytes` lacks the resource.
    fn of(bytes: &[u8], kind: ResourceKey<'_>, name: ResourceKey<'_>) -> Self {
        let Ok(image) = PeFile::parse(bytes) else {
            return Self::Type;
        };
        let root = match image.resources() {
            Ok(Some(root)) => root,
            Ok(None) => return Self::Directory,
            Err(_) => return Self::Type,
        };
        match root.find(kind) {
            Ok(Some(entry)) => match entry.directory() {
                Some(names) => match names.find(name) {
                    Ok(Some(entry)) if entry.directory().is_some() => Self::Language,
                    _ => Self::Name,
                },
                None => Self::Name,
            },
            _ => Self::Type,
        }
    }

    /// The level at which the file read as `image` lacks the resource, read from its
    /// directory alone.
    fn in_file(image: &Image<'_, '_>, kind: ResourceKey<'_>, name: ResourceKey<'_>) -> Self {
        if !image.has_resources() {
            return Self::Directory;
        }
        match (image.ids(&[kind, name]), image.ids(&[kind])) {
            (Ok(Some(_)), _) => Self::Language,
            (_, Ok(Some(_))) => Self::Name,
            _ => Self::Type,
        }
    }
}

pub(super) enum OwnedKey {
    Id(u16),
    Name(Vec<u16>),
}

impl OwnedKey {
    pub(super) fn as_key(&self) -> ResourceKey<'_> {
        match self {
            Self::Id(id) => ResourceKey::Id(*id),
            Self::Name(name) => ResourceKey::Name(name),
        }
    }
}

/// `FindResource` and the enumerations look a name up upper-cased.
pub(super) fn upper_key(key: ResourceKey<'_>) -> OwnedKey {
    match key {
        ResourceKey::Id(id) => OwnedKey::Id(id),
        ResourceKey::Name(name) => OwnedKey::Name(upcase_units(name).collect()),
    }
}

fn read_range<F: ImageFile>(
    image: &ImageResources<'_, F>,
    range: &std::ops::Range<u64>,
) -> Result<Vec<u8>, ResourceError> {
    let len = usize::try_from(range.end - range.start).map_err(|_| ResourceError::OutOfMemory)?;
    let mut data = Vec::new();
    data.try_reserve_exact(len)?;
    data.resize(len, 0);
    let read = image.read_range(range, 0, &mut data)?;
    data.truncate(read);
    Ok(data)
}

fn string_units(data: &[u8]) -> Vec<u16> {
    data.as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect()
}

/// The handle the resource functions take `handle` for: the main image's for `NULL`, as
/// Windows takes it.
pub(super) fn image_base(handle: HMODULE) -> HMODULE {
    if handle.is_null() {
        // SAFETY: a null name asks for the main image, which is never unloaded.
        unsafe { GetModuleHandleW::call(ptr::null()) }
    } else {
        handle
    }
}

impl ModuleService {
    /// What the service serves of `handle`'s resources; `None` for a handle whose resources
    /// Windows serves.
    pub(super) fn served(&self, handle: HMODULE) -> Option<Served> {
        let handle = image_base(handle);
        loop {
            let generation = {
                let views = self.views();
                if let Some(view) = views.view(handle) {
                    return Some(Served::new(handle, Some(view.module), &view.resources));
                }
                if let Some(image) = views.image(handle) {
                    return image
                        .resources()
                        .map(|resources| Served::new(handle, None, resources));
                }
                views.generation()
            };
            let state = self.classify(handle)?;
            // Without the lock: Windows may unload the module meanwhile, and what was learned
            // of it is then dropped rather than kept for whatever it maps there next.
            let mut views = self.views();
            if let Some(image) = views.add_image(handle, state, generation) {
                return image
                    .resources()
                    .map(|resources| Served::new(handle, None, resources));
            }
        }
    }

    /// What the service serves of the image `handle`; `None` for a handle it cannot tell yet,
    /// such as a package module of an unfinished load, or no module at all.
    fn classify(&self, handle: HMODULE) -> Option<ImageState> {
        // Windows' own data file and image resource views are tagged.
        if handle as usize & 3 != 0 {
            return None;
        }
        let path = match self.instance_of(handle) {
            Some(instance) => self.handles().path(instance)?,
            None => match self.origin(handle)? {
                Origin::Deployment(path) => path,
                Origin::Elsewhere => return Some(ImageState::Windows),
            },
        };
        Some(if self.is_language_neutral(&path) {
            ImageState::Satellites(HandleResources::new(path))
        } else {
            ImageState::Windows
        })
    }

    /// Where the module `handle` Windows loaded comes from; `None` for a handle that is no
    /// module, and for a package module the service does not know as an instance (yet).
    fn origin(&self, handle: HMODULE) -> Option<Origin> {
        let path = module_path(handle)?;
        if self
            .placeholders
            .get()
            .is_some_and(|set| set.contains(&path))
        {
            return None;
        }
        let inside = full_path(&path, &WindowsDirectories::new()).is_ok_and(|full| {
            matches!(self.images.files.root().place(&full), Placement::Inside(_))
        });
        Some(if inside {
            Origin::Deployment(path.into())
        } else {
            Origin::Elsewhere
        })
    }

    fn is_language_neutral(&self, path: &[u16]) -> bool {
        let mut nt = Vec::new();
        let Some(Ok(main)) =
            mui::open(self.images.files, path).map(|file| ImageResources::read(file, &mut nt))
        else {
            return false;
        };
        let Ok(fallback) = LanguageFallback::query(0) else {
            return false;
        };
        matches!(
            Neutral::for_resources(&main, fallback.language()),
            Ok(Some(_))
        )
    }

    /// Where a lookup of type `kind` reads; `config` is the fallback for a neutral language, in
    /// which the configurations are found.
    fn choose(
        main: &Image<'_, 'static>,
        kind: ResourceKey<'_>,
        config: &LanguageFallback,
    ) -> Result<Choice, Win32Error> {
        let malformed = |_| Win32Error::BAD_EXE_FORMAT;
        let Some(neutral) = Neutral::for_resources(main, config.language()).map_err(malformed)?
        else {
            return Ok(Choice::Own);
        };
        if kind == ResourceKey::Id(resource_type::VERSION) || mui::is_configuration(kind) {
            return Ok(Choice::Own);
        }
        let own = neutral.in_main(main, kind).map_err(malformed)?;
        if neutral.in_satellites(main, kind).map_err(malformed)? {
            Ok(Choice::Satellites { neutral, own })
        } else if own {
            Ok(Choice::Own)
        } else {
            Err(ResourceMiss::Type.code())
        }
    }

    /// Finds the file that holds the resource `name` of type `kind` a lookup in `requested`
    /// takes, passing each file it looks at, read, to `read`: the file's own resource is taken
    /// by the fallback for `requested`, a satellite's first language whatever `requested` is
    /// (measured).
    fn with_file<T>(
        &self,
        handle: HMODULE,
        (kind, name): (ResourceKey<'_>, ResourceKey<'_>),
        requested: u16,
        read: impl Read<T>,
    ) -> Outcome<T, Win32Error> {
        let Some(served) = self.served(handle) else {
            return Outcome::PassThrough;
        };
        let Ok(config) = LanguageFallback::query(0) else {
            return Outcome::Fail(Win32Error::NOT_ENOUGH_MEMORY);
        };
        let specific = match requested {
            0 => None,
            language => match LanguageFallback::query(language) {
                Ok(fallback) => Some(fallback),
                Err(_) => return Outcome::Fail(Win32Error::NOT_ENOUGH_MEMORY),
            },
        };
        let mut nt = Vec::new();
        let Some(Ok(main)) = mui::open(self.images.files, &served.path)
            .map(|file| ImageResources::read(file, &mut nt))
        else {
            return served.unreadable();
        };
        let lookup = Lookup {
            served: &served,
            main: &main,
            kind,
            name,
            requested,
            config: &config,
            language: specific.as_ref().unwrap_or(&config).language(),
        };
        let (neutral, own) = match Self::choose(&main, kind, &config) {
            Ok(Choice::Own) if served.view.is_none() => return Outcome::PassThrough,
            Ok(Choice::Own) => return self.own_resource(&lookup, &read),
            Ok(Choice::Satellites { neutral, own }) => (neutral, own),
            Err(error) => return Outcome::Fail(error),
        };
        let missed = match self.satellite_resource(&lookup, &neutral, &read) {
            Ok(found) => return Outcome::Done(found),
            Err(Missed::Error(error)) => return Outcome::Fail(error),
            Err(Missed::Answer(error)) => error,
        };
        if !own {
            return Outcome::Fail(missed);
        }
        match self.own_resource(&lookup, &read) {
            Outcome::Fail(_) if !lookup.has_name() => Outcome::Fail(missed),
            outcome => outcome,
        }
    }

    fn satellite_resource<T>(
        &self,
        lookup: &Lookup<'_, '_>,
        neutral: &Neutral,
        read: &impl Read<T>,
    ) -> Result<T, Missed> {
        let served = lookup.served;
        let malformed = |_| Missed::Error(Win32Error::BAD_EXE_FORMAT);
        let fallback = neutral.fallback(lookup.main).map_err(malformed)?;
        let satellite = served
            .probes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .satellite(
                self.images.files,
                &served.path,
                neutral,
                fallback.as_ref(),
                lookup.requested,
                lookup.config.language(),
            )
            .map_err(Missed::Answer)?;
        let mut nt = Vec::new();
        let source = Source::Satellite(satellite.path);
        let image = ImageResources::read(satellite.file, &mut nt).map_err(malformed)?;
        read(served, &source, &image, ResourceLanguage::First).map_err(|miss| match miss {
            Miss::Resource => {
                let (kind, name) = (lookup.kind, lookup.name);
                Missed::Answer(self.miss(served, &source, &image, kind, name))
            }
            Miss::Content(error) => Missed::Answer(error),
            Miss::Error(error) => Missed::Error(error),
        })
    }

    /// The resource from the file itself. Windows serves an image's own, which the service
    /// leaves to it when the image has the resource: Windows, which sees none of the package's
    /// satellites, then finds it there too.
    fn own_resource<T>(
        &self,
        lookup: &Lookup<'_, '_>,
        read: &impl Read<T>,
    ) -> Outcome<T, Win32Error> {
        let Lookup {
            served,
            main,
            kind,
            name,
            language,
            ..
        } = *lookup;
        if served.view.is_none() {
            return match main.find(kind, name, language) {
                Ok(Some(_)) => Outcome::PassThrough,
                Ok(None) => Outcome::Fail(self.miss(served, &Source::Main, main, kind, name)),
                Err(_) => Outcome::Fail(Win32Error::BAD_EXE_FORMAT),
            };
        }
        match read(served, &Source::Main, main, language) {
            Ok(found) => Outcome::Done(found),
            Err(Miss::Resource) => {
                Outcome::Fail(self.miss(served, &Source::Main, main, kind, name))
            }
            Err(Miss::Content(error) | Miss::Error(error)) => Outcome::Fail(error),
        }
    }

    fn miss(
        &self,
        served: &Served,
        source: &Source,
        image: &Image<'_, 'static>,
        kind: ResourceKey<'_>,
        name: ResourceKey<'_>,
    ) -> Win32Error {
        let miss = match (source, served.view) {
            (Source::Main, Some(module)) => self
                .images
                .prepare(module)
                .then(|| self.images.image(module))
                .flatten()
                .map_or(ResourceMiss::Type, |bytes| {
                    ResourceMiss::of(bytes, kind, name)
                }),
            (Source::Main, None) => ResourceMiss::in_file(image, kind, name),
            // A satellite is small: its bytes are read whole.
            (Source::Satellite(_), _) => file_bytes(image.file())
                .map_or(ResourceMiss::Type, |bytes| {
                    ResourceMiss::of(&bytes, kind, name)
                }),
        };
        miss.code()
    }

    pub(crate) fn find_resource(
        &self,
        handle: HMODULE,
        kind: ResourceKey<'_>,
        name: ResourceKey<'_>,
        language: u16,
    ) -> Outcome<HRSRC, Win32Error> {
        let kind = upper_key(kind);
        let name = upper_key(name);
        let (kind, name) = (kind.as_key(), name.as_key());
        self.with_file(
            handle,
            (kind, name),
            language,
            |served, source, image, language| {
                let (entry, range) = found(image.find(kind, name, language))?;
                let read = || read_range(image, &range);
                self.keep_block(served, source, entry, read, ResourceBlock::info)
                    .map_err(Miss::Error)
            },
        )
    }

    /// The entry of message `id` (`MESSAGE_RESOURCE_ENTRY`) in the message table of type
    /// `table` in `language`, as `RtlFindMessage` finds it, in a block the handle keeps. A
    /// table or language that is no `WORD` fails for a handle the service serves.
    pub(crate) fn find_message(
        &self,
        handle: HMODULE,
        table: u32,
        language: u32,
        id: u32,
    ) -> Outcome<NonNull<u8>, Win32Error> {
        // Unlike kernelbase, ntdll takes no `NULL` for the main image (measured:
        // `STATUS_RESOURCE_DATA_NOT_FOUND`).
        if handle.is_null() {
            return Outcome::PassThrough;
        }
        let (Ok(table), Ok(language)) = (u16::try_from(table), u16::try_from(language)) else {
            return match self.served(handle) {
                Some(_) => Outcome::Fail(Win32Error::INVALID_PARAMETER),
                None => Outcome::PassThrough,
            };
        };
        let (kind, name) = (ResourceKey::Id(table), ResourceKey::Id(MESSAGE_TABLE));
        self.with_file(
            handle,
            (kind, name),
            language,
            |served, source, image, language| {
                let (entry, range) = found(image.find(kind, name, language))?;
                let read = || read_range(image, &range);
                let message = |block: &ResourceBlock| {
                    let found = message_entry(&block.data, id)?;
                    NonNull::new(block.data.as_ptr().wrapping_add(found.start).cast_mut())
                };
                self.keep_block(served, source, entry, read, message)
                    .map_err(Miss::Error)?
                    .ok_or(Miss::Content(Win32Error(ERROR_MR_MID_NOT_FOUND)))
            },
        )
    }

    /// `answer` for the block the handle keeps for entry `entry` of `source`, read by `read`
    /// the first time.
    fn keep_block<T>(
        &self,
        served: &Served,
        source: &Source,
        entry: u32,
        read: impl FnOnce() -> Result<Vec<u8>, ResourceError>,
        answer: impl Fn(&ResourceBlock) -> T,
    ) -> Result<T, Win32Error> {
        let key = (source.clone(), entry);
        match self
            .views()
            .resources(served.handle)
            .map(|resources| resources.blocks.get(&key).map(|block| answer(block)))
        {
            Some(Some(answer)) => return Ok(answer),
            Some(None) => {}
            None => return Err(Win32Error::MOD_NOT_FOUND),
        }
        // Read without the lock; whichever thread keeps the block first wins.
        let data = read().map_err(|_| Win32Error::BAD_EXE_FORMAT)?;
        let mut views = self.views();
        let resources = views
            .resources_mut(served.handle)
            .ok_or(Win32Error::MOD_NOT_FOUND)?;
        let block = resources.blocks.entry(key).or_insert_with(|| {
            Box::new(ResourceBlock {
                data: data.into_boxed_slice(),
            })
        });
        Ok(answer(block))
    }

    pub(crate) fn sizeof_resource(&self, handle: HMODULE, info: HRSRC) -> Outcome<u32, Win32Error> {
        self.with_block(handle, info, |block| {
            u32::try_from(block.data.len()).unwrap_or(u32::MAX)
        })
    }

    /// Returns the data pointer itself, which `LockResource` returns unchanged.
    pub(crate) fn load_resource(
        &self,
        handle: HMODULE,
        info: HRSRC,
    ) -> Outcome<HGLOBAL, Win32Error> {
        self.with_block(handle, info, |block| block.data.as_ptr().cast_mut().cast())
    }

    /// The data and size of a block `FindResource` or `LdrFindResource_U` handed out, which a
    /// caller may pass to `LdrAccessResource` as Windows' data entry: what `LoadResource` and
    /// `SizeofResource` answer for it.
    pub(crate) fn access_resource(
        &self,
        handle: HMODULE,
        info: HRSRC,
    ) -> Outcome<(*mut u8, u32), Win32Error> {
        // Unlike kernelbase, ntdll takes no `NULL` for the main image (measured:
        // `STATUS_INVALID_PARAMETER`).
        if handle.is_null() {
            return Outcome::PassThrough;
        }
        self.with_block(handle, info, |block| {
            (
                block.data.as_ptr().cast_mut(),
                u32::try_from(block.data.len()).unwrap_or(u32::MAX),
            )
        })
    }

    /// A view fails for a block it does not keep; an image's other blocks are Windows'.
    fn with_block<T>(
        &self,
        handle: HMODULE,
        info: HRSRC,
        answer: impl FnOnce(&ResourceBlock) -> T,
    ) -> Outcome<T, Win32Error> {
        let handle = image_base(handle);
        let views = self.views();
        let block = views
            .resources(handle)
            .and_then(|resources| resources.block(info.cast()));
        match block {
            Some(block) => Outcome::Done(answer(block)),
            None if views.view(handle).is_some() => Outcome::Fail(Win32Error(ERROR_INVALID_HANDLE)),
            None => Outcome::PassThrough,
        }
    }

    /// The units of string `id`; empty for an empty string. A module without its block fails
    /// as `FindResource` does.
    pub(crate) fn load_string(&self, handle: HMODULE, id: u16) -> Outcome<Vec<u16>, Win32Error> {
        self.find_string(handle, id, |_, _, image, string| {
            read_range(image, &string.string)
                .map(|data| string_units(&data))
                .map_err(|_| Win32Error::BAD_EXE_FORMAT)
        })
    }

    /// String `id` in a copy of its block that the handle keeps, for `LoadStringW` with no
    /// buffer, which returns a pointer into the resource itself. An empty string still points
    /// into its block. A module without the block fails as `FindResource` does.
    pub(crate) fn string_in_place(
        &self,
        handle: HMODULE,
        id: u16,
    ) -> Outcome<NonNull<[u16]>, Win32Error> {
        self.find_string(handle, id, |served, source, image, string| {
            let key = (source.clone(), string.entry_offset);
            let offset = |at: u64| usize::try_from((at - string.block.start) / 2);
            let (Ok(start), Ok(end)) = (offset(string.string.start), offset(string.string.end))
            else {
                return Err(Win32Error::NOT_ENOUGH_MEMORY);
            };
            let kept = |resources: &HandleResources| {
                let block = resources.strings.get(&key)?;
                block.get(start..end).map(NonNull::from)
            };
            if let Some(units) = self.views().resources(served.handle).and_then(kept) {
                return Ok(units);
            }
            // Read without the lock; whichever thread keeps the block first wins.
            let data = read_range(image, &string.block).map_err(|_| Win32Error::BAD_EXE_FORMAT)?;
            let mut views = self.views();
            let resources = views
                .resources_mut(served.handle)
                .ok_or(Win32Error::MOD_NOT_FOUND)?;
            resources
                .strings
                .entry(key.clone())
                .or_insert_with(|| string_units(&data).into_boxed_slice());
            kept(resources).ok_or(Win32Error::BAD_EXE_FORMAT)
        })
    }

    fn find_string<T>(
        &self,
        handle: HMODULE,
        id: u16,
        answer: impl Fn(&Served, &Source, &Image<'_, 'static>, &StringRange) -> Result<T, Win32Error>,
    ) -> Outcome<T, Win32Error> {
        let block = (
            ResourceKey::Id(resource_type::STRING),
            ResourceKey::Id(string_block(id)),
        );
        self.with_file(handle, block, 0, |served, source, image, language| {
            let string = found(image.find_string(id, language))?;
            answer(served, source, image, &string).map_err(Miss::Error)
        })
    }
}

fn found<T>(found: Result<Option<T>, ResourceError>) -> Result<T, Miss> {
    match found {
        Ok(Some(found)) => Ok(found),
        Ok(None) => Err(Miss::Resource),
        Err(_) => Err(Miss::Error(Win32Error::BAD_EXE_FORMAT)),
    }
}

fn file_bytes(file: &ResourceFile<'_>) -> Option<Vec<u8>> {
    let len = usize::try_from(file.size()).ok()?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).ok()?;
    bytes.resize(len, 0);
    file.fill(0, &mut bytes).ok()?;
    Some(bytes)
}
