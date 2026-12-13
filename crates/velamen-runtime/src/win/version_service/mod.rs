//! `GetFileVersionInfo[Size][Ex]` and `GetFileVersionInfoByHandle` for package files, and for
//! files on disk whose satellites the package holds: the block Windows builds from the
//! `VS_VERSION_INFO` of a file or of its satellite, measured on build 26300. A call by name
//! reads the file a data-file load of its name reads ([`data_file`]), one by handle the file
//! the handle names.
//!
//! `FILE_VER_GET_LOCALISED` takes the block from the satellite ([`mui`]) when the file has one;
//! with `FILE_VER_GET_NEUTRAL` as well, the file's own `VS_FIXEDFILEINFO` replaces the one in
//! the block, which also happens when the block is the file's. Windows ignores other flags.

mod block;
mod mui;

use std::ops::Range;

use velamen_format::Entry;
use velamen_path::join;
use velamen_pe::{ResourceKey, ResourceLanguage, resource_type};
use velamen_status::Win32Error;
use velamen_vfs::{Target, Verdict};
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_DATA, ERROR_RESOURCE_DATA_NOT_FOUND,
    ERROR_RESOURCE_TYPE_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_READ_DATA, FILE_VER_GET_LOCALISED, FILE_VER_GET_NEUTRAL,
};

pub(crate) use self::block::MIN_BUFFER;
use self::block::{FIXED_INFO, FIXED_SIGNATURE, Root};
use super::dll_search::data_file;
use super::file_service::FileService;
use super::handle::Lease;
use super::mui::{DiskFile, DiskView, Image, ResourceFile, has_package_satellite};
use super::outcome::Outcome;
use crate::LanguageFallback;
use crate::package::ReadError;
use crate::resources::{ImageFile, ImageResources, ResourceError};

/// The flags of the forms without `Ex`.
pub(crate) const DEFAULT_FLAGS: u32 = FILE_VER_GET_LOCALISED | FILE_VER_GET_NEUTRAL;

/// `VS_VERSION_INFO`, the name `version.dll` looks up under `RT_VERSION`.
const VERSION_INFO: u16 = 1;

pub(crate) fn owns(service: &FileService, name: &[u16]) -> bool {
    data_file(service, name)
        .is_some_and(|path| !matches!(service.resolve(&path), Verdict::PassThrough))
}

pub(crate) fn size(service: &FileService, name: &[u16], flags: u32) -> Outcome<u32, Win32Error> {
    match subject(service, name, flags) {
        Outcome::Done(subject) => {
            Outcome::from(with_version(service, subject, flags, None, |found| {
                found.size()
            }))
        }
        Outcome::PassThrough => Outcome::PassThrough,
        Outcome::Fail(error) => Outcome::Fail(error),
    }
}

pub(crate) fn read(
    service: &FileService,
    name: &[u16],
    flags: u32,
    buffer: &mut [u8],
) -> Outcome<(), Win32Error> {
    match subject(service, name, flags) {
        Outcome::PassThrough => Outcome::PassThrough,
        _ if buffer.len() < MIN_BUFFER => Outcome::Fail(Win32Error(ERROR_INSUFFICIENT_BUFFER)),
        Outcome::Fail(error) => Outcome::Fail(error),
        Outcome::Done(subject) => {
            let len = Some(buffer.len());
            Outcome::from(with_version(service, subject, flags, len, |found| {
                found.copy(flags, buffer)
            }))
        }
    }
}

pub(crate) enum Handle<'s> {
    /// A package file or package-only directory.
    Package(Lease),
    /// A file on disk in the deployment whose satellite the package holds, mapped through the
    /// caller's handle as Windows maps it, by its path in the merged view.
    Disk(Subject<'s>),
}

/// What `GetFileVersionInfoByHandle(flags, handle)` reads, when the service answers for it:
/// for a localized call, also a file on disk in the deployment whose satellite the package
/// holds, which Windows does not see. `None` leaves the call to Windows, as for a handle
/// Windows fails to map.
pub(crate) fn handle(service: &FileService, handle: HANDLE, flags: u32) -> Option<Handle<'_>> {
    if let Some(lease) = service.package_object(handle) {
        return Some(Handle::Package(lease));
    }
    if flags & FILE_VER_GET_LOCALISED == 0 {
        return None;
    }
    let path = service.real_path(handle)?.as_units().to_vec();
    if !has_package_satellite(service, &path) {
        return None;
    }
    let file = ResourceFile::View(DiskView::map(handle)?);
    Some(Handle::Disk(Subject { path, file }))
}

/// The block `GetFileVersionInfoByHandle` returns for `handle`: the one `GetFileVersionInfoEx`
/// writes for the file's path into a buffer of the size the block needs (measured). Windows
/// maps the file, which fails for a directory or without read access.
pub(crate) fn by_handle(
    service: &FileService,
    handle: Handle<'_>,
    flags: u32,
) -> Outcome<Vec<u8>, Win32Error> {
    let subject = match handle {
        Handle::Package(lease) => {
            let Some(file) = lease
                .object()
                .file()
                .filter(|file| file.granted_access() & FILE_READ_DATA != 0)
            else {
                return Outcome::Fail(Win32Error(ERROR_RESOURCE_DATA_NOT_FOUND));
            };
            let entry = file.entry();
            let path = join(service.root().directory().as_units(), &entry.path());
            match package_subject(service, path, entry) {
                Ok(subject) => subject,
                Err(error) => return Outcome::Fail(error),
            }
        }
        Handle::Disk(subject) => subject,
    };
    Outcome::from(with_version(service, subject, flags, None, |found| {
        // Also for a `wLength` of 0, whose size `GetFileVersionInfoSize` reports as 0.
        let len = found.checked_root()?.len();
        let mut block = Vec::new();
        block
            .try_reserve_exact(len)
            .map_err(|_| Win32Error::NOT_ENOUGH_MEMORY)?;
        block.resize(len, 0);
        // Windows writes the file's `VS_FIXEDFILEINFO` past the end of a shorter block, which
        // corrupts its heap; the block goes without it.
        let flags = if block::holds_fixed_info(len) {
            flags
        } else {
            flags & !FILE_VER_GET_NEUTRAL
        };
        found.copy(flags, &mut block)?;
        Ok(block)
    }))
}

/// The file a call reads, and the path its satellites are found beside.
pub(crate) struct Subject<'s> {
    path: Vec<u16>,
    file: ResourceFile<'s>,
}

/// The file `name` names: the one a data-file load of it reads ([`data_file`]), when the
/// package has it, or, for a localized call, has a satellite of it: Windows, which does not see
/// that satellite, would answer for the file on disk without it.
fn subject<'s>(
    service: &'s FileService,
    name: &[u16],
    flags: u32,
) -> Outcome<Subject<'s>, Win32Error> {
    let Some(path) = data_file(service, name) else {
        return Outcome::PassThrough;
    };
    match service.resolve(&path) {
        Verdict::PassThrough
            if flags & FILE_VER_GET_LOCALISED != 0 && has_package_satellite(service, &path) =>
        {
            DiskFile::open(&path).map_or(Outcome::PassThrough, |file| {
                Outcome::Done(Subject {
                    path,
                    file: ResourceFile::Disk(file),
                })
            })
        }
        Verdict::PassThrough => Outcome::PassThrough,
        Verdict::Fail(error) => Outcome::Fail(error.win32()),
        Verdict::Package(Target::File(entry)) => package_subject(service, path, entry).into(),
        // As Windows reports for a directory.
        Verdict::Package(_) => Outcome::Fail(Win32Error(ERROR_RESOURCE_DATA_NOT_FOUND)),
    }
}

fn package_subject<'s>(
    service: &'s FileService,
    path: Vec<u16>,
    entry: Entry<'static>,
) -> Result<Subject<'s>, Win32Error> {
    let file = service
        .reader()
        .image_file(entry.id())
        .map_err(|error| code_of(&error))?;
    Ok(Subject {
        path,
        file: ResourceFile::Package(file),
    })
}

/// Finds the version resource the call takes from `subject` or its satellite. Windows checks
/// the length of a caller's buffer, `buffer_len`, once it opened the file.
fn with_version<T>(
    service: &FileService,
    subject: Subject<'_>,
    flags: u32,
    buffer_len: Option<usize>,
    serve: impl FnOnce(&Found<'_, '_>) -> Result<T, Win32Error>,
) -> Result<T, Win32Error> {
    let fallback = LanguageFallback::query(0).map_err(|_| Win32Error::NOT_ENOUGH_MEMORY)?;
    let language = fallback.language();
    let mut nt = Vec::new();
    let main = ImageResources::read(subject.file, &mut nt).map_err(|error| code_of(&error))?;
    if let Some(len) = buffer_len {
        block::check_buffer(len)?;
    }
    let mut satellite_nt = Vec::new();
    let satellite = if flags & FILE_VER_GET_LOCALISED == 0 {
        None
    } else {
        mui::satellite(service, &subject.path, &main, language, &mut satellite_nt)?
    };
    let (satellite, range) = match &satellite {
        Some((image, range)) => (Some(image), range.clone()),
        None => (
            None,
            find_version(&main, language)
                .map_err(|error| code_of(&error))?
                .ok_or_else(|| not_found(&main))?,
        ),
    };
    serve(&Found {
        main: &main,
        satellite,
        range,
        language,
    })
}

/// `RT_VERSION` `VS_VERSION_INFO` in the language `FindResource` takes.
fn find_version<F: ImageFile>(
    image: &ImageResources<'_, F>,
    language: ResourceLanguage<'_>,
) -> Result<Option<Range<u64>>, ResourceError> {
    let found = image.find(
        ResourceKey::Id(resource_type::VERSION),
        ResourceKey::Id(VERSION_INFO),
        language,
    )?;
    Ok(found.map(|(_, range)| range))
}

fn not_found<F: ImageFile>(image: &ImageResources<'_, F>) -> Win32Error {
    Win32Error(if image.has_resources() {
        ERROR_RESOURCE_TYPE_NOT_FOUND
    } else {
        ERROR_RESOURCE_DATA_NOT_FOUND
    })
}

struct Found<'a, 's> {
    main: &'a Image<'a, 's>,
    /// The satellite that holds the resource instead of `main`.
    satellite: Option<&'a Image<'a, 's>>,
    range: Range<u64>,
    language: ResourceLanguage<'a>,
}

impl Found<'_, '_> {
    fn size(&self) -> Result<u32, Win32Error> {
        self.checked_root().map(Root::size)
    }

    /// The root of a block whose `VS_FIXEDFILEINFO` has its signature.
    fn checked_root(&self) -> Result<Root, Win32Error> {
        let root = self.root()?;
        let mut signature = [0; FIXED_SIGNATURE.len()];
        read_exact(self.image(), &self.range, FIXED_INFO.start, &mut signature)?;
        if signature != FIXED_SIGNATURE {
            return Err(Win32Error(ERROR_INVALID_DATA));
        }
        Ok(root)
    }

    fn copy(&self, flags: u32, buffer: &mut [u8]) -> Result<(), Win32Error> {
        let layout = self.root()?.layout(buffer.len());
        let copied = buffer
            .get_mut(..layout.copied)
            .ok_or(Win32Error(ERROR_INSUFFICIENT_BUFFER))?;
        read_exact(self.image(), &self.range, 0, copied)?;
        layout.finish(buffer);
        if flags & DEFAULT_FLAGS == DEFAULT_FLAGS {
            let target = block::fixed_info(buffer)?;
            if let Some(range) = self.fixed_info() {
                read_exact(self.main, &range, FIXED_INFO.start, target)?;
            }
        }
        Ok(())
    }

    fn image(&self) -> &Image<'_, '_> {
        self.satellite.unwrap_or(self.main)
    }

    fn root(&self) -> Result<Root, Win32Error> {
        // Windows fails an empty resource as if it had none, once it checked the buffer.
        if self.range.is_empty() {
            return Err(Win32Error(ERROR_RESOURCE_TYPE_NOT_FOUND));
        }
        let mut root = [0; 2];
        // Shorter data reads as zero, which the check fails anyway.
        self.image()
            .read_range(&self.range, 0, &mut root)
            .map_err(|error| code_of(&error))?;
        Root::check(self.range.end - self.range.start, u16::from_le_bytes(root))
    }

    /// The main file's resource whose `VS_FIXEDFILEINFO` replaces the block's: Windows skips
    /// the copy when the file has none it could copy.
    fn fixed_info(&self) -> Option<Range<u64>> {
        let range = match self.satellite {
            Some(_) => find_version(self.main, self.language).ok().flatten()?,
            None => self.range.clone(),
        };
        (range.end - range.start >= FIXED_INFO.end as u64).then_some(range)
    }
}

fn read_exact(
    image: &Image<'_, '_>,
    range: &Range<u64>,
    offset: usize,
    buf: &mut [u8],
) -> Result<(), Win32Error> {
    match image.read_range(range, offset as u64, buf) {
        Ok(read) if read == buf.len() => Ok(()),
        Ok(_) => Err(Win32Error(ERROR_RESOURCE_DATA_NOT_FOUND)),
        Err(error) => Err(code_of(&error)),
    }
}

/// A file with no usable PE image or resource directory answers like one with no version
/// information, as Windows does for a non-PE file.
fn code_of(error: &ResourceError) -> Win32Error {
    match error {
        ResourceError::OutOfMemory => Win32Error::NOT_ENOUGH_MEMORY,
        ResourceError::Read(ReadError::Io(error)) => Win32Error(
            error
                .raw_os_error()
                .map_or(ERROR_RESOURCE_DATA_NOT_FOUND, i32::cast_unsigned),
        ),
        ResourceError::NoFile(_)
        | ResourceError::NotFile(_)
        | ResourceError::Image(_)
        | ResourceError::OutsideFile
        | ResourceError::Read(_) => Win32Error(ERROR_RESOURCE_DATA_NOT_FOUND),
    }
}
