//! Placeholder images and the registry that maps a mapped placeholder back to its real image.
//! A placeholder has the real image's `SizeOfImage`, `ImageBase`, entry point, alignment and
//! loader characteristics, one writable section covering the rest, or only its raw data where
//! the sections are aligned below a page, and no payload.
//!
//! A placeholder is `<root>\<n>\<file name>`, where `<n>` numbers its logical directory. The
//! loader knows a module by that file name and searches its directory for the module's
//! dependencies, so modules that share a logical directory share a placeholder directory and
//! same-named modules of different directories stay apart, as on disk; the number keeps the
//! path short however deep the logical directory is. The file system calls go through `std`,
//! which gives a long path the extended-length prefix. The loader is given the plain path: it
//! accepts one of any length even in a process that is not long-path aware, and it would keep a
//! `\\?\` prefix in the module's recorded name (both measured on build 26300).

use std::collections::{HashMap, hash_map};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use velamen_bootstrap::protocol::{
    self, DIRECTORY_PREFIX, IMPORTS, MARKER, MIN_HEADERS, NONCE_MAGIC, NONCE_OFFSET,
    PE_HEADER_OFFSET, RELOCATIONS, SECTION_CHARACTERISTICS, SECTION_NAME, SECTION_RAW_SIZE,
};
use velamen_path::units::ascii;
use velamen_path::{
    LogicalNameError, LogicalPath, MAX_COMPONENT_UNITS, directory_part, eq_ignore_case, file_name,
    full_path, is_under, upcase, upcase_units,
};
use velamen_pe::{
    CliFlags, CliHeader, DataDirectory, DirectoryIndex, DllCharacteristics, FileCharacteristics,
    FileHeader, HeaderOffsets, Machine, OptionalHeader, OptionalHeaderKind, PeFile, PeHeaders,
    SectionCharacteristics, SectionHeader, write,
};
use windows_sys::Wdk::Storage::FileSystem::{MEMORY_INFORMATION_CLASS, NtQueryVirtualMemory};
use windows_sys::Win32::Foundation::{
    ERROR_BAD_EXE_FORMAT, ERROR_FILENAME_EXCED_RANGE, HMODULE, RtlNtStatusToDosError,
    STATUS_BUFFER_OVERFLOW, STATUS_SUCCESS, UNICODE_STRING,
};
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_GUARD, PAGE_NOACCESS, VirtualQuery,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId};

use super::{cfg, fill::RealImage, foreign};
use crate::win::file_service::{WindowsDirectories, system_path};
use crate::win::hook::memory::PAGE_LEN;
use crate::win::sys;
use crate::win::sys::modules::{
    FreeLibrary, GetModuleFileNameW, LdrAddRefDll, LdrLoadDll, LoadLibraryExW,
};
use crate::win::wide;

const CLI_OFFSET: u32 = NONCE_OFFSET + 16;
#[expect(
    clippy::cast_possible_truncation,
    reason = "the CLI header is 72 bytes"
)]
const CLI_HEADER_SIZE: u32 = CliHeader::SIZE as u32;
/// The part of the placeholder section that must lie inside the image, but in the first page of
/// one aligned below a page.
const NONCE_END: u32 = NONCE_OFFSET + 16;
/// The part that must lie inside a PE32 image, which holds a CLI header too.
const CLI_END: u32 = CLI_OFFSET + CLI_HEADER_SIZE;
const TOO_SMALL: &str = "the image is too small for a placeholder, whose section needs 144 bytes \
                         of it";
const TOO_SMALL_PE32: &str = "the image is too small for a placeholder, whose section needs 216 \
                              bytes of a PE32 image";
const NO_SECTION: &str = "the image is too small for a placeholder, whose section must start \
                          inside it";
const _: () = assert!(
    NONCE_END == 144 && CLI_END == 216,
    "the messages name these sizes"
);
const CHARACTERISTICS: FileCharacteristics = FileCharacteristics(
    FileCharacteristics::EXECUTABLE_IMAGE.0
        | FileCharacteristics::LARGE_ADDRESS_AWARE.0
        | FileCharacteristics::DLL.0,
);
const DIRECTORIES_LEN: usize = DirectoryIndex::COUNT as usize * DataDirectory::SIZE;
/// The longest `\<n>\<file name>` after the private directory: `<n>` is a `usize`.
const PLACEHOLDER_TAIL: usize = 1 + 20 + 1 + MAX_COMPONENT_UNITS;
/// Not defined by `windows-sys`.
const MEMORY_MAPPED_FILENAME_INFORMATION: MEMORY_INFORMATION_CLASS = 2;

#[derive(Debug)]
pub(crate) struct RegisteredPlaceholder {
    pub(crate) real: Arc<RealImage>,
    pub(crate) section_rva: u32,
    pub(crate) cfg: Option<Arc<cfg::Plan>>,
    pub(super) match_units: Vec<u16>,
}

impl RegisteredPlaceholder {
    /// Restores the CFG targets of this placeholder's image at `base` if Windows still maps it
    /// there. A loader reference holds the image meanwhile, and another image Windows mapped
    /// at that address since is left alone.
    fn restore_cfg(&self, base: HMODULE) -> Result<(), cfg::CfgError> {
        let Some(plan) = &self.cfg else {
            return Ok(());
        };
        // SAFETY: the loader looks the handle up; one that is no module's base fails.
        if unsafe { LdrAddRefDll::call(0, base) } != STATUS_SUCCESS {
            return Ok(());
        }
        let restored = if mapped_path_matches(&self.match_units, base.cast_const().cast()) {
            cfg::apply(plan, base.cast())
        } else {
            Ok(())
        };
        // SAFETY: gives back the reference taken above.
        unsafe { FreeLibrary::call(base) };
        restored
    }
}

/// Where Windows looks for the dependencies of a placeholder it loads that it has not loaded yet.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Dependencies<'a> {
    /// Next to the placeholder, then in System32; a managed image's in the standard order.
    Beside,
    /// Only in these directories, in order: an `LdrLoadDll` search path, `;`-separated and
    /// NUL-terminated. Windows searches it for every module the load maps, forwarder targets
    /// included, and adds no directory of its own: not the placeholder's, the application's,
    /// System32, the current directory, nor any `SetDllDirectory`, `AddDllDirectory` or
    /// `SetDefaultDllDirectories` setting (measured on build 26300).
    Path(&'a [u16]),
}

/// Placeholders in one private directory, removed together.
#[derive(Debug)]
pub struct PlaceholderSet {
    root: PathBuf,
    root_units: Box<[u16]>,
    // Never held across a loader call: a `DllMain` may load another placeholder.
    state: Mutex<State>,
}

/// Keyed by upcased logical path, upcased logical directory and upcased placeholder path.
#[derive(Debug, Default)]
struct State {
    entries: HashMap<Vec<u16>, Entry>,
    directories: HashMap<Vec<u16>, usize>,
    logical: HashMap<Vec<u16>, Box<[u16]>>,
}

#[derive(Debug)]
struct Entry {
    path: PathBuf,
    nonce: u64,
    /// What the registry maps `nonce` to until the set is removed.
    registered: Arc<RegisteredPlaceholder>,
}

static REGISTRY: LazyLock<Mutex<HashMap<u64, Arc<RegisteredPlaceholder>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn registry() -> MutexGuard<'static, HashMap<u64, Arc<RegisteredPlaceholder>>> {
    REGISTRY.lock().unwrap_or_else(PoisonError::into_inner)
}

fn registered(nonce: u64) -> Option<Arc<RegisteredPlaceholder>> {
    registry().get(&nonce).cloned()
}

/// What a test does with each placeholder once it is written.
#[cfg(test)]
pub(crate) static WRITTEN: Mutex<Option<fn(&Path)>> = Mutex::new(None);

/// The directory placeholder directories are created in: the short path of the temporary
/// directory `std::env::temp_dir` gives, as short as a placeholder's path can be. Windows fails
/// to load a DLL with a manifest from a path longer than 250 units (measured on build 26300),
/// and a load's search path cannot list a directory whose path holds a `;`, which no short name
/// does. Where the volume keeps no short name, the path stays as it is.
pub(crate) fn placeholder_parent() -> PathBuf {
    let temp = std::env::temp_dir();
    short_path(&temp).unwrap_or(temp)
}

/// The short path of `path`, queried in its extended-length spelling, without which one of
/// `MAX_PATH` units or more is not found (measured on build 26300), and returned in the plain
/// one.
fn short_path(path: &Path) -> Option<PathBuf> {
    let units: Vec<u16> = path.as_os_str().encode_wide().collect();
    let long: Vec<u16> = full_path(&units, &WindowsDirectories::new())
        .ok()?
        .to_extended_length()
        .into_iter()
        .chain([0])
        .collect();
    let short = system_path(|buffer, capacity| {
        // SAFETY: `long` is NUL-terminated; the buffer is null or holds `capacity` units.
        unsafe { sys::files::GetShortPathNameW::call(long.as_ptr(), buffer, capacity) }
    })
    .ok()?;
    Some(PathBuf::from(OsString::from_wide(&plain(short))))
}

/// `path` without the extended-length prefix: `\\?\` before a drive, `\\?\UNC\` for `\\`.
fn plain(path: Vec<u16>) -> Vec<u16> {
    const VERBATIM: [u16; 4] = ascii(br"\\?\");
    const UNC: [u16; 4] = ascii(br"UNC\");
    let Some(rest) = path.strip_prefix(&VERBATIM) else {
        return path;
    };
    match rest.strip_prefix(&UNC) {
        Some(share) => [&VERBATIM[..2], share].concat(),
        None => rest.to_vec(),
    }
}

impl PlaceholderSet {
    /// Creates a private directory for this process under the short path of the temporary
    /// directory.
    pub fn new() -> Result<Self, PlaceholderError> {
        let temp = placeholder_parent();
        for _ in 0..16 {
            let name = format!("{DIRECTORY_PREFIX}{}-{:016x}", process_id(), next_nonce());
            let root = temp.join(&name);
            match create_directory(&root) {
                Ok(()) => {
                    foreign::created(&name);
                    return Ok(Self {
                        root_units: root.as_os_str().encode_wide().collect(),
                        root,
                        state: Mutex::default(),
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(PlaceholderError::Io(error)),
            }
        }
        Err(PlaceholderError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no unique placeholder directory name",
        )))
    }

    /// The private directory holding this set's placeholders.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn contains(&self, path: &[u16]) -> bool {
        is_under(path, &self.root_units)
    }

    pub(crate) fn contains_module(&self, handle: HMODULE) -> bool {
        // The directory and the separator after it; a longer path is truncated.
        let mut path = module_path(handle, self.root_units.len() + 2);
        path.truncate(self.root_units.len() + 1);
        self.contains(&path)
    }

    /// The logical path of the module `handle` when Windows knows it by one of this set's
    /// placeholder paths, compared ordinally ignoring case.
    pub(crate) fn logical_of_module(&self, handle: HMODULE) -> Option<Box<[u16]>> {
        // One unit more than the longest placeholder path tells a longer path, which Windows
        // truncates to the buffer.
        let capacity = self.root_units.len() + PLACEHOLDER_TAIL + 1;
        let mut path = module_path(handle, capacity);
        if path.len() >= capacity || !self.contains(&path) {
            return None;
        }
        for unit in &mut path {
            *unit = upcase(*unit);
        }
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .logical
            .get(&path)
            .cloned()
    }

    /// The first request for a logical name (compared ordinally, ignoring case) fixes the
    /// spelling of its file name; later requests return the same file. Its logical directory,
    /// compared the same way, selects its placeholder directory.
    pub fn add(&self, logical: &Path, real: &Path) -> Result<PathBuf, PlaceholderError> {
        let data = fs::read(real).map_err(PlaceholderError::Io)?;
        let units: Vec<u16> = logical.as_os_str().encode_wide().collect();
        self.add_units(&units, Arc::new(data))
    }

    /// Like [`Self::add`], but the real image stays in memory, never on disk.
    pub fn add_bytes(&self, logical: &Path, data: &[u8]) -> Result<PathBuf, PlaceholderError> {
        let units: Vec<u16> = logical.as_os_str().encode_wide().collect();
        self.add_units(&units, Arc::new(data.to_vec()))
    }

    pub(crate) fn add_units(
        &self,
        units: &[u16],
        data: Arc<Vec<u8>>,
    ) -> Result<PathBuf, PlaceholderError> {
        let logical = LogicalPath::new(units).map_err(PlaceholderError::Logical)?;
        let key: Vec<u16> = upcase_units(logical.as_units()).collect();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = state.entries.get(&key) {
            return Ok(entry.path.clone());
        }
        let image = RealImage::new(data).map_err(PlaceholderError::Image)?;
        // Before writing anything: a module whose CFG table is unusable must never reach
        // the loader.
        let plan = cfg::Plan::parse(image.data.as_slice()).map_err(PlaceholderError::Cfg)?;
        let real = Arc::new(image);
        let plan = plan.map(Arc::new);
        let nonce = next_nonce();
        let placeholder = build_placeholder(&real, nonce)?;

        let directory = state
            .directory(&self.root, logical.as_units())
            .map_err(PlaceholderError::Io)?;
        let name = file_name(logical.as_units());
        let path = self
            .root
            .join(directory.to_string())
            .join(OsString::from_wide(name));
        write_file(&path, &placeholder.bytes).map_err(PlaceholderError::Io)?;

        // A mapped file is named by its NT path, which matches only from the private
        // directory's name on.
        let match_units = self
            .root
            .file_name()
            .unwrap_or_default()
            .encode_wide()
            .chain(format!("\\{directory}\\").encode_utf16())
            .chain(name.iter().copied())
            .collect();
        let registered = Arc::new(RegisteredPlaceholder {
            real: Arc::clone(&real),
            section_rva: placeholder.section_rva,
            cfg: plan,
            match_units,
        });
        {
            let mut table = registry();
            if table.contains_key(&nonce) {
                drop(table);
                let _ = sys::scoped(|| fs::remove_file(&path));
                return Err(PlaceholderError::NonceCollision);
            }
            table.insert(nonce, Arc::clone(&registered));
        }
        state.logical.insert(
            path.as_os_str().encode_wide().map(upcase).collect(),
            logical.as_units().into(),
        );
        state.entries.insert(
            key,
            Entry {
                path: path.clone(),
                nonce,
                registered,
            },
        );
        drop(state);
        #[cfg(test)]
        if let Some(written) = *WRITTEN.lock().unwrap_or_else(PoisonError::into_inner) {
            written(&path);
        }
        Ok(path)
    }

    /// The directory of the placeholders of the modules in the logical directory `logical`
    /// (empty for the top level), compared ordinally ignoring case, once one is written.
    pub(crate) fn directory_of(&self, logical: &[u16]) -> Option<PathBuf> {
        let key: Vec<u16> = upcase_units(logical).collect();
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let directory = state.directories.get(&key)?;
        Some(self.root.join(directory.to_string()))
    }

    #[must_use]
    pub fn path(&self, logical: &Path) -> Option<PathBuf> {
        let units: Vec<u16> = logical.as_os_str().encode_wide().collect();
        self.path_units(&units)
    }

    #[must_use]
    pub(crate) fn path_units(&self, logical: &[u16]) -> Option<PathBuf> {
        let key: Vec<u16> = upcase_units(logical).collect();
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .get(&key)
            .map(|entry| entry.path.clone())
    }

    /// Loads the placeholder for `logical` and restores CFG for every placeholder the load
    /// filled, dependencies included; TLS callbacks and `DllMain` run before that. When the load
    /// fails, it restores those Windows keeps because something outside the load holds them.
    ///
    /// # Errors
    ///
    /// A CFG restoration that fails is the error, even of a load that failed; the new module
    /// reference is released first.
    pub fn load(&self, logical: &Path) -> Result<HMODULE, LoadError> {
        let units: Vec<u16> = logical.as_os_str().encode_wide().collect();
        self.load_units(&units, Dependencies::Beside)
    }

    pub(crate) fn load_units(
        &self,
        logical: &[u16],
        dependencies: Dependencies<'_>,
    ) -> Result<HMODULE, LoadError> {
        let key: Vec<u16> = upcase_units(logical).collect();
        let (entry_path, registered, length) = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(entry) = state.entries.get(&key) else {
                return Err(LoadError::UnknownName);
            };
            (
                entry.path.clone(),
                Arc::clone(&entry.registered),
                state.entries.len(),
            )
        };

        let _collector = cfg::collect();
        cfg::reserve(length);
        let mark = cfg::mark();
        let refused = foreign::refusals();
        let path = wide::from_path(&entry_path);
        // The originals: a placeholder is not an application request, so the module
        // service's loader hooks must not see it.
        let (module, failed) = match dependencies {
            Dependencies::Beside => {
                let flags = if registered.real.is_managed {
                    0
                } else {
                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32
                };
                // SAFETY: `path` is a NUL-terminated path, and no file handle is passed.
                let module = unsafe { LoadLibraryExW::call(path.as_ptr(), ptr::null_mut(), flags) };
                (module, module.is_null().then(io::Error::last_os_error))
            }
            Dependencies::Path(search) => load_dll(search, &path),
        };
        // A module of the load that was not filled fails it as a damaged image fails one.
        let (module, failed) = if foreign::refusals() == refused {
            (module, failed)
        } else {
            if failed.is_none() {
                // SAFETY: the reference the load above took is released exactly once here.
                unsafe { FreeLibrary::call(module) };
            }
            let damaged = io::Error::from_raw_os_error(ERROR_BAD_EXE_FORMAT.cast_signed());
            (ptr::null_mut(), Some(damaged))
        };

        let mut filled = cfg::take(mark);
        // An already loaded module was not filled again, so it is not recorded; restoring it
        // twice is harmless.
        if failed.is_none()
            && registered.cfg.is_some()
            && !filled.iter().any(|entry| entry.base == module as usize)
        {
            filled.push(cfg::Pending {
                base: module as usize,
                placeholder: registered,
            });
        }
        // Every one, so that an error leaves no other image Windows keeps without its targets.
        let restored = filled
            .iter()
            .map(|entry| entry.placeholder.restore_cfg(entry.base as HMODULE))
            .fold(Ok(()), Result::and);
        match (failed, restored) {
            (None, Ok(())) => Ok(module),
            (Some(error), Ok(())) => Err(LoadError::Load(error)),
            (failed, Err(error)) => {
                if failed.is_none() {
                    // SAFETY: the reference the load above took is released exactly once here.
                    unsafe { FreeLibrary::call(module) };
                }
                Err(LoadError::Cfg(error))
            }
        }
    }

    /// Restores the CFG targets of the module loaded from the placeholder for `logical` at
    /// `base`, if Windows still maps it there. [`Self::load`] misses a dependency the loader
    /// mapped on one of its worker threads; restoring a module twice is harmless.
    pub(crate) fn restore_cfg(&self, logical: &[u16], base: HMODULE) -> Result<(), LoadError> {
        let key: Vec<u16> = upcase_units(logical).collect();
        let registered = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let entry = state.entries.get(&key).ok_or(LoadError::UnknownName)?;
            Arc::clone(&entry.registered)
        };
        registered.restore_cfg(base).map_err(LoadError::Cfg)
    }

    /// Removes every placeholder and the private directory. Files still mapped by a loaded
    /// module may stay until it is unloaded.
    pub fn remove(self) -> Result<(), PlaceholderError> {
        {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let mut table = registry();
            for entry in state.entries.values() {
                table.remove(&entry.nonce);
            }
        }
        if !removable_root(&self.root) {
            return Err(PlaceholderError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to remove a directory this process did not create",
            )));
        }
        match sys::scoped(|| fs::remove_dir_all(&self.root)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(PlaceholderError::Io(error)),
        }
    }
}

impl State {
    /// The number of the placeholder directory for the logical directory of `logical`,
    /// created on first use.
    fn directory(&mut self, root: &Path, logical: &[u16]) -> io::Result<usize> {
        let key = upcase_units(directory_part(logical).unwrap_or_default()).collect();
        let next = self.directories.len();
        match self.directories.entry(key) {
            hash_map::Entry::Occupied(entry) => Ok(*entry.get()),
            hash_map::Entry::Vacant(entry) => {
                create_directory(&root.join(next.to_string()))?;
                Ok(*entry.insert(next))
            }
        }
    }
}

/// What Windows reports as the path of the module `handle`, cut to fit `capacity` units with
/// the terminator: a longer path comes back `capacity` units long.
fn module_path(handle: HMODULE, capacity: usize) -> Vec<u16> {
    let mut buffer = vec![0u16; capacity];
    let size = u32::try_from(capacity).unwrap_or(u32::MAX);
    // SAFETY: `buffer` is writable for `size` units.
    let written = unsafe { GetModuleFileNameW::call(handle, buffer.as_mut_ptr(), size) };
    buffer.truncate(usize::try_from(written).unwrap_or(0));
    buffer
}

pub(crate) fn recognize(base: *mut u8, view_size: usize) -> Option<Arc<RegisteredPlaceholder>> {
    if base.is_null() || view_size < PAGE_LEN || !is_readable(base, PAGE_LEN) {
        return None;
    }
    // SAFETY: the first page of the view is committed and readable, as just checked.
    let bytes = unsafe { slice::from_raw_parts(base.cast_const(), PAGE_LEN) };
    let dos = bytes.get(..64)?;
    let nt_offset = usize::try_from(PeHeaders::nt_headers_offset(dos).ok()?).ok()?;
    if nt_offset.checked_add(24)? > bytes.len() {
        return None;
    }
    let nt = bytes.get(nt_offset..)?;
    let headers = PeHeaders::parse(dos, nt, view_size as u64).ok()?;
    let optional = headers.optional_header();
    let machine = headers.file_header().machine;
    let kind = optional.kind;
    if !matches!(
        (machine, kind),
        (Machine::AMD64, OptionalHeaderKind::Pe32Plus) | (Machine::I386, OptionalHeaderKind::Pe32)
    ) || optional.loader_flags != MARKER
        || headers.file_header().number_of_sections != 1
    {
        return None;
    }
    let section = headers.sections().next()?;
    if section.name_bytes() != SECTION_NAME || section.characteristics.0 != SECTION_CHARACTERISTICS
    {
        return None;
    }
    let nonce_rva = section.virtual_address.checked_add(NONCE_OFFSET)?;
    let nonce_end = usize::try_from(nonce_rva.checked_add(16)?).ok()?;
    // The nonce of a placeholder aligned below a page may lie past its section, in the first
    // page; see `build_placeholder`.
    if nonce_end > view_size
        || (nonce_end > PAGE_LEN && NONCE_OFFSET.checked_add(16)? > section.virtual_extent())
    {
        return None;
    }
    let slot = base.wrapping_add(usize::try_from(nonce_rva).ok()?);
    // SAFETY: `nonce_rva + 16` lies inside the view: in its first page, checked readable, or
    // in the section, which the view commits.
    let magic = unsafe { ptr::read_unaligned(slot.cast::<u64>()) };
    if magic != NONCE_MAGIC {
        return None;
    }
    // SAFETY: the nonce follows the magic inside the same checked range.
    let nonce = unsafe { ptr::read_unaligned(slot.wrapping_add(8).cast::<u64>()) };
    let registered = registered(nonce)?;
    if registered.real.machine != machine
        || registered.real.kind != kind
        || registered.real.size_of_image != optional.size_of_image
        || registered.real.entry != optional.address_of_entry_point
        || registered.section_rva != section.virtual_address
        || (optional.image_base != registered.real.image_base && optional.image_base != base as u64)
    {
        return None;
    }
    if !mapped_path_matches(&registered.match_units, base) {
        return None;
    }
    Some(registered)
}

fn mapped_path_matches(expected: &[u16], base: *const u8) -> bool {
    let mut buffer = Vec::new();
    mapped_file_name(base, &mut buffer)
        .and_then(|mapped| mapped.get(mapped.len().checked_sub(expected.len())?..))
        .is_some_and(|tail| eq_ignore_case(tail, expected))
}

/// The NT path of the file mapped at `base`, of any length, stored in `buffer`.
/// `K32GetMappedFileNameW` fails for one longer than `MAX_PATH` whatever the buffer size
/// (measured on build 26300).
pub(super) fn mapped_file_name(base: *const u8, buffer: &mut Vec<u64>) -> Option<&[u16]> {
    // Bytes; enough for most names. The `u64` elements align the `UNICODE_STRING` header.
    let mut needed: usize = 1024;
    loop {
        buffer.resize(needed.div_ceil(size_of::<u64>()), 0);
        let capacity = size_of_val(buffer.as_slice());
        // SAFETY: the current process pseudo handle is always valid and needs no closing.
        let process = unsafe { GetCurrentProcess() };
        // SAFETY: `buffer` is writable for `capacity` bytes and `needed` is a valid output.
        let status = unsafe {
            NtQueryVirtualMemory(
                process,
                base.cast(),
                MEMORY_MAPPED_FILENAME_INFORMATION,
                buffer.as_mut_ptr().cast(),
                capacity,
                &raw mut needed,
            )
        };
        // Each retry is larger, and a name is at most 32,767 units.
        if status == STATUS_BUFFER_OVERFLOW && needed > capacity {
            continue;
        }
        if status < 0 {
            return None;
        }
        break;
    }
    // SAFETY: a successful query stores a `UNICODE_STRING` at the start of the buffer.
    let name = unsafe { buffer.as_ptr().cast::<UNICODE_STRING>().read() };
    let offset = (name.Buffer as usize).checked_sub(buffer.as_ptr() as usize)?;
    let length = usize::from(name.Length);
    if offset.checked_add(length)? > size_of_val(buffer.as_slice()) || !offset.is_multiple_of(2) {
        return None;
    }
    // SAFETY: the name lies inside `buffer`, which the returned slice borrows.
    Some(unsafe { slice::from_raw_parts(name.Buffer.cast_const(), length / 2) })
}

/// Whether `len` bytes from `address` read without a fault or a guard-page exception.
/// `NtMapViewOfSection` commits a view it maps without access or guarded all the same; the first
/// page of a placeholder the loader maps is read-only, and x64 reads an execute-only page
/// (measured on build 26300).
fn is_readable(address: *const u8, len: usize) -> bool {
    let mut info = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: `info` is writable and `address` is in this process's address space.
    let written = unsafe {
        VirtualQuery(
            address.cast(),
            &raw mut info,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    written != 0
        && info.State == MEM_COMMIT
        && info.Protect & (PAGE_NOACCESS | PAGE_GUARD) == 0
        && info.RegionSize >= len
}

struct PlaceholderBytes {
    bytes: Vec<u8>,
    section_rva: u32,
}

#[expect(
    clippy::too_many_lines,
    reason = "a placeholder is one fixed byte layout; splitting it obscures the offsets"
)]
fn build_placeholder(real: &RealImage, nonce: u64) -> Result<PlaceholderBytes, PlaceholderError> {
    let kind = real.kind;
    let optional_fixed = match kind {
        OptionalHeaderKind::Pe32 => OptionalHeader::PE32_FIXED_SIZE,
        OptionalHeaderKind::Pe32Plus => OptionalHeader::PE32_PLUS_FIXED_SIZE,
    };
    let optional_size = real.optional_header_size;
    if optional_size < optional_fixed + DIRECTORIES_LEN {
        return Err(PlaceholderError::Shape(
            "the optional header does not hold the 16 data directories",
        ));
    }
    let below_a_page = real.is_aligned_below_a_page();
    // An image aligned below a page may be smaller than a placeholder with the headers of a
    // page-aligned one: a DLL of one section aligned to 512 bytes has 0x400, one without a CRT
    // aligned to 16 bytes 0x450. Its placeholder has the smallest headers instead.
    let nt_headers = if below_a_page {
        PeHeaders::DOS_HEADER_LEN
    } else {
        PE_HEADER_OFFSET
    };
    let file_header = nt_headers + PeHeaders::NT_SIGNATURE.len();
    let optional_header = file_header + FileHeader::SIZE;
    let section_table = optional_header + optional_size;
    let offsets = HeaderOffsets {
        nt_headers,
        file_header,
        optional_header,
        data_directories: optional_header + optional_fixed,
        section_table,
        section_table_end: section_table + SectionHeader::SIZE,
    };
    let headers = if below_a_page {
        u32::try_from(offsets.section_table_end).ok()
    } else {
        Some(real.size_of_headers.max(MIN_HEADERS))
    };
    let size_headers = headers
        .and_then(|headers| align_up(headers, real.file_alignment))
        .ok_or(PlaceholderError::Shape(
            "SizeOfHeaders is not representable",
        ))?;
    let raw = size_headers as usize;
    if section_table > raw {
        return Err(PlaceholderError::Shape(
            "the optional header does not fit in the placeholder headers",
        ));
    }
    let section_rva = align_up(size_headers, real.section_alignment).ok_or(
        PlaceholderError::Shape("the placeholder section address overflowed"),
    )?;
    // Below a page Windows maps the placeholder file to the end of its page, past its section and
    // SizeOfImage, so a nonce in the first page is found wherever the image ends; it refuses an
    // image whose section starts at SizeOfImage with STATUS_INVALID_IMAGE_FORMAT, and takes a
    // PE32 image for IL-only only where its CLI header ends inside SizeOfImage (measured on build
    // 26300).
    let nonce_in_first_page = below_a_page
        && section_rva
            .checked_add(NONCE_END)
            .is_some_and(|end| end as usize <= PAGE_LEN);
    let (content, too_small) = match kind {
        OptionalHeaderKind::Pe32 => (CLI_END, TOO_SMALL_PE32),
        OptionalHeaderKind::Pe32Plus if nonce_in_first_page => (1, NO_SECTION),
        OptionalHeaderKind::Pe32Plus => (NONCE_END, TOO_SMALL),
    };
    let room = real
        .size_of_image
        .checked_sub(section_rva)
        .filter(|&room| room >= content)
        .ok_or(PlaceholderError::Shape(too_small))?;
    // Windows maps an image aligned below a page whole whatever its sections cover, and refuses
    // one whose section is larger than its raw data (measured on build 26300).
    let virtual_size = if below_a_page {
        room.min(SECTION_RAW_SIZE)
    } else {
        room
    };
    let mut buffer = vec![0u8; raw + SECTION_RAW_SIZE as usize];

    put(
        &mut buffer,
        0,
        &write::dos_header(u32::try_from(nt_headers).unwrap_or_default()),
    )?;
    put(&mut buffer, offsets.nt_headers, &PeHeaders::NT_SIGNATURE)?;
    let file_header = real
        .data
        .get(real.nt_offset + PeHeaders::NT_SIGNATURE.len()..)
        .and_then(|rest| rest.get(..FileHeader::SIZE))
        .ok_or(PlaceholderError::Shape("the real file header is truncated"))?;
    put(&mut buffer, offsets.file_header, file_header)?;
    put_u16(&mut buffer, offsets.number_of_sections(), 1)?;
    // A managed entry assembly is an EXE image with a .dll name; the loader only takes
    // a placeholder as a DLL, so the placeholder declares itself one. Windows does not move a
    // native image whose relocations are stripped, whatever its DllCharacteristics ask for
    // (measured on build 26300); the placeholder says so too, so that it is filled where the
    // image would be mapped.
    let characteristics = if real.relocs_stripped {
        CHARACTERISTICS.0 | FileCharacteristics::RELOCS_STRIPPED.0
    } else {
        CHARACTERISTICS.0
    };
    put_u16(&mut buffer, offsets.characteristics(), characteristics)?;

    let optional = real
        .data
        .get(real.optional_header_offset..)
        .and_then(|rest| rest.get(..optional_size))
        .ok_or(PlaceholderError::Shape(
            "the real optional header is truncated",
        ))?;
    put(&mut buffer, offsets.optional_header, optional)?;
    put_u32(&mut buffer, offsets.size_of_headers(), size_headers)?;
    put_u32(&mut buffer, offsets.check_sum(), 0)?;
    put_u16(
        &mut buffer,
        offsets.dll_characteristics(),
        real.dll_characteristics & !DllCharacteristics::GUARD_CF.0,
    )?;
    put_u32(&mut buffer, offsets.loader_flags(), MARKER)?;
    put_u32(
        &mut buffer,
        offsets.number_of_rva_and_sizes(),
        DirectoryIndex::COUNT,
    )?;
    put(&mut buffer, offsets.data_directories, &[0; DIRECTORIES_LEN])?;
    let cli = (kind == OptionalHeaderKind::Pe32)
        .then_some((DirectoryIndex::ClrRuntime, (CLI_OFFSET, CLI_HEADER_SIZE)));
    for (index, (offset, size)) in [
        (DirectoryIndex::Import, IMPORTS),
        (DirectoryIndex::BaseReloc, RELOCATIONS),
    ]
    .into_iter()
    .chain(cli)
    {
        let directory = DataDirectory {
            virtual_address: section_rva + offset,
            size,
        };
        put(
            &mut buffer,
            offsets.data_directory(index),
            &directory.encode(),
        )?;
    }

    let section = SectionHeader {
        name: SECTION_NAME,
        virtual_size,
        virtual_address: section_rva,
        size_of_raw_data: SECTION_RAW_SIZE,
        pointer_to_raw_data: size_headers,
        pointer_to_relocations: 0,
        pointer_to_linenumbers: 0,
        number_of_relocations: 0,
        number_of_linenumbers: 0,
        characteristics: SectionCharacteristics(SECTION_CHARACTERISTICS),
    };
    put(&mut buffer, offsets.section_header(0), &section.encode())?;

    put(&mut buffer, raw, &protocol::section(section_rva, nonce))?;
    if kind == OptionalHeaderKind::Pe32 {
        // `LdrpCorValidateImage` admits an I386 image into a 64-bit process only when it is
        // IL-only, and it checks the placeholder before the real headers replace it.
        let empty = DataDirectory {
            virtual_address: 0,
            size: 0,
        };
        let header = CliHeader {
            cb: CLI_HEADER_SIZE,
            runtime_version: (2, 5),
            metadata: empty,
            flags: CliFlags::IL_ONLY,
            entry_point: 0,
            resources: empty,
            strong_name_signature: empty,
            code_manager_table: empty,
            vtable_fixups: empty,
            export_address_table_jumps: empty,
            managed_native_header: empty,
        };
        put(&mut buffer, raw + CLI_OFFSET as usize, &header.encode())?;
    }

    check_placeholder(&buffer, real, size_headers, section_rva, nonce)?;
    Ok(PlaceholderBytes {
        bytes: buffer,
        section_rva,
    })
}

fn check_placeholder(
    bytes: &[u8],
    real: &RealImage,
    size_headers: u32,
    section_rva: u32,
    nonce: u64,
) -> Result<(), PlaceholderError> {
    let file = PeFile::parse(bytes).map_err(PlaceholderError::Pe)?;
    file.validate_layout().map_err(PlaceholderError::Layout)?;
    let header = file.optional_header();
    if file.file_header().machine != real.machine
        || header.kind != real.kind
        || header.size_of_image != real.size_of_image
        || header.image_base != real.image_base
        || header.address_of_entry_point != real.entry
        || header.section_alignment != real.section_alignment
        || header.file_alignment != real.file_alignment
        || header.size_of_headers != size_headers
        || header.dll_characteristics.0
            != (real.dll_characteristics & !DllCharacteristics::GUARD_CF.0)
        || header.loader_flags != MARKER
        || file.file_header().number_of_sections != 1
    {
        return Err(PlaceholderError::Shape(
            "the generated header does not match the real image",
        ));
    }
    if real.kind == OptionalHeaderKind::Pe32 {
        let cli = file.cli_header().map_err(PlaceholderError::Pe)?;
        if cli.is_none_or(|cli| !cli.flags.contains(CliFlags::IL_ONLY)) {
            return Err(PlaceholderError::Shape(
                "the generated PE32 header is not marked IL-only",
            ));
        }
    }
    let section = file.sections().next().ok_or(PlaceholderError::Shape(
        "the generated placeholder has no section",
    ))?;
    if section.name_bytes() != SECTION_NAME
        || section.virtual_address != section_rva
        || section.characteristics.0 != SECTION_CHARACTERISTICS
    {
        return Err(PlaceholderError::Shape(
            "the generated section does not have the placeholder shape",
        ));
    }
    let raw = size_headers as usize;
    if bytes.len() != raw + SECTION_RAW_SIZE as usize {
        return Err(PlaceholderError::Shape(
            "the placeholder length is not its header size plus one raw section",
        ));
    }
    let read_u64 = |offset: usize| {
        let bytes = bytes.get(offset..)?.first_chunk()?;
        Some(u64::from_le_bytes(*bytes))
    };
    let magic = read_u64(raw + NONCE_OFFSET as usize);
    let found = read_u64(raw + NONCE_OFFSET as usize + 8);
    if magic != Some(NONCE_MAGIC) || found != Some(nonce) {
        return Err(PlaceholderError::Shape("the generated nonce is missing"));
    }
    Ok(())
}

fn align_up(value: u32, alignment: u32) -> Option<u32> {
    if !alignment.is_power_of_two() {
        return None;
    }
    value.checked_next_multiple_of(alignment)
}

fn put(buffer: &mut [u8], offset: usize, bytes: &[u8]) -> Result<(), PlaceholderError> {
    let end = offset
        .checked_add(bytes.len())
        .ok_or(PlaceholderError::Shape("a placeholder offset overflowed"))?;
    let destination = buffer.get_mut(offset..end).ok_or(PlaceholderError::Shape(
        "a placeholder write is out of range",
    ))?;
    destination.copy_from_slice(bytes);
    Ok(())
}

fn put_u16(buffer: &mut [u8], offset: usize, value: u16) -> Result<(), PlaceholderError> {
    put(buffer, offset, &value.to_le_bytes())
}

fn put_u32(buffer: &mut [u8], offset: usize, value: u32) -> Result<(), PlaceholderError> {
    put(buffer, offset, &value.to_le_bytes())
}

fn process_id() -> u32 {
    // SAFETY: GetCurrentProcessId reads only this process's identifier.
    unsafe { GetCurrentProcessId() }
}

fn next_nonce() -> u64 {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
        });
    let counter = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = u64::from(process_id());
    let nonce = time
        .rotate_left(17)
        .wrapping_add(pid.rotate_left(32))
        .wrapping_add(counter.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    if nonce == 0 { 1 } else { nonce }
}

fn create_directory(path: &Path) -> io::Result<()> {
    sys::scoped(|| fs::create_dir(path))
}

/// Never replaces an existing file; nothing else may open it while it is written.
fn write_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    sys::scoped(|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(path)?;
        let written = file.write_all(bytes);
        drop(file);
        if written.is_err() {
            let _ = fs::remove_file(path);
        }
        written
    })
}

/// `LdrLoadDll(search, NULL, path)`, failing with the error `LoadLibraryExW` would set.
fn load_dll(search: &[u16], path: &[u16]) -> (HMODULE, Option<io::Error>) {
    let units = path.strip_suffix(&[0]).unwrap_or(path);
    let Ok(length) = u16::try_from(size_of_val(units)) else {
        let error = io::Error::from_raw_os_error(ERROR_FILENAME_EXCED_RANGE.cast_signed());
        return (ptr::null_mut(), Some(error));
    };
    let name = UNICODE_STRING {
        Length: length,
        MaximumLength: length,
        Buffer: units.as_ptr().cast_mut(),
    };
    let mut module = ptr::null_mut();
    // SAFETY: `search` is NUL-terminated, `name` describes `units`, which outlive the call, and
    // `module` is a valid output.
    let status = unsafe {
        LdrLoadDll::call(
            search.as_ptr(),
            ptr::null(),
            &raw const name,
            &raw mut module,
        )
    };
    if status == STATUS_SUCCESS {
        return (module, None);
    }
    // SAFETY: only translates the status code.
    let code = unsafe { RtlNtStatusToDosError(status) };
    (
        ptr::null_mut(),
        Some(io::Error::from_raw_os_error(code.cast_signed())),
    )
}

fn removable_root(root: &Path) -> bool {
    let temp = placeholder_parent();
    let Some(name) = root.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    root.parent() == Some(temp.as_path())
        && name.starts_with(&format!("{DIRECTORY_PREFIX}{}-", process_id()))
}

#[derive(Debug)]
pub enum PlaceholderError {
    /// The logical name is not a relative path inside the placeholder directory.
    Logical(LogicalNameError),
    /// The real module is neither an x64 PE32+ DLL nor an IL-only managed PE32 assembly.
    Image(super::fill::FillError),
    /// The real module has malformed PE headers.
    Pe(velamen_pe::PeError),
    /// The real module's layout is not loader-compatible.
    Layout(velamen_pe::LayoutError),
    /// The real module's CFG function table is malformed.
    Cfg(super::CfgError),
    /// The generated placeholder does not have the expected shape.
    Shape(&'static str),
    /// Two placeholders received the same nonce.
    NonceCollision,
    Io(io::Error),
}

impl fmt::Display for PlaceholderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Logical(error) => write!(f, "invalid logical module name: {error}"),
            Self::Image(error) => write!(f, "the real module cannot be represented: {error}"),
            Self::Pe(error) => write!(f, "the real module is malformed: {error}"),
            Self::Layout(error) => write!(f, "the real module layout is unsupported: {error}"),
            Self::Cfg(error) => write!(f, "the real module CFG data is unusable: {error}"),
            Self::Shape(reason) => write!(
                f,
                "the placeholder does not have the expected shape: {reason}"
            ),
            Self::NonceCollision => f.write_str("two placeholders received the same nonce"),
            Self::Io(error) => write!(f, "placeholder I/O failed: {error}"),
        }
    }
}

impl std::error::Error for PlaceholderError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Logical(error) => Some(error),
            Self::Image(error) => Some(error),
            Self::Pe(error) => Some(error),
            Self::Layout(error) => Some(error),
            Self::Cfg(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

/// Why a placeholder could not be loaded with its CFG state restored.
#[derive(Debug)]
pub enum LoadError {
    /// No placeholder was added for the logical name.
    UnknownName,
    /// Windows could not load the placeholder.
    Load(io::Error),
    /// CFG restoration failed and the module was unloaded again.
    Cfg(super::CfgError),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownName => f.write_str("no placeholder was created for the logical name"),
            Self::Load(error) => write!(f, "loading the placeholder failed: {error}"),
            Self::Cfg(error) => write!(f, "restoring control-flow guard failed: {error}"),
        }
    }
}

impl std::error::Error for LoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Load(error) => Some(error),
            Self::Cfg(error) => Some(error),
            Self::UnknownName => None,
        }
    }
}
