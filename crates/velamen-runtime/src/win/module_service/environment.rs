//! The hooks record successful `SetDllDirectory`, `AddDllDirectory`, `RemoveDllDirectory` and
//! `LdrSetDefaultDllDirectories` calls, and the service registers user directories only the
//! package has, which Windows does not find. State set before installation is partly
//! unknowable: `GetDllDirectoryW` recovers `SetDllDirectory`, `LdrGetDllPath` lists the user
//! directories Windows registered ([`windows_user_directories`]), and the search flags of default
//! directories are those whose directories it lists alike ([`early_defaults`]), but not
//! `LOAD_LIBRARY_SAFE_CURRENT_DIRS`, which changes no list. Where they cannot be told, a load
//! without search flags searches only what Windows lists for it
//! ([`DefaultDirectories::Unknown`]).

use std::borrow::Cow;
use std::cell::OnceCell;
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::ptr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use velamen_modules::{
    ApiSetSchema, DefaultDirectories, LoadEnvironment, LoadFlags, ModuleKey, ModuleName,
    SearchContext, SystemModules, WindowsDependency, WindowsImage, WindowsImages,
    search_path_parts,
};
use velamen_path::units::{BACKSLASH, SEMICOLON, STAR};
use velamen_path::{CurrentDirectories, FullPath};
use velamen_status::NtStatus;
use velamen_vfs::Verdict;
use windows_sys::Win32::Foundation::{ERROR_SUCCESS, MAX_PATH};
use windows_sys::Win32::System::LibraryLoader::{
    GetDllDirectoryW, LOAD_LIBRARY_SEARCH_SYSTEM32, LOAD_LIBRARY_SEARCH_USER_DIRS,
    LOAD_WITH_ALTERED_SEARCH_PATH,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_DWORD, RegCloseKey, RegEnumValueW, RegGetValueW,
    RegOpenKeyExW,
};
use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};
use windows_sys::w;

use super::{ModuleService, api_sets};
use crate::win::dll_search::{windows_dll_path, windows_file};
use crate::win::file_service::{WindowsDirectories, counted_string};
use crate::win::outcome::Outcome;
use crate::win::sys::files::GetFileAttributesW;
use crate::win::sys::modules::{GetModuleHandleW, LdrAddDllDirectory, LdrRemoveDllDirectory};

/// A name `LdrGetDllPath` is asked for: no search the service asks for depends on it.
const NAME: u16 = b'x' as u16;
/// Every set of the flags `SetDefaultDllDirectories` takes, by the directories it names:
/// `LOAD_LIBRARY_SEARCH_DEFAULT_DIRS` names all three, and
/// `LOAD_LIBRARY_SEARCH_SYSTEM32_NO_FORWARDER` what `LOAD_LIBRARY_SEARCH_SYSTEM32` names.
const DEFAULT_FLAGS: [LoadFlags; 7] = [
    LoadFlags::SEARCH_APPLICATION_DIR,
    LoadFlags::SEARCH_USER_DIRS,
    LoadFlags::SEARCH_SYSTEM32,
    LoadFlags::SEARCH_APPLICATION_DIR.or(LoadFlags::SEARCH_USER_DIRS),
    LoadFlags::SEARCH_APPLICATION_DIR.or(LoadFlags::SEARCH_SYSTEM32),
    LoadFlags::SEARCH_USER_DIRS.or(LoadFlags::SEARCH_SYSTEM32),
    LoadFlags::SEARCH_DEFAULT_DIRS,
];

/// Shared as an `Arc` snapshot per resolution; a mutation copies it on write.
#[derive(Debug, Clone, Default)]
struct DllState {
    directory: Option<Arc<[u16]>>,
    /// In the order added.
    users: Vec<UserDirectory>,
    /// The `SetDefaultDllDirectories` flags.
    defaults: DefaultDirectories,
}

/// The search flags `SetDefaultDllDirectories` set before the service started, which nothing
/// reports: for a load without flags `LdrGetDllPath` lists the directories they name, and while
/// a user directory is registered, the directories of exactly one set of flags match (measured).
/// Without one, the application directory or System32 as the only user directory lists alike
/// for `LOAD_LIBRARY_SEARCH_USER_DIRS` and for its own flag. The one registered for the
/// comparison is a file, ntdll, which no listed directory can be and under which a load that
/// meanwhile searches it finds nothing; no directory is as safe, as any may hold the DLL such a
/// load looks for. [`DefaultDirectories::Unset`], for the standard order, where no set matches;
/// [`DefaultDirectories::Unknown`] where the file cannot be registered, as `AddDllDirectory`
/// documents a directory, or any list cannot be read.
fn early_defaults(system_directory: &[u16]) -> DefaultDirectories {
    let probe: Vec<u16> = system_directory
        .iter()
        .copied()
        .chain(r"\ntdll.dll".encode_utf16())
        .collect();
    let Ok(name) = counted_string(&probe) else {
        return DefaultDirectories::Unknown;
    };
    let mut cookie = ptr::null_mut();
    // SAFETY: the name is a counted string that outlives the call, and the cookie is writable.
    let status = unsafe { LdrAddDllDirectory::call(&raw const name, &raw mut cookie) };
    if status < 0 {
        return DefaultDirectories::Unknown;
    }
    let defaults = matching_defaults().unwrap_or(DefaultDirectories::Unknown);
    // SAFETY: the cookie is the one registered above, removed once.
    let _ = unsafe { LdrRemoveDllDirectory::call(cookie) };
    defaults
}

/// The set of [`DEFAULT_FLAGS`] whose list matches the list of a load without flags; `None` when
/// any list cannot be read, as a set it leaves out could be the one that matches.
fn matching_defaults() -> Option<DefaultDirectories> {
    let listed = |flags: LoadFlags| windows_dll_path(&[NAME], flags.0);
    let flagless = listed(LoadFlags(0))?;
    for flags in DEFAULT_FLAGS {
        if listed(flags)? == flagless {
            return Some(DefaultDirectories::Set(flags));
        }
    }
    Some(DefaultDirectories::Unset)
}

/// The user directories Windows registered, most recently added first, then the
/// `SetDllDirectory` directory, as `LdrGetDllPath` lists them. Asked with System32, which it
/// lists last: it leaves an empty list unreadable (measured: an uninitialized buffer).
fn windows_user_directories() -> Option<Vec<u16>> {
    let mut listed = windows_dll_path(
        &[],
        LOAD_LIBRARY_SEARCH_USER_DIRS | LOAD_LIBRARY_SEARCH_SYSTEM32,
    )?;
    listed.truncate(
        listed
            .iter()
            .rposition(|&unit| unit == SEMICOLON)
            .unwrap_or(0),
    );
    Some(listed)
}

impl DllState {
    /// How many of the directories Windows lists for its user directories are theirs: it lists
    /// the `SetDllDirectory` directory after them.
    fn registered(&self, windows: &[&[u16]]) -> usize {
        let set = self.directory.as_deref().filter(|d| !d.is_empty());
        let listed = set.is_some_and(|set| windows.last() == Some(&set));
        windows.len() - usize::from(listed)
    }

    /// The user directories a search looks in, most recently added first: those `LdrGetDllPath`
    /// lists, which Windows keeps as written and include those added before the service
    /// started, with the package's in their place among those the service saw added. The
    /// record alone where Windows lists none it can read.
    fn user_directories(&self, listed: Option<&[u16]>) -> Vec<Arc<[u16]>> {
        let recorded = self.users.iter().rev();
        let Some(listed) = listed else {
            return recorded.map(|user| Arc::clone(&user.path)).collect();
        };
        let mut windows: Vec<&[u16]> = search_path_parts(listed).collect();
        windows.truncate(self.registered(&windows));
        let mut merged = Vec::with_capacity(windows.len() + self.users.len());
        let mut rest = windows.as_slice();
        for user in recorded {
            if user.package {
                merged.push(Arc::clone(&user.path));
                continue;
            }
            // Windows lists a directory whose path holds a `;` as the parts between them.
            let parts = || search_path_parts(&user.path);
            let count = parts().count();
            if count == 0 {
                continue;
            }
            if let Some(at) = rest
                .windows(count)
                .position(|listed| listed.iter().copied().eq(parts()))
            {
                let (before, after) = rest.split_at(at + count);
                merged.extend(before.iter().map(|&directory| Arc::from(directory)));
                rest = after;
            }
        }
        merged.extend(rest.iter().map(|&directory| Arc::from(directory)));
        merged
    }
}

/// An `AddDllDirectory` directory, as written.
#[derive(Debug, Clone)]
struct UserDirectory {
    cookie: usize,
    path: Arc<[u16]>,
    /// The service registered it, since Windows does not find it. Its cookie is the address
    /// of its path, which no cookie of Windows' can be while the path lives.
    package: bool,
}

#[derive(Debug)]
pub(super) struct SearchState {
    /// The directory of the process image.
    application: Vec<u16>,
    system_directory: Vec<u16>,
    windows_directory: Vec<u16>,
    path_variable: Option<Vec<u16>>,
    known_dlls: HashSet<Vec<u16>>,
    api_sets: Option<ApiSetSchema<'static>>,
    safe_search_mode: bool,
    dll: Mutex<Arc<DllState>>,
}

impl SearchState {
    pub(super) fn read(application: &[u16]) -> Self {
        let system_directory = system_directory();
        let defaults = early_defaults(&system_directory);
        Self {
            application: application.to_vec(),
            system_directory,
            windows_directory: windows_directory(),
            path_variable: path_variable(),
            known_dlls: known_dlls(),
            api_sets: api_sets::current(),
            safe_search_mode: safe_search_mode(),
            dll: Mutex::new(Arc::new(DllState {
                directory: initial_dll_directory().map(Arc::from),
                users: Vec::new(),
                defaults,
            })),
        }
    }

    fn dll(&self) -> MutexGuard<'_, Arc<DllState>> {
        self.dll.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn known_dll(&self, name: &[u16]) -> bool {
        // A name that does not fit is longer than any KnownDLLs entry.
        let mut lowercase = [0u16; 256];
        let Some(key) = lowercase.get_mut(..name.len()) else {
            return false;
        };
        for (slot, &unit) in key.iter_mut().zip(name) {
            *slot = to_ascii_lowercase(unit);
        }
        self.known_dlls.contains(key)
    }
}

impl ModuleService {
    pub(crate) fn set_dll_directory(&self, value: Option<Vec<u16>>) {
        Arc::make_mut(&mut self.search.dll()).directory = value.map(Arc::from);
    }

    /// Records a directory Windows registered under `cookie`.
    pub(crate) fn add_dll_directory(&self, cookie: usize, path: Vec<u16>) {
        Arc::make_mut(&mut self.search.dll())
            .users
            .push(UserDirectory {
                cookie,
                path: Arc::from(path),
                package: false,
            });
    }

    /// Registers `path`, which Windows did not find, when it names an object of the merged
    /// view, as Windows registers any object it finds, a file too (measured): the cookie, or
    /// the status Windows answers for the path.
    pub(crate) fn add_package_dll_directory(&self, path: &[u16]) -> Outcome<usize, NtStatus> {
        match self.images.files.attributes(path) {
            Verdict::PassThrough => Outcome::PassThrough,
            Verdict::Fail(error) => Outcome::Fail(error.nt_status()),
            Verdict::Package(_) => {
                let path = Arc::<[u16]>::from(path);
                let cookie = path.as_ptr() as usize;
                Arc::make_mut(&mut self.search.dll())
                    .users
                    .push(UserDirectory {
                        cookie,
                        path,
                        package: true,
                    });
                Outcome::Done(cookie)
            }
        }
    }

    /// Removes a directory the service registered; `false` for any other cookie, which is
    /// Windows' to remove.
    pub(crate) fn remove_package_dll_directory(&self, cookie: usize) -> bool {
        let mut dll = self.search.dll();
        let Some(index) = dll
            .users
            .iter()
            .position(|user| user.package && user.cookie == cookie)
        else {
            return false;
        };
        Arc::make_mut(&mut dll).users.remove(index);
        true
    }

    /// Forgets a directory Windows removed.
    pub(crate) fn remove_dll_directory(&self, cookie: usize) {
        Arc::make_mut(&mut self.search.dll())
            .users
            .retain(|user| user.package || user.cookie != cookie);
    }

    pub(crate) fn set_default_dll_directories(&self, flags: LoadFlags) {
        Arc::make_mut(&mut self.search.dll()).defaults = DefaultDirectories::Set(flags);
    }

    /// The DLL path of a data load of `name` without search flags once the process set its
    /// default DLL directories: the directories they name, with the user directories only the
    /// package has among Windows' own ([`DllState::user_directories`]). `LdrGetDllPath` knows
    /// none of those, and reports no readable path when it has no directory to report (measured
    /// with `LOAD_LIBRARY_SEARCH_USER_DIRS` and no user directory). Unknown default directories
    /// give what Windows lists, read only where it has a directory to report. `None` without
    /// default directories: the process then searches Windows' standard order, which
    /// `LdrGetDllPath` reports.
    pub(crate) fn default_dll_path(&self, name: &[u16]) -> Option<Vec<u16>> {
        let env = self.environment();
        if env.default_directories() == DefaultDirectories::Unset {
            return None;
        }
        let search = SearchContext::for_request(LoadFlags::AS_DATAFILE, name, &env);
        Some(
            search
                .directories(&self.search.application, &env)
                .join(&SEMICOLON),
        )
    }

    pub(super) fn environment(&self) -> Environment<'_> {
        let dll_state = Arc::clone(&self.search.dll());
        Environment {
            search: &self.search,
            dirs: WindowsDirectories::new(),
            dll_state,
            windows_users: OnceCell::new(),
            users: OnceCell::new(),
        }
    }
}

fn windows_module_loaded(name: &[u16]) -> bool {
    with_wide_name(name, |name| {
        // SAFETY: `with_wide_name` passes a NUL-terminated name.
        unsafe { GetModuleHandleW::call(name) }
    })
    .is_some_and(|handle| !handle.is_null())
}

fn to_ascii_lowercase(unit: u16) -> u16 {
    u8::try_from(unit).map_or(unit, |byte| byte.to_ascii_lowercase().into())
}

fn with_wide_name<R>(name: &[u16], call: impl FnOnce(*const u16) -> R) -> Option<R> {
    let mut buffer = [0u16; 256];
    let slot = buffer.get_mut(..=name.len())?;
    let (text, terminator) = slot.split_at_mut(name.len());
    text.copy_from_slice(name);
    *terminator.first_mut()? = 0;
    Some(call(buffer.as_ptr()))
}

/// Reads a string through a call that copies it into a buffer of the given capacity and returns
/// the units copied, or, when it does not fit, the capacity it needs with the terminator and
/// leaves the buffer unspecified. `None` when the call returns 0. The value may grow between
/// attempts, so they are bounded.
fn read_wide(mut call: impl FnMut(*mut u16, u32) -> u32) -> Option<Vec<u16>> {
    const ATTEMPTS: usize = 4;
    let mut buffer = Vec::new();
    let mut capacity = MAX_PATH;
    for _ in 0..ATTEMPTS {
        buffer.resize(usize::try_from(capacity).ok()?, 0);
        let returned = call(buffer.as_mut_ptr(), capacity);
        if returned == 0 {
            return None;
        }
        if returned < capacity {
            buffer.truncate(usize::try_from(returned).ok()?);
            return Some(buffer);
        }
        capacity = returned;
    }
    None
}

fn system_directory() -> Vec<u16> {
    read_wide(|buffer, capacity| {
        // SAFETY: `read_wide` passes a buffer writable for `capacity` units.
        unsafe { GetSystemDirectoryW(buffer, capacity) }
    })
    .unwrap_or_default()
}

fn windows_directory() -> Vec<u16> {
    read_wide(|buffer, capacity| {
        // SAFETY: `read_wide` passes a buffer writable for `capacity` units.
        unsafe { GetWindowsDirectoryW(buffer, capacity) }
    })
    .unwrap_or_default()
}

fn path_variable() -> Option<Vec<u16>> {
    std::env::var_os("PATH").map(|path| path.encode_wide().collect())
}

/// `GetDllDirectoryW` returns 0 both when no directory is set and on failure.
fn initial_dll_directory() -> Option<Vec<u16>> {
    read_wide(|buffer, capacity| {
        // SAFETY: `read_wide` passes a buffer writable for `capacity` units.
        unsafe { GetDllDirectoryW(capacity, buffer) }
    })
}

fn safe_search_mode() -> bool {
    let mut value = 1u32;
    let mut size = u32::try_from(size_of::<u32>()).unwrap_or(4);
    // SAFETY: the key and value names are NUL-terminated, and `value` and `size` are
    // valid outputs.
    let status = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!(r"SYSTEM\CurrentControlSet\Control\Session Manager"),
            w!("SafeDllSearchMode"),
            RRF_RT_REG_DWORD,
            ptr::null_mut(),
            (&raw mut value).cast(),
            &raw mut size,
        )
    };
    status != ERROR_SUCCESS || value != 0
}

fn known_dlls() -> HashSet<Vec<u16>> {
    let mut set = HashSet::new();
    let mut key: HKEY = ptr::null_mut();
    // SAFETY: the key name is NUL-terminated and `key` is a valid output.
    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w!(r"SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs"),
            0,
            KEY_READ,
            &raw mut key,
        )
    };
    if status != ERROR_SUCCESS {
        return set;
    }
    let mut index = 0u32;
    loop {
        let mut name = [0u16; MAX_PATH as usize];
        let mut length = u32::try_from(name.len()).unwrap_or(u32::MAX);
        // SAFETY: `name` is writable for `length` units; the other outputs are optional.
        let status = unsafe {
            RegEnumValueW(
                key,
                index,
                name.as_mut_ptr(),
                &raw mut length,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if status != ERROR_SUCCESS {
            break;
        }
        let units = name
            .get(..usize::try_from(length).unwrap_or(0))
            .unwrap_or_default();
        // A leading `*` or `_` marks a WOW64/emulation variant; the loader compares the bare
        // name, completed to `name.DLL`.
        let bare = units
            .strip_prefix(&[STAR])
            .or_else(|| units.strip_prefix(&[u16::from(b'_')]))
            .unwrap_or(units);
        let suffix = b".dll".map(u16::from);
        let mut key: Vec<u16> = bare.iter().copied().map(to_ascii_lowercase).collect();
        if !key.ends_with(&suffix) {
            key.extend(suffix);
        }
        set.insert(key);
        index = index.saturating_add(1);
    }
    // SAFETY: `key` was opened above and is closed once.
    unsafe { RegCloseKey(key) };
    set
}

/// Reads what Windows lists on first use: most searches look in no user directory.
pub(super) struct Environment<'a> {
    search: &'a SearchState,
    dirs: WindowsDirectories,
    dll_state: Arc<DllState>,
    windows_users: OnceCell<Option<Vec<u16>>>,
    users: OnceCell<Vec<Arc<[u16]>>>,
}

impl Environment<'_> {
    fn windows_users(&self) -> Option<&[u16]> {
        self.windows_users
            .get_or_init(windows_user_directories)
            .as_deref()
    }

    fn users(&self) -> &[Arc<[u16]>] {
        self.users
            .get_or_init(|| self.dll_state.user_directories(self.windows_users()))
    }
}

impl CurrentDirectories for Environment<'_> {
    fn process(&self) -> &[u16] {
        self.dirs.process()
    }

    fn drive(&self, drive: u16) -> Option<Cow<'_, [u16]>> {
        self.dirs.drive(drive)
    }
}

impl SystemModules for Environment<'_> {
    /// Without a readable schema every contract-shaped name counts, leaving it to Windows,
    /// which never takes a package module for a system host.
    fn is_api_set(&self, name: &ModuleName<'_>) -> bool {
        name.api_set_contract().is_some_and(|contract| {
            self.search
                .api_sets
                .is_none_or(|schema| schema.find(contract).is_some())
        })
    }

    fn is_known_dll(&self, name: ModuleKey<'_>) -> bool {
        self.search.known_dll(name.as_units())
    }
}

impl LoadEnvironment for Environment<'_> {
    fn system_directory(&self) -> &[u16] {
        &self.search.system_directory
    }

    fn windows_directory(&self) -> &[u16] {
        &self.search.windows_directory
    }

    fn dll_directory(&self) -> Option<&[u16]> {
        self.dll_state.directory.as_deref()
    }

    fn user_directories(&self) -> impl Iterator<Item = &[u16]> {
        self.users().iter().map(AsRef::as_ref)
    }

    fn default_directories(&self) -> DefaultDirectories {
        self.dll_state.defaults
    }

    /// `LdrGetDllPath`'s list, which it leaves unreadable where default directories of
    /// `LOAD_LIBRARY_SEARCH_USER_DIRS` alone find no user directory (measured): only when Windows
    /// has no user directory, and its altered search of a System32 name then lists that
    /// directory alone, where any other defaults list more.
    fn listed_directories(&self, name: &[u16], altered: bool) -> Option<Vec<u16>> {
        if altered {
            return windows_dll_path(name, LOAD_WITH_ALTERED_SEARCH_PATH);
        }
        if self.windows_users().is_none_or(<[u16]>::is_empty) {
            let probe = [self.search.system_directory.as_slice(), &[BACKSLASH, NAME]].concat();
            windows_dll_path(&probe, LOAD_WITH_ALTERED_SEARCH_PATH)
                .filter(|listed| listed.contains(&SEMICOLON))?;
        }
        windows_dll_path(name, 0)
    }

    fn safe_search_mode(&self) -> bool {
        self.search.safe_search_mode
    }

    fn path_variable(&self) -> Option<&[u16]> {
        self.search.path_variable.as_deref()
    }

    fn is_loaded_by_windows(&self, name: ModuleKey<'_>) -> bool {
        windows_module_loaded(name.as_units())
    }

    fn exists(&self, path: &FullPath) -> bool {
        let mut wide = path.to_extended_length();
        wide.push(0);
        // SAFETY: `wide` is a NUL-terminated path.
        let attributes = unsafe { GetFileAttributesW::call(wide.as_ptr()) };
        attributes != u32::MAX
    }
}

impl WindowsImages for Environment<'_> {
    /// Reads the file; loads nothing.
    fn image(&self, name: &ModuleName<'_>, dependency: &WindowsDependency) -> WindowsImage {
        let path = match dependency {
            WindowsDependency::Found(path) => Some(path.to_extended_length()),
            WindowsDependency::KnownDll => {
                Some([self.system_directory(), &[BACKSLASH], name.as_units()].concat())
            }
            WindowsDependency::ApiSet => {
                let Some(schema) = self.search.api_sets else {
                    return WindowsImage::Unknown;
                };
                let host: Option<Vec<u16>> = name
                    .api_set_contract()
                    .and_then(|contract| schema.find(contract))
                    .map(|entry| entry.default_host().collect());
                host.filter(|host| !host.is_empty())
                    .and_then(|host| windows_file(&host))
            }
            WindowsDependency::Loaded | WindowsDependency::Searched => {
                windows_file(name.as_units())
            }
        };
        let Some(path) = path else {
            return WindowsImage::NotFound;
        };
        fs::read(OsString::from_wide(&path)).map_or(WindowsImage::Unknown, WindowsImage::Found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No test of this process adds a user directory.
    #[test]
    fn no_user_directory_is_found_where_there_is_none() {
        for _ in 0..64 {
            let found: Vec<String> = DllState::default()
                .user_directories(windows_user_directories().as_deref())
                .iter()
                .map(|directory| String::from_utf16_lossy(directory))
                .collect();
            assert_eq!(found, [] as [String; 0]);
        }
    }
}
