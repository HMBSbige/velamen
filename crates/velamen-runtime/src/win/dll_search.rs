//! Where Windows looks for a file by name, checked against the merged view: the candidates of
//! ntdll's path searches ([`candidates`]), and the file a data or resource load
//! (`LoadLibraryEx` with `LOAD_LIBRARY_AS_DATAFILE`) reads ([`data_file`]), which the version
//! functions read too. Measured with `GetFileVersionInfo` on build 26300:
//!
//! - A name the activation context redirects finds the file it names, as the loader asks ntdll
//!   ([`redirected`]): `comctl32` and `comctl32.dll` find Common Controls 5.82, or 6.10 under a
//!   v6 manifest, even when another version is loaded or the application directory has a
//!   `comctl32.dll`; `comctl32.`, `.\comctl32.dll` and full paths are not redirected.
//! - Another name without a directory first finds a module loaded as an image, as
//!   `GetModuleHandle` finds it: `x` and `x.dll` find a loaded `x.dll` wherever it was loaded
//!   from, even when the application directory has one or the search would not look there.
//! - A relative name that does not start with `.\` or `..\` is looked up in each directory of
//!   the DLL path `LdrGetDllPath` reports for it, which applies `SetDllDirectory` and
//!   `SetDefaultDllDirectories` (`AddDllDirectory` alone changes nothing), with `.dll` appended
//!   when its last component has no dot: `x.` finds the file `x`, `x.bin` only `x.bin`.
//! - Any other name is looked up as it is, then with `.dll` appended even when it has an
//!   extension.
//!
//! The first object found wins, a directory too, even when it has no version resource.
//! Nothing is loaded for the lookup, so no module code runs.
//!
//! On x64, once the process set its default DLL directories, before the runtime started too, the
//! module service builds the DLL path: its user directories are Windows' own with those only the
//! package has, which Windows refused, merged in (`ModuleService::default_dll_path`); where it
//! cannot tell them, the path is Windows' own, read only where it has a directory. On ARM64,
//! which has no module service, `LdrGetDllPath` is read as Windows' own search reads it, also
//! where it reports no readable path (no directory to search, measured).

use std::{ptr, slice};

use velamen_path::units::{ascii, is_separator};
use velamen_path::{PathKind, SearchForm, full_path, is_searched};
use windows_sys::Win32::Foundation::{HMODULE, MAX_PATH, UNICODE_STRING};
use windows_sys::Win32::System::SystemServices::UNICODE_STRING_MAX_CHARS;
use windows_sys::Win32::System::WindowsProgramming::RtlFreeUnicodeString;
use windows_sys::core::NTSTATUS;

use super::file_service::{FileService, WindowsDirectories, counted_string};
#[cfg(target_arch = "x86_64")]
use super::module_service::ModuleService;
#[cfg(target_arch = "x86_64")]
use super::sys::modules::{GetModuleFileNameW, GetModuleHandleW};
use super::wide::terminated;
use crate::win::sys::files::RtlDoesFileExists_U;

/// The extension a data-file load appends.
const DLL: [u16; 4] = ascii(b".dll");
/// No module path the loader reports is longer.
const MAX_MODULE_PATH: usize = UNICODE_STRING_MAX_CHARS as usize;
/// Far beyond any DLL path: its longest part, `PATH`, holds at most 32,767 units.
const MAX_DLL_PATH: usize = 1 << 17;
/// `RTL_DOS_APPLY_FILE_REDIRECTION_USTR_FLAG_RESPECT_DOT_LOCAL`, as the loader passes it.
const RESPECT_DOT_LOCAL: u32 = 1;

#[link(name = "ntdll.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    /// The search path a load of `name` with `flags` uses, as one `;`-separated string to
    /// release with `RtlReleasePath`; `flags` 0 for the process's defaults.
    fn LdrGetDllPath(
        name: *const u16,
        flags: u32,
        path: *mut *mut u16,
        search_paths: *mut *mut u16,
    ) -> NTSTATUS;
    fn RtlReleasePath(path: *mut u16);
    /// The file the activation context redirects a load of `name` to, `extension` appended
    /// where the loader appends it, in `static_string` when it fits, else in `dynamic_string`,
    /// which the caller frees; `new_name` points at the one used. `STATUS_SXS_KEY_NOT_FOUND`
    /// for a name nothing redirects.
    fn RtlDosApplyFileIsolationRedirection_Ustr(
        flags: u32,
        name: *const UNICODE_STRING,
        extension: *const UNICODE_STRING,
        static_string: *mut UNICODE_STRING,
        dynamic_string: *mut UNICODE_STRING,
        new_name: *mut *mut UNICODE_STRING,
        new_flags: *mut u32,
        file_name_size: *mut usize,
        required_length: *mut usize,
    ) -> NTSTATUS;
}

/// Whether Windows finds an object at `name`, counting one its query refuses.
pub(crate) fn exists_on_disk(name: &[u16]) -> bool {
    let name = terminated(name);
    // SAFETY: the name is NUL-terminated and outlives the call.
    unsafe { RtlDoesFileExists_U::call(name.as_ptr()) != 0 }
}

/// Whether an object is at `name` in the merged view, as ntdll's searches find one: a package
/// object whose query is refused counts where `busy` does.
fn exists(service: &FileService, name: &[u16], busy: bool) -> bool {
    service
        .exists(name, busy)
        .unwrap_or_else(|| exists_on_disk(name))
}

/// A relative name looked up in one directory of a search path, with whether the package has
/// it; `None` when Windows answers for it.
pub(crate) struct Candidate<'p> {
    pub(crate) directory: &'p [u16],
    pub(crate) name: Vec<u16>,
    pub(crate) exists: Option<bool>,
}

/// The candidates of a search of `search_path` for `name` in `form`, `extension` appended
/// where the search appends it; `None` when the package owns none, so Windows searches.
pub(crate) fn candidates<'p>(
    service: &FileService,
    form: SearchForm,
    search_path: &'p [u16],
    name: &[u16],
    extension: &[u16],
) -> Option<Vec<Candidate<'p>>> {
    let extension = if form.takes_extension(name) {
        extension
    } else {
        &[]
    };
    let candidates: Vec<_> = form
        .directories(search_path)
        .map(|directory| {
            let name = form.candidate(directory, name, extension);
            let exists = service.exists(&name, false);
            Candidate {
                directory,
                name,
                exists,
            }
        })
        .collect();
    candidates
        .iter()
        .any(|candidate| candidate.exists.is_some())
        .then_some(candidates)
}

/// The full path of what a data or resource load of `name` reads in the merged view: the file
/// the activation context redirects it to, a loaded module by the path it is known by, else the
/// first object a search finds. `None` when nothing is found.
pub(crate) fn data_file(service: &FileService, name: &[u16]) -> Option<Vec<u16>> {
    if name.is_empty() {
        return None;
    }
    if let Some(path) = redirected(name) {
        return Some(path);
    }
    let bare = PathKind::of(name) == PathKind::Relative && !name.iter().any(|&u| is_separator(u));
    if bare && let Some(path) = loaded_module(name) {
        return Some(path);
    }
    let found = if is_searched(name, true) {
        search(&dll_path(name)?, name, |candidate| {
            exists(service, candidate, false)
        })
    } else {
        [name.to_vec(), [name, &DLL].concat()]
            .into_iter()
            .find(|candidate| exists(service, candidate, true))
    }?;
    let full = full_path(&found, &WindowsDirectories::new()).ok()?;
    Some(full.as_units().to_vec())
}

/// The full path of the file Windows maps for a module it loads by the bare `name`: the file the
/// activation context redirects it to, a module Windows loaded by that name, else the first file
/// a search of the process's DLL path finds on disk. Asks nothing of the package.
#[cfg(target_arch = "x86_64")]
pub(crate) fn windows_file(name: &[u16]) -> Option<Vec<u16>> {
    if let Some(path) = redirected(name) {
        return Some(path);
    }
    if let Some(handle) = windows_module(name) {
        return module_path(handle);
    }
    search(&windows_dll_path(name, 0)?, name, exists_on_disk)
}

/// The first candidate of a search of the DLL path `path` for `name` that `exists`, `.dll`
/// appended where the search appends it.
fn search(path: &[u16], name: &[u16], exists: impl Fn(&[u16]) -> bool) -> Option<Vec<u16>> {
    let form = SearchForm::Counted;
    let extension: &[u16] = if form.takes_extension(name) {
        &DLL
    } else {
        &[]
    };
    form.directories(path)
        .map(|directory| form.candidate(directory, name, extension))
        .find(|candidate| exists(candidate))
}

/// The file the activation context active on this thread redirects a load of `name` to.
fn redirected(name: &[u16]) -> Option<Vec<u16>> {
    let name = counted_string(name).ok()?;
    let extension = counted_string(&DLL).ok()?;
    // Room for the usual WinSxS path; a longer one comes back in the dynamic string.
    let mut buffer = [0u16; MAX_PATH as usize];
    let mut fixed = UNICODE_STRING {
        Length: 0,
        MaximumLength: u16::try_from(size_of_val(&buffer)).ok()?,
        Buffer: buffer.as_mut_ptr(),
    };
    let mut dynamic = UNICODE_STRING {
        Length: 0,
        MaximumLength: 0,
        Buffer: ptr::null_mut(),
    };
    let mut found = ptr::null_mut();
    let (mut new_flags, mut size, mut required) = (0, 0, 0);
    // SAFETY: the strings are valid for the call, and the outputs writable.
    let status = unsafe {
        RtlDosApplyFileIsolationRedirection_Ustr(
            RESPECT_DOT_LOCAL,
            &raw const name,
            &raw const extension,
            &raw mut fixed,
            &raw mut dynamic,
            &raw mut found,
            &raw mut new_flags,
            &raw mut size,
            &raw mut required,
        )
    };
    // SAFETY: a successful call points `found` at the string it filled, or leaves it null.
    let path = unsafe { found.as_ref() }
        .filter(|_| status >= 0)
        .map(|path| {
            let len = usize::from(path.Length / 2);
            // SAFETY: the string holds `Length` bytes.
            unsafe { slice::from_raw_parts(path.Buffer, len) }.to_vec()
        });
    if !dynamic.Buffer.is_null() {
        // SAFETY: ntdll allocated the dynamic string, which is freed once.
        unsafe { RtlFreeUnicodeString(&raw mut dynamic) };
    }
    path
}

fn dll_path(name: &[u16]) -> Option<Vec<u16>> {
    #[cfg(target_arch = "x86_64")]
    if let Some(path) = ModuleService::current().and_then(|service| service.default_dll_path(name))
    {
        return Some(path);
    }
    windows_dll_path(name, 0)
}

/// The DLL path Windows searches for a load of `name` with `flags`, as `LdrGetDllPath`
/// reports it: the directories in order, separated by `;`.
pub(crate) fn windows_dll_path(name: &[u16], flags: u32) -> Option<Vec<u16>> {
    let name = terminated(name);
    let (mut path, mut search_paths) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: the name is NUL-terminated and the outputs are writable.
    let status =
        unsafe { LdrGetDllPath(name.as_ptr(), flags, &raw mut path, &raw mut search_paths) };
    if status < 0 || path.is_null() {
        return None;
    }
    let len = (0..=MAX_DLL_PATH).find(|&at| {
        // SAFETY: a successful call returns a NUL-terminated path, read up to its terminator.
        unsafe { path.wrapping_add(at).read() == 0 }
    });
    // SAFETY: every unit before the terminator was read above.
    let units = len.map(|len| unsafe { slice::from_raw_parts(path, len) }.to_vec());
    // SAFETY: the path came from `LdrGetDllPath` and is released once.
    unsafe { RtlReleasePath(path) };
    units
}

/// The path the module loaded as an image that `GetModuleHandle(name)` finds is known by.
fn loaded_module(name: &[u16]) -> Option<Vec<u16>> {
    #[cfg(target_arch = "x86_64")]
    if let Some(service) = ModuleService::current() {
        return service.loaded_module_path(name);
    }
    module_path(windows_module(name)?)
}

pub(crate) fn windows_module(name: &[u16]) -> Option<HMODULE> {
    let name = terminated(name);
    // SAFETY: the name is NUL-terminated.
    let handle = unsafe { module_handle(name.as_ptr()) };
    (!handle.is_null()).then_some(handle)
}

/// The path Windows knows the module `handle` by; `None` for a handle that is no module.
pub(crate) fn module_path(handle: HMODULE) -> Option<Vec<u16>> {
    let mut buffer = vec![0u16; MAX_PATH as usize];
    loop {
        let capacity = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
        // SAFETY: `buffer` is writable for `capacity` units.
        let written = unsafe { module_file_name(handle, buffer.as_mut_ptr(), capacity) };
        let written = usize::try_from(written)
            .ok()
            .filter(|&written| written > 0)?;
        // A path that fills the buffer may have been truncated.
        if written < buffer.len() {
            buffer.truncate(written);
            return Some(buffer);
        }
        if buffer.len() > MAX_MODULE_PATH {
            return None;
        }
        buffer.resize(buffer.len() * 2, 0);
    }
}

/// # Safety
///
/// `name` is NUL-terminated.
#[cfg(target_arch = "x86_64")]
unsafe fn module_handle(name: *const u16) -> HMODULE {
    // SAFETY: the caller's guarantee.
    unsafe { GetModuleHandleW::call(name) }
}

/// # Safety
///
/// `buffer` is writable for `capacity` units.
#[cfg(target_arch = "x86_64")]
unsafe fn module_file_name(handle: HMODULE, buffer: *mut u16, capacity: u32) -> u32 {
    // SAFETY: the caller's guarantee.
    unsafe { GetModuleFileNameW::call(handle, buffer, capacity) }
}

/// # Safety
///
/// `name` is NUL-terminated.
#[cfg(not(target_arch = "x86_64"))]
unsafe fn module_handle(name: *const u16) -> HMODULE {
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    // SAFETY: the caller's guarantee; nothing intercepts the function here.
    crate::win::sys::scoped(|| unsafe { GetModuleHandleW(name) })
}

/// # Safety
///
/// `buffer` is writable for `capacity` units.
#[cfg(not(target_arch = "x86_64"))]
unsafe fn module_file_name(handle: HMODULE, buffer: *mut u16, capacity: u32) -> u32 {
    use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
    // SAFETY: the caller's guarantee; nothing intercepts the function here.
    crate::win::sys::scoped(|| unsafe { GetModuleFileNameW(handle, buffer, capacity) })
}
