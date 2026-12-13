//! A loaded module. Reads are bounded by the headers and sections the loader mapped, so a
//! malformed directory cannot read outside the image.

use std::ffi::{CStr, c_void};
use std::fmt;
use std::io;
use std::mem;
use std::ops::Deref;
use std::ptr;
use std::slice;

use velamen_pe::{PeError, PeHeaders};
use windows_sys::Win32::Foundation::{HMODULE, RtlNtStatusToDosError};
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    GetModuleHandleExW, GetModuleHandleW, GetProcAddress,
};
use windows_sys::Win32::System::WindowsProgramming::LDR_DATA_TABLE_ENTRY;

use super::memory::PAGE_LEN;
use super::reentry;
use crate::win::wide;

pub(super) const MAX_MODULE_NAME: usize = 512;

pub(super) const MAX_SYMBOL_NAME: usize = 4096;

/// A module mapped into this process: a snapshot, not a reference, valid only while the module
/// stays loaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Module {
    base: usize,
    size: usize,
    size_of_headers: u32,
}

impl Module {
    /// The module containing this crate.
    pub fn current() -> Result<Self, ModuleError> {
        #[inline(never)]
        fn inside() {}

        let mut module = ptr::null_mut();
        // SAFETY: `inside` is an address in this crate's module, and `module` is a valid
        // out pointer. The reference count is left unchanged.
        let found = unsafe {
            GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                    | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                (inside as *const ()).cast::<u16>(),
                &raw mut module,
            )
        };
        if found == 0 {
            return Err(ModuleError::Unavailable(io::Error::last_os_error()));
        }
        // SAFETY: GetModuleHandleExW returned the base of a loaded image.
        unsafe { Self::from_base(module.cast::<u8>(), 0) }
    }

    /// The loaded module with this name, matched as `GetModuleHandleW` matches.
    pub fn by_name(name: &str) -> Result<Self, ModuleError> {
        let wide = wide::from_str(name);
        // SAFETY: `wide` is a NUL-terminated UTF-16 string. GetModuleHandleW only reads it.
        let module = unsafe { GetModuleHandleW(wide.as_ptr()) };
        if module.is_null() {
            return Err(ModuleError::NotFound);
        }
        // SAFETY: GetModuleHandleW returned the base of a loaded image.
        unsafe { Self::from_base(module.cast::<u8>(), 0) }
    }

    /// `size_hint` is a loader-reported `SizeOfImage` to cross-check, or zero.
    ///
    /// # Safety
    ///
    /// `base` must be the base of an image currently mapped in this process, and the first
    /// page at `base` must be readable.
    pub unsafe fn from_base(base: *mut u8, size_hint: usize) -> Result<Self, ModuleError> {
        if base.is_null() {
            return Err(ModuleError::NotImage);
        }
        // SAFETY: the caller guarantees that the first page of the image, which always holds the
        // DOS and NT headers, is mapped.
        let page = unsafe { slice::from_raw_parts(base.cast_const(), PAGE_LEN) };
        let dos = page.get(..64).ok_or(ModuleError::NotImage)?;
        let nt_offset =
            usize::try_from(PeHeaders::nt_headers_offset(dos).map_err(ModuleError::Image)?)
                .map_err(|_| ModuleError::NotImage)?;
        let optional = nt_offset.checked_add(24).ok_or(ModuleError::NotImage)?;
        let fixed = optional.checked_add(64).ok_or(ModuleError::NotImage)?;
        if fixed > PAGE_LEN {
            return Err(ModuleError::NotImage);
        }
        if !page
            .get(nt_offset..)
            .is_some_and(|nt| nt.starts_with(b"PE\0\0"))
        {
            return Err(ModuleError::NotImage);
        }
        let read_u32 = |offset: usize| -> Option<u32> {
            Some(u32::from_le_bytes(*page.get(offset..)?.first_chunk()?))
        };
        let size_of_image = read_u32(optional + 56).ok_or(ModuleError::NotImage)?;
        let size_of_headers = read_u32(optional + 60).ok_or(ModuleError::NotImage)?;
        let header_end = u32::try_from(fixed).map_err(|_| ModuleError::NotImage)?;
        if size_of_headers < header_end || size_of_image < size_of_headers {
            return Err(ModuleError::NotImage);
        }
        let size = usize::try_from(size_of_image).map_err(|_| ModuleError::NotImage)?;
        if size_hint != 0 && size_hint != size {
            return Err(ModuleError::Mismatch);
        }
        let headers = page
            .get(..usize::try_from(size_of_headers).map_err(|_| ModuleError::NotImage)?)
            .ok_or(ModuleError::NotImage)?;
        PeHeaders::parse(
            headers.get(..64).ok_or(ModuleError::NotImage)?,
            headers.get(nt_offset..).ok_or(ModuleError::NotImage)?,
            u64::from(size_of_image),
        )
        .map_err(ModuleError::Image)?;
        Ok(Self {
            base: base as usize,
            size,
            size_of_headers,
        })
    }

    /// The module base, usable as an `HMODULE`.
    #[must_use]
    pub fn base(&self) -> *mut u8 {
        self.base as *mut u8
    }

    #[must_use]
    pub fn export(&self, name: &CStr) -> Option<*const ()> {
        // SAFETY: the module is loaded and `name` is NUL-terminated.
        let pointer = unsafe { GetProcAddress(self.base().cast(), name.as_ptr().cast()) };
        pointer.map(|function| function as *const ())
    }

    #[must_use]
    pub const fn base_address(&self) -> usize {
        self.base
    }

    /// The image's `SizeOfImage`.
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// The loaded modules whose headers parse, in load order.
    pub fn loaded() -> Result<Vec<Self>, ModuleError> {
        // Not a Toolhelp snapshot: it fails with `ERROR_MORE_DATA` once any module's path
        // exceeds 255 units.
        let mut list: Result<Vec<Self>, ModuleError> = Ok(Vec::new());
        // SAFETY: `add` matches the callback type and `list` outlives the call, which runs the
        // callback on this thread only.
        let status = unsafe { LdrEnumerateLoadedModules(0, add, (&raw mut list).cast()) };
        if status < 0 {
            // SAFETY: RtlNtStatusToDosError only maps the status.
            let error = unsafe { RtlNtStatusToDosError(status) };
            return Err(ModuleError::Unavailable(io::Error::from_raw_os_error(
                error.cast_signed(),
            )));
        }
        list
    }

    pub(super) fn headers(&self) -> Option<PeHeaders<'_>> {
        let base = self.base as *const u8;
        let len = usize::try_from(self.size_of_headers).ok()?;
        // SAFETY: the module is mapped and its `SizeOfHeaders` bytes are readable.
        let image = unsafe { slice::from_raw_parts(base, len) };
        let dos = image.get(..64)?;
        let nt = usize::try_from(PeHeaders::nt_headers_offset(dos).ok()?).ok()?;
        PeHeaders::parse(dos, image.get(nt..)?, self.size as u64).ok()
    }

    /// `None` unless the range lies entirely in the headers or in one section's mapped extent.
    pub(super) fn view(&self, rva: u32, len: usize) -> Option<&[u8]> {
        let start = usize::try_from(rva).ok()?;
        let end = start.checked_add(len)?;
        if end > self.size {
            return None;
        }
        let headers = self.headers()?;
        let in_headers = end <= usize::try_from(self.size_of_headers).ok()?;
        let in_section = headers.sections().any(|section| {
            if !section.contains_rva(rva) {
                return false;
            }
            let Some(delta) = usize::try_from(rva - section.virtual_address).ok() else {
                return false;
            };
            let Some(extent) = usize::try_from(section.virtual_extent()).ok() else {
                return false;
            };
            delta
                .checked_add(len)
                .is_some_and(|length| length <= extent)
        });
        if !in_headers && !in_section {
            return None;
        }
        let address = (self.base as *const u8).wrapping_add(start);
        // SAFETY: the range lies in a mapped section or in the mapped headers, and nothing
        // writes it while the returned slice is used.
        Some(unsafe { slice::from_raw_parts(address, len) })
    }

    /// From `rva` to the end of its section or of the headers.
    pub(super) fn view_tail(&self, rva: u32) -> Option<&[u8]> {
        let headers = self.headers()?;
        let start = usize::try_from(rva).ok()?;
        let headers_end = usize::try_from(self.size_of_headers).ok()?;
        if start < headers_end {
            return self.view(rva, headers_end - start);
        }
        let section = headers
            .sections()
            .find(|section| section.contains_rva(rva))?;
        let delta = usize::try_from(rva - section.virtual_address).ok()?;
        let extent = usize::try_from(section.virtual_extent()).ok()?;
        self.view(rva, extent.checked_sub(delta)?)
    }

    pub(super) fn tail_len(&self, rva: u32) -> Option<usize> {
        self.view_tail(rva).map(<[u8]>::len)
    }

    /// `max` includes the terminator.
    pub(super) fn cstr(&self, rva: u32, max: usize) -> Option<&CStr> {
        let tail = self.view_tail(rva)?;
        let limit = tail.len().min(max);
        let nul = tail.get(..limit)?.iter().position(|&byte| byte == 0)?;
        CStr::from_bytes_with_nul(tail.get(..=nul)?).ok()
    }

    pub(super) fn address_of(&self, rva: u32, len: usize) -> Option<*mut u8> {
        self.view(rva, len)?;
        let offset = usize::try_from(rva).ok()?;
        Some((self.base as *mut u8).wrapping_add(offset))
    }

    pub(super) fn read_u16(&self, rva: u32) -> Option<u16> {
        Some(u16::from_le_bytes(*self.view(rva, 2)?.first_chunk()?))
    }

    pub(super) fn read_u32(&self, rva: u32) -> Option<u32> {
        Some(u32::from_le_bytes(*self.view(rva, 4)?.first_chunk()?))
    }

    pub(super) fn read_u64(&self, rva: u32) -> Option<u64> {
        Some(u64::from_le_bytes(*self.view(rva, 8)?.first_chunk()?))
    }
}

type EnumerationCallback =
    unsafe extern "system" fn(*const LDR_DATA_TABLE_ENTRY, *mut c_void, *mut u8);

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    /// What `FreeLibrary` calls for a module handle.
    fn LdrUnloadDll(module: HMODULE) -> i32;
    /// Calls `callback` for each loaded module, in load order, while this thread holds the
    /// loader lock (measured on Windows 11 build 26300).
    fn LdrEnumerateLoadedModules(
        reserved: u8,
        callback: EnumerationCallback,
        context: *mut c_void,
    ) -> i32;
}

unsafe extern "system" fn add(
    entry: *const LDR_DATA_TABLE_ENTRY,
    context: *mut c_void,
    stop: *mut u8,
) {
    // SAFETY: `context` is the list `Module::loaded` passes, which nothing else uses meanwhile.
    let list = unsafe { &mut *context.cast::<Result<Vec<Module>, ModuleError>>() };
    let Ok(modules) = list else {
        return;
    };
    // SAFETY: the loader passes an entry of its module list.
    let base = unsafe { (*entry).DllBase };
    // SAFETY: the loader lock, held through the enumeration, keeps the listed image mapped.
    let Ok(module) = (unsafe { Module::from_base(base.cast(), 0) }) else {
        return;
    };
    match modules.try_reserve(1) {
        Ok(()) => modules.push(module),
        Err(error) => {
            *list = Err(error.into());
            // SAFETY: the loader passes a writable flag.
            unsafe { *stop = 1 };
        }
    }
}

/// A loader reference of the runtime's own: the module stays loaded, and its [`Module`] valid,
/// while the reference lives. The module hooks count neither taking nor releasing it as the
/// application's.
#[derive(Debug)]
pub struct ModuleReference(Module);

impl ModuleReference {
    /// The loaded module with this name, matched as `GetModuleHandleW` matches.
    pub fn by_name(name: &str) -> Result<Self, ModuleError> {
        let wide = wide::from_str(name);
        Self::take(0, wide.as_ptr())
    }

    /// The module that holds `address`.
    pub fn containing(address: *const ()) -> Result<Self, ModuleError> {
        Self::take(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, address.cast())
    }

    fn take(flags: u32, name: *const u16) -> Result<Self, ModuleError> {
        let mut module = ptr::null_mut();
        let found = {
            // This image's import may be patched, and the module service would count the
            // reference as the application's.
            let _scope = reentry::enter();
            // SAFETY: `name` is a NUL-terminated name or, with the address flag, an address
            // that is only looked up; `module` is a valid out pointer.
            unsafe { GetModuleHandleExW(flags, name, &raw mut module) }
        };
        if found == 0 {
            return Err(ModuleError::NotFound);
        }
        // SAFETY: the reference keeps the image Windows returned mapped.
        unsafe { Module::from_base(module.cast(), 0) }
            .map(Self)
            .inspect_err(|_| release(module))
    }

    /// Keeps the module loaded until the process ends.
    pub fn leak(self) {
        mem::forget(self);
    }
}

impl Deref for ModuleReference {
    type Target = Module;

    fn deref(&self) -> &Module {
        &self.0
    }
}

impl Drop for ModuleReference {
    fn drop(&mut self) {
        release(self.0.base().cast());
    }
}

fn release(module: HMODULE) {
    // Through this image's import the module service would count the release as the
    // application's, and a reentry scope would hide the hooks from a `DllMain` the release runs,
    // so only this call is nested.
    let _nested = reentry::nest(module as usize);
    // SAFETY: the caller owns the reference and gives it up here.
    unsafe { LdrUnloadDll(module) };
}

#[derive(Debug)]
pub enum ModuleError {
    Unavailable(io::Error),
    NotFound,
    NotImage,
    Image(PeError),
    Mismatch,
    OutOfMemory,
}

impl fmt::Display for ModuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(error) => write!(f, "querying loaded modules failed: {error}"),
            Self::NotFound => f.write_str("the module is not loaded"),
            Self::NotImage => f.write_str("the mapped bytes are not a PE image"),
            Self::Image(error) => write!(f, "the image headers are malformed: {error}"),
            Self::Mismatch => f.write_str("the loader and image sizes disagree"),
            Self::OutOfMemory => f.write_str("not enough memory for the module list"),
        }
    }
}

impl std::error::Error for ModuleError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unavailable(error) => Some(error),
            Self::Image(error) => Some(error),
            Self::NotFound | Self::NotImage | Self::Mismatch | Self::OutOfMemory => None,
        }
    }
}

impl From<std::collections::TryReserveError> for ModuleError {
    fn from(_: std::collections::TryReserveError) -> Self {
        Self::OutOfMemory
    }
}
