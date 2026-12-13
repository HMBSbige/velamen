//! Data and resource views are served from the package, and so are the resources a
//! language-neutral image keeps in its satellites; Windows serves the rest of an image's from
//! its mapping. `LockResource` returns its handle unchanged, as Windows does for module
//! resources: a handle the service hands out is the resource data.
//!
//! A resource handle (`HRSRC`) the service hands out is its own, not Windows' data entry:
//! `LdrAccessResource` answers it as `LoadResource` does, and only Windows' own go to Windows.
//! `FormatMessage` reaches the service through `RtlFindMessage`, which it calls through its
//! import.

use std::borrow::Cow;
use std::ffi::c_void;
use std::ptr;

use velamen_pe::{ResourceId, ResourceKey};
use velamen_status::{NtStatus, Win32Error};
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_HANDLE, ERROR_MR_MID_NOT_FOUND, ERROR_MUI_FILE_NOT_FOUND,
    ERROR_MUI_FILE_NOT_LOADED, ERROR_RESOURCE_DATA_NOT_FOUND, ERROR_RESOURCE_ENUM_USER_STOP,
    ERROR_RESOURCE_LANG_NOT_FOUND, ERROR_RESOURCE_NAME_NOT_FOUND, ERROR_RESOURCE_TYPE_NOT_FOUND,
    FALSE, HGLOBAL, HMODULE, HRSRC, STATUS_INVALID_HANDLE, STATUS_INVALID_IMAGE_FORMAT,
    STATUS_INVALID_PARAMETER, STATUS_MESSAGE_NOT_FOUND, STATUS_MUI_FILE_NOT_FOUND,
    STATUS_MUI_FILE_NOT_LOADED, STATUS_NO_MEMORY, STATUS_RESOURCE_DATA_NOT_FOUND,
    STATUS_RESOURCE_LANG_NOT_FOUND, STATUS_RESOURCE_NAME_NOT_FOUND, STATUS_RESOURCE_TYPE_NOT_FOUND,
    STATUS_SUCCESS, TRUE,
};
use windows_sys::Win32::System::LibraryLoader::{
    ENUMRESLANGPROCA, ENUMRESLANGPROCW, ENUMRESNAMEPROCA, ENUMRESNAMEPROCW, ENUMRESTYPEPROCA,
    ENUMRESTYPEPROCW,
};
use windows_sys::core::{BOOL, NTSTATUS};

use super::entry::entry;
use super::out::{self, Out, copy_terminated};
use super::text::Char;
use crate::win::hook::abi::set_last_error;
use crate::win::module_service::{Level, ModuleService};
use crate::win::outcome::Outcome;
use crate::win::sys::modules::{
    EnumResourceLanguagesA, EnumResourceLanguagesExA, EnumResourceLanguagesExW,
    EnumResourceLanguagesW, EnumResourceNamesA, EnumResourceNamesExA, EnumResourceNamesExW,
    EnumResourceNamesW, EnumResourceTypesA, EnumResourceTypesExA, EnumResourceTypesExW,
    EnumResourceTypesW, FindResourceA, FindResourceExA, FindResourceExW, FindResourceW,
    LdrAccessResource, LoadResource, LoadStringA, LoadStringW, LockResource, RtlFindMessage,
    SizeofResource,
};
use crate::win::sys::{Call, Function};

enum Key<'a> {
    Id(u16),
    Name(Cow<'a, [u16]>),
}

impl Key<'_> {
    fn resource(&self) -> ResourceKey<'_> {
        match self {
            Self::Id(id) => ResourceKey::Id(*id),
            Self::Name(name) => ResourceKey::Name(name),
        }
    }
}

/// How `FindResource*` reads `#<decimal>` in each character set, measured on build 26300: as
/// `RtlUnicodeStringToInteger` and `RtlCharToInteger` do in base 10.
trait IdChar: Char + Into<u32> {
    /// Whether `#` alone is invalid; otherwise it is 0.
    const BARE_HASH_INVALID: bool;

    /// Whether the number may start after this unit.
    fn is_blank(self) -> bool;
}

impl IdChar for u16 {
    const BARE_HASH_INVALID: bool = true;

    fn is_blank(self) -> bool {
        self <= 0x20
    }
}

impl IdChar for u8 {
    const BARE_HASH_INVALID: bool = false;

    /// Windows compares a signed `CHAR`, so every non-ASCII byte is blank as well.
    fn is_blank(self) -> bool {
        self.cast_signed() <= 0x20
    }
}

/// The ID that a name or type `#<text>` stands for: after any blanks, an optional sign and
/// the decimal digits up to the first other unit, modulo 2^32; no digits read as 0.
fn numeric_id<C: IdChar>(text: &[C]) -> Result<u16, Win32Error> {
    if text.is_empty() && C::BARE_HASH_INVALID {
        return Err(Win32Error::INVALID_PARAMETER);
    }
    let mut units = text
        .iter()
        .copied()
        .skip_while(|&unit| unit.is_blank())
        .map(Into::<u32>::into)
        .peekable();
    let sign = units.next_if(|&unit| unit == u32::from(b'+') || unit == u32::from(b'-'));
    let value = units
        .map_while(|unit| char::from_u32(unit)?.to_digit(10))
        .fold(0_u32, |value, digit| {
            value.wrapping_mul(10).wrapping_add(digit)
        });
    let value = if sign == Some(u32::from(b'-')) {
        value.wrapping_neg()
    } else {
        value
    };
    u16::try_from(value).map_err(|_| Win32Error::INVALID_PARAMETER)
}

/// A string that starts with `#` is always an ID: Windows never looks it up as a name. It also
/// rejects a bad one before it looks at the module, so the failure holds for any module.
///
/// # Safety
///
/// `pointer` must be null, an `MAKEINTRESOURCE` value, or a NUL-terminated string whose
/// terminator lies within the ABI's limit and which stays unchanged while the key, which may
/// borrow it, is used.
unsafe fn key<'a, C: IdChar>(pointer: *const C) -> Outcome<Key<'a>, Win32Error> {
    // Null is ID 0.
    if let Ok(id) = u16::try_from(pointer.addr()) {
        return Outcome::Done(Key::Id(id));
    }
    // SAFETY: the caller guarantees a NUL-terminated string within the limit.
    let Some(text) = (unsafe { C::units(pointer) }) else {
        return Outcome::PassThrough;
    };
    match text.split_first() {
        Some((&first, rest)) if first.into() == u32::from(b'#') => match numeric_id(rest) {
            Ok(id) => Outcome::Done(Key::Id(id)),
            Err(error) => Outcome::Fail(error),
        },
        _ => C::widen(text).map_or(Outcome::PassThrough, |name| Outcome::Done(Key::Name(name))),
    }
}

/// [`key`] of a type, then of a name.
///
/// # Safety
///
/// As for [`key`], for both pointers.
unsafe fn keys<'a, C: IdChar>(
    kind: *const C,
    name: *const C,
) -> Outcome<(Key<'a>, Key<'a>), Win32Error> {
    // SAFETY: the caller's guarantee.
    match unsafe { key(kind) } {
        // SAFETY: the caller's guarantee.
        Outcome::Done(kind) => unsafe { key(name) }.map(|name| (kind, name)),
        Outcome::PassThrough => Outcome::PassThrough,
        Outcome::Fail(error) => Outcome::Fail(error),
    }
}

/// # Safety
///
/// `kind` and `name` must be null, `MAKEINTRESOURCE` values, or NUL-terminated strings.
unsafe fn find_resource<C: IdChar, F: Function<Output = HRSRC, Error = Win32Error>>(
    service: &ModuleService,
    module: HMODULE,
    kind: *const C,
    name: *const C,
    language: u16,
    call: Call<F>,
) -> HRSRC {
    // SAFETY: the caller's guarantee.
    let (kind, name) = match unsafe { keys(kind, name) } {
        Outcome::Done(keys) => keys,
        Outcome::PassThrough => return call.pass(),
        Outcome::Fail(error) => return call.fail(error),
    };
    service
        .find_resource(module, kind.resource(), name.resource(), language)
        .answer(call)
}

#[must_use]
pub(crate) unsafe extern "system" fn find_resource_a(
    module: HMODULE,
    name: *const u8,
    kind: *const u8,
) -> HRSRC {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { FindResourceA::intercepted(module, name, kind) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes resource names and types.
        unsafe { find_resource(service, module, kind, name, 0, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn find_resource_w(
    module: HMODULE,
    name: *const u16,
    kind: *const u16,
) -> HRSRC {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { FindResourceW::intercepted(module, name, kind) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes resource names and types.
        unsafe { find_resource(service, module, kind, name, 0, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn find_resource_ex_a(
    module: HMODULE,
    kind: *const u8,
    name: *const u8,
    language: u16,
) -> HRSRC {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { FindResourceExA::intercepted(module, kind, name, language) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes resource names and types.
        unsafe { find_resource(service, module, kind, name, language, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn find_resource_ex_w(
    module: HMODULE,
    kind: *const u16,
    name: *const u16,
    language: u16,
) -> HRSRC {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { FindResourceExW::intercepted(module, kind, name, language) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes resource names and types.
        unsafe { find_resource(service, module, kind, name, language, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn sizeof_resource(module: HMODULE, info: HRSRC) -> u32 {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { SizeofResource::intercepted(module, info) };
    entry(call, |service: &ModuleService, call| {
        service.sizeof_resource(module, info).answer(call)
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn load_resource(module: HMODULE, info: HRSRC) -> HGLOBAL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { LoadResource::intercepted(module, info) };
    entry(call, |service: &ModuleService, call| {
        service.load_resource(module, info).answer(call)
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn lock_resource(data: HGLOBAL) -> *mut c_void {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { LockResource::intercepted(data) };
    entry(call, |_: &ModuleService, _| data)
}

/// Windows looks a string up by the low word of its ID, measured on build 26300.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the high word is ignored, not checked"
)]
const fn string_id(id: u32) -> u16 {
    id as u16
}

/// Measured on build 26300: a buffer with room gets a terminator whether or not the string is
/// found, and `LoadStringA` with no room (`LoadStringW` stores a pointer instead) returns -1
/// for a string that is not empty.
///
/// # Safety
///
/// `buffer` must be null or writable for `count` units.
unsafe fn load_string<C: Char, F: Function<Output = i32, Error = Win32Error>>(
    service: &ModuleService,
    module: HMODULE,
    id: u32,
    buffer: *mut C,
    count: i32,
    call: Call<F>,
) -> i32 {
    let buffer = usize::try_from(count)
        .ok()
        // SAFETY: the caller's guarantee.
        .and_then(|count| unsafe { out::buffer(buffer, count) });
    let units = match service.load_string(module, string_id(id)) {
        Outcome::PassThrough => return call.pass(),
        Outcome::Done(units) => units,
        Outcome::Fail(error) => {
            if let Some(first) = buffer.and_then(|buffer| buffer.first_mut()) {
                *first = C::default();
            }
            return call.fail(error);
        }
    };
    let text = match C::encode(&units) {
        Ok(text) => text,
        Err(error) => return call.fail(error),
    };
    let length = match buffer {
        None => 0,
        Some([]) if !text.is_empty() => -1,
        Some(buffer) => copy_terminated(&text, buffer)
            .and_then(|copied| i32::try_from(copied).ok())
            .unwrap_or_default(),
    };
    call.done(length)
}

/// Measured on build 26300: an empty string still gets its pointer; a missing block leaves
/// `target` as it is.
fn string_in_place<F: Function<Output = i32, Error = Win32Error>>(
    service: &ModuleService,
    module: HMODULE,
    id: u32,
    target: Out<*const u16>,
    call: Call<F>,
) -> i32 {
    match service.string_in_place(module, string_id(id)) {
        Outcome::PassThrough => call.pass(),
        Outcome::Fail(error) => call.fail(error),
        Outcome::Done(units) => {
            target.set(units.cast::<u16>().as_ptr().cast_const());
            i32::try_from(units.len()).map_or(0, |len| call.done(len))
        }
    }
}

#[must_use]
pub(crate) unsafe extern "system" fn load_string_a(
    module: HMODULE,
    id: u32,
    buffer: *mut u8,
    count: i32,
) -> i32 {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { LoadStringA::intercepted(module, id, buffer, count) };
    entry(call, |service: &ModuleService, call| {
        // SAFETY: the ABI passes null or a writable buffer of `count` bytes.
        unsafe { load_string(service, module, id, buffer, count, call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn load_string_w(
    module: HMODULE,
    id: u32,
    buffer: *mut u16,
    count: i32,
) -> i32 {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { LoadStringW::intercepted(module, id, buffer, count) };
    entry(call, |service: &ModuleService, call| {
        if count == 0 {
            #[expect(
                clippy::cast_ptr_alignment,
                reason = "Out writes with write_unaligned, which accepts an unaligned pointer"
            )]
            let target = buffer.cast::<*const u16>();
            // SAFETY: with no length, the ABI passes where to store a pointer to the string.
            let target = unsafe { Out::new(target) };
            return string_in_place(service, module, id, target, call);
        }
        // SAFETY: the ABI passes null or a writable buffer of `count` units.
        unsafe { load_string(service, module, id, buffer, count, call) }
    })
}

/// The status the native functions report for a lookup's failure, as `RtlNtStatusToDosError`
/// maps it back.
fn resource_status(error: Win32Error) -> NTSTATUS {
    match error.0 {
        ERROR_RESOURCE_DATA_NOT_FOUND => STATUS_RESOURCE_DATA_NOT_FOUND,
        ERROR_RESOURCE_TYPE_NOT_FOUND => STATUS_RESOURCE_TYPE_NOT_FOUND,
        ERROR_RESOURCE_NAME_NOT_FOUND => STATUS_RESOURCE_NAME_NOT_FOUND,
        ERROR_RESOURCE_LANG_NOT_FOUND => STATUS_RESOURCE_LANG_NOT_FOUND,
        ERROR_MUI_FILE_NOT_FOUND => STATUS_MUI_FILE_NOT_FOUND,
        ERROR_MUI_FILE_NOT_LOADED => STATUS_MUI_FILE_NOT_LOADED,
        ERROR_MR_MID_NOT_FOUND => STATUS_MESSAGE_NOT_FOUND,
        ERROR_INVALID_HANDLE => STATUS_INVALID_HANDLE,
        _ => match error {
            Win32Error::INVALID_PARAMETER => STATUS_INVALID_PARAMETER,
            Win32Error::NOT_ENOUGH_MEMORY => STATUS_NO_MEMORY,
            Win32Error::BAD_EXE_FORMAT => STATUS_INVALID_IMAGE_FORMAT,
            error => NtStatus::from_win32(error).into(),
        },
    }
}

#[must_use]
pub(crate) unsafe extern "system" fn ldr_access_resource(
    module: HMODULE,
    info: HRSRC,
    data: *mut *mut c_void,
    size: *mut u32,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { LdrAccessResource::intercepted(module, info, data, size) };
    entry(call, |service: &ModuleService, call| {
        match service.access_resource(module, info) {
            Outcome::PassThrough => call.pass(),
            Outcome::Fail(error) => call.fail(resource_status(error)),
            Outcome::Done((address, len)) => {
                // SAFETY: the ABI passes null or a writable pointer for the data.
                unsafe { Out::new(data) }.set(address.cast());
                // SAFETY: the ABI passes null or a writable size.
                unsafe { Out::new(size) }.set(len);
                call.done(STATUS_SUCCESS)
            }
        }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn rtl_find_message(
    module: HMODULE,
    table: u32,
    language: u32,
    id: u32,
    found: *mut *const c_void,
) -> NTSTATUS {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { RtlFindMessage::intercepted(module, table, language, id, found) };
    entry(call, |service: &ModuleService, call| {
        match service.find_message(module, table, language, id) {
            Outcome::PassThrough => call.pass(),
            Outcome::Fail(error) => call.fail(resource_status(error)),
            Outcome::Done(entry) => {
                // SAFETY: the ABI passes a writable pointer for the entry.
                unsafe { Out::new(found) }.set(entry.as_ptr().cast_const().cast());
                call.done(STATUS_SUCCESS)
            }
        }
    })
}

/// Passes `id` to `call` as an enumeration passes an entry to its callback: an ID as itself, a
/// name as a terminated string that lives for the call.
fn with_name<C: Char, T>(
    id: &ResourceId,
    call: impl FnOnce(*const C) -> T,
) -> Result<T, Win32Error> {
    match id {
        ResourceId::Id(id) => Ok(call(ptr::without_provenance(usize::from(*id)))),
        ResourceId::Name(units) => {
            let mut text = C::encode(units)?.into_owned();
            text.push(C::default());
            Ok(call(text.as_ptr()))
        }
    }
}

/// `EnumResource*` at `level`, which calls `each` with every entry the service lists until it
/// returns `FALSE`; that fails with `ERROR_RESOURCE_ENUM_USER_STOP`, and a list that ends in an
/// error fails with it after the last entry. The callbacks see the caller's last error; types
/// and names leave the one they set, languages clear it (measured on build 26300).
fn enumerate<F: Function<Output = BOOL, Error = Win32Error>>(
    service: &ModuleService,
    module: HMODULE,
    level: Level<'_>,
    (flags, language): (u32, u16),
    call: Call<F>,
    each: Option<impl FnMut(&ResourceId) -> Result<BOOL, Win32Error>>,
) -> BOOL {
    let listing = match service.enumerate(module, level, flags, language) {
        Outcome::PassThrough => return call.pass(),
        Outcome::Fail(error) => return call.fail(error),
        Outcome::Done(listing) => listing,
    };
    let Some(mut each) = each else {
        return call.fail(Win32Error::INVALID_PARAMETER);
    };
    call.done(());
    for id in &listing.entries {
        match each(id) {
            Ok(FALSE) => {
                set_last_error(ERROR_RESOURCE_ENUM_USER_STOP);
                return FALSE;
            }
            Ok(_) => {}
            Err(error) => {
                set_last_error(error.0);
                return FALSE;
            }
        }
    }
    if let Some(error) = listing.end {
        set_last_error(error.0);
        return FALSE;
    }
    if matches!(level, Level::Languages(..)) {
        set_last_error(0);
    }
    TRUE
}

type Types<C> = unsafe extern "system" fn(HMODULE, *const C, isize) -> BOOL;
type Names<C> = unsafe extern "system" fn(HMODULE, *const C, *const C, isize) -> BOOL;
type Languages<C> = unsafe extern "system" fn(HMODULE, *const C, *const C, u16, isize) -> BOOL;

/// # Safety
///
/// `function` must be null or a callback for the entries' names in `C`.
unsafe fn enumerate_types<C: Char, F: Function<Output = BOOL, Error = Win32Error>>(
    service: &ModuleService,
    module: HMODULE,
    (function, param): (Option<Types<C>>, isize),
    flags: (u32, u16),
    call: Call<F>,
) -> BOOL {
    let each = function.map(|function| {
        move |id: &ResourceId| {
            // SAFETY: the caller's callback, with an entry as Windows passes it.
            with_name::<C, _>(id, |kind| unsafe { function(module, kind, param) })
        }
    });
    enumerate(service, module, Level::Types, flags, call, each)
}

/// # Safety
///
/// `kind` must be null, an ID or a terminated string, and `function` null or a callback for
/// the entries' names in `C`.
unsafe fn enumerate_names<C: IdChar, F: Function<Output = BOOL, Error = Win32Error>>(
    service: &ModuleService,
    module: HMODULE,
    kind: *const C,
    (function, param): (Option<Names<C>>, isize),
    flags: (u32, u16),
    call: Call<F>,
) -> BOOL {
    // SAFETY: the caller's guarantee.
    let parsed = match unsafe { key(kind) } {
        Outcome::Done(parsed) => parsed,
        Outcome::PassThrough => return call.pass(),
        Outcome::Fail(error) => return call.fail(error),
    };
    let each = function.map(|function| {
        move |id: &ResourceId| {
            // SAFETY: the caller's callback, with the caller's type and an entry as Windows
            // passes them.
            with_name::<C, _>(id, |name| unsafe { function(module, kind, name, param) })
        }
    });
    let level = Level::Names(parsed.resource());
    enumerate(service, module, level, flags, call, each)
}

/// # Safety
///
/// `kind` and `name` must be null, IDs or terminated strings, and `function` null or a
/// callback for them.
unsafe fn enumerate_languages<C: IdChar, F: Function<Output = BOOL, Error = Win32Error>>(
    service: &ModuleService,
    module: HMODULE,
    (kind, name): (*const C, *const C),
    (function, param): (Option<Languages<C>>, isize),
    flags: (u32, u16),
    call: Call<F>,
) -> BOOL {
    // SAFETY: the caller's guarantee.
    let (parsed_kind, parsed_name) = match unsafe { keys(kind, name) } {
        Outcome::Done(keys) => keys,
        Outcome::PassThrough => return call.pass(),
        Outcome::Fail(error) => return call.fail(error),
    };
    let each = function.map(|function| {
        move |id: &ResourceId| {
            let &ResourceId::Id(language) = id else {
                return Ok(TRUE);
            };
            // SAFETY: the caller's callback, with the caller's type and name and a language.
            Ok(unsafe { function(module, kind, name, language, param) })
        }
    });
    let level = Level::Languages(parsed_kind.resource(), parsed_name.resource());
    enumerate(service, module, level, flags, call, each)
}

#[must_use]
pub(crate) unsafe extern "system" fn enum_resource_types_a(
    module: HMODULE,
    function: ENUMRESTYPEPROCA,
    param: isize,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { EnumResourceTypesA::intercepted(module, function, param) };
    entry(call, |service: &ModuleService, call| {
        let callback = (function, param);
        // SAFETY: the ABI passes null or an ANSI callback.
        unsafe { enumerate_types(service, module, callback, (0, 0), call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn enum_resource_types_w(
    module: HMODULE,
    function: ENUMRESTYPEPROCW,
    param: isize,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { EnumResourceTypesW::intercepted(module, function, param) };
    entry(call, |service: &ModuleService, call| {
        let callback = (function, param);
        // SAFETY: the ABI passes null or a wide callback.
        unsafe { enumerate_types(service, module, callback, (0, 0), call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn enum_resource_types_ex_a(
    module: HMODULE,
    function: ENUMRESTYPEPROCA,
    param: isize,
    flags: u32,
    language: u16,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call =
        unsafe { EnumResourceTypesExA::intercepted(module, function, param, flags, language) };
    entry(call, |service: &ModuleService, call| {
        let callback = (function, param);
        // SAFETY: the ABI passes null or an ANSI callback.
        unsafe { enumerate_types(service, module, callback, (flags, language), call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn enum_resource_types_ex_w(
    module: HMODULE,
    function: ENUMRESTYPEPROCW,
    param: isize,
    flags: u32,
    language: u16,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call =
        unsafe { EnumResourceTypesExW::intercepted(module, function, param, flags, language) };
    entry(call, |service: &ModuleService, call| {
        let callback = (function, param);
        // SAFETY: the ABI passes null or a wide callback.
        unsafe { enumerate_types(service, module, callback, (flags, language), call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn enum_resource_names_a(
    module: HMODULE,
    kind: *const u8,
    function: ENUMRESNAMEPROCA,
    param: isize,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { EnumResourceNamesA::intercepted(module, kind, function, param) };
    entry(call, |service: &ModuleService, call| {
        let callback = (function, param);
        // SAFETY: the ABI passes a type and null or an ANSI callback.
        unsafe { enumerate_names(service, module, kind, callback, (0, 0), call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn enum_resource_names_w(
    module: HMODULE,
    kind: *const u16,
    function: ENUMRESNAMEPROCW,
    param: isize,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { EnumResourceNamesW::intercepted(module, kind, function, param) };
    entry(call, |service: &ModuleService, call| {
        let callback = (function, param);
        // SAFETY: the ABI passes a type and null or a wide callback.
        unsafe { enumerate_names(service, module, kind, callback, (0, 0), call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn enum_resource_names_ex_a(
    module: HMODULE,
    kind: *const u8,
    function: ENUMRESNAMEPROCA,
    param: isize,
    flags: u32,
    language: u16,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        EnumResourceNamesExA::intercepted(module, kind, function, param, flags, language)
    };
    entry(call, |service: &ModuleService, call| {
        let callback = (function, param);
        // SAFETY: the ABI passes a type and null or an ANSI callback.
        unsafe { enumerate_names(service, module, kind, callback, (flags, language), call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn enum_resource_names_ex_w(
    module: HMODULE,
    kind: *const u16,
    function: ENUMRESNAMEPROCW,
    param: isize,
    flags: u32,
    language: u16,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        EnumResourceNamesExW::intercepted(module, kind, function, param, flags, language)
    };
    entry(call, |service: &ModuleService, call| {
        let callback = (function, param);
        // SAFETY: the ABI passes a type and null or a wide callback.
        unsafe { enumerate_names(service, module, kind, callback, (flags, language), call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn enum_resource_languages_a(
    module: HMODULE,
    kind: *const u8,
    name: *const u8,
    function: ENUMRESLANGPROCA,
    param: isize,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { EnumResourceLanguagesA::intercepted(module, kind, name, function, param) };
    entry(call, |service: &ModuleService, call| {
        let callback = (function, param);
        // SAFETY: the ABI passes a type, a name and null or an ANSI callback.
        unsafe { enumerate_languages(service, module, (kind, name), callback, (0, 0), call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn enum_resource_languages_w(
    module: HMODULE,
    kind: *const u16,
    name: *const u16,
    function: ENUMRESLANGPROCW,
    param: isize,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe { EnumResourceLanguagesW::intercepted(module, kind, name, function, param) };
    entry(call, |service: &ModuleService, call| {
        let callback = (function, param);
        // SAFETY: the ABI passes a type, a name and null or a wide callback.
        unsafe { enumerate_languages(service, module, (kind, name), callback, (0, 0), call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn enum_resource_languages_ex_a(
    module: HMODULE,
    kind: *const u8,
    name: *const u8,
    function: ENUMRESLANGPROCA,
    param: isize,
    flags: u32,
    language: u16,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        EnumResourceLanguagesExA::intercepted(module, kind, name, function, param, flags, language)
    };
    entry(call, |service: &ModuleService, call| {
        let (key, callback) = ((kind, name), (function, param));
        // SAFETY: the ABI passes a type, a name and null or an ANSI callback.
        unsafe { enumerate_languages(service, module, key, callback, (flags, language), call) }
    })
}

#[must_use]
pub(crate) unsafe extern "system" fn enum_resource_languages_ex_w(
    module: HMODULE,
    kind: *const u16,
    name: *const u16,
    function: ENUMRESLANGPROCW,
    param: isize,
    flags: u32,
    language: u16,
) -> BOOL {
    // SAFETY: the entry passes its caller's arguments on.
    let call = unsafe {
        EnumResourceLanguagesExW::intercepted(module, kind, name, function, param, flags, language)
    };
    entry(call, |service: &ModuleService, call| {
        let (key, callback) = ((kind, name), (function, param));
        // SAFETY: the ABI passes a type, a name and null or a wide callback.
        unsafe { enumerate_languages(service, module, key, callback, (flags, language), call) }
    })
}
