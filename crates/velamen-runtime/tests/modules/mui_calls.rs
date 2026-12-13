//! What `FormatMessage`, `RtlFindMessage`, `LdrAccessResource` and the resource enumerations
//! answer for a module, as lines a deployment on disk and its package must both give.

use std::ffi::c_void;
use std::ptr;
use std::slice;

use velamen_testkit::{ascii_z, last_error, wide_z};
use windows_sys::Win32::Foundation::HMODULE;
use windows_sys::Win32::System::Diagnostics::Debug::{
    FORMAT_MESSAGE_FROM_HMODULE, FORMAT_MESSAGE_IGNORE_INSERTS, FormatMessageW,
};
use windows_sys::Win32::System::LibraryLoader::{
    EnumResourceLanguagesA, EnumResourceLanguagesExW, EnumResourceNamesA, EnumResourceNamesExW,
    EnumResourceNamesW, EnumResourceTypesA, EnumResourceTypesExW, EnumResourceTypesW,
    FindResourceW, LoadResource, RESOURCE_ENUM_LN, RESOURCE_ENUM_MODULE_EXACT, RESOURCE_ENUM_MUI,
    SizeofResource,
};
use windows_sys::core::{BOOL, PCSTR, PCWSTR};

use crate::common::reset_last_error;

#[link(name = "ntdll.dll", kind = "raw-dylib", modifiers = "+verbatim")]
unsafe extern "system" {
    fn LdrAccessResource(
        module: HMODULE,
        entry: *const c_void,
        data: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn RtlFindMessage(
        module: HMODULE,
        table: u32,
        language: u32,
        id: u32,
        entry: *mut *const u8,
    ) -> i32;
}

/// `RT_MESSAGETABLE`.
pub(crate) const MESSAGE_TABLE: u16 = 11;

/// A message table whose messages 1 and 2 name `tag` in UTF-16 and message 3 in ANSI.
pub(crate) fn message_table(tag: &str) -> Vec<u8> {
    let mut table: Vec<u8> = [1_u32, 1, 3, 16]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    for (id, wide) in [(1, true), (2, true), (3, false)] {
        let text = format!("{tag} message {id}\r\n");
        let mut bytes: Vec<u8> = if wide {
            text.encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect()
        } else {
            text.bytes().chain([0]).collect()
        };
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        table.extend(u16::try_from(bytes.len() + 4).unwrap().to_le_bytes());
        table.extend(u16::from(wide).to_le_bytes());
        table.extend(bytes);
    }
    table
}

fn format_message(module: HMODULE, id: u32, language: u32) -> String {
    let mut buffer = [0u16; 128];
    reset_last_error();
    // SAFETY: `buffer` holds 128 units, and no inserts are read.
    let len = unsafe {
        FormatMessageW(
            FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_IGNORE_INSERTS,
            module.cast_const(),
            id,
            language,
            buffer.as_mut_ptr(),
            128,
            ptr::null(),
        )
    };
    if len == 0 {
        return format!("error {}", last_error());
    }
    String::from_utf16_lossy(&buffer[..len as usize])
}

fn find_message(module: HMODULE, id: u32, language: u32) -> String {
    let mut entry = ptr::null();
    // SAFETY: `entry` is writable.
    let status =
        unsafe { RtlFindMessage(module, MESSAGE_TABLE.into(), language, id, &raw mut entry) };
    if status < 0 {
        return format!("status {:#010X}", status.cast_unsigned());
    }
    // SAFETY: a found entry starts with its length, which covers it.
    let len = usize::from(unsafe { entry.cast::<u16>().read_unaligned() });
    // SAFETY: as above.
    let bytes = unsafe { slice::from_raw_parts(entry, len) };
    format!("{bytes:02x?}")
}

pub(crate) fn messages(module: HMODULE, languages: &[u32]) -> Vec<String> {
    let mut lines = Vec::new();
    for &language in languages {
        for id in [1, 3, 9] {
            let found = format_message(module, id, language);
            lines.push(format!("FormatMessageW {id} {language:#x}: {found:?}"));
        }
        for id in [1, 9] {
            let found = find_message(module, id, language);
            lines.push(format!("RtlFindMessage {id} {language:#x}: {found}"));
        }
    }
    lines
}

pub(crate) fn access(module: HMODULE, kind: u16, name: u16) -> String {
    reset_last_error();
    // SAFETY: the type and name are resource IDs.
    let info = unsafe {
        FindResourceW(
            module,
            ptr::without_provenance(usize::from(name)),
            ptr::without_provenance(usize::from(kind)),
        )
    };
    if info.is_null() {
        return format!("FindResourceW {kind}/{name}: error {}", last_error());
    }
    // SAFETY: `info` is a resource of `module`.
    let loaded = unsafe { LoadResource(module, info) };
    // SAFETY: as above.
    let size = unsafe { SizeofResource(module, info) };
    let (mut data, mut len) = (ptr::null_mut(), 0);
    // SAFETY: what `FindResourceW` returned, which Windows' own is a data entry; the outputs
    // are writable.
    let status = unsafe { LdrAccessResource(module, info.cast(), &raw mut data, &raw mut len) };
    format!(
        "LdrAccessResource {kind}/{name}: status {status:#x}, same data {}, size {len} of {size}",
        data == loaded
    )
}

struct Listed {
    module: HMODULE,
    entries: Vec<String>,
    /// Stops the enumeration after this many entries.
    stop: Option<usize>,
}

impl Listed {
    fn new(module: HMODULE, stop: Option<usize>) -> Self {
        Self {
            module,
            entries: Vec::new(),
            stop,
        }
    }

    fn add(&mut self, module: HMODULE, entry: &str) -> BOOL {
        let other = if module == self.module {
            ""
        } else {
            " (another module)"
        };
        self.entries.push(format!("{entry}{other}"));
        BOOL::from(self.stop.is_none_or(|stop| self.entries.len() < stop))
    }

    fn answer(&self, ok: BOOL) -> String {
        format!("{ok}, error {}, {:?}", last_error(), self.entries)
    }
}

/// # Safety
///
/// `param` must be the `Listed` the enumeration was given.
unsafe fn listed<'a>(param: isize) -> &'a mut Listed {
    // SAFETY: the caller's guarantee.
    unsafe { &mut *(param as *mut Listed) }
}

fn key<C: Copy + Into<u32>>(key: *const C) -> String {
    if (key as usize) >> 16 == 0 {
        return format!("#{}", key as usize);
    }
    // SAFETY: an enumeration passes a terminated name.
    let len = (0..1024).take_while(|&i| unsafe { *key.wrapping_add(i) }.into() != 0);
    // SAFETY: as above, the name holds `len` units.
    let units = unsafe { slice::from_raw_parts(key, len.count()) };
    let units: Vec<u16> = units
        .iter()
        .map(|&unit| u16::try_from(unit.into()).unwrap())
        .collect();
    String::from_utf16_lossy(&units)
}

unsafe extern "system" fn on_type_w(module: HMODULE, kind: PCWSTR, param: isize) -> BOOL {
    // SAFETY: every enumeration here is given its `Listed`.
    unsafe { listed(param) }.add(module, &key(kind))
}

unsafe extern "system" fn on_type_a(module: HMODULE, kind: PCSTR, param: isize) -> BOOL {
    // SAFETY: as above.
    unsafe { listed(param) }.add(module, &key(kind))
}

unsafe extern "system" fn on_name_w(
    module: HMODULE,
    kind: PCWSTR,
    name: PCWSTR,
    param: isize,
) -> BOOL {
    // SAFETY: as above.
    unsafe { listed(param) }.add(module, &format!("{}/{}", key(kind), key(name)))
}

unsafe extern "system" fn on_name_a(
    module: HMODULE,
    kind: PCSTR,
    name: PCSTR,
    param: isize,
) -> BOOL {
    // SAFETY: as above.
    unsafe { listed(param) }.add(module, &format!("{}/{}", key(kind), key(name)))
}

unsafe extern "system" fn on_language_w(
    module: HMODULE,
    kind: PCWSTR,
    name: PCWSTR,
    language: u16,
    param: isize,
) -> BOOL {
    let entry = format!("{}/{}/{language:#x}", key(kind), key(name));
    // SAFETY: as above.
    unsafe { listed(param) }.add(module, &entry)
}

unsafe extern "system" fn on_language_a(
    module: HMODULE,
    kind: PCSTR,
    name: PCSTR,
    language: u16,
    param: isize,
) -> BOOL {
    let entry = format!("{}/{}/{language:#x}", key(kind), key(name));
    // SAFETY: as above.
    unsafe { listed(param) }.add(module, &entry)
}

/// A type or name: `#<id>` is the ID itself.
struct Key {
    wide: Vec<u16>,
    ansi: Vec<u8>,
    id: Option<u16>,
}

impl Key {
    fn new(text: &str) -> Self {
        Self {
            wide: wide_z(text),
            ansi: ascii_z(text),
            id: text.strip_prefix('#').map(|id| id.parse().unwrap()),
        }
    }

    fn wide(&self) -> PCWSTR {
        self.id.map_or(self.wide.as_ptr(), |id| {
            ptr::without_provenance(usize::from(id))
        })
    }

    fn ansi(&self) -> PCSTR {
        self.id.map_or(self.ansi.as_ptr(), |id| {
            ptr::without_provenance(usize::from(id))
        })
    }
}

/// `EnumResource*ExW`'s flags and language, or `None` for the form without `Ex`.
type Ex = Option<(u32, u16)>;

pub(crate) fn types(module: HMODULE, ex: Ex, stop: Option<usize>) -> String {
    let mut listed = Listed::new(module, stop);
    let param = (&raw mut listed) as isize;
    reset_last_error();
    let ok = match ex {
        // SAFETY: the callback reads `listed`.
        None => unsafe { EnumResourceTypesW(module, Some(on_type_w), param) },
        // SAFETY: as above.
        Some((flags, language)) => unsafe {
            EnumResourceTypesExW(module, Some(on_type_w), param, flags, language)
        },
    };
    listed.answer(ok)
}

pub(crate) fn names(module: HMODULE, kind: &str, ex: Ex) -> String {
    let kind = Key::new(kind);
    let mut listed = Listed::new(module, None);
    let param = (&raw mut listed) as isize;
    reset_last_error();
    let ok = match ex {
        // SAFETY: the callback reads `listed`; the type lives for the call.
        None => unsafe { EnumResourceNamesW(module, kind.wide(), Some(on_name_w), param) },
        // SAFETY: as above.
        Some((flags, language)) => unsafe {
            EnumResourceNamesExW(module, kind.wide(), Some(on_name_w), param, flags, language)
        },
    };
    listed.answer(ok)
}

pub(crate) fn languages(
    module: HMODULE,
    kind: &str,
    name: &str,
    (flags, language): (u32, u16),
) -> String {
    let (kind, name) = (Key::new(kind), Key::new(name));
    let mut listed = Listed::new(module, None);
    let param = (&raw mut listed) as isize;
    reset_last_error();
    // SAFETY: the callback reads `listed`; the type and name live for the call.
    let ok = unsafe {
        EnumResourceLanguagesExW(
            module,
            kind.wide(),
            name.wide(),
            Some(on_language_w),
            param,
            flags,
            language,
        )
    };
    listed.answer(ok)
}

fn ansi_and_stopped(module: HMODULE) -> Vec<String> {
    let mut lines = Vec::new();
    let mut listed = Listed::new(module, None);
    let param = (&raw mut listed) as isize;
    reset_last_error();
    // SAFETY: the callback reads `listed`.
    let ok = unsafe { EnumResourceTypesA(module, Some(on_type_a), param) };
    lines.push(format!("EnumResourceTypesA: {}", listed.answer(ok)));
    for kind in ["SATT", "#10"] {
        let kind = Key::new(kind);
        let mut listed = Listed::new(module, None);
        let param = (&raw mut listed) as isize;
        reset_last_error();
        // SAFETY: the callback reads `listed`; the type lives for the call.
        let ok = unsafe { EnumResourceNamesA(module, kind.ansi(), Some(on_name_a), param) };
        lines.push(format!("EnumResourceNamesA: {}", listed.answer(ok)));
        let (name, mut listed) = (Key::new("#1"), Listed::new(module, None));
        let param = (&raw mut listed) as isize;
        reset_last_error();
        // SAFETY: as above.
        let ok = unsafe {
            EnumResourceLanguagesA(module, kind.ansi(), name.ansi(), Some(on_language_a), param)
        };
        lines.push(format!("EnumResourceLanguagesA: {}", listed.answer(ok)));
    }
    lines.push(format!("stopped types: {}", types(module, None, Some(1))));
    lines
}

pub(crate) fn enumerations(module: HMODULE, languages_given: &[u16]) -> Vec<String> {
    const FLAGS: [u32; 6] = [
        0,
        RESOURCE_ENUM_LN,
        RESOURCE_ENUM_MUI,
        RESOURCE_ENUM_LN | RESOURCE_ENUM_MUI,
        RESOURCE_ENUM_MODULE_EXACT,
        0x20,
    ];
    let mut lines = vec![format!("EnumResourceTypesW: {}", types(module, None, None))];
    for kind in ["#10", "SATT"] {
        lines.push(format!(
            "EnumResourceNamesW {kind}: {}",
            names(module, kind, None)
        ));
    }
    for &language in languages_given {
        for flags in FLAGS {
            let ex = (flags, language);
            lines.push(format!(
                "EnumResourceTypesExW {ex:x?}: {}",
                types(module, Some(ex), None)
            ));
            for kind in ["#6", "#10", "#11", "SATT", "satt", "MAINT", "OTHER", "#99"] {
                lines.push(format!(
                    "EnumResourceNamesExW {kind} {ex:x?}: {}",
                    names(module, kind, Some(ex))
                ));
            }
            for (kind, name) in [("#10", "#1"), ("#10", "#2"), ("#6", "#1"), ("SATT", "#1")] {
                lines.push(format!(
                    "EnumResourceLanguagesExW {kind}/{name} {ex:x?}: {}",
                    languages(module, kind, name, ex)
                ));
            }
        }
    }
    lines.extend(ansi_and_stopped(module));
    lines
}

/// The languages a neutral enumeration lists, such as after a lookup took a satellite of a
/// language outside the UI languages.
pub(crate) fn neutral_languages(module: HMODULE) -> Vec<String> {
    [("#10", "#1"), ("SATT", "#1")]
        .into_iter()
        .map(|(kind, name)| {
            let listed = languages(module, kind, name, (0, 0));
            format!("EnumResourceLanguagesExW {kind}/{name}: {listed}")
        })
        .collect()
}
