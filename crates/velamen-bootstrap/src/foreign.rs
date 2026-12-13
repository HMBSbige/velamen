//! Images Windows maps under a name in the placeholder directory that the bootstrap did not
//! fill: a file put in place of the placeholder or beside it, or one a link puts in place of a
//! directory. None of them runs code. A view of an image file in the directory that is no
//! placeholder fails to map, as a damaged image's does. A module Windows knows by a name in the
//! directory but maps from elsewhere has its entry point and TLS callbacks disabled when the
//! loader reports it, which it does for every module of a load before it initializes any
//! (measured on build 26300), and the request fails.

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::Ordering;

use crate::api::Api;
use crate::error::BootstrapError;
use crate::nt::{
    DllNotificationFn, MEM_IMAGE, MemoryBasicInformation, PAGE_EXECUTE_READWRITE, PAGE_READWRITE,
    UnicodeString,
};
use crate::pe::{
    DIRECTORY_LEN, DIRECTORY_TLS, E_LFANEW, NT_HEADERS_FIXED_LEN, NT_SIGNATURE, PE_SIGNATURE_LEN,
    PE32_PLUS_MAGIC, optional_header, tls_directory, to_usize,
};
use crate::protocol::DIRECTORY_PREFIX;
use crate::report;
use crate::state::State;
use crate::view::ImageView;
use crate::wide;

const BACKSLASH: u16 = b'\\' as u16;
/// Units of the longest placeholder directory name, `velamen-<pid>-<nonce>`: the prefix, ten
/// digits at most and sixteen.
pub(crate) const DIRECTORY_NAME_UNITS: usize = DIRECTORY_PREFIX.len() + 10 + 1 + 16;
/// Units of a mapped file name this reads; a placeholder's NT path is shorter.
const MAPPED_UNITS: usize = 1024;
/// `xor eax, eax; ret`: a `DllMain` that fails.
const FAILING_ENTRY: [u8; 3] = [0x31, 0xC0, 0xC3];
/// `MemoryMappedFilenameInformation`.
const MAPPED_FILE_NAME: u32 = 2;
/// `LDR_DLL_NOTIFICATION_REASON_LOADED`.
const REASON_LOADED: u32 = 1;

/// The name of the placeholder directory, `velamen-<pid>-<nonce>`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DirectoryName {
    units: [u16; DIRECTORY_NAME_UNITS],
    len: usize,
}

impl DirectoryName {
    pub(crate) fn new(api: &Api, nonce: u64) -> Option<Self> {
        let mut units = [0; DIRECTORY_NAME_UNITS];
        let len = Self::write(api, nonce, &mut units, 0)?;
        Some(Self { units, len })
    }

    /// Writes the name of the directory of the request with `nonce` into `buffer` at `at`;
    /// where it ends, or `None` where it does not fit.
    pub(crate) fn write(api: &Api, nonce: u64, buffer: &mut [u16], at: usize) -> Option<usize> {
        let at = wide::ascii(buffer, at, DIRECTORY_PREFIX.as_bytes())?;
        // SAFETY: GetCurrentProcessId reads only this process's identifier.
        let pid = unsafe { (api.get_current_process_id)() };
        let at = wide::decimal(buffer, at, pid)?;
        let at = wide::ascii(buffer, at, b"-")?;
        wide::hex(buffer, at, nonce)
    }

    fn units(&self) -> &[u16] {
        self.units.get(..self.len).unwrap_or_default()
    }

    /// Where in `path` this directory's name starts as a directory component.
    fn find(&self, path: &[u16]) -> Option<usize> {
        let name = self.units();
        let mut start = 0;
        for (index, &unit) in path.iter().enumerate() {
            if unit != BACKSLASH {
                continue;
            }
            if path
                .get(start..index)
                .is_some_and(|component| eq_ascii_case(component, name))
            {
                return Some(start);
            }
            start = index + 1;
        }
        None
    }
}

/// Whether `base` is a view of an image file in the placeholder directory `name`.
pub(crate) fn in_directory(api: &Api, base: *const u8, name: &DirectoryName) -> bool {
    let mut info = MemoryBasicInformation::EMPTY;
    // SAFETY: `info` is writable for its size, and `base` is in this process's address space.
    let written = unsafe {
        (api.virtual_query)(
            base.cast(),
            &raw mut info,
            size_of::<MemoryBasicInformation>(),
        )
    };
    if written != size_of::<MemoryBasicInformation>() || info.kind != MEM_IMAGE {
        return false;
    }
    let mut buffer = [0u64; MAPPED_UNITS / 4 + 2];
    mapped_file_name(api, base, &mut buffer).is_some_and(|mapped| name.find(mapped).is_some())
}

/// Registers `entry`, which leads to [`notified`], as the loader notification that disables a
/// module Windows knows by a name in the placeholder directory but maps from another file.
pub(crate) fn watch(state: &State, entry: DllNotificationFn) -> Option<*mut c_void> {
    let mut cookie = ptr::null_mut();
    let context = ptr::from_ref(state).cast_mut().cast::<c_void>();
    // SAFETY: the callback has the notification ABI, and `state` outlives the registration,
    // which the request removes before it returns.
    let status = unsafe {
        (state.api.loader.ldr_register_dll_notification)(0, entry, context, &raw mut cookie)
    };
    (status >= 0).then_some(cookie)
}

/// Whether the notification [`watch`] registered is no longer registered.
pub(crate) fn unwatch(api: &Api, cookie: *mut c_void) -> bool {
    // SAFETY: the cookie came from `watch`.
    unsafe { (api.loader.ldr_unregister_dll_notification)(cookie) >= 0 }
}

/// `LDR_DLL_LOADED_NOTIFICATION_DATA`.
#[repr(C)]
struct NotificationData {
    _flags: u32,
    full_dll_name: *const UnicodeString,
    _base_dll_name: *const UnicodeString,
    dll_base: *mut u8,
    size_of_image: u32,
}

/// # Safety
///
/// Called by the loader with the context [`watch`] registered.
pub(crate) unsafe extern "system" fn notified(
    reason: u32,
    data: *const c_void,
    context: *mut c_void,
) {
    if reason != REASON_LOADED || data.is_null() || context.is_null() {
        return;
    }
    // SAFETY: the context is the request's state, which outlives the registration.
    let state = unsafe { &*context.cast::<State>() };
    // SAFETY: for a load notification the loader passes this layout.
    let data = unsafe { data.cast::<NotificationData>().read_unaligned() };
    if data.full_dll_name.is_null() || data.dll_base.is_null() {
        return;
    }
    // SAFETY: the loader passes a readable `UNICODE_STRING` valid for this callback.
    let name = unsafe { data.full_dll_name.read_unaligned() };
    if name.buffer.is_null() {
        return;
    }
    // SAFETY: the buffer holds `length` bytes of the module's full name during the callback.
    let name = unsafe { core::slice::from_raw_parts(name.buffer, usize::from(name.length / 2)) };
    let Some(tail) = state
        .pending
        .directory
        .find(name)
        .and_then(|at| name.get(at..))
    else {
        return;
    };
    let api = &state.api;
    if maps(api, data.dll_base, tail) {
        return;
    }
    let size = usize::try_from(data.size_of_image).unwrap_or(0);
    if !disable(api, data.dll_base, size) {
        report::fail_while_loading(BootstrapError::ForeignImage);
    }
    state.pending.refused.store(true, Ordering::Release);
}

/// Whether the file mapped at `base` ends with `tail`, compared ignoring ASCII case.
fn maps(api: &Api, base: *const u8, tail: &[u16]) -> bool {
    let mut buffer = [0u64; MAPPED_UNITS / 4 + 2];
    mapped_file_name(api, base, &mut buffer)
        .and_then(|mapped| mapped.get(mapped.len().checked_sub(tail.len() + 1)?..))
        .and_then(|end| end.split_first())
        .is_some_and(|(&separator, end)| separator == BACKSLASH && eq_ascii_case(end, tail))
}

/// The NT path of the file mapped at `base`, where it fits `buffer`.
fn mapped_file_name<'a>(api: &Api, base: *const u8, buffer: &'a mut [u64]) -> Option<&'a [u16]> {
    let capacity = size_of_val(buffer);
    let mut needed = 0usize;
    // SAFETY: GetCurrentProcess has no preconditions.
    let process = unsafe { (api.get_current_process)() };
    // SAFETY: `buffer` is writable for `capacity` bytes and `needed` is a valid output.
    let status = unsafe {
        (api.loader.nt_query_virtual_memory)(
            process,
            base.cast(),
            MAPPED_FILE_NAME,
            buffer.as_mut_ptr().cast(),
            capacity,
            &raw mut needed,
        )
    };
    if status < 0 {
        return None;
    }
    // SAFETY: a successful query stores a `UNICODE_STRING` at the start of the buffer.
    let name = unsafe { buffer.as_ptr().cast::<UnicodeString>().read() };
    let offset = name.buffer.addr().checked_sub(buffer.as_ptr().addr())?;
    let length = usize::from(name.length);
    if offset.checked_add(length)? > capacity || !offset.is_multiple_of(2) {
        return None;
    }
    // SAFETY: the name lies inside `buffer`, which the returned slice borrows.
    Some(unsafe { core::slice::from_raw_parts(name.buffer, length / 2) })
}

/// Makes the module's entry point fail and empties its TLS callback array; `false` where its
/// headers or memory do not allow that. The loader keeps its own copy of the TLS directory, so
/// the array itself is emptied (measured on build 26300).
fn disable(api: &Api, base: *mut u8, size: usize) -> bool {
    let Some(view) = ImageView::new(base.addr(), size) else {
        return false;
    };
    let Some(nt) = view.u32(E_LFANEW).map(to_usize) else {
        return false;
    };
    if view.bytes(nt, PE_SIGNATURE_LEN) != Some(NT_SIGNATURE.as_slice()) {
        return false;
    }
    let optional = nt + NT_HEADERS_FIXED_LEN;
    if view.u16(optional + optional_header::MAGIC) != Some(PE32_PLUS_MAGIC) {
        return false;
    }
    let field = |offset| view.u32(optional + offset);
    let (Some(entry), Some(count)) = (
        field(optional_header::ADDRESS_OF_ENTRY_POINT),
        field(optional_header::NUMBER_OF_RVA_AND_SIZES),
    ) else {
        return false;
    };
    let tls = if count as usize > DIRECTORY_TLS {
        field(optional_header::DATA_DIRECTORIES + DIRECTORY_TLS * DIRECTORY_LEN)
    } else {
        Some(0)
    };
    // The address of the array, which the loader relocated with the image.
    let array = match tls {
        Some(0) => Some(0),
        Some(tls) => view.u64(tls as usize + tls_directory::ADDRESS_OF_CALL_BACKS),
        None => None,
    };
    let Some(array) = array else {
        return false;
    };
    let disabled_entry = entry == 0
        || write(
            api,
            base,
            size,
            entry as usize,
            &FAILING_ENTRY,
            PAGE_EXECUTE_READWRITE,
        );
    let emptied = array == 0
        || usize::try_from(array)
            .ok()
            .and_then(|array| array.checked_sub(base.addr()))
            .is_some_and(|slot| write(api, base, size, slot, &[0; 8], PAGE_READWRITE));
    disabled_entry && emptied
}

/// Writes `bytes` at `offset` in the image of `size` bytes at `base`, with `protection`
/// meanwhile.
fn write(
    api: &Api,
    base: *mut u8,
    size: usize,
    offset: usize,
    bytes: &[u8],
    protection: u32,
) -> bool {
    if offset.checked_add(bytes.len()).is_none_or(|end| end > size) {
        return false;
    }
    let at = base.wrapping_add(offset);
    let mut previous = 0;
    // SAFETY: the range lies inside the mapped image and `previous` is writable.
    if unsafe { (api.virtual_protect)(at.cast(), bytes.len(), protection, &raw mut previous) } == 0
    {
        return false;
    }
    // SAFETY: the range is writable now.
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), at, bytes.len()) };
    let mut restored = 0;
    // SAFETY: as above.
    let reset =
        unsafe { (api.virtual_protect)(at.cast(), bytes.len(), previous, &raw mut restored) };
    // SAFETY: GetCurrentProcess has no preconditions.
    let process = unsafe { (api.get_current_process)() };
    // SAFETY: flushing only reads this process's address range.
    let flushed = unsafe { (api.flush_instruction_cache)(process, at.cast(), bytes.len()) };
    reset != 0 && flushed != 0
}

fn eq_ascii_case(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(&a, &b)| {
            let lower = |unit: u16| match u8::try_from(unit) {
                Ok(byte) => u16::from(byte.to_ascii_lowercase()),
                Err(_) => unit,
            };
            lower(a) == lower(b)
        })
}
