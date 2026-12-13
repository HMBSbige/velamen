//! Images Windows maps under a name in a placeholder directory this process created that the
//! runtime did not fill: a file put in place of a placeholder or beside one, or one a link puts
//! in place of a directory. None of them runs code. A view of an image file in such a directory
//! that is no placeholder fails to map, as a damaged image's does. A module Windows knows by a
//! name in one but maps from elsewhere has its entry point and TLS callbacks disabled when the
//! loader reports it, which it does for every module of a load before it initializes any
//! (measured on build 26300), and the placeholder load it belongs to fails the same way.

use std::cell::Cell;
use std::ptr;
use std::slice;
use std::sync::{PoisonError, RwLock};

use velamen_bootstrap::protocol::DIRECTORY_PREFIX;
use velamen_path::eq_ignore_case;
use velamen_path::units::BACKSLASH;
use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_DIRECTORY_ENTRY_TLS;
use windows_sys::Win32::System::Memory::{
    MEM_IMAGE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE, PAGE_PROTECTION_FLAGS,
    PAGE_READWRITE, VirtualQuery,
};

use super::placeholder::mapped_file_name;
use crate::startup_failure::{StartupFailure, report_while_loading};
use crate::win::hook::{DllEvent, LoadedDll, Module, memory};
use crate::win::sys::modules::GetModuleFileNameW;

/// `xor eax, eax; ret`: a `DllMain` that fails.
const FAILING_ENTRY: &[u8] = &[0x31, 0xC0, 0xC3];
const TLS_DIRECTORY: usize = IMAGE_DIRECTORY_ENTRY_TLS as usize;

/// The names of the placeholder directories this process created. Each holds the process's
/// identifier and a nonce, so another directory has one only by copying it; one of the same form
/// is not one of them, as the application may create such a directory itself.
static CREATED: RwLock<Vec<Vec<u16>>> = RwLock::new(Vec::new());

thread_local! {
    /// Modules disabled on this thread, which a placeholder load compares before and after.
    static REFUSED: Cell<u32> = const { Cell::new(0) };
}

pub(super) fn created(name: &str) {
    CREATED
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .push(name.encode_utf16().collect());
}

/// Records the directory the runtime DLL was loaded from where it is the bootstrap's
/// placeholder directory, so that it stays covered once the bootstrap has returned.
pub(super) fn runtime_loaded() {
    let Ok(module) = Module::current() else {
        return;
    };
    // A placeholder's path is short; a longer one is no placeholder's.
    let mut path = [0u16; 1024];
    // SAFETY: `path` is writable for its length, and the module is this code's, so loaded.
    let length = unsafe { GetModuleFileNameW::call(module.base().cast(), path.as_mut_ptr(), 1024) };
    let directory = path
        .get(..usize::try_from(length).unwrap_or(0))
        .unwrap_or_default()
        .rsplit(|&unit| unit == BACKSLASH)
        .nth(1);
    if let Some(directory) = directory.filter(|name| is_bootstrap_directory(name)) {
        created(&String::from_utf16_lossy(directory));
    }
}

/// Whether `name` is `velamen-<pid>-<16 hexadecimal digits>` for this process, as the
/// bootstrap names its directory.
fn is_bootstrap_directory(name: &[u16]) -> bool {
    let prefix: Vec<u16> = format!("{DIRECTORY_PREFIX}{}-", std::process::id())
        .encode_utf16()
        .collect();
    name.split_at_checked(prefix.len())
        .is_some_and(|(start, nonce)| {
            eq_ignore_case(start, &prefix)
                && nonce.len() == 16
                && nonce
                    .iter()
                    .all(|&unit| u8::try_from(unit).is_ok_and(|byte| byte.is_ascii_hexdigit()))
        })
}

pub(super) fn refusals() -> u32 {
    REFUSED.with(Cell::get)
}

pub(super) fn in_placeholder_directory(base: *const u8) -> bool {
    let mut info = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: `info` is writable for its size, and `base` is in this process's address space.
    let written = unsafe {
        VirtualQuery(
            base.cast(),
            &raw mut info,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if written == 0 || info.Type != MEM_IMAGE {
        return false;
    }
    let mut buffer = Vec::new();
    mapped_file_name(base, &mut buffer).is_some_and(|name| placeholder_directory(name).is_some())
}

/// The loader notification that disables a module Windows knows by a name in a placeholder
/// directory but maps from another file. A module it cannot disable ends the process with the
/// report of a module that failed to load.
pub(super) fn check(event: DllEvent<'_>) {
    let DllEvent::Loaded(loaded) = event else {
        return;
    };
    let Some(tail) = placeholder_directory(loaded.name).and_then(|at| loaded.name.get(at..)) else {
        return;
    };
    if maps(loaded.base, tail) {
        return;
    }
    if !disable(&loaded) {
        report_while_loading(
            StartupFailure::ModuleLoad,
            format_args!(
                "{}: Windows maps another file than the placeholder, whose code cannot be \
                 disabled",
                String::from_utf16_lossy(loaded.name)
            ),
        );
    }
    REFUSED.with(|refused| refused.set(refused.get().wrapping_add(1)));
}

/// Where in `path` the name of a placeholder directory this process created starts, as a
/// directory component. Only the name is compared: Windows spells where the directory is in
/// several ways, through short names, links and device paths, and the name is this directory's
/// alone.
fn placeholder_directory(path: &[u16]) -> Option<usize> {
    let created = CREATED.read().unwrap_or_else(PoisonError::into_inner);
    let mut start = 0;
    for (index, &unit) in path.iter().enumerate() {
        if unit != BACKSLASH {
            continue;
        }
        let component = path.get(start..index).unwrap_or_default();
        if created.iter().any(|name| eq_ignore_case(component, name)) {
            return Some(start);
        }
        start = index + 1;
    }
    None
}

fn maps(base: *const u8, tail: &[u16]) -> bool {
    let mut buffer = Vec::new();
    mapped_file_name(base, &mut buffer)
        .and_then(|mapped| mapped.get(mapped.len().checked_sub(tail.len() + 1)?..))
        .and_then(|end| end.split_first())
        .is_some_and(|(&separator, end)| separator == BACKSLASH && eq_ignore_case(end, tail))
}

/// Makes the module's entry point fail and empties its TLS callback array; `false` where its
/// headers or memory do not allow that. The loader keeps its own copy of the TLS directory, so
/// the array itself is emptied, not the directory's pointer to it (measured on build 26300).
fn disable(loaded: &LoadedDll<'_>) -> bool {
    let image = loaded.base.cast_const();
    let read = |offset: usize, len: usize| -> Option<&[u8]> {
        if offset.checked_add(len)? > loaded.size {
            return None;
        }
        // SAFETY: the range lies inside the image, whose headers the loader mapped readable.
        Some(unsafe { slice::from_raw_parts(image.wrapping_add(offset), len) })
    };
    let u32_at = |offset| Some(u32::from_le_bytes(*read(offset, 4)?.first_chunk()?));
    let u64_at = |offset| Some(u64::from_le_bytes(*read(offset, 8)?.first_chunk()?));
    let Some(nt) = u32_at(0x3C).and_then(|nt| usize::try_from(nt).ok()) else {
        return false;
    };
    if read(nt, 4) != Some(b"PE\0\0".as_slice()) {
        return false;
    }
    let optional = nt + 24;
    // The directories, and where a TLS directory holds `AddressOfCallBacks`, by format.
    let (directories, callbacks, wide) = match read(optional, 2) {
        Some([0x0B, 0x02]) => (optional + 112, 24, true),
        Some([0x0B, 0x01]) => (optional + 96, 12, false),
        _ => return false,
    };
    let (Some(entry), Some(count)) = (u32_at(optional + 16), u32_at(directories - 4)) else {
        return false;
    };
    let tls = if count as usize > TLS_DIRECTORY {
        u32_at(directories + TLS_DIRECTORY * 8)
    } else {
        Some(0)
    };
    // The address of the array, which the loader relocated with the image.
    let array = match tls {
        Some(0) => Some(0),
        Some(tls) if wide => u64_at(tls as usize + callbacks),
        Some(tls) => u32_at(tls as usize + callbacks).map(u64::from),
        None => None,
    };
    let Some(array) = array else {
        return false;
    };
    let null: &[u8] = if wide { &[0; 8] } else { &[0; 4] };
    let disabled_entry = entry == 0
        || write(
            loaded,
            entry as usize,
            FAILING_ENTRY,
            PAGE_EXECUTE_READWRITE,
        );
    let emptied = array == 0
        || usize::try_from(array)
            .ok()
            .and_then(|array| array.checked_sub(loaded.base.addr()))
            .is_some_and(|slot| write(loaded, slot, null, PAGE_READWRITE));
    disabled_entry && emptied
}

fn write(
    loaded: &LoadedDll<'_>,
    offset: usize,
    bytes: &[u8],
    protection: PAGE_PROTECTION_FLAGS,
) -> bool {
    if offset
        .checked_add(bytes.len())
        .is_none_or(|end| end > loaded.size)
    {
        return false;
    }
    let at = loaded.base.wrapping_add(offset);
    let Ok(previous) = memory::protect(at, bytes.len(), protection) else {
        return false;
    };
    // SAFETY: the range lies inside the image and is writable now.
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), at, bytes.len()) };
    let restored = memory::protect(at, bytes.len(), previous).is_ok();
    restored && memory::flush_instruction_cache(at, bytes.len()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use velamen_testkit::utf16;

    #[test]
    fn only_a_created_directory_is_a_placeholder_directory() {
        let pid = std::process::id();
        created(&format!("velamen-{pid}-00c0ffee00c0ffee"));
        let path = utf16(&format!(r"C:\T\VELAMEN-{pid}-00C0FFEE00C0FFEE\0\a.dll"));
        assert_eq!(placeholder_directory(&path), Some(5));
        for other in [
            format!(r"C:\T\velamen-{pid}-00c0ffee00c0ffef\0\a.dll"),
            format!(r"C:\T\velamen-{}-00c0ffee00c0ffee\0\a.dll", pid + 1),
            format!(r"C:\T\velamen-{pid}-00c0ffee00c0ffee"),
        ] {
            assert_eq!(placeholder_directory(&utf16(&other)), None, "{other}");
        }
    }

    #[test]
    fn the_bootstrap_names_its_directory_for_this_process() {
        let pid = std::process::id();
        assert!(is_bootstrap_directory(&utf16(&format!(
            "velamen-{pid}-0123456789abcdef"
        ))));
        for other in [
            format!("velamen-{}-0123456789abcdef", pid + 1),
            format!("velamen-{pid}-0123456789abcde"),
            format!("velamen-{pid}-0123456789abcdeg"),
        ] {
            assert!(!is_bootstrap_directory(&utf16(&other)), "{other}");
        }
    }
}
