use core::ffi::c_void;
use core::{mem, ptr};

use crate::api::Api;
use crate::args::MAX_LOGICAL_UNITS;
use crate::error::BootstrapError;
use crate::foreign::{DIRECTORY_NAME_UNITS, DirectoryName};
use crate::nt::{
    CREATE_NEW, FILE_ATTRIBUTE_NORMAL, GENERIC_WRITE, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32, Module, SecurityAttributes,
};
use crate::wide;

const VERBATIM: &[u8] = br"\\?\";
const VERBATIM_UNC: &[u8] = br"\\?\UNC\";
const DEVICE: &[u8] = br"\\.\";
const UNC: &[u8] = br"\\";
/// Room before the temporary directory for its longest change of spelling, `\\` to `\\?\UNC\`.
const HEAD: usize = VERBATIM_UNC.len() - UNC.len();
/// `GetTempPath2W` and `GetTempPathW` return at most `MAX_PATH + 1` units; one more holds their
/// terminator or the separator a path without one gets.
const TEMP_CAPACITY: usize = 262;
/// Fits the placeholder path in either spelling, with the separator after the directory's name
/// and the terminator, for any temporary directory `Api::get_temp_path` returns and any valid
/// logical name.
pub(crate) const MAX_PATH_UNITS: usize =
    HEAD + TEMP_CAPACITY + DIRECTORY_NAME_UNITS + 1 + MAX_LOGICAL_UNITS + 1;

/// The placeholder's path, `<temp>\velamen-<pid>-<nonce>\<logical>`, where `<temp>` is the short
/// path of the temporary directory, as the runtime's placeholders have it, in two spellings that
/// share one buffer and differ only before `body`, where each use writes its own prefix. The file
/// system calls use the extended-length spelling, without which a process that is not long-path
/// aware cannot create a path longer than `MAX_PATH`. The loader gets the plain spelling, as the
/// temporary directory spells it: the loader accepts a plain path of any length, and it records a
/// `\\?\` prefix in the module's name (both measured on build 26300).
pub(crate) struct PlaceholderPath<'a> {
    units: &'a mut [u16; MAX_PATH_UNITS],
    body: usize,
    extended: &'static [u8],
    plain: &'static [u8],
    /// The index of the terminator.
    length: usize,
    /// The index of the separator that ends the private directory.
    root_end: usize,
}

impl<'a> PlaceholderPath<'a> {
    pub(crate) fn new(
        api: &Api,
        logical: &[u16],
        nonce: u64,
        units: &'a mut [u16; MAX_PATH_UNITS],
    ) -> Result<Self, BootstrapError> {
        let reported = temp_directory(api, units)?;
        let (skip, extended, plain) =
            spellings(units.get(HEAD..HEAD + reported).unwrap_or_default());
        let mut length = match shorten(api, units, HEAD + skip, extended, HEAD + reported) {
            Some(end) => end,
            // The query may have written over the long path.
            None => HEAD + temp_directory(api, units)?,
        };
        if units.get(length - 1).copied() != Some(u16::from(b'\\')) {
            length = separator(units, length)?;
        }
        length = DirectoryName::write(api, nonce, units, length)
            .ok_or(BootstrapError::PlaceholderPath)?;
        let root_end = length;
        let start = separator(units, length)?;
        length = start + logical.len();
        units
            .get_mut(start..length)
            .ok_or(BootstrapError::PlaceholderPath)?
            .copy_from_slice(logical);
        *units
            .get_mut(length)
            .ok_or(BootstrapError::PlaceholderPath)? = 0;
        Ok(Self {
            units,
            body: HEAD + skip,
            extended,
            plain,
            length,
            root_end,
        })
    }

    /// Creates the private directory, the logical name's directories and the placeholder file.
    pub(crate) fn write(&mut self, api: &Api, bytes: &[u8]) -> Result<(), BootstrapError> {
        self.create_directory(api, self.root_end)?;
        for end in self.root_end.saturating_add(1)..self.length {
            if self.units.get(end).copied() == Some(u16::from(b'\\')) {
                self.create_directory(api, end)?;
            }
        }
        let attributes = SecurityAttributes::NON_INHERITABLE;
        let handle = self.spell(self.extended, self.length, |path| {
            // SAFETY: `path` is NUL-terminated and `attributes` is valid for the call.
            unsafe {
                (api.create_file)(
                    path,
                    GENERIC_WRITE,
                    0,
                    &raw const attributes,
                    CREATE_NEW,
                    FILE_ATTRIBUTE_NORMAL,
                    ptr::null_mut(),
                )
            }
        });
        let handle = handle.ok_or(BootstrapError::PlaceholderWrite)?;
        if handle.addr() == usize::MAX {
            return Err(BootstrapError::PlaceholderWrite);
        }
        let result = write_all(api, handle, bytes);
        // SAFETY: the handle came from CreateFileW and is closed exactly once here.
        let _ = unsafe { (api.close_handle)(handle) };
        result
    }

    /// Loads the placeholder; on a null module `GetLastError` holds the loader's error.
    pub(crate) fn load(&mut self, api: &Api) -> Module {
        self.spell(self.plain, self.length, |path| {
            // SAFETY: `path` is NUL-terminated and the flags only select search directories.
            unsafe {
                (api.load_library_ex)(
                    path,
                    ptr::null_mut(),
                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
                )
            }
        })
        .unwrap_or(ptr::null_mut())
    }

    /// Best effort: a module that stays mapped keeps its file until the process exits.
    pub(crate) fn cleanup(&mut self, api: &Api) {
        // SAFETY: `path` is NUL-terminated.
        let _ = self.spell(self.extended, self.length, |path| unsafe {
            (api.delete_file)(path)
        });
        for end in (self.root_end..self.length).rev() {
            if self.units.get(end).copied() == Some(u16::from(b'\\')) {
                // SAFETY: `path` is NUL-terminated.
                let _ = self.spell(self.extended, end, |path| unsafe {
                    (api.remove_directory)(path)
                });
            }
        }
    }

    fn create_directory(&mut self, api: &Api, end: usize) -> Result<(), BootstrapError> {
        let created = self.spell(self.extended, end, |path| {
            // SAFETY: `path` is NUL-terminated and the attributes are valid for the call.
            unsafe { (api.create_directory)(path, &SecurityAttributes::NON_INHERITABLE) }
        });
        match created {
            Some(0) | None => Err(BootstrapError::PlaceholderWrite),
            Some(_) => Ok(()),
        }
    }

    /// Calls `call` with the path in the spelling the loader gets.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn with_plain<R>(&mut self, call: impl FnOnce(*const u16) -> R) -> Option<R> {
        self.spell(self.plain, self.length, call)
    }

    /// Calls `call` with the path spelled with `prefix` and ended at `end`, which is a separator
    /// or the terminator; `None` when `end` is outside the buffer.
    fn spell<R>(
        &mut self,
        prefix: &[u8],
        end: usize,
        call: impl FnOnce(*const u16) -> R,
    ) -> Option<R> {
        let start = self.body.checked_sub(prefix.len())?;
        wide::ascii(self.units, start, prefix)?;
        let saved = mem::replace(self.units.get_mut(end)?, 0);
        let result = call(self.units.get(start..)?.as_ptr());
        *self.units.get_mut(end)? = saved;
        Some(result)
    }
}

/// Reads the temporary directory into `units` at `HEAD`; returns its length.
fn temp_directory(api: &Api, units: &mut [u16; MAX_PATH_UNITS]) -> Result<usize, BootstrapError> {
    let temp = units
        .get_mut(HEAD..HEAD + TEMP_CAPACITY)
        .ok_or(BootstrapError::PlaceholderPath)?;
    let capacity = u32::try_from(temp.len()).map_err(|_| BootstrapError::PlaceholderPath)?;
    // SAFETY: `temp` is writable for `capacity` units.
    let reported = unsafe { (api.get_temp_path)(capacity, temp.as_mut_ptr()) };
    let reported = usize::try_from(reported).map_err(|_| BootstrapError::PlaceholderPath)?;
    // A result that does not fit is the size the call needs.
    if reported == 0 || reported >= temp.len() {
        return Err(BootstrapError::PlaceholderPath);
    }
    Ok(reported)
}

/// Replaces the temporary directory in `units`, from `body` to `end` after the prefixes its
/// [`spellings`] give, with its short path, queried in place in the extended-length spelling,
/// without which one of `MAX_PATH` units or more is not found (measured on build 26300); returns
/// where it ends. `None` where the query fails or the short path does not fit where the long one
/// may be, either of which can leave `units` overwritten.
fn shorten(
    api: &Api,
    units: &mut [u16; MAX_PATH_UNITS],
    body: usize,
    extended: &[u8],
    end: usize,
) -> Option<usize> {
    let start = body.checked_sub(extended.len())?;
    wide::ascii(units, start, extended)?;
    *units.get_mut(end)? = 0;
    let room = (HEAD + TEMP_CAPACITY).checked_sub(start)?;
    let capacity = u32::try_from(room).ok()?;
    let path = units.get_mut(start..)?.as_mut_ptr();
    // SAFETY: `path` is NUL-terminated and writable for `capacity` units, and the function
    // accepts one buffer for both.
    let written = unsafe { (api.get_short_path_name)(path, path, capacity) };
    // A result that does not fit is the size the call needs.
    let written = usize::try_from(written)
        .ok()
        .filter(|&written| written != 0 && written < room)?;
    starts_with(units.get(start..)?, extended).then_some(start + written)
}

/// Where the spellings of the temporary directory `temp` start to agree, and the extended-length
/// and plain prefixes before that. `Api::get_temp_path` returns a full path, normalized unless it
/// is already extended-length (measured on build 26300), so adding a prefix keeps its meaning.
fn spellings(temp: &[u16]) -> (usize, &'static [u8], &'static [u8]) {
    if starts_with(temp, VERBATIM) {
        (0, b"", b"")
    } else if starts_with(temp, DEVICE) {
        (DEVICE.len(), VERBATIM, DEVICE)
    } else if starts_with(temp, UNC) {
        (UNC.len(), VERBATIM_UNC, UNC)
    } else {
        (0, VERBATIM, b"")
    }
}

fn starts_with(units: &[u16], prefix: &[u8]) -> bool {
    units.len() >= prefix.len()
        && units
            .iter()
            .zip(prefix)
            .all(|(unit, byte)| *unit == u16::from(*byte))
}

fn separator(path: &mut [u16; MAX_PATH_UNITS], at: usize) -> Result<usize, BootstrapError> {
    wide::ascii(path, at, b"\\").ok_or(BootstrapError::PlaceholderPath)
}

fn write_all(api: &Api, handle: *mut c_void, bytes: &[u8]) -> Result<(), BootstrapError> {
    let mut offset = 0usize;
    while offset < bytes.len() {
        let remaining = bytes.len() - offset;
        let chunk =
            u32::try_from(remaining.min(1 << 20)).map_err(|_| BootstrapError::PlaceholderWrite)?;
        let slice = bytes
            .get(offset..)
            .ok_or(BootstrapError::PlaceholderWrite)?;
        let mut written = 0u32;
        // SAFETY: `handle` is open for writing and `slice` is valid for `chunk` bytes.
        let ok = unsafe {
            (api.write_file)(
                handle,
                slice.as_ptr(),
                chunk,
                &raw mut written,
                ptr::null_mut(),
            )
        };
        if ok == 0 || written == 0 {
            return Err(BootstrapError::PlaceholderWrite);
        }
        offset = offset
            .checked_add(usize::try_from(written).map_err(|_| BootstrapError::PlaceholderWrite)?)
            .ok_or(BootstrapError::PlaceholderWrite)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each spelling is checked extended-length, plain and again extended-length, as a request
    /// alternates them.
    #[test]
    fn each_temporary_directory_gets_its_extended_and_plain_spelling() {
        for (temp, extended, plain) in [
            (
                br"C:\T\".as_slice(),
                br"\\?\C:\T\".as_slice(),
                br"C:\T\".as_slice(),
            ),
            (br"\\s\h\T\", br"\\?\UNC\s\h\T\", br"\\s\h\T\"),
            (br"\\.\C:\T\", br"\\?\C:\T\", br"\\.\C:\T\"),
            (br"\\?\C:\T\", br"\\?\C:\T\", br"\\?\C:\T\"),
        ] {
            let mut units = [0u16; MAX_PATH_UNITS];
            let length = wide::ascii(&mut units, HEAD, temp).unwrap();
            let (skip, extended_prefix, plain_prefix) = spellings(&units[HEAD..length]);
            let mut path = PlaceholderPath {
                units: &mut units,
                body: HEAD + skip,
                extended: extended_prefix,
                plain: plain_prefix,
                length,
                root_end: length - 1,
            };
            for (prefix, expected) in [
                (path.extended, extended),
                (path.plain, plain),
                (path.extended, extended),
            ] {
                let base = path.units.as_ptr().addr();
                let pointer = path.spell(prefix, length, |pointer| pointer).unwrap();
                let start = (pointer.addr() - base) / size_of::<u16>();
                assert!(
                    path.units[start..length]
                        .iter()
                        .copied()
                        .eq(expected.iter().copied().map(u16::from)),
                    "{temp:?} spelled {:?}",
                    &path.units[start..length]
                );
                assert_eq!(path.units[length], 0);
            }
        }
    }
}
