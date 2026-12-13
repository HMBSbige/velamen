use std::borrow::Cow;
use std::slice;

use velamen_path::MAX_PATH_UNITS;
use velamen_status::Win32Error;
use windows_sys::Win32::Foundation::UNICODE_STRING;

use crate::win::acp;

pub(crate) trait Char: Copy + Default + 'static {
    /// The string's own units; `None` for null and for a string longer than the limit.
    ///
    /// # Safety
    ///
    /// `pointer` must be null or point to a NUL-terminated string no longer than the limit,
    /// as the Windows ABI requires of its callers.
    unsafe fn units<'a>(pointer: *const Self) -> Option<&'a [Self]>;

    /// `None` for ANSI text the code page cannot convert.
    fn widen(units: &[Self]) -> Option<Cow<'_, [u16]>>;

    /// `None` for null, for a string longer than a Win32 path, and for ANSI text the code page
    /// cannot convert: Windows judges those itself.
    ///
    /// # Safety
    ///
    /// As for [`Self::units`].
    unsafe fn decode<'a>(pointer: *const Self) -> Option<Cow<'a, [u16]>> {
        // SAFETY: the caller's guarantee.
        Self::widen(unsafe { Self::units(pointer) }?)
    }

    fn encode(units: &[u16]) -> Result<Cow<'_, [Self]>, Win32Error>;
}

impl Char for u16 {
    unsafe fn units<'a>(pointer: *const Self) -> Option<&'a [Self]> {
        // SAFETY: the caller's guarantee, with a limit of `MAX_PATH_UNITS` units.
        unsafe { terminated(pointer, MAX_PATH_UNITS) }
    }

    fn widen(units: &[Self]) -> Option<Cow<'_, [u16]>> {
        Some(Cow::Borrowed(units))
    }

    fn encode(units: &[u16]) -> Result<Cow<'_, [Self]>, Win32Error> {
        Ok(Cow::Borrowed(units))
    }
}

impl Char for u8 {
    /// The limit allows an ACP that expands each unit to several bytes.
    unsafe fn units<'a>(pointer: *const Self) -> Option<&'a [Self]> {
        // SAFETY: the caller's guarantee, with a limit of `MAX_PATH_UNITS * 3 + 1` bytes.
        unsafe { terminated(pointer, MAX_PATH_UNITS * 3 + 1) }
    }

    fn widen(units: &[Self]) -> Option<Cow<'_, [u16]>> {
        acp::to_wide(units).ok().map(Cow::Owned)
    }

    fn encode(units: &[u16]) -> Result<Cow<'_, [Self]>, Win32Error> {
        acp::to_ansi(units).map(Cow::Owned)
    }
}

/// # Safety
///
/// `pointer` must be null or point to a zero-terminated sequence whose terminator lies at most
/// `limit` elements past it.
unsafe fn terminated<'a, T: Copy + Default + PartialEq>(
    pointer: *const T,
    limit: usize,
) -> Option<&'a [T]> {
    if pointer.is_null() {
        return None;
    }
    let length = (0..=limit).find(|&index| {
        // SAFETY: the caller guarantees a terminator no further than the limit, and the
        // search stops at the first one.
        unsafe { pointer.wrapping_add(index).read() == T::default() }
    })?;
    // SAFETY: every element up to the terminator was proven readable above.
    Some(unsafe { slice::from_raw_parts(pointer, length) })
}

/// The units of a native counted string; `None` for null and for a string Windows judges
/// itself: an odd length, or a length without a buffer. An empty one may have no buffer, as
/// `ReOpenFile` passes it.
///
/// # Safety
///
/// `string` must be null or point to a readable `UNICODE_STRING` whose buffer holds `Length`
/// readable bytes.
pub(crate) unsafe fn counted_units<'a>(string: *const UNICODE_STRING) -> Option<&'a [u16]> {
    // SAFETY: the caller's guarantee.
    let string = unsafe { string.as_ref() }?;
    if string.Length == 0 {
        return Some(&[]);
    }
    if string.Buffer.is_null() || !string.Length.is_multiple_of(2) {
        return None;
    }
    // SAFETY: the caller guarantees `Length` readable bytes at the buffer.
    Some(unsafe { slice::from_raw_parts(string.Buffer, usize::from(string.Length / 2)) })
}
