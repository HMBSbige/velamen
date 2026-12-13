//! The entry image as the loader mapped it: its headers, and its pointer-sized slots.

use std::error::Error;
use std::ffi::c_void;
use std::fmt;
use std::io;
use std::mem::offset_of;
use std::slice;

use velamen_pe::{PeError, PeHeaders};
use windows_sys::Win32::System::Diagnostics::Debug::IMAGE_NT_HEADERS64;
use windows_sys::Win32::System::Memory::{PAGE_READWRITE, VirtualProtect};

/// Sanity bound for `e_lfanew` and `SizeOfHeaders`.
const MAX_HEADER_OFFSET: u32 = 0x10_0000;
/// PE32 headers hold `SizeOfHeaders` at the same offset.
const SIZE_OF_HEADERS_OFFSET: usize = offset_of!(IMAGE_NT_HEADERS64, OptionalHeader.SizeOfHeaders);
pub(crate) const SLOT_LEN: usize = 8;

/// # Safety
///
/// `base` must be the base of an image the loader has mapped for this process.
pub(crate) unsafe fn mapped_headers<'a>(base: *const u8) -> Result<PeHeaders<'a>, HeadersError> {
    // SAFETY: a loaded image has at least its DOS header mapped.
    let dos = unsafe { slice::from_raw_parts(base, PeHeaders::DOS_HEADER_LEN) };
    let nt_offset = PeHeaders::nt_headers_offset(dos).map_err(HeadersError::Unusable)?;
    if nt_offset > MAX_HEADER_OFFSET {
        return Err(HeadersError::OutOfImage);
    }
    let nt_offset = nt_offset as usize;
    // SAFETY: the loader validated the NT headers at `e_lfanew`, whose optional header
    // holds `SizeOfHeaders` at the same offset in both formats.
    let size_of_headers = unsafe {
        base.wrapping_add(nt_offset + SIZE_OF_HEADERS_OFFSET)
            .cast::<u32>()
            .read_unaligned()
    };
    if size_of_headers > MAX_HEADER_OFFSET {
        return Err(HeadersError::OutOfImage);
    }
    // SAFETY: the loader mapped the headers up to `SizeOfHeaders`.
    let headers = unsafe { slice::from_raw_parts(base, size_of_headers as usize) };
    let nt = headers.get(nt_offset..).unwrap_or_default();
    PeHeaders::parse(dos, nt, u64::from(size_of_headers)).map_err(HeadersError::Unusable)
}

/// Writes `value` to the pointer-sized slot at `slot` whatever its page protection, which it
/// restores.
///
/// # Safety
///
/// `slot` must lie inside an image the loader has mapped for this process.
pub(crate) unsafe fn write_slot(slot: *const u8, value: usize) -> io::Result<()> {
    let slot = slot.cast_mut().cast::<c_void>();
    let mut previous = 0;
    // SAFETY: the slot lies inside the loaded image and `previous` is writable.
    if unsafe { VirtualProtect(slot, SLOT_LEN, PAGE_READWRITE, &raw mut previous) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the range is writable now; a TLS callback slot need not be aligned.
    unsafe { slot.cast::<usize>().write_unaligned(value) };
    let mut restored = 0;
    // SAFETY: the same committed range is still addressable, and `restored` is writable.
    if unsafe { VirtualProtect(slot, SLOT_LEN, previous, &raw mut restored) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HeadersError {
    Unusable(PeError),
    OutOfImage,
}

impl fmt::Display for HeadersError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unusable(error) => write!(f, "the entry image headers are unusable: {error}"),
            Self::OutOfImage => f.write_str("the entry image headers leave the image"),
        }
    }
}

impl Error for HeadersError {}
