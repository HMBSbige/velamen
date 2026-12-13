//! The block `GetFileVersionInfo` writes, measured on build 26300.
//!
//! The buffer holds the block, room for `VerQueryValueA` to convert each string into the same
//! offset of a second copy, and the `FE2X` signature between the two, where `VerQueryValueA`
//! looks for it. The block is the resource's first `wLength` bytes with `wLength` raised to a
//! multiple of four; the bytes the raise adds are not written. A short buffer gets a block cut
//! to the multiple of four that leaves room for its copy and the signature, `wLength` set to
//! that cut. Windows assumes the 40-byte header of `VS_VERSION_INFO` with the
//! `VS_FIXEDFILEINFO` after it.

use std::ops::Range;

use velamen_status::Win32Error;
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_DATA};
use windows_sys::Win32::Storage::FileSystem::{VS_FFI_SIGNATURE, VS_FIXEDFILEINFO};

/// `VS_FIXEDFILEINFO` in the block.
pub(super) const FIXED_INFO: Range<usize> = 40..40 + size_of::<VS_FIXEDFILEINFO>();
/// `VS_FIXEDFILEINFO.dwSignature`, which only the size checks.
pub(super) const FIXED_SIGNATURE: [u8; 4] = VS_FFI_SIGNATURE.to_le_bytes();
/// Windows fails a shorter buffer before it opens the file.
pub(crate) const MIN_BUFFER: usize = 72;
const MIN_BLOCK_BUFFER: usize = FIXED_INFO.end;
/// The buffer the copy of the main file's `VS_FIXEDFILEINFO` needs: written after the block
/// and the signature, the copy fails a shorter one.
const MIN_FIXED_BUFFER: usize = FIXED_INFO.end + SIGNATURE.len();
/// The longest `wLength` Windows accepts.
const MAX_ROOT: u16 = 0x8000;
const SIGNATURE: [u8; 4] = *b"FE2X";

/// Windows fails a buffer shorter than the header and `VS_FIXEDFILEINFO` once it has found the
/// resource, before it checks the resource.
pub(super) fn check_buffer(len: usize) -> Result<(), Win32Error> {
    if len < MIN_BLOCK_BUFFER {
        return Err(Win32Error(ERROR_INSUFFICIENT_BUFFER));
    }
    Ok(())
}

pub(super) fn holds_fixed_info(len: usize) -> bool {
    len >= MIN_FIXED_BUFFER
}

/// Where the main file's `VS_FIXEDFILEINFO` goes, after [`Layout::finish`].
pub(super) fn fixed_info(buffer: &mut [u8]) -> Result<&mut [u8], Win32Error> {
    if !holds_fixed_info(buffer.len()) {
        return Err(Win32Error(ERROR_INVALID_DATA));
    }
    buffer
        .get_mut(FIXED_INFO)
        .ok_or(Win32Error(ERROR_INVALID_DATA))
}

/// The `wLength` of a resource Windows accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Root(u16);

impl Root {
    pub(super) fn check(data_len: u64, root: u16) -> Result<Self, Win32Error> {
        if data_len < FIXED_INFO.end as u64 || u64::from(root) > data_len || root > MAX_ROOT {
            return Err(Win32Error(ERROR_INVALID_DATA));
        }
        Ok(Self(root))
    }

    /// The block, its second copy and the signature: at most 2 * 0x8000 + 4 bytes.
    pub(super) fn len(self) -> usize {
        2 * usize::from(self.full_block()) + SIGNATURE.len()
    }

    /// `GetFileVersionInfoSize`: [`Self::len`]; Windows reports 0, as a success, for a
    /// `wLength` of 0.
    pub(super) fn size(self) -> u32 {
        if self.0 == 0 {
            return 0;
        }
        u32::try_from(self.len()).unwrap_or(u32::MAX)
    }

    pub(super) fn layout(self, len: usize) -> Layout {
        let full = self.full_block();
        let available = (len.saturating_sub(SIGNATURE.len()) / 2) & !3;
        let block = u16::try_from(available).map_or(full, |available| available.min(full));
        Layout {
            copied: usize::from(block.min(self.0)),
            block,
        }
    }

    /// At most [`MAX_ROOT`], already a multiple of four.
    fn full_block(self) -> u16 {
        self.0.next_multiple_of(4)
    }
}

/// Where the block goes in the caller's buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Layout {
    pub(super) copied: usize,
    /// The block's length, its new `wLength` and the signature's offset.
    block: u16,
}

impl Layout {
    /// `buffer` is the one the layout is for.
    pub(super) fn finish(self, buffer: &mut [u8]) {
        let start = usize::from(self.block);
        if let Some(target) = buffer.get_mut(start..start + SIGNATURE.len()) {
            target.copy_from_slice(&SIGNATURE);
        }
        if let Some(target) = buffer.get_mut(..2) {
            target.copy_from_slice(&self.block.to_le_bytes());
        }
    }
}
