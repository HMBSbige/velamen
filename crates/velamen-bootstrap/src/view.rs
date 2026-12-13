use core::ptr;
use core::slice;

#[derive(Debug, Clone, Copy)]
pub(crate) struct ImageView {
    base: *const u8,
    size: usize,
}

impl ImageView {
    pub(crate) fn new(base: usize, size: usize) -> Option<Self> {
        if base == 0 || size == 0 {
            return None;
        }
        Some(Self {
            base: ptr::with_exposed_provenance(base),
            size,
        })
    }

    pub(crate) fn address(&self, offset: usize) -> Option<usize> {
        (offset < self.size).then(|| self.base.addr().wrapping_add(offset))
    }

    pub(crate) fn u16(&self, offset: usize) -> Option<u16> {
        Some(u16::from_le_bytes(*self.bytes(offset, 2)?.first_chunk()?))
    }

    pub(crate) fn u32(&self, offset: usize) -> Option<u32> {
        Some(u32::from_le_bytes(*self.bytes(offset, 4)?.first_chunk()?))
    }

    pub(crate) fn u64(&self, offset: usize) -> Option<u64> {
        Some(u64::from_le_bytes(*self.bytes(offset, 8)?.first_chunk()?))
    }

    pub(crate) fn bytes(&self, offset: usize, len: usize) -> Option<&[u8]> {
        let end = offset.checked_add(len)?;
        if end > self.size {
            return None;
        }
        // SAFETY: the checked range lies inside the mapped image.
        Some(unsafe { slice::from_raw_parts(self.base.wrapping_add(offset), len) })
    }

    /// Whether the NUL-terminated ASCII string at `offset` equals `expected`.
    pub(crate) fn ascii_is(&self, offset: usize, expected: &[u8]) -> bool {
        let Some(end) = offset.checked_add(expected.len()) else {
            return false;
        };
        self.bytes(offset, expected.len()) == Some(expected) && self.bytes(end, 1) == Some(&[0])
    }
}
