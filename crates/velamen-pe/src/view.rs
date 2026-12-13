use std::ffi::CStr;

use crate::error::{ErrorKind, PeError, Result, Structure};

#[derive(Debug, Clone, Copy)]
pub(crate) struct View<'a> {
    bytes: &'a [u8],
    what: Structure,
}

impl<'a> View<'a> {
    pub(crate) const fn new(bytes: &'a [u8], what: Structure) -> Self {
        Self { bytes, what }
    }

    pub(crate) const fn bytes(self) -> &'a [u8] {
        self.bytes
    }

    pub(crate) const fn err(self, kind: ErrorKind) -> PeError {
        PeError::new(self.what, kind)
    }

    pub(crate) fn array<const N: usize>(self, offset: usize) -> Result<[u8; N]> {
        self.bytes
            .get(offset..)
            .and_then(<[u8]>::first_chunk::<N>)
            .copied()
            .ok_or(self.err(ErrorKind::Truncated))
    }

    pub(crate) fn u8(self, offset: usize) -> Result<u8> {
        self.array::<1>(offset).map(|[b]| b)
    }

    pub(crate) fn u16(self, offset: usize) -> Result<u16> {
        self.array(offset).map(u16::from_le_bytes)
    }

    pub(crate) fn u32(self, offset: usize) -> Result<u32> {
        self.array(offset).map(u32::from_le_bytes)
    }

    pub(crate) fn u64(self, offset: usize) -> Result<u64> {
        self.array(offset).map(u64::from_le_bytes)
    }

    pub(crate) fn address(self, offset: usize, pe32_plus: bool) -> Result<u64> {
        if pe32_plus {
            self.u64(offset)
        } else {
            self.u32(offset).map(u64::from)
        }
    }

    pub(crate) fn slice(self, offset: usize, len: usize) -> Result<&'a [u8]> {
        let end = offset
            .checked_add(len)
            .ok_or(self.err(ErrorKind::Overflow))?;
        self.bytes
            .get(offset..end)
            .ok_or(self.err(ErrorKind::Truncated))
    }

    pub(crate) fn tail(self, offset: usize) -> Result<&'a [u8]> {
        self.bytes
            .get(offset..)
            .ok_or(self.err(ErrorKind::Truncated))
    }

    pub(crate) fn sub(self, offset: usize, len: usize) -> Result<Self> {
        self.slice(offset, len)
            .map(|bytes| Self::new(bytes, self.what))
    }

    pub(crate) fn cstr(self, offset: usize) -> Result<&'a CStr> {
        CStr::from_bytes_until_nul(self.tail(offset)?)
            .map_err(|_| self.err(ErrorKind::UnterminatedString))
    }
}

pub(crate) fn table_len(count: u32, element: usize, what: Structure) -> Result<usize> {
    usize::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(element))
        .ok_or(PeError::new(what, ErrorKind::Overflow))
}

/// Converts a stored offset or size; saturating keeps a later bounds check failing.
pub(crate) fn offset(value: impl TryInto<usize>) -> usize {
    value.try_into().unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_are_bounds_checked() {
        let view = View::new(&[1, 2, 3, 4, 5], Structure::FileHeader);
        assert_eq!(view.u32(0), Ok(0x0403_0201));
        assert_eq!(view.u32(1), Ok(0x0504_0302));
        assert_eq!(view.u32(2).map_err(|e| e.kind()), Err(ErrorKind::Truncated));
        assert_eq!(
            view.u16(usize::MAX).map_err(|e| e.kind()),
            Err(ErrorKind::Truncated)
        );
        assert_eq!(
            view.slice(usize::MAX, 2).map_err(|e| e.kind()),
            Err(ErrorKind::Overflow)
        );
        assert_eq!(view.address(0, false), Ok(0x0403_0201));
        assert!(view.address(0, true).is_err());
    }

    #[test]
    fn strings_need_a_terminator() {
        let view = View::new(b"ab\0cd", Structure::Imports);
        assert_eq!(view.cstr(0).map(CStr::to_bytes), Ok(&b"ab"[..]));
        assert_eq!(
            view.cstr(3).map_err(|e| e.kind()),
            Err(ErrorKind::UnterminatedString)
        );
        assert_eq!(
            view.cstr(6).map_err(|e| e.kind()),
            Err(ErrorKind::Truncated)
        );
    }
}
