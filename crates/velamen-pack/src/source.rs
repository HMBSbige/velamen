use std::convert::Infallible;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::{ControlFlow, Range};

pub(crate) const PIECE_LEN: usize = 0x1_0000;

/// A range past [`Self::len`] is [`io::ErrorKind::InvalidInput`]; a short read means the
/// file changed ([`io::ErrorKind::UnexpectedEof`]); buffers sized by the file are reserved
/// fallibly ([`io::ErrorKind::OutOfMemory`]).
#[derive(Debug)]
pub(crate) struct Source<R> {
    inner: R,
    len: u64,
}

impl<R: Read + Seek> Source<R> {
    pub(crate) const fn new(inner: R, len: u64) -> Self {
        Self { inner, len }
    }

    /// The length the file had when it was opened.
    pub(crate) const fn len(&self) -> u64 {
        self.len
    }

    fn checked(&self, range: &Range<u64>) -> io::Result<u64> {
        if range.start <= range.end && range.end <= self.len {
            Ok(range.end - range.start)
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "range {:#x}..{:#x} lies outside the {:#x}-byte file",
                    range.start, range.end, self.len
                ),
            ))
        }
    }

    pub(crate) fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(io::ErrorKind::InvalidInput)?;
        self.checked(&(offset..end))?;
        self.inner.seek(SeekFrom::Start(offset))?;
        self.inner.read_exact(buf).map_err(ended_early)
    }

    pub(crate) fn append(&mut self, range: Range<u64>, out: &mut Vec<u8>) -> io::Result<()> {
        let len = self.checked(&range)?;
        if len == 0 {
            return Ok(());
        }
        let start = out.len();
        let end = usize::try_from(len)
            .ok()
            .and_then(|len| start.checked_add(len))
            .ok_or(io::ErrorKind::OutOfMemory)?;
        out.try_reserve_exact(end - start)?;
        out.resize(end, 0);
        self.read_at(range.start, out.get_mut(start..).unwrap_or_default())
    }

    pub(crate) fn read(&mut self, range: Range<u64>) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        self.append(range, &mut out)?;
        Ok(out)
    }

    /// Pieces of at most [`PIECE_LEN`] bytes, through one buffer.
    pub(crate) fn for_each_piece(
        &mut self,
        range: Range<u64>,
        mut each: impl FnMut(&[u8]),
    ) -> io::Result<()> {
        let ControlFlow::Continue(()) = self.try_for_each_piece(range, |piece| {
            each(piece);
            ControlFlow::<Infallible>::Continue(())
        })?;
        Ok(())
    }

    /// [`Self::for_each_piece`] until `each` breaks.
    pub(crate) fn try_for_each_piece<B>(
        &mut self,
        range: Range<u64>,
        mut each: impl FnMut(&[u8]) -> ControlFlow<B>,
    ) -> io::Result<ControlFlow<B>> {
        let mut remaining = self.checked(&range)?;
        if remaining == 0 {
            return Ok(ControlFlow::Continue(()));
        }
        let piece_len =
            |remaining: u64| usize::try_from(remaining).map_or(PIECE_LEN, |r| r.min(PIECE_LEN));
        self.inner.seek(SeekFrom::Start(range.start))?;
        let mut buffer = vec![0; piece_len(remaining)];
        while remaining > 0 {
            let len = piece_len(remaining);
            let piece = buffer.get_mut(..len).unwrap_or_default();
            self.inner.read_exact(piece).map_err(ended_early)?;
            remaining -= len as u64;
            if let ControlFlow::Break(value) = each(piece) {
                return Ok(ControlFlow::Break(value));
            }
        }
        Ok(ControlFlow::Continue(()))
    }
}

fn ended_early(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the file ended before its length; it changed while it was read",
        )
    } else {
        error
    }
}
