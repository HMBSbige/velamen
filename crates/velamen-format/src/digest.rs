use std::io;

use crate::layout::DIGEST_LEN;

/// Computes the BLAKE3 digest that an entry records for its file's data.
#[derive(Debug, Clone, Default)]
pub struct Hasher(blake3::Hasher);

impl Hasher {
    /// A hasher that has seen no data.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `bytes` to the data hashed so far.
    pub fn update(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.update(bytes);
        self
    }

    /// Adds everything `reader` reads until its end.
    ///
    /// # Errors
    ///
    /// Returns the first error `reader` reports other than [`io::ErrorKind::Interrupted`].
    pub fn update_reader(&mut self, reader: impl io::Read) -> io::Result<&mut Self> {
        self.0.update_reader(reader)?;
        Ok(self)
    }

    /// The digest of the data hashed so far.
    #[must_use]
    pub fn finalize(&self) -> [u8; DIGEST_LEN] {
        self.0.finalize().into()
    }

    /// Forgets the data hashed so far.
    pub(crate) fn reset(&mut self) -> &mut Self {
        self.0.reset();
        self
    }
}

pub(crate) fn index_digest(header_prefix: &[u8], index: &[u8]) -> [u8; DIGEST_LEN] {
    Hasher::new().update(header_prefix).update(index).finalize()
}
