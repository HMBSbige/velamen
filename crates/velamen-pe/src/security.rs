use std::ops::Range;

use crate::error::{ErrorKind, PeError, Result, Structure};
use crate::headers::DirectoryIndex;
use crate::image::PeHeaders;

const WHAT: Structure = Structure::CertificateTable;

impl PeHeaders<'_> {
    /// File range of the certificate table (`WIN_CERTIFICATE` entries), or `None` when the
    /// image is not signed.
    ///
    /// # Errors
    ///
    /// Returns an error when the table extends past the end of the file.
    pub fn certificate_range(&self) -> Result<Option<Range<u64>>> {
        let Some(dir) = self.directory(DirectoryIndex::Security) else {
            return Ok(None);
        };
        let start = u64::from(dir.virtual_address);
        let end = start + u64::from(dir.size);
        if end > self.file_len() {
            return Err(PeError::new(WHAT, ErrorKind::Truncated));
        }
        Ok(Some(start..end))
    }
}
