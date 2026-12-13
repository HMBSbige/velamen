use std::fmt;
use std::ops::Range;

use crate::contents::ContentVerifier;
use crate::error::{ContentError, FormatError};
use crate::index::{Entry, Index};

/// A package whose bytes are all available, such as a mapped product file.
#[derive(Clone, Copy)]
pub struct Package<'a> {
    index: Index<'a>,
    bytes: &'a [u8],
}

impl<'a> Package<'a> {
    /// Parses the package at the start of `bytes`, ignoring bytes after its end. File
    /// contents are not hashed; see [`Self::verify_contents`].
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Index::parse`], and [`FormatError::Truncated`] when
    /// `bytes` ends before the package does.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, FormatError> {
        let index = Index::parse(bytes)?;
        let bytes = usize::try_from(index.header().package_len())
            .ok()
            .and_then(|len| bytes.get(..len))
            .ok_or(FormatError::Truncated)?;
        Ok(Self { index, bytes })
    }

    /// The validated index.
    #[must_use]
    pub fn index(&self) -> &Index<'a> {
        &self.index
    }

    /// The package bytes, without anything after its end.
    #[must_use]
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// The data of a file entry; `None` for directories and for entries of another index
    /// ([`Index::owns`]).
    #[must_use]
    pub fn data(&self, entry: &Entry<'_>) -> Option<&'a [u8]> {
        if !self.index.owns(entry) {
            return None;
        }
        self.slice(entry.data_range()?)
    }

    /// Hashes every file and checks that all padding is zero; empty when the contents
    /// match the index.
    #[must_use]
    pub fn verify_contents(&self) -> Vec<ContentError> {
        let mut verifier = ContentVerifier::new(self.index);
        let index_end = usize::try_from(self.index.header().index_end()).ok();
        verifier.update(
            index_end
                .and_then(|start| self.bytes.get(start..))
                .unwrap_or_default(),
        );
        verifier.into_problems()
    }

    fn slice(&self, range: Range<u64>) -> Option<&'a [u8]> {
        let start = usize::try_from(range.start).ok()?;
        let end = usize::try_from(range.end).ok()?;
        self.bytes.get(start..end)
    }
}

impl fmt::Debug for Package<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Package")
            .field("len", &self.bytes.len())
            .field("index", &self.index)
            .finish()
    }
}
