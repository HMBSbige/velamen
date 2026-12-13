use std::fmt;
use std::mem;

use crate::digest::Hasher;
use crate::error::{ContentError, IncompleteContents};
use crate::index::Index;
use crate::layout::{DIGEST_LEN, align_up};

/// Checks file digests and zero padding while fed, in pieces of any size, the package
/// bytes that follow the index.
///
/// Problems come in package order, at most one [`ContentError::NonZeroPadding`] per
/// padding run. A check that ends early is [`IncompleteContents`], never a pass.
pub struct ContentVerifier<'a> {
    index: Index<'a>,
    position: u64,
    next_id: u32,
    run: Run,
    /// Hashes the current [`Run::Data`]; one hasher, reset per file, as it takes about 2 KiB.
    hasher: Hasher,
    errors: Vec<ContentError>,
}

enum Run {
    /// `clean` until a non-zero byte has been reported.
    Zero {
        end: u64,
        clean: bool,
    },
    Data {
        id: u32,
        end: u64,
        expected: Option<[u8; DIGEST_LEN]>,
    },
    Done,
}

impl<'a> ContentVerifier<'a> {
    /// Starts checking at [`Header::index_end`](crate::Header::index_end).
    #[must_use]
    pub fn new(index: Index<'a>) -> Self {
        let header = index.header();
        let mut verifier = Self {
            index,
            position: header.index_end(),
            next_id: 0,
            run: Run::Zero {
                end: header.data_start(),
                clean: true,
            },
            hasher: Hasher::new(),
            errors: Vec::new(),
        };
        verifier.settle();
        verifier
    }

    /// Number of bytes still to be fed.
    #[must_use]
    pub fn remaining(&self) -> u64 {
        self.index
            .header()
            .package_len()
            .saturating_sub(self.position)
    }

    /// Checks the next bytes of the package; bytes past its end are ignored.
    pub fn update(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let end = match self.run {
                Run::Zero { end, .. } | Run::Data { end, .. } => end,
                Run::Done => return,
            };
            let take = usize::try_from(end.saturating_sub(self.position))
                .map_or(bytes.len(), |left| left.min(bytes.len()));
            let (head, rest) = bytes.split_at_checked(take).unwrap_or((bytes, &[]));
            match &mut self.run {
                Run::Zero { clean, .. } => {
                    if *clean && let Some(at) = head.iter().position(|&byte| byte != 0) {
                        self.errors.push(ContentError::NonZeroPadding {
                            offset: self.position + at as u64,
                        });
                        *clean = false;
                    }
                }
                Run::Data { .. } => {
                    self.hasher.update(head);
                }
                Run::Done => {}
            }
            self.position += head.len() as u64;
            bytes = rest;
            self.settle();
        }
    }

    /// Ends the check and returns the problems found.
    ///
    /// # Errors
    ///
    /// Returns [`IncompleteContents`] while bytes are missing.
    pub fn finish(self) -> Result<Vec<ContentError>, IncompleteContents> {
        if matches!(self.run, Run::Done) && self.remaining() == 0 {
            Ok(self.errors)
        } else {
            Err(IncompleteContents {
                offset: self.position,
                package_len: self.index.header().package_len(),
            })
        }
    }

    pub(crate) fn into_problems(self) -> Vec<ContentError> {
        self.errors
    }

    fn settle(&mut self) {
        loop {
            self.run = match mem::replace(&mut self.run, Run::Done) {
                Run::Zero { end, .. } if self.position >= end => self.next_file(),
                Run::Data { id, end, expected } if self.position >= end => {
                    if expected != Some(self.hasher.finalize()) {
                        self.errors.push(ContentError::DigestMismatch { id });
                    }
                    padding_after(end)
                }
                run => {
                    self.run = run;
                    return;
                }
            };
        }
    }

    fn next_file(&mut self) -> Run {
        while let Some(entry) = self.index.entry(self.next_id) {
            self.next_id += 1;
            let Some(range) = entry.data_range() else {
                continue;
            };
            if !range.is_empty() {
                self.hasher.reset();
                return Run::Data {
                    id: entry.id(),
                    end: range.end,
                    expected: entry.digest(),
                };
            }
            if entry.digest() != Some(Hasher::new().finalize()) {
                self.errors
                    .push(ContentError::DigestMismatch { id: entry.id() });
            }
        }
        Run::Done
    }
}

fn padding_after(end: u64) -> Run {
    Run::Zero {
        end: align_up(end).unwrap_or(end),
        clean: true,
    }
}

impl fmt::Debug for ContentVerifier<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContentVerifier")
            .field("position", &self.position)
            .field("remaining", &self.remaining())
            .field("errors", &self.errors)
            .finish_non_exhaustive()
    }
}
