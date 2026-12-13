use std::ops::Range;

use crate::error::{ErrorKind, PeError, Result, Structure};
use crate::headers::DirectoryIndex;
use crate::image::PeFile;
use crate::view::{View, offset};

const WHAT: Structure = Structure::BaseRelocations;
pub(crate) const BLOCK_HEADER_SIZE: usize = 8;

/// The 4-bit type of a base relocation entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RelocationKind(pub u8);

impl RelocationKind {
    /// `IMAGE_REL_BASED_ABSOLUTE`: padding, no fixup.
    pub const ABSOLUTE: Self = Self(0);
    /// `IMAGE_REL_BASED_HIGH`.
    pub const HIGH: Self = Self(1);
    /// `IMAGE_REL_BASED_LOW`.
    pub const LOW: Self = Self(2);
    /// `IMAGE_REL_BASED_HIGHLOW`: 32-bit address.
    pub const HIGHLOW: Self = Self(3);
    /// `IMAGE_REL_BASED_HIGHADJ`: takes the next entry as its low half.
    pub const HIGHADJ: Self = Self(4);
    /// `IMAGE_REL_BASED_ARM_MOV32`.
    pub const ARM_MOV32: Self = Self(5);
    /// `IMAGE_REL_BASED_THUMB_MOV32`.
    pub const THUMB_MOV32: Self = Self(7);
    /// `IMAGE_REL_BASED_DIR64`: 64-bit address, used by x64 and ARM64.
    pub const DIR64: Self = Self(10);

    /// The bytes a fixup of this kind rewrites at its RVA; `None` for padding and for the
    /// kinds this parser does not interpret.
    #[must_use]
    pub(crate) const fn fixup_len(self) -> Option<u32> {
        match self {
            Self::HIGH | Self::LOW | Self::HIGHADJ => Some(2),
            Self::HIGHLOW => Some(4),
            Self::ARM_MOV32 | Self::THUMB_MOV32 | Self::DIR64 => Some(8),
            _ => None,
        }
    }
}

/// One base relocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BaseRelocation {
    /// RVA of the value to fix up.
    pub rva: u32,
    /// The type.
    pub kind: RelocationKind,
    /// For [`RelocationKind::HIGHADJ`], the low 16 bits stored in the following entry.
    pub high_adj_low: Option<u16>,
}

/// The relocation entries of the directory; iteration stops after the first malformed block or
/// entry.
///
/// A fixup inside the directory is malformed ([`ErrorKind::InsideOwnTable`]): the loader walks
/// the table in place, so it changes the rest of the walk, and a relocated DLL load whose fixup
/// lands on a later block header fails with `ERROR_NOACCESS` (measured on Windows 11 build
/// 26300). The bootstrap, which cannot use this crate, applies the same rule.
#[derive(Debug, Clone)]
pub struct BaseRelocations<'a> {
    rest: &'a [u8],
    table: Range<u64>,
    page_rva: u32,
    entries: &'a [[u8; 2]],
}

impl<'a> PeFile<'a> {
    /// The base relocations; empty when the image has none.
    ///
    /// # Errors
    ///
    /// Returns an error when the directory is not in the file; errors in individual blocks
    /// are yielded by the iterator.
    pub fn base_relocations(&self) -> Result<BaseRelocations<'a>> {
        match self.directory(DirectoryIndex::BaseReloc) {
            Some(dir) if dir.size != 0 => Ok(BaseRelocations::parse(
                self.mapping()
                    .slice(dir.virtual_address, offset(dir.size), WHAT)?,
                dir.virtual_address,
            )),
            _ => Ok(BaseRelocations::parse(&[], 0)),
        }
    }
}

impl<'a> BaseRelocations<'a> {
    /// The entries of `table`, a relocation directory read from RVA `rva`.
    #[must_use]
    pub fn parse(table: &'a [u8], rva: u32) -> Self {
        let start = u64::from(rva);
        Self {
            rest: table,
            table: start..start + u64::try_from(table.len()).unwrap_or(u64::MAX),
            page_rva: 0,
            entries: &[],
        }
    }
}

impl BaseRelocations<'_> {
    fn next_block(&mut self) -> Result<()> {
        let view = View::new(self.rest, WHAT);
        let page_rva = view.u32(0)?;
        let size = view.u32(4)?;
        let len = offset(size);
        if len < BLOCK_HEADER_SIZE || !len.is_multiple_of(2) {
            return Err(view.err(ErrorKind::InvalidSize(size.into())));
        }
        // The block length is even, so no byte is left out.
        self.entries = view
            .slice(BLOCK_HEADER_SIZE, len - BLOCK_HEADER_SIZE)?
            .as_chunks()
            .0;
        self.rest = view.tail(len)?;
        self.page_rva = page_rva;
        Ok(())
    }

    fn entry(&mut self) -> Result<BaseRelocation> {
        let [entry, rest @ ..] = self.entries else {
            return Err(PeError::new(WHAT, ErrorKind::Truncated));
        };
        let value = u16::from_le_bytes(*entry);
        let kind = RelocationKind((value >> 12) as u8);
        let rva = self
            .page_rva
            .checked_add(u32::from(value & 0x0FFF))
            .ok_or(PeError::new(WHAT, ErrorKind::Overflow))?;
        if let Some(len) = kind.fixup_len() {
            let fixup = u64::from(rva)..u64::from(rva) + u64::from(len);
            if fixup.start < self.table.end && self.table.start < fixup.end {
                return Err(PeError::new(WHAT, ErrorKind::InsideOwnTable(rva)));
            }
        }
        let (high_adj_low, rest) = if kind == RelocationKind::HIGHADJ {
            let [low, rest @ ..] = rest else {
                return Err(PeError::new(WHAT, ErrorKind::Truncated));
            };
            (Some(u16::from_le_bytes(*low)), rest)
        } else {
            (None, rest)
        };
        self.entries = rest;
        Ok(BaseRelocation {
            rva,
            kind,
            high_adj_low,
        })
    }
}

impl Iterator for BaseRelocations<'_> {
    type Item = Result<BaseRelocation>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.entries.is_empty() {
            if self.rest.is_empty() {
                return None;
            }
            if let Err(error) = self.next_block() {
                self.rest = &[];
                return Some(Err(error));
            }
        }
        let entry = self.entry();
        if entry.is_err() {
            (self.rest, self.entries) = (&[], &[]);
        }
        Some(entry)
    }
}
