use std::borrow::Cow;

use super::PlanError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Part {
    index: usize,
    pub(crate) offset: u32,
    len: u32,
}

impl Part {
    pub(crate) fn rva(self, section_rva: u32) -> Result<u32, PlanError> {
        section_rva
            .checked_add(self.offset)
            .ok_or(PlanError::ImageTooLarge)
    }

    pub(crate) fn item_rva(
        self,
        section_rva: u32,
        index: usize,
        len: u32,
    ) -> Result<u32, PlanError> {
        u32::try_from(index)
            .ok()
            .and_then(|index| index.checked_mul(len))
            .and_then(|offset| self.rva(section_rva).ok()?.checked_add(offset))
            .ok_or(PlanError::ImageTooLarge)
    }
}

#[derive(Debug, Default)]
pub(crate) struct SectionContent<'a> {
    len: u32,
    parts: Vec<Placed<'a>>,
}

#[derive(Debug)]
struct Placed<'a> {
    offset: u32,
    len: u32,
    what: &'static str,
    bytes: Option<Cow<'a, [u8]>>,
}

impl<'a> SectionContent<'a> {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// The section's virtual size.
    pub(crate) const fn len(&self) -> u32 {
        self.len
    }

    /// The bytes stay zero unless [`Self::fill`] stores them.
    pub(crate) fn reserve(
        &mut self,
        alignment: u32,
        len: usize,
        what: &'static str,
    ) -> Result<Part, PlanError> {
        let offset = self
            .len
            .checked_next_multiple_of(alignment)
            .ok_or(PlanError::ImageTooLarge)?;
        let len = u32::try_from(len).map_err(|_| PlanError::ImageTooLarge)?;
        self.len = offset.checked_add(len).ok_or(PlanError::ImageTooLarge)?;
        self.parts.push(Placed {
            offset,
            len,
            what,
            bytes: None,
        });
        Ok(Part {
            index: self.parts.len() - 1,
            offset,
            len,
        })
    }

    pub(crate) fn push(
        &mut self,
        alignment: u32,
        bytes: impl Into<Cow<'a, [u8]>>,
        what: &'static str,
    ) -> Result<Part, PlanError> {
        let bytes = bytes.into();
        let part = self.reserve(alignment, bytes.len(), what)?;
        self.fill(part, bytes)?;
        Ok(part)
    }

    pub(crate) fn fill(
        &mut self,
        part: Part,
        bytes: impl Into<Cow<'a, [u8]>>,
    ) -> Result<(), PlanError> {
        let bytes = bytes.into();
        let placed = self
            .parts
            .get_mut(part.index)
            .filter(|placed| placed.len as usize == bytes.len())
            .ok_or(PlanError::Overlap)?;
        placed.bytes = Some(bytes);
        Ok(())
    }

    /// The filled, nonempty parts as (section offset, what, bytes).
    pub(crate) fn into_parts(self) -> impl Iterator<Item = (u32, &'static str, Cow<'a, [u8]>)> {
        self.parts.into_iter().filter_map(|placed| {
            let bytes = placed.bytes.filter(|bytes| !bytes.is_empty())?;
            Some((placed.offset, placed.what, bytes))
        })
    }
}
