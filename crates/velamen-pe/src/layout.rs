use std::fmt;

use crate::image::{PAGE_SIZE, PeHeaders};

/// A layout rule the image breaks. Sections are identified by zero-based table index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LayoutError {
    /// `FileAlignment` is not a power of two from 512 to 64 KiB.
    FileAlignment(u32),
    /// `SectionAlignment` is not a power of two, is smaller than `FileAlignment`, or is
    /// smaller than a page without equaling `FileAlignment`.
    SectionAlignment(u32),
    /// `SizeOfHeaders` does not cover the section table.
    HeadersTooSmall,
    /// `SizeOfHeaders` extends past the end of the file.
    HeadersPastEndOfFile,
    /// The section starts before the end of the headers in memory.
    SectionOverlapsHeaders(usize),
    /// `VirtualAddress` is not a multiple of `SectionAlignment`.
    SectionMisaligned(usize),
    /// The section does not start after the previous one ends; sections must be sorted and
    /// disjoint.
    SectionOverlap(usize),
    /// `VirtualAddress` plus the section's extent overflows 32 bits.
    SectionAddressOverflow(usize),
    /// `PointerToRawData` is not a multiple of `FileAlignment`, or differs from
    /// `VirtualAddress` in an image aligned below a page.
    RawDataMisaligned(usize),
    /// The raw data extends past the end of the file.
    RawDataPastEndOfFile(usize),
    /// `SizeOfImage` is smaller than the end of the last section.
    ImageSizeTooSmall,
    /// A nonzero `AddressOfEntryPoint` does not name a byte of the image.
    EntryPointOutsideImage(u32),
}

impl fmt::Display for LayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::FileAlignment(value) => write!(f, "FileAlignment {value:#x} is invalid"),
            Self::SectionAlignment(value) => write!(f, "SectionAlignment {value:#x} is invalid"),
            Self::HeadersTooSmall => f.write_str("SizeOfHeaders does not cover the section table"),
            Self::HeadersPastEndOfFile => f.write_str("SizeOfHeaders extends past end of file"),
            Self::SectionOverlapsHeaders(i) => write!(f, "section {i} overlaps the headers"),
            Self::SectionMisaligned(i) => write!(f, "section {i} is not section-aligned"),
            Self::SectionOverlap(i) => write!(f, "section {i} overlaps or precedes the previous"),
            Self::SectionAddressOverflow(i) => write!(f, "section {i} reaches 4 GiB"),
            Self::RawDataMisaligned(i) => write!(f, "raw data of section {i} is misaligned"),
            Self::RawDataPastEndOfFile(i) => {
                write!(f, "raw data of section {i} extends past end of file")
            }
            Self::ImageSizeTooSmall => f.write_str("SizeOfImage does not cover every section"),
            Self::EntryPointOutsideImage(rva) => {
                write!(f, "AddressOfEntryPoint {rva:#x} lies outside SizeOfImage")
            }
        }
    }
}

impl std::error::Error for LayoutError {}

impl PeHeaders<'_> {
    /// Checks the layout invariants that linkers guarantee and that make file offsets and
    /// RVAs translate the same way for this parser and for the Windows loader.
    ///
    /// # Errors
    ///
    /// Returns the first rule the image breaks.
    pub fn validate_layout(&self) -> Result<(), LayoutError> {
        let header = self.optional_header();
        let (file_alignment, section_alignment) = (header.file_alignment, header.section_alignment);
        // Below a page, the loader maps the file as one block, so file and memory layouts must
        // coincide; otherwise it rounds `PointerToRawData` down to 512 bytes, which the PE
        // format's minimum `FileAlignment` makes a no-op.
        let low_alignment = section_alignment < PAGE_SIZE;
        if !file_alignment.is_power_of_two()
            || (!low_alignment && !(512..=0x1_0000).contains(&file_alignment))
        {
            return Err(LayoutError::FileAlignment(file_alignment));
        }
        if !section_alignment.is_power_of_two()
            || section_alignment < file_alignment
            || (low_alignment && section_alignment != file_alignment)
        {
            return Err(LayoutError::SectionAlignment(section_alignment));
        }
        let headers = u64::from(header.size_of_headers);
        if headers < self.header_offsets().section_table_end as u64 {
            return Err(LayoutError::HeadersTooSmall);
        }
        let file_len = self.file_len();
        if headers > file_len {
            return Err(LayoutError::HeadersPastEndOfFile);
        }

        let mut next_free = headers;
        for (index, section) in self.sections().enumerate() {
            let start = u64::from(section.virtual_address);
            if start < headers {
                return Err(LayoutError::SectionOverlapsHeaders(index));
            }
            if !section.virtual_address.is_multiple_of(section_alignment) {
                return Err(LayoutError::SectionMisaligned(index));
            }
            if start < next_free {
                return Err(LayoutError::SectionOverlap(index));
            }
            let end = start + u64::from(section.virtual_extent());
            if end > u64::from(u32::MAX) {
                return Err(LayoutError::SectionAddressOverflow(index));
            }
            next_free = end;
            if let Some(raw) = section.raw_range() {
                if !section.pointer_to_raw_data.is_multiple_of(file_alignment)
                    || (low_alignment && section.pointer_to_raw_data != section.virtual_address)
                {
                    return Err(LayoutError::RawDataMisaligned(index));
                }
                if raw.end > file_len {
                    return Err(LayoutError::RawDataPastEndOfFile(index));
                }
            }
        }
        if u64::from(header.size_of_image) < next_free {
            return Err(LayoutError::ImageSizeTooSmall);
        }
        let rva = header.address_of_entry_point;
        if rva != 0 && rva >= header.size_of_image {
            return Err(LayoutError::EntryPointOutsideImage(rva));
        }
        Ok(())
    }
}
