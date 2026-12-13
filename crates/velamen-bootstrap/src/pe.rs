//! The inner module is untrusted: an image that breaks a loader rule is rejected before a
//! placeholder is written.

use core::slice;

use crate::error::BootstrapError;
use crate::nt::{IMAGE_FILE_DLL, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_RELOCS_STRIPPED};
use crate::protocol::{MIN_HEADERS, PE_HEADER_OFFSET, SECTION_RAW_SIZE};

pub(crate) const DOS_HEADER_LEN: usize = 0x40;
pub(crate) const DOS_SIGNATURE: u16 = 0x5A4D;
pub(crate) const E_LFANEW: usize = 0x3C;
pub(crate) const NT_SIGNATURE: [u8; 4] = *b"PE\0\0";
pub(crate) const PE_SIGNATURE_LEN: usize = 4;
pub(crate) const FILE_HEADER_LEN: usize = 20;
pub(crate) const NT_HEADERS_FIXED_LEN: usize = PE_SIGNATURE_LEN + FILE_HEADER_LEN;
pub(crate) const OPTIONAL_HEADER_MIN: usize =
    optional_header::DATA_DIRECTORIES + DIRECTORY_COUNT * DIRECTORY_LEN;
pub(crate) const SECTION_HEADER_LEN: usize = 40;
pub(crate) const DIRECTORY_COUNT: usize = 16;
pub(crate) const DIRECTORY_LEN: usize = 8;
pub(crate) const PE32_PLUS_MAGIC: u16 = 0x20B;
pub(crate) const MAX_SECTIONS: usize = 96;

pub(crate) const DIRECTORY_EXPORT: usize = 0;
pub(crate) const DIRECTORY_IMPORT: usize = 1;
pub(crate) const DIRECTORY_BASE_RELOC: usize = 5;
pub(crate) const DIRECTORY_TLS: usize = 9;
pub(crate) const DIRECTORY_LOAD_CONFIG: usize = 10;

/// Field offsets in `IMAGE_FILE_HEADER`.
pub(crate) mod file_header {
    pub(crate) const MACHINE: usize = 0;
    pub(crate) const NUMBER_OF_SECTIONS: usize = 2;
    pub(crate) const SIZE_OF_OPTIONAL_HEADER: usize = 16;
    pub(crate) const CHARACTERISTICS: usize = 18;
}

/// Field offsets in `IMAGE_OPTIONAL_HEADER64`.
pub(crate) mod optional_header {
    pub(crate) const MAGIC: usize = 0;
    pub(crate) const ADDRESS_OF_ENTRY_POINT: usize = 16;
    pub(crate) const IMAGE_BASE: usize = 24;
    pub(crate) const SECTION_ALIGNMENT: usize = 32;
    pub(crate) const FILE_ALIGNMENT: usize = 36;
    pub(crate) const SIZE_OF_IMAGE: usize = 56;
    pub(crate) const SIZE_OF_HEADERS: usize = 60;
    pub(crate) const CHECK_SUM: usize = 64;
    pub(crate) const SUBSYSTEM: usize = 68;
    pub(crate) const DLL_CHARACTERISTICS: usize = 70;
    pub(crate) const LOADER_FLAGS: usize = 104;
    pub(crate) const NUMBER_OF_RVA_AND_SIZES: usize = 108;
    pub(crate) const DATA_DIRECTORIES: usize = 112;
}

/// Field offsets in `IMAGE_SECTION_HEADER`.
pub(crate) mod section_header {
    pub(crate) const VIRTUAL_SIZE: usize = 8;
    pub(crate) const VIRTUAL_ADDRESS: usize = 12;
    pub(crate) const SIZE_OF_RAW_DATA: usize = 16;
    pub(crate) const POINTER_TO_RAW_DATA: usize = 20;
    pub(crate) const CHARACTERISTICS: usize = 36;
}

/// Field offsets in `IMAGE_EXPORT_DIRECTORY`.
pub(crate) mod export_directory {
    pub(crate) const NUMBER_OF_NAMES: usize = 24;
    pub(crate) const ADDRESS_OF_FUNCTIONS: usize = 28;
    pub(crate) const ADDRESS_OF_NAMES: usize = 32;
    pub(crate) const ADDRESS_OF_NAME_ORDINALS: usize = 36;
}

/// Field offsets in `IMAGE_TLS_DIRECTORY64`.
pub(crate) mod tls_directory {
    pub(crate) const ADDRESS_OF_CALL_BACKS: usize = 24;
}

/// Field offsets in `IMAGE_LOAD_CONFIG_DIRECTORY64`.
mod load_config {
    pub(super) const GUARD_CF_FUNCTION_TABLE: usize = 0x80;
    pub(super) const GUARD_CF_FUNCTION_COUNT: usize = 0x88;
    pub(super) const GUARD_FLAGS: usize = 0x90;
}

const RELOCATION_ABSOLUTE: u16 = 0;
const RELOCATION_DIR64: u16 = 10;
const RELOCATION_HIGHLOW: u16 = 3;
const MAX_CFG_FUNCTIONS: u32 = 4_000_000;

pub(crate) fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*data.get(offset..)?.first_chunk()?))
}

pub(crate) fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*data.get(offset..)?.first_chunk()?))
}

pub(crate) fn read_u64(data: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(*data.get(offset..)?.first_chunk()?))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Directory {
    pub(crate) rva: u32,
    pub(crate) size: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Fields {
    pub(crate) nt_offset: usize,
    pub(crate) optional_offset: usize,
    pub(crate) optional_size: usize,
    pub(crate) section_table: usize,
    pub(crate) size_of_image: u32,
    pub(crate) size_of_headers: u32,
    pub(crate) image_base: u64,
    pub(crate) section_alignment: u32,
    pub(crate) file_alignment: u32,
    pub(crate) dll_characteristics: u16,
    pub(crate) characteristics: u16,
    pub(crate) section_count: u16,
    pub(crate) directories: [Directory; DIRECTORY_COUNT],
    pub(crate) has_relocations: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Section {
    pub(crate) virtual_size: u32,
    pub(crate) virtual_address: u32,
    pub(crate) raw_size: u32,
    pub(crate) raw_pointer: u32,
    pub(crate) characteristics: u32,
}

impl Section {
    /// The bytes the loader maps for this section.
    pub(crate) fn extent(&self) -> u32 {
        self.virtual_size.max(self.raw_size)
    }
}

/// A base relocation fixup at an RVA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fixup {
    /// An 8-byte slot, `IMAGE_REL_BASED_DIR64`.
    Dir64(u32),
    /// A 4-byte slot, `IMAGE_REL_BASED_HIGHLOW`.
    HighLow(u32),
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PeImage<'a> {
    data: &'a [u8],
    pub(crate) fields: Fields,
}

/// The CFG function table, in RVA form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CfgTable {
    pub(crate) table_rva: u32,
    pub(crate) count: u32,
    pub(crate) stride: u32,
}

impl<'a> PeImage<'a> {
    /// Parses and validates `data` as an x64 PE32+ DLL.
    #[expect(
        clippy::too_many_lines,
        reason = "a PE header has one ordered validation sequence; splitting it hides the bounds"
    )]
    pub(crate) fn parse(data: &'a [u8]) -> Result<Self, BootstrapError> {
        if data.len() < DOS_HEADER_LEN || read_u16(data, 0) != Some(DOS_SIGNATURE) {
            return Err(BootstrapError::InvalidInnerImage);
        }
        let nt_offset =
            usize::try_from(read_u32(data, E_LFANEW).ok_or(BootstrapError::InvalidInnerImage)?)
                .map_err(|_| BootstrapError::InvalidInnerImage)?;
        if nt_offset < DOS_HEADER_LEN
            || nt_offset
                .checked_add(NT_HEADERS_FIXED_LEN)
                .is_none_or(|end| end > data.len())
        {
            return Err(BootstrapError::InvalidInnerImage);
        }
        let nt = data
            .get(nt_offset..)
            .ok_or(BootstrapError::InvalidInnerImage)?;
        if nt.get(..PE_SIGNATURE_LEN) != Some(NT_SIGNATURE.as_slice()) {
            return Err(BootstrapError::InvalidInnerImage);
        }
        let file = nt_offset
            .checked_add(PE_SIGNATURE_LEN)
            .ok_or(BootstrapError::InvalidInnerImage)?;
        if read_u16(data, file + file_header::MACHINE) != Some(IMAGE_FILE_MACHINE_AMD64) {
            return Err(BootstrapError::InvalidInnerImage);
        }
        let characteristics = read_u16(data, file + file_header::CHARACTERISTICS)
            .ok_or(BootstrapError::InvalidInnerImage)?;
        if characteristics & IMAGE_FILE_DLL == 0 {
            return Err(BootstrapError::InvalidInnerImage);
        }
        let section_count = read_u16(data, file + file_header::NUMBER_OF_SECTIONS)
            .ok_or(BootstrapError::InvalidInnerImage)?;
        if section_count == 0 || usize::from(section_count) > MAX_SECTIONS {
            return Err(BootstrapError::InvalidInnerImage);
        }
        let optional_size = usize::from(
            read_u16(data, file + file_header::SIZE_OF_OPTIONAL_HEADER)
                .ok_or(BootstrapError::InvalidInnerImage)?,
        );
        if optional_size < OPTIONAL_HEADER_MIN {
            return Err(BootstrapError::InvalidInnerImage);
        }
        let optional_offset = file
            .checked_add(FILE_HEADER_LEN)
            .ok_or(BootstrapError::InvalidInnerImage)?;
        if optional_offset
            .checked_add(optional_size)
            .is_none_or(|end| end > data.len())
        {
            return Err(BootstrapError::InvalidInnerImage);
        }
        if read_u16(data, optional_offset + optional_header::MAGIC) != Some(PE32_PLUS_MAGIC) {
            return Err(BootstrapError::InvalidInnerImage);
        }
        let field = |offset: usize| optional_offset + offset;
        let u32_field =
            |offset| read_u32(data, field(offset)).ok_or(BootstrapError::InvalidInnerImage);
        let size_of_image = u32_field(optional_header::SIZE_OF_IMAGE)?;
        let size_of_headers = u32_field(optional_header::SIZE_OF_HEADERS)?;
        let image_base = read_u64(data, field(optional_header::IMAGE_BASE))
            .ok_or(BootstrapError::InvalidInnerImage)?;
        let entry = u32_field(optional_header::ADDRESS_OF_ENTRY_POINT)?;
        let section_alignment = u32_field(optional_header::SECTION_ALIGNMENT)?;
        let file_alignment = u32_field(optional_header::FILE_ALIGNMENT)?;
        let dll_characteristics = read_u16(data, field(optional_header::DLL_CHARACTERISTICS))
            .ok_or(BootstrapError::InvalidInnerImage)?;
        let directory_count = u32_field(optional_header::NUMBER_OF_RVA_AND_SIZES)?;
        if usize::try_from(directory_count).ok() != Some(DIRECTORY_COUNT)
            || size_of_image == 0
            || size_of_headers > size_of_image
            || to_usize(size_of_headers) > data.len()
            || entry >= size_of_image
            || !section_alignment.is_power_of_two()
            || !file_alignment.is_power_of_two()
        {
            return Err(BootstrapError::InvalidInnerImage);
        }
        let section_table = optional_offset
            .checked_add(optional_size)
            .ok_or(BootstrapError::InvalidInnerImage)?;
        let section_table_end = section_table
            .checked_add(
                usize::from(section_count)
                    .checked_mul(SECTION_HEADER_LEN)
                    .ok_or(BootstrapError::InvalidInnerImage)?,
            )
            .ok_or(BootstrapError::InvalidInnerImage)?;
        if section_table_end > data.len() || section_table_end > to_usize(size_of_headers) {
            return Err(BootstrapError::InvalidInnerImage);
        }
        let mut directories = [Directory::default(); DIRECTORY_COUNT];
        for (index, directory) in directories.iter_mut().enumerate() {
            let offset = optional_offset
                .checked_add(optional_header::DATA_DIRECTORIES)
                .and_then(|base| base.checked_add(index.checked_mul(DIRECTORY_LEN)?))
                .ok_or(BootstrapError::InvalidInnerImage)?;
            *directory = Directory {
                rva: read_u32(data, offset).ok_or(BootstrapError::InvalidInnerImage)?,
                size: read_u32(data, offset + 4).ok_or(BootstrapError::InvalidInnerImage)?,
            };
        }
        let fields = Fields {
            nt_offset,
            optional_offset,
            optional_size,
            section_table,
            size_of_image,
            size_of_headers,
            image_base,
            section_alignment,
            file_alignment,
            dll_characteristics,
            characteristics,
            section_count,
            directories,
            has_relocations: false,
        };
        let mut image = Self { data, fields };
        image.validate_sections()?;
        image.fields.has_relocations = image.validate_relocations()?;
        Ok(image)
    }

    pub(crate) fn file_header_bytes(&self) -> &'a [u8] {
        let start = self.fields.nt_offset.saturating_add(PE_SIGNATURE_LEN);
        self.data
            .get(start..start.saturating_add(FILE_HEADER_LEN))
            .unwrap_or_default()
    }

    pub(crate) fn optional_header_bytes(&self) -> &'a [u8] {
        self.data
            .get(
                self.fields.optional_offset
                    ..self
                        .fields
                        .optional_offset
                        .saturating_add(self.fields.optional_size),
            )
            .unwrap_or_default()
    }

    pub(crate) fn section(&self, index: u16) -> Option<Section> {
        let offset = self
            .fields
            .section_table
            .checked_add(usize::from(index).checked_mul(SECTION_HEADER_LEN)?)?;
        let field = |at| read_u32(self.data, offset.checked_add(at)?);
        Some(Section {
            virtual_size: field(section_header::VIRTUAL_SIZE)?,
            virtual_address: field(section_header::VIRTUAL_ADDRESS)?,
            raw_size: field(section_header::SIZE_OF_RAW_DATA)?,
            raw_pointer: field(section_header::POINTER_TO_RAW_DATA)?,
            characteristics: field(section_header::CHARACTERISTICS)?,
        })
    }

    pub(crate) fn directory(&self, index: usize) -> Directory {
        self.fields
            .directories
            .get(index)
            .copied()
            .unwrap_or_default()
    }

    /// The file bytes that back `[rva, rva + len)` entirely inside one section.
    pub(crate) fn file_range(&self, rva: u32, len: u32) -> Option<&'a [u8]> {
        let len = usize::try_from(len).ok()?;
        if len == 0 {
            return Some(&[]);
        }
        for index in 0..self.fields.section_count {
            let section = self.section(index)?;
            if rva >= section.virtual_address && section.raw_size != 0 {
                let delta = rva - section.virtual_address;
                if delta < section.raw_size
                    && len <= usize::try_from(section.raw_size - delta).ok()?
                {
                    let start =
                        to_usize(section.raw_pointer).checked_add(usize::try_from(delta).ok()?)?;
                    return self.data.get(start..start.checked_add(len)?);
                }
            }
        }
        None
    }

    fn validate_sections(&self) -> Result<(), BootstrapError> {
        for index in 0..self.fields.section_count {
            let section = self
                .section(index)
                .ok_or(BootstrapError::InvalidInnerImage)?;
            let start = u64::from(section.virtual_address);
            let extent = u64::from(section.extent());
            if start > u64::from(self.fields.size_of_image)
                || extent > u64::from(self.fields.size_of_image) - start
            {
                return Err(BootstrapError::InvalidInnerImage);
            }
            if section.raw_size != 0 {
                let raw_end = u64::from(section.raw_pointer) + u64::from(section.raw_size);
                if raw_end > u64::try_from(self.data.len()).unwrap_or(u64::MAX) {
                    return Err(BootstrapError::InvalidInnerImage);
                }
            }
        }
        Ok(())
    }

    fn validate_relocations(&self) -> Result<bool, BootstrapError> {
        let mut any = false;
        self.for_each_fixup(|_| any = true)?;
        Ok(any)
    }

    /// Each slot ends inside `SizeOfImage` and outside the table; the walk of an image
    /// [`Self::parse`] accepted cannot fail.
    ///
    /// A slot inside the table is malformed, as in `velamen_pe::BaseRelocations`: Windows walks
    /// the table in place, and a relocated load whose fixup lands on a later block's header
    /// fails with `ERROR_NOACCESS` (measured).
    pub(crate) fn for_each_fixup(
        &self,
        mut apply: impl FnMut(Fixup),
    ) -> Result<(), BootstrapError> {
        let directory = self.directory(DIRECTORY_BASE_RELOC);
        if self.fields.characteristics & IMAGE_FILE_RELOCS_STRIPPED != 0
            || directory.rva == 0
            || directory.size == 0
        {
            return Ok(());
        }
        if directory.size < 8 {
            return Err(BootstrapError::InvalidInnerImage);
        }
        let bytes = self
            .file_range(directory.rva, directory.size)
            .ok_or(BootstrapError::InvalidInnerImage)?;
        let table = u64::from(directory.rva)..u64::from(directory.rva) + u64::from(directory.size);
        let total = bytes.len();
        let mut offset = 0usize;
        while offset < total {
            if total - offset < 8 {
                return Err(BootstrapError::InvalidInnerImage);
            }
            let block_rva = read_u32(bytes, offset).ok_or(BootstrapError::InvalidInnerImage)?;
            let block_size = read_u32(
                bytes,
                offset
                    .checked_add(4)
                    .ok_or(BootstrapError::InvalidInnerImage)?,
            )
            .ok_or(BootstrapError::InvalidInnerImage)?;
            let block_len =
                usize::try_from(block_size).map_err(|_| BootstrapError::InvalidInnerImage)?;
            if block_size < 8 || !block_size.is_multiple_of(2) || block_len > total - offset {
                return Err(BootstrapError::InvalidInnerImage);
            }
            let entries = bytes
                .get(offset + 8..offset + block_len)
                .ok_or(BootstrapError::InvalidInnerImage)?;
            for &entry in entries.as_chunks::<2>().0 {
                let value = u16::from_le_bytes(entry);
                let target = block_rva
                    .checked_add(u32::from(value & 0x0FFF))
                    .ok_or(BootstrapError::InvalidInnerImage)?;
                let (fixup, width) = match value >> 12 {
                    RELOCATION_ABSOLUTE => continue,
                    RELOCATION_DIR64 => (Fixup::Dir64(target), 8),
                    RELOCATION_HIGHLOW => (Fixup::HighLow(target), 4),
                    _ => return Err(BootstrapError::InvalidInnerImage),
                };
                let slot = u64::from(target)..u64::from(target) + width;
                let in_table = slot.start < table.end && table.start < slot.end;
                if slot.end > u64::from(self.fields.size_of_image) || in_table {
                    return Err(BootstrapError::InvalidInnerImage);
                }
                apply(fixup);
            }
            offset = offset
                .checked_add(block_len)
                .ok_or(BootstrapError::InvalidInnerImage)?;
        }
        Ok(())
    }

    pub(crate) fn cfg_table(&self) -> Result<Option<CfgTable>, BootstrapError> {
        let directory = self.directory(DIRECTORY_LOAD_CONFIG);
        if directory.rva == 0 || directory.size == 0 {
            return Ok(None);
        }
        let size_bytes = self
            .file_range(directory.rva, 4)
            .ok_or(BootstrapError::InvalidInnerImage)?;
        let size = read_u32(size_bytes, 0).ok_or(BootstrapError::InvalidInnerImage)?;
        if size < 4 {
            return Err(BootstrapError::InvalidInnerImage);
        }
        let view = self
            .file_range(directory.rva, size)
            .ok_or(BootstrapError::InvalidInnerImage)?;
        if view.len() < load_config::GUARD_CF_FUNCTION_COUNT {
            return Ok(None);
        }
        let table_pointer = read_u64(view, load_config::GUARD_CF_FUNCTION_TABLE)
            .ok_or(BootstrapError::InvalidInnerImage)?;
        let count = read_u64(view, load_config::GUARD_CF_FUNCTION_COUNT)
            .ok_or(BootstrapError::InvalidInnerImage)?;
        if table_pointer == 0 || count == 0 {
            return Ok(None);
        }
        let flags = if view.len() >= load_config::GUARD_FLAGS + 4 {
            read_u32(view, load_config::GUARD_FLAGS).ok_or(BootstrapError::InvalidInnerImage)?
        } else {
            0
        };
        let extra = (flags >> 28) & 0xF;
        let stride = 4 + extra;
        let count = u32::try_from(count).map_err(|_| BootstrapError::InvalidInnerImage)?;
        if count > MAX_CFG_FUNCTIONS {
            return Err(BootstrapError::InvalidInnerImage);
        }
        let table_rva = table_pointer
            .checked_sub(self.fields.image_base)
            .ok_or(BootstrapError::InvalidInnerImage)?;
        let table_offset =
            u32::try_from(table_rva).map_err(|_| BootstrapError::InvalidInnerImage)?;
        let table_len = u64::from(count) * u64::from(stride);
        if u64::from(table_offset) + table_len > u64::from(self.fields.size_of_image) {
            return Err(BootstrapError::InvalidInnerImage);
        }
        let table_len = u32::try_from(table_len).map_err(|_| BootstrapError::InvalidInnerImage)?;
        let table = self
            .file_range(table_offset, table_len)
            .ok_or(BootstrapError::InvalidInnerImage)?;
        let mut previous = 0u32;
        for entry in table.chunks_exact(to_usize(stride)) {
            let rva = read_u32(entry, 0).ok_or(BootstrapError::InvalidInnerImage)?;
            if !rva.is_multiple_of(16) || rva >= self.fields.size_of_image || rva < previous {
                return Err(BootstrapError::InvalidInnerImage);
            }
            previous = rva;
        }
        Ok(Some(CfgTable {
            table_rva: table_offset,
            count,
            stride,
        }))
    }
}

/// A validated inner image whose bytes the caller keeps valid for the whole call.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RealImage {
    data: *const u8,
    len: usize,
    pub(crate) fields: Fields,
    pub(crate) cfg: Option<CfgTable>,
    pub(crate) placeholder_headers: u32,
    pub(crate) placeholder_section_rva: u32,
}

const _: () = assert!(size_of::<RealImage>() <= 512);

impl RealImage {
    /// # Safety
    ///
    /// `data` must point to `len` readable bytes that stay valid until the returned value
    /// is dropped.
    pub(crate) unsafe fn parse(data: *const u8, len: usize) -> Result<Self, BootstrapError> {
        if data.is_null() || len < DOS_HEADER_LEN {
            return Err(BootstrapError::InvalidInnerImage);
        }
        // SAFETY: the caller guarantees `len` readable bytes for the returned image's life.
        let bytes = unsafe { slice::from_raw_parts(data, len) };
        let image = PeImage::parse(bytes)?;
        let fields = image.fields;
        let cfg = image.cfg_table()?;
        let placeholder_headers = fields
            .size_of_headers
            .max(MIN_HEADERS)
            .checked_next_multiple_of(fields.file_alignment)
            .ok_or(BootstrapError::PlaceholderShape)?;
        let placeholder_section_rva = placeholder_headers
            .checked_next_multiple_of(fields.section_alignment)
            .ok_or(BootstrapError::PlaceholderShape)?;
        let nt_end = (PE_HEADER_OFFSET + NT_HEADERS_FIXED_LEN + SECTION_HEADER_LEN)
            .checked_add(fields.optional_size)
            .ok_or(BootstrapError::PlaceholderShape)?;
        // The placeholder's one raw section must not be smaller than the real file alignment's
        // raw granule, and its section header must stay in the headers.
        if fields.file_alignment > SECTION_RAW_SIZE
            || placeholder_section_rva >= fields.size_of_image
            || nt_end > to_usize(placeholder_headers)
        {
            return Err(BootstrapError::PlaceholderShape);
        }
        Ok(Self {
            data,
            len,
            fields,
            cfg,
            placeholder_headers,
            placeholder_section_rva,
        })
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        // SAFETY: `parse`'s caller guarantees `len` readable bytes for this value's life.
        unsafe { slice::from_raw_parts(self.data, self.len) }
    }

    pub(crate) fn pe(&self) -> PeImage<'_> {
        PeImage {
            data: self.bytes(),
            fields: self.fields,
        }
    }

    pub(crate) fn section(&self, index: u16) -> Option<Section> {
        self.pe().section(index)
    }

    pub(crate) fn file_header_bytes(&self) -> &[u8] {
        self.pe().file_header_bytes()
    }

    pub(crate) fn optional_header_bytes(&self) -> &[u8] {
        self.pe().optional_header_bytes()
    }
}

pub(crate) fn to_usize(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec::Vec;

    use velamen_testkit::pe::{AMD64, Blob, Image, Section};

    use super::PeImage;
    use crate::error::BootstrapError;

    /// The offset of the second relocation block in the table, which starts at RVA 0x1100.
    const SECOND_BLOCK: u16 = 0x10C;

    /// An x64 DLL with one data section at RVA 0x1000 that holds a relocation table of two
    /// blocks at 0x1100. The first block's fixup is at `0x1000 + first`; the second
    /// block's is at 0x1000.
    fn image(first: u16) -> Vec<u8> {
        let mut data = Blob::new();
        data.bytes(0, &[0; 0x200]);
        for (block, target) in [(0x100, first), (usize::from(SECOND_BLOCK), 0)] {
            data.u32(block, 0x1000)
                .u32(block + 4, 12)
                .u16(block + 8, 0xA000 | target);
        }
        Image::new(AMD64)
            .characteristics(0x2022)
            .base(0x1_8000_0000)
            .entry_point(0x1000)
            .with_section(Section::new(".data", 0x1000, data.0).characteristics(0xC000_0040))
            .dir(5, 0x1100, 0x18)
            .build()
    }

    #[test]
    fn a_fixup_inside_the_relocation_table_is_malformed() {
        let parse = |file: &[u8]| PeImage::parse(file).map(|image| image.fields.has_relocations);
        assert_eq!(parse(&image(0x8)), Ok(true));
        assert_eq!(
            parse(&image(SECOND_BLOCK)),
            Err(BootstrapError::InvalidInnerImage)
        );
        // The last byte of an 8-byte slot is the table's first.
        assert_eq!(parse(&image(0xF9)), Err(BootstrapError::InvalidInnerImage));
    }
}
