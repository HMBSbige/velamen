use velamen_pe::{
    DataDirectory, DirectoryIndex, HeaderOffsets, OptionalHeader, SectionCharacteristics,
    SectionHeader, Subsystem,
};

use super::{
    Blob, DLL_CHARACTERISTICS, EXE, FILE_ALIGNMENT, FILE_HEADER, HEADERS_SIZE, I386, NT_HEADERS,
    OPTIONAL_HEADER, SECTION_ALIGNMENT, n32,
};

const DATA: u32 = SectionCharacteristics::INITIALIZED_DATA.0 | SectionCharacteristics::READ.0;

/// A section of an [`Image`].
#[derive(Debug, Clone)]
#[must_use]
pub struct Section {
    name: [u8; 8],
    rva: u32,
    data: Vec<u8>,
    virtual_size: Option<u32>,
    raw: Option<(u32, u32)>,
    characteristics: u32,
}

impl Section {
    /// Initialized, readable data at `rva`, its virtual size the length of `data`.
    pub fn new(name: impl AsRef<[u8]>, rva: u32, data: Vec<u8>) -> Self {
        let name = name.as_ref();
        let mut padded = [0; 8];
        padded[..name.len()].copy_from_slice(name);
        Self {
            name: padded,
            rva,
            data,
            virtual_size: None,
            raw: None,
            characteristics: DATA,
        }
    }

    /// Sets `VirtualSize`.
    pub fn virtual_size(mut self, size: u32) -> Self {
        self.virtual_size = Some(size);
        self
    }

    /// Sets `Characteristics`.
    pub fn characteristics(mut self, characteristics: u32) -> Self {
        self.characteristics = characteristics;
        self
    }

    /// Puts the raw data at file offset `offset` with `SizeOfRawData` `size`.
    pub fn raw(mut self, offset: u32, size: u32) -> Self {
        self.raw = Some((offset, size));
        self
    }

    fn raw_size(&self) -> u32 {
        self.raw.map_or_else(
            || n32(self.data.len()).next_multiple_of(FILE_ALIGNMENT),
            |raw| raw.1,
        )
    }
}

/// An image with sections at chosen RVAs, laid out like linker output: each section's raw
/// data follows the previous one's at the file alignment, unless placed with
/// [`Section::raw`].
#[derive(Debug, Clone)]
#[must_use]
pub struct Image {
    machine: u16,
    pe32_plus: bool,
    characteristics: u16,
    dll_characteristics: u16,
    subsystem: u16,
    base: u64,
    entry_point: u32,
    size_of_code: u32,
    checksum: u32,
    number_of_rva_and_sizes: u32,
    section_alignment: u32,
    sections: Vec<Section>,
    directories: Vec<(usize, u32, u32)>,
    overlay: Vec<u8>,
}

impl Image {
    /// A console EXE for `machine` without sections: PE32 for x86, PE32+ otherwise, at the
    /// default image base, with sixteen data directories.
    pub fn new(machine: u16) -> Self {
        let pe32_plus = machine != I386;
        Self {
            machine,
            pe32_plus,
            characteristics: EXE,
            dll_characteristics: DLL_CHARACTERISTICS,
            subsystem: Subsystem::WINDOWS_CUI.0,
            base: if pe32_plus { 0x1_4000_0000 } else { 0x40_0000 },
            entry_point: 0,
            size_of_code: 0,
            checksum: 0,
            number_of_rva_and_sizes: 16,
            section_alignment: SECTION_ALIGNMENT,
            sections: Vec::new(),
            directories: Vec::new(),
            overlay: Vec::new(),
        }
    }

    /// The image base.
    pub fn image_base(&self) -> u64 {
        self.base
    }

    /// Sets the file header's `Characteristics`.
    pub fn characteristics(mut self, characteristics: u16) -> Self {
        self.characteristics = characteristics;
        self
    }

    /// Sets `SectionAlignment`, which `SizeOfImage` is rounded up to.
    pub fn section_alignment(mut self, alignment: u32) -> Self {
        self.section_alignment = alignment;
        self
    }

    /// Sets `DllCharacteristics`.
    pub fn dll_characteristics(mut self, characteristics: u16) -> Self {
        self.dll_characteristics = characteristics;
        self
    }

    /// Sets `Subsystem`.
    pub fn subsystem(mut self, subsystem: u16) -> Self {
        self.subsystem = subsystem;
        self
    }

    /// Sets `ImageBase`.
    pub fn base(mut self, base: u64) -> Self {
        self.base = base;
        self
    }

    /// Sets `AddressOfEntryPoint`.
    pub fn entry_point(mut self, rva: u32) -> Self {
        self.entry_point = rva;
        self
    }

    /// Sets `SizeOfCode`.
    pub fn size_of_code(mut self, size: u32) -> Self {
        self.size_of_code = size;
        self
    }

    /// Sets `CheckSum`.
    pub(crate) fn checksum(mut self, checksum: u32) -> Self {
        self.checksum = checksum;
        self
    }

    /// Sets `NumberOfRvaAndSizes`; the optional header holds at most sixteen directories.
    pub fn number_of_rva_and_sizes(mut self, count: u32) -> Self {
        self.number_of_rva_and_sizes = count;
        self
    }

    /// Adds a section of initialized, readable data at `rva`.
    pub fn section(self, name: impl AsRef<[u8]>, rva: u32, data: Vec<u8>) -> Self {
        self.with_section(Section::new(name, rva, data))
    }

    /// Adds `section`.
    pub fn with_section(mut self, section: Section) -> Self {
        self.sections.push(section);
        self
    }

    /// Points data directory `index` at `rva` and `size`.
    pub fn dir(mut self, index: usize, rva: u32, size: u32) -> Self {
        self.directories.push((index, rva, size));
        self
    }

    /// Appends `bytes` after the sections.
    pub fn overlay(mut self, bytes: &[u8]) -> Self {
        self.overlay.extend_from_slice(bytes);
        self
    }

    fn fixed_optional_header_size(&self) -> usize {
        if self.pe32_plus {
            OptionalHeader::PE32_PLUS_FIXED_SIZE
        } else {
            OptionalHeader::PE32_FIXED_SIZE
        }
    }

    fn optional_header_size(&self) -> u32 {
        n32(self.fixed_optional_header_size()) + 8 * self.number_of_rva_and_sizes.min(16)
    }

    /// The file offset of the section table.
    pub fn section_table_offset(&self) -> usize {
        OPTIONAL_HEADER + self.optional_header_size() as usize
    }

    /// The file offset just past the section table.
    pub fn section_table_end(&self) -> usize {
        self.section_table_offset() + SectionHeader::SIZE * self.sections.len()
    }

    fn header_offsets(&self) -> HeaderOffsets {
        HeaderOffsets {
            nt_headers: NT_HEADERS,
            file_header: FILE_HEADER,
            optional_header: OPTIONAL_HEADER,
            data_directories: OPTIONAL_HEADER + self.fixed_optional_header_size(),
            section_table: self.section_table_offset(),
            section_table_end: self.section_table_end(),
        }
    }

    /// The file offset of each section's raw data, in table order.
    pub fn raw_offsets(&self) -> Vec<u32> {
        let mut next = HEADERS_SIZE;
        self.sections
            .iter()
            .map(|section| {
                section.raw.map_or_else(
                    || {
                        let at = next;
                        next += section.raw_size();
                        at
                    },
                    |(offset, _)| offset,
                )
            })
            .collect()
    }

    /// The image file.
    pub fn build(&self) -> Vec<u8> {
        let offsets = self.header_offsets();
        let mut out = Blob::new();
        out.u16(0, 0x5A4D).u32(0x3C, n32(NT_HEADERS));
        out.bytes(NT_HEADERS, b"PE\0\0");
        out.u16(FILE_HEADER, self.machine)
            .u16(
                offsets.number_of_sections(),
                u16::try_from(self.sections.len()).unwrap(),
            )
            .u32(FILE_HEADER + 4, 0x6000_0000)
            .u16(
                FILE_HEADER + 16,
                u16::try_from(self.optional_header_size()).unwrap(),
            )
            .u16(offsets.characteristics(), self.characteristics);

        let size_of_image = self
            .sections
            .iter()
            .map(|s| s.rva + s.virtual_size.unwrap_or(0).max(n32(s.data.len())))
            .max()
            .unwrap_or(HEADERS_SIZE)
            .next_multiple_of(self.section_alignment);
        let opt = OPTIONAL_HEADER;
        let plus = self.pe32_plus;
        out.u16(opt, if plus { 0x20B } else { 0x10B })
            .bytes(opt + 2, &[14, 40])
            .u32(offsets.size_of_code(), self.size_of_code)
            .u32(offsets.address_of_entry_point(), self.entry_point)
            .u32(opt + 20, 0x1000);
        if plus {
            out.u64(opt + 24, self.base);
        } else {
            out.u32(opt + 28, u32::try_from(self.base).unwrap());
        }
        out.u32(opt + 32, self.section_alignment)
            .u32(opt + 36, FILE_ALIGNMENT)
            .u16(opt + 40, 6)
            .u16(opt + 48, 6)
            .u32(offsets.size_of_image(), size_of_image)
            .u32(opt + 60, HEADERS_SIZE)
            .u32(offsets.check_sum(), self.checksum)
            .u16(opt + 68, self.subsystem)
            .u16(offsets.dll_characteristics(), self.dll_characteristics);
        let (sizes, width) = (opt + 72, if plus { 8 } else { 4 });
        for (i, value) in [0x10_0000, 0x1000, 0x10_0000, 0x1000]
            .into_iter()
            .enumerate()
        {
            out.addr(sizes + i * width, value, plus);
        }
        let loader_flags = sizes + 4 * width;
        out.u32(loader_flags + 4, self.number_of_rva_and_sizes);
        for &(index, rva, size) in &self.directories {
            let directory = DataDirectory {
                virtual_address: rva,
                size,
            };
            out.bytes(
                offsets.data_directory(DirectoryIndex::ALL[index]),
                &directory.encode(),
            );
        }

        let raw = self.raw_offsets();
        for (i, (s, &offset)) in self.sections.iter().zip(&raw).enumerate() {
            let raw_size = s.raw_size();
            let header = SectionHeader {
                name: s.name,
                virtual_size: s.virtual_size.unwrap_or(n32(s.data.len())),
                virtual_address: s.rva,
                size_of_raw_data: raw_size,
                pointer_to_raw_data: if raw_size == 0 { 0 } else { offset },
                pointer_to_relocations: 0,
                pointer_to_linenumbers: 0,
                number_of_relocations: 0,
                number_of_linenumbers: 0,
                characteristics: SectionCharacteristics(s.characteristics),
            };
            out.bytes(
                offsets.section_header(u16::try_from(i).unwrap()),
                &header.encode(),
            );
        }
        out.0.resize(HEADERS_SIZE as usize, 0);
        for (s, &offset) in self.sections.iter().zip(&raw) {
            let end = (offset + s.raw_size()).next_multiple_of(FILE_ALIGNMENT) as usize;
            if out.0.len() < end {
                out.0.resize(end, 0);
            }
            out.bytes(offset as usize, &s.data);
        }
        out.0.extend_from_slice(&self.overlay);
        out.0
    }
}
