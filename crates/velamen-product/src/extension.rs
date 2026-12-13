//! The packer reads `.vlmnt` from the product file and the runtime from the mapped image. Only
//! the file-backed bytes, which both hold alike, are parsed, so an extension `verify` accepts is
//! one the runtime accepts.

use std::error::Error;
use std::ops::Range;
use std::{array, fmt};

use velamen_pe::{PeHeaders, SectionHeader};

use crate::imports::TLS_DIRECTORY_LEN;
use crate::{IMPORT_METADATA_SECTION, RESOLVED_SLOTS_SECTION};

/// Length of the `.vlmnt` extension header.
pub const EXTENSION_HEADER_LEN: u32 = 44;
/// Magic bytes at the start of `.vlmnt`.
pub const EXTENSION_MAGIC: [u8; 8] = *b"VLMNIMP1";
/// Version of the extension header this crate writes and reads.
pub const EXTENSION_VERSION: u32 = 1;
/// Length of one `.vlmnt` import entry.
pub const IMPORT_ENTRY_LEN: u32 = 24;
/// Most imports one extension may declare, so a corrupt count cannot ask for a large
/// allocation or a long loop.
pub const MAX_IMPORTS: u32 = 65_536;
pub(crate) const SLOT_LEN: u32 = 8;

const HEADER_SIZE: usize = EXTENSION_HEADER_LEN as usize;
const ENTRY_SIZE: usize = IMPORT_ENTRY_LEN as usize;

/// The sections of an image the extension involves, from its section headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtensionSections {
    /// `.vlmnt`, which holds the extension.
    pub metadata: SectionHeader,
    /// `.vlmnd`, which holds the resolved slots, when the image has one.
    pub slots: Option<SectionHeader>,
    /// `SizeOfImage`.
    pub size_of_image: u32,
}

impl ExtensionSections {
    /// The first `.vlmnt` and `.vlmnd` of an image, or `None` when it has no `.vlmnt`: its
    /// entry imports no package module.
    #[must_use]
    pub fn find(headers: &PeHeaders<'_>) -> Option<Self> {
        let named = |name| headers.sections().find(|section| section.name == name);
        Some(Self {
            metadata: named(IMPORT_METADATA_SECTION)?,
            slots: named(RESOLVED_SLOTS_SECTION),
            size_of_image: headers.optional_header().size_of_image,
        })
    }
}

/// The fields of the extension header that locate its parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtensionHeader {
    /// Number of import entries.
    pub imports: u32,
    /// RVA of the entry array.
    pub entries: u32,
    /// RVA of the name block: NUL-terminated 16-bit units, UTF-16 for module names and one
    /// unit per byte for symbol names.
    pub names: u32,
    /// RVA of the TLS directory the packer wrote, or zero.
    pub tls: u32,
    /// RVA of the relocation table the packer wrote, or zero.
    pub reloc: u32,
    /// Length of that relocation table.
    pub reloc_size: u32,
}

impl ExtensionHeader {
    /// The header as the packer writes it: the magic, this version, and zero flags and
    /// reserved word around the fields.
    #[must_use]
    pub fn encode(&self) -> [u8; HEADER_SIZE] {
        let words = [
            EXTENSION_VERSION,
            0,
            self.imports,
            self.entries,
            self.names,
            self.tls,
            self.reloc,
            self.reloc_size,
            0,
        ];
        let mut encoded = EXTENSION_MAGIC
            .into_iter()
            .chain(words.into_iter().flat_map(u32::to_le_bytes));
        array::from_fn(|_| encoded.next().unwrap_or(0))
    }

    /// Where its parts lie is checked by the caller.
    fn decode(bytes: &[u8]) -> Result<Self, ExtensionError> {
        let (magic, words) = bytes
            .first_chunk::<HEADER_SIZE>()
            .and_then(|header| header.split_first_chunk::<8>())
            .ok_or(ExtensionError::Truncated)?;
        let words = words
            .as_chunks::<4>()
            .0
            .as_array::<9>()
            .ok_or(ExtensionError::Truncated)?;
        let [
            version,
            flags,
            imports,
            entries,
            names,
            tls,
            reloc,
            reloc_size,
            reserved,
        ] = words.map(u32::from_le_bytes);
        if *magic != EXTENSION_MAGIC {
            return Err(ExtensionError::Magic);
        }
        if version != EXTENSION_VERSION {
            return Err(ExtensionError::Version(version));
        }
        if flags != 0 {
            return Err(ExtensionError::Flags(flags));
        }
        if reserved != 0 {
            return Err(ExtensionError::Reserved(reserved));
        }
        if imports > MAX_IMPORTS {
            return Err(ExtensionError::TooManyImports(imports));
        }
        Ok(Self {
            imports,
            entries,
            names,
            tls,
            reloc,
            reloc_size,
        })
    }
}

/// One `.vlmnt` import entry as stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImportEntry {
    /// RVA of the IAT slot the entry uses.
    pub iat_rva: u32,
    /// RVA of the 8-byte resolved slot in `.vlmnd`.
    pub resolved_slot_rva: u32,
    /// RVA of the UTF-16 module name in the name block.
    pub module_name_rva: u32,
    /// RVA of the symbol name in the name block, or zero for an import by ordinal.
    pub symbol_name_rva: u32,
    /// The ordinal of an import by ordinal; zero for an import by name.
    pub ordinal: u16,
    /// The hint of an import by name; zero for an import by ordinal.
    pub hint: u16,
}

impl ImportEntry {
    /// The entry as the packer writes it, with zero reserved bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; ENTRY_SIZE] {
        let mut encoded = [
            self.iat_rva,
            self.resolved_slot_rva,
            self.module_name_rva,
            self.symbol_name_rva,
        ]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .chain(self.ordinal.to_le_bytes())
        .chain(self.hint.to_le_bytes());
        array::from_fn(|_| encoded.next().unwrap_or(0))
    }

    fn decode(entry: [u8; ENTRY_SIZE]) -> Result<Self, EntryProblem> {
        let [i0, i1, i2, i3, s0, s1, s2, s3, m0, m1, m2, m3, rest @ ..] = entry;
        let [n0, n1, n2, n3, o0, o1, h0, h1, reserved @ ..] = rest;
        if reserved != [0; 4] {
            return Err(EntryProblem::Reserved);
        }
        Ok(Self {
            iat_rva: u32::from_le_bytes([i0, i1, i2, i3]),
            resolved_slot_rva: u32::from_le_bytes([s0, s1, s2, s3]),
            module_name_rva: u32::from_le_bytes([m0, m1, m2, m3]),
            symbol_name_rva: u32::from_le_bytes([n0, n1, n2, n3]),
            ordinal: u16::from_le_bytes([o0, o1]),
            hint: u16::from_le_bytes([h0, h1]),
        })
    }
}

/// One import the entry no longer imports from Windows, as `.vlmnt` records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectedImport {
    /// The DLL name as the entry's import descriptor spelled it.
    pub module: String,
    /// The export the import resolves to.
    pub symbol: RedirectedSymbol,
    /// RVA of the IAT slot the entry uses.
    pub iat_rva: u32,
    /// RVA of the 8-byte resolved slot in `.vlmnd`.
    pub resolved_slot_rva: u32,
}

/// The export a redirected import resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectedSymbol {
    /// By name.
    Name {
        /// The name's bytes, which the loader compares without decoding them.
        name: Vec<u8>,
        /// The index in the provider's name table that the loader compares first.
        hint: u16,
    },
    /// By ordinal.
    Ordinal(u16),
}

impl fmt::Display for RedirectedSymbol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name { name, .. } => f.write_str(&String::from_utf8_lossy(name)),
            Self::Ordinal(ordinal) => write!(f, "#{ordinal}"),
        }
    }
}

/// A `.vlmnt` extension whose header and ranges are checked. [`Self::imports`] checks each
/// entry as it reads it.
#[derive(Debug, Clone, Copy)]
pub struct ImportExtension<'a> {
    sections: ExtensionSections,
    content: &'a [u8],
    header: ExtensionHeader,
    entries: &'a [[u8; ENTRY_SIZE]],
}

impl<'a> ImportExtension<'a> {
    /// Checks the extension in `section`, the bytes of `.vlmnt` from its start. Only its
    /// first [`SectionHeader::file_backed_size`] bytes are read.
    ///
    /// # Errors
    ///
    /// [`ExtensionError`] for a truncated section, a header this version does not define,
    /// or a part that leaves the section.
    pub fn parse(sections: ExtensionSections, section: &'a [u8]) -> Result<Self, ExtensionError> {
        let len = usize::try_from(sections.metadata.file_backed_size())
            .map_err(|_| ExtensionError::Truncated)?;
        let content = section.get(..len).ok_or(ExtensionError::Truncated)?;
        let header = ExtensionHeader::decode(content)?;
        let mut extension = Self {
            sections,
            content,
            header,
            entries: &[],
        };
        extension.entries = header
            .imports
            .checked_mul(IMPORT_ENTRY_LEN)
            .and_then(|len| extension.range(header.entries, len))
            .and_then(|range| content.get(range))
            .ok_or(ExtensionError::EntryArray)?
            .as_chunks()
            .0;
        extension
            .range(header.names, 2)
            .ok_or(ExtensionError::Names)?;
        if header.tls != 0 {
            extension
                .range(header.tls, TLS_DIRECTORY_LEN)
                .ok_or(ExtensionError::TlsDirectory)?;
        }
        let relocations = if header.reloc == 0 {
            header.reloc_size == 0
        } else {
            extension.range(header.reloc, header.reloc_size).is_some()
        };
        if !relocations {
            return Err(ExtensionError::Relocations);
        }
        if header.imports != 0 && sections.slots.is_none() {
            return Err(ExtensionError::MissingSlotSection);
        }
        Ok(extension)
    }

    #[must_use]
    pub(crate) const fn header(&self) -> ExtensionHeader {
        self.header
    }

    /// The imports in table order, each checked as it is read.
    pub fn imports(
        &self,
    ) -> impl Iterator<Item = Result<RedirectedImport, ExtensionError>> + use<'a> {
        let extension = *self;
        self.entries.iter().zip(0..).map(move |(entry, index)| {
            extension
                .import(*entry)
                .map_err(|problem| ExtensionError::Entry { index, problem })
        })
    }

    fn import(&self, entry: [u8; ENTRY_SIZE]) -> Result<RedirectedImport, EntryProblem> {
        let ImportEntry {
            iat_rva,
            resolved_slot_rva,
            module_name_rva: module_rva,
            symbol_name_rva: symbol_rva,
            ordinal,
            hint,
        } = ImportEntry::decode(entry)?;
        let image = 0..self.sections.size_of_image;
        if iat_rva == 0 || !slot_in(iat_rva, &image) {
            return Err(EntryProblem::IatSlot);
        }
        let slots = self.sections.slots.map_or(0..0, |section| {
            let end = section
                .virtual_address
                .saturating_add(section.virtual_extent());
            section.virtual_address..end.min(image.end)
        });
        if !slot_in(resolved_slot_rva, &slots) {
            return Err(EntryProblem::ResolvedSlot);
        }
        let module = self
            .name(module_rva)
            .and_then(|name| {
                char::decode_utf16(name.iter().map(|&unit| u16::from_le_bytes(unit)))
                    .collect::<Result<String, _>>()
                    .map_err(|_| NameProblem::NotUtf16)
            })
            .map_err(EntryProblem::ModuleName)?;
        let symbol = if symbol_rva == 0 {
            RedirectedSymbol::Ordinal(ordinal)
        } else {
            let name = self.name(symbol_rva).map_err(EntryProblem::SymbolName)?;
            if name.iter().any(|&[_, high]| high != 0) {
                return Err(EntryProblem::SymbolName(NameProblem::WideUnit));
            }
            RedirectedSymbol::Name {
                name: name.iter().map(|&[low, _]| low).collect(),
                hint,
            }
        };
        Ok(RedirectedImport {
            module,
            symbol,
            iat_rva,
            resolved_slot_rva,
        })
    }

    fn name(&self, rva: u32) -> Result<&'a [[u8; 2]], NameProblem> {
        if rva < self.header.names {
            return Err(NameProblem::OutOfBounds);
        }
        let start = self.range(rva, 2).ok_or(NameProblem::OutOfBounds)?.start;
        let units = self
            .content
            .get(start..)
            .ok_or(NameProblem::OutOfBounds)?
            .as_chunks()
            .0;
        let len = units
            .iter()
            .position(|&unit| unit == [0, 0])
            .ok_or(NameProblem::Unterminated)?;
        let (name, _) = units.split_at(len);
        if name.is_empty() {
            return Err(NameProblem::Empty);
        }
        Ok(name)
    }

    fn range(&self, rva: u32, len: u32) -> Option<Range<usize>> {
        let start = rva.checked_sub(self.sections.metadata.virtual_address)?;
        let start = usize::try_from(start).ok()?;
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        (end <= self.content.len()).then_some(start..end)
    }
}

fn slot_in(rva: u32, within: &Range<u32>) -> bool {
    rva.is_multiple_of(SLOT_LEN)
        && rva >= within.start
        && rva
            .checked_add(SLOT_LEN)
            .is_some_and(|end| end <= within.end)
}

/// Why a `.vlmnt` extension is malformed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtensionError {
    /// The section is shorter than its file-backed size or than the header.
    Truncated,
    /// The magic is not `VLMNIMP1`.
    Magic,
    /// The version is not [`EXTENSION_VERSION`].
    Version(u32),
    /// The flags, which this version does not define, are not zero.
    Flags(u32),
    /// The reserved word is not zero.
    Reserved(u32),
    /// More imports than [`MAX_IMPORTS`].
    TooManyImports(u32),
    /// The entry array leaves the section.
    EntryArray,
    /// The name block leaves the section.
    Names,
    /// The TLS directory leaves the section.
    TlsDirectory,
    /// The relocation table leaves the section, or has a size but no RVA.
    Relocations,
    /// The extension has imports but the image has no `.vlmnd`.
    MissingSlotSection,
    /// An import entry is malformed.
    Entry {
        /// The entry's position in the table.
        index: u32,
        /// What is wrong with it.
        problem: EntryProblem,
    },
}

/// What is wrong with one import entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryProblem {
    /// Its reserved bytes are not zero.
    Reserved,
    /// Its IAT slot is zero, misaligned or outside the image.
    IatSlot,
    /// Its resolved slot is misaligned or outside `.vlmnd`.
    ResolvedSlot,
    /// Its module name is unusable.
    ModuleName(NameProblem),
    /// Its symbol name is unusable.
    SymbolName(NameProblem),
}

/// What is wrong with a name in the name block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameProblem {
    /// Its RVA lies before the name block or outside the section.
    OutOfBounds,
    /// It has no terminator inside the section.
    Unterminated,
    /// It is empty.
    Empty,
    /// It is not valid UTF-16.
    NotUtf16,
    /// A symbol name has a unit above 0xFF, which no byte encodes.
    WideUnit,
}

impl fmt::Display for ExtensionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("the .vlmnt section is shorter than its extension"),
            Self::Magic => f.write_str("the .vlmnt extension magic is not VLMNIMP1"),
            Self::Version(version) => {
                write!(f, "the .vlmnt extension version {version} is not supported")
            }
            Self::Flags(flags) => write!(
                f,
                "the .vlmnt extension flags {flags:#x} are not defined by version 1"
            ),
            Self::Reserved(value) => write!(
                f,
                "the .vlmnt extension reserved word is {value:#x}, not zero"
            ),
            Self::TooManyImports(count) => write!(
                f,
                "the .vlmnt extension declares {count} imports, more than {MAX_IMPORTS}"
            ),
            Self::EntryArray => f.write_str("the .vlmnt import entry array leaves the section"),
            Self::Names => f.write_str("the .vlmnt name block leaves the section"),
            Self::TlsDirectory => f.write_str("the .vlmnt TLS directory leaves the section"),
            Self::Relocations => f.write_str(
                "the .vlmnt relocation table leaves the section, or has a size but no RVA",
            ),
            Self::MissingSlotSection => {
                f.write_str("the .vlmnt extension has imports but the image has no .vlmnd")
            }
            Self::Entry { index, problem } => write!(f, "entry import {index}: {problem}"),
        }
    }
}

impl fmt::Display for EntryProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reserved => f.write_str("its reserved bytes are not zero"),
            Self::IatSlot => f.write_str("its IAT slot is zero, misaligned or outside the image"),
            Self::ResolvedSlot => f.write_str("its resolved slot is misaligned or outside .vlmnd"),
            Self::ModuleName(problem) => write!(f, "its module name {problem}"),
            Self::SymbolName(problem) => write!(f, "its symbol name {problem}"),
        }
    }
}

impl fmt::Display for NameProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OutOfBounds => "lies outside the name block",
            Self::Unterminated => "has no terminator",
            Self::Empty => "is empty",
            Self::NotUtf16 => "is not valid UTF-16",
            Self::WideUnit => "has a unit above 0xFF",
        })
    }
}

impl Error for ExtensionError {}

#[cfg(test)]
mod tests {
    use velamen_pe::SectionCharacteristics;

    use super::*;

    const METADATA_RVA: u32 = 0x1000;
    const SLOTS_RVA: u32 = 0x2000;
    const ENTRY: usize = 0x40;
    const MODULE: usize = 0x60;
    const SYMBOL: usize = 0x7A;

    type Patch = fn(&mut Vec<u8>);

    fn section(name: [u8; 8], virtual_address: u32, size: u32) -> SectionHeader {
        SectionHeader {
            name,
            virtual_size: size,
            virtual_address,
            size_of_raw_data: size,
            pointer_to_raw_data: 0,
            pointer_to_relocations: 0,
            pointer_to_linenumbers: 0,
            number_of_relocations: 0,
            number_of_linenumbers: 0,
            characteristics: SectionCharacteristics(0),
        }
    }

    fn sections() -> ExtensionSections {
        ExtensionSections {
            metadata: section(IMPORT_METADATA_SECTION, METADATA_RVA, 0x200),
            slots: Some(section(RESOLVED_SLOTS_SECTION, SLOTS_RVA, 0x100)),
            size_of_image: 0x3000,
        }
    }

    fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_units(bytes: &mut [u8], at: usize, units: &[u16]) {
        for (index, unit) in units.iter().chain(&[0]).enumerate() {
            bytes[at + 2 * index..at + 2 * index + 2].copy_from_slice(&unit.to_le_bytes());
        }
    }

    fn rva(offset: usize) -> u32 {
        METADATA_RVA + u32::try_from(offset).unwrap()
    }

    fn header() -> ExtensionHeader {
        ExtensionHeader {
            imports: 1,
            entries: rva(ENTRY),
            names: rva(MODULE),
            tls: 0,
            reloc: 0,
            reloc_size: 0,
        }
    }

    fn import() -> ImportEntry {
        ImportEntry {
            iat_rva: 0x800,
            resolved_slot_rva: SLOTS_RVA,
            module_name_rva: rva(MODULE),
            symbol_name_rva: rva(SYMBOL),
            ordinal: 0,
            hint: 3,
        }
    }

    fn content() -> Vec<u8> {
        let mut bytes = vec![0; 0x200];
        bytes[..HEADER_SIZE].copy_from_slice(&header().encode());
        bytes[ENTRY..ENTRY + ENTRY_SIZE].copy_from_slice(&import().encode());
        let module = "provider.dll".encode_utf16().collect::<Vec<_>>();
        put_units(&mut bytes, MODULE, &module);
        put_units(
            &mut bytes,
            SYMBOL,
            &"answer".encode_utf16().collect::<Vec<_>>(),
        );
        bytes
    }

    fn decode(
        sections: ExtensionSections,
        bytes: &[u8],
    ) -> Result<Vec<RedirectedImport>, ExtensionError> {
        ImportExtension::parse(sections, bytes)?.imports().collect()
    }

    #[test]
    fn the_encoders_write_what_the_decoder_reads() {
        assert_eq!(ExtensionHeader::decode(&header().encode()), Ok(header()));
        let by_ordinal = ImportEntry {
            symbol_name_rva: 0,
            ordinal: 7,
            hint: 0,
            ..import()
        };
        for entry in [import(), by_ordinal] {
            assert_eq!(ImportEntry::decode(entry.encode()), Ok(entry));
        }
    }

    #[test]
    fn a_valid_extension_decodes() {
        let imports = decode(sections(), &content()).expect("the extension decodes");
        assert_eq!(
            imports,
            [RedirectedImport {
                module: "provider.dll".to_owned(),
                symbol: RedirectedSymbol::Name {
                    name: b"answer".to_vec(),
                    hint: 3
                },
                iat_rva: 0x800,
                resolved_slot_rva: SLOTS_RVA,
            }]
        );
    }

    #[test]
    fn a_symbol_name_holds_any_bytes() {
        let mut bytes = content();
        put_units(&mut bytes, SYMBOL, &[0xFF, 0xC3, 0xA9]);
        let imports = decode(sections(), &bytes).expect("the extension decodes");
        assert_eq!(
            imports[0].symbol,
            RedirectedSymbol::Name {
                name: vec![0xFF, 0xC3, 0xA9],
                hint: 3
            }
        );
    }

    /// Ordinal 0 is the first export of a directory whose `Base` is 0.
    #[test]
    fn an_import_of_ordinal_0_decodes() {
        let mut bytes = content();
        put_u32(&mut bytes, ENTRY + 12, 0);
        let imports = decode(sections(), &bytes).expect("the extension decodes");
        assert_eq!(imports[0].symbol, RedirectedSymbol::Ordinal(0));
    }

    #[test]
    fn header_errors_are_reported() {
        let cases: [(&str, Patch, ExtensionError); 13] = [
            (
                "short",
                |bytes| bytes.truncate(0x100),
                ExtensionError::Truncated,
            ),
            ("magic", |bytes| bytes[0] = b'X', ExtensionError::Magic),
            (
                "version",
                |bytes| put_u32(bytes, 8, 2),
                ExtensionError::Version(2),
            ),
            (
                "flags",
                |bytes| put_u32(bytes, 12, 1),
                ExtensionError::Flags(1),
            ),
            (
                "reserved",
                |bytes| put_u32(bytes, 40, 1),
                ExtensionError::Reserved(1),
            ),
            (
                "count",
                |bytes| put_u32(bytes, 16, MAX_IMPORTS + 1),
                ExtensionError::TooManyImports(MAX_IMPORTS + 1),
            ),
            (
                "entries",
                |bytes| put_u32(bytes, 20, rva(0x200 - 8)),
                ExtensionError::EntryArray,
            ),
            (
                "names",
                |bytes| put_u32(bytes, 24, rva(0x200)),
                ExtensionError::Names,
            ),
            (
                "no names without imports",
                |bytes| {
                    put_u32(bytes, 16, 0);
                    put_u32(bytes, 24, 0);
                },
                ExtensionError::Names,
            ),
            (
                "tls",
                |bytes| put_u32(bytes, 28, rva(0x200 - 4)),
                ExtensionError::TlsDirectory,
            ),
            (
                "relocations",
                |bytes| {
                    put_u32(bytes, 32, rva(0x200 - 4));
                    put_u32(bytes, 36, 8);
                },
                ExtensionError::Relocations,
            ),
            (
                "relocation size without table",
                |bytes| put_u32(bytes, 36, 8),
                ExtensionError::Relocations,
            ),
            (
                "entries before the section",
                |bytes| put_u32(bytes, 20, METADATA_RVA - 4),
                ExtensionError::EntryArray,
            ),
        ];
        for (name, patch, expected) in cases {
            let mut bytes = content();
            patch(&mut bytes);
            assert_eq!(
                decode(sections(), &bytes).expect_err(name),
                expected,
                "{name}"
            );
        }

        let mut without_slots = sections();
        without_slots.slots = None;
        assert_eq!(
            decode(without_slots, &content()).expect_err("no .vlmnd"),
            ExtensionError::MissingSlotSection
        );
    }

    #[test]
    fn entry_errors_are_reported() {
        let cases: [(&str, Patch, EntryProblem); 11] = [
            (
                "reserved",
                |bytes| bytes[ENTRY + 23] = 1,
                EntryProblem::Reserved,
            ),
            (
                "iat zero",
                |bytes| put_u32(bytes, ENTRY, 0),
                EntryProblem::IatSlot,
            ),
            (
                "iat alignment",
                |bytes| put_u32(bytes, ENTRY, 0x804),
                EntryProblem::IatSlot,
            ),
            (
                "iat image",
                |bytes| put_u32(bytes, ENTRY, 0x3000),
                EntryProblem::IatSlot,
            ),
            (
                "resolved outside .vlmnd",
                |bytes| put_u32(bytes, ENTRY + 4, SLOTS_RVA + 0x100),
                EntryProblem::ResolvedSlot,
            ),
            (
                "resolved alignment",
                |bytes| put_u32(bytes, ENTRY + 4, SLOTS_RVA + 4),
                EntryProblem::ResolvedSlot,
            ),
            (
                "module before the names",
                |bytes| put_u32(bytes, ENTRY + 8, rva(ENTRY)),
                EntryProblem::ModuleName(NameProblem::OutOfBounds),
            ),
            (
                "module unterminated",
                |bytes| {
                    put_u32(bytes, ENTRY + 8, rva(0x200 - 2));
                    bytes[0x200 - 2] = b'A';
                },
                EntryProblem::ModuleName(NameProblem::Unterminated),
            ),
            (
                "module empty",
                |bytes| put_u32(bytes, ENTRY + 8, rva(0x100)),
                EntryProblem::ModuleName(NameProblem::Empty),
            ),
            (
                "module not UTF-16",
                |bytes| put_units(bytes, MODULE, &[0xD800]),
                EntryProblem::ModuleName(NameProblem::NotUtf16),
            ),
            (
                "symbol unit above a byte",
                |bytes| put_units(bytes, SYMBOL, &[0x0100]),
                EntryProblem::SymbolName(NameProblem::WideUnit),
            ),
        ];
        for (name, patch, problem) in cases {
            let mut bytes = content();
            patch(&mut bytes);
            assert_eq!(
                decode(sections(), &bytes).expect_err(name),
                ExtensionError::Entry { index: 0, problem },
                "{name}"
            );
        }
    }

    #[test]
    fn names_end_with_the_file_backed_bytes() {
        let mut sections = sections();
        sections.metadata.size_of_raw_data = 0x80;
        assert_eq!(
            decode(sections, &content()).expect_err("the symbol crosses the raw data"),
            ExtensionError::Entry {
                index: 0,
                problem: EntryProblem::SymbolName(NameProblem::Unterminated),
            }
        );
    }

    #[test]
    fn a_long_name_is_accepted() {
        let mut bytes = content();
        bytes.resize(0x1000, 0);
        let mut sections = sections();
        sections.metadata.virtual_size = 0x1000;
        sections.metadata.size_of_raw_data = 0x1000;
        let long = vec![u16::from(b'a'); 1500];
        put_units(&mut bytes, 0x200, &long);
        put_u32(&mut bytes, ENTRY + 12, rva(0x200));
        let imports = decode(sections, &bytes).expect("a long symbol name decodes");
        assert_eq!(
            imports[0].symbol,
            RedirectedSymbol::Name {
                name: vec![b'a'; 1500],
                hint: 3
            }
        );
    }
}
