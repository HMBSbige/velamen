//! Encoders for what a tool writes into an image, and the file offsets of the header fields it
//! patches in place.

use std::collections::BTreeMap;
use std::ops::Range;
use std::{array, iter};

use crate::clr::CliHeader;
use crate::error::{ErrorKind, PeError, Result, Structure};
use crate::headers::{
    DataDirectory, DirectoryIndex, FileHeader, OptionalHeader, OptionalHeaderKind, SectionHeader,
};
use crate::image::{DOS_MAGIC, E_LFANEW, HeaderOffsets, PAGE_SIZE, PeHeaders};
use crate::relocs::{BLOCK_HEADER_SIZE, BaseRelocation, RelocationKind};

/// Bytes summed before the checksum is folded: an even length, so every block of a piece
/// starts at the piece's parity, and few enough words that their sum fits in 32 bits.
const CHECKSUM_BLOCK_LEN: usize = 1 << 17;

impl FileHeader {
    /// The header as the NT headers store it after their signature.
    #[must_use]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        filled(
            self.machine
                .0
                .to_le_bytes()
                .into_iter()
                .chain(self.number_of_sections.to_le_bytes())
                .chain(self.time_date_stamp.to_le_bytes())
                .chain(self.pointer_to_symbol_table.to_le_bytes())
                .chain(self.number_of_symbols.to_le_bytes())
                .chain(self.size_of_optional_header.to_le_bytes())
                .chain(self.characteristics.0.to_le_bytes()),
        )
    }
}

impl OptionalHeader {
    /// The header without its data directories: [`Self::PE32_FIXED_SIZE`] or
    /// [`Self::PE32_PLUS_FIXED_SIZE`] bytes. PE32 stores
    /// `ImageBase` and the stack and heap sizes in 32 bits, which keep the low ones.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let plus = self.kind == OptionalHeaderKind::Pe32Plus;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "PE32 stores the field in 32 bits"
        )]
        let address = |out: &mut Vec<u8>, value: u64| {
            if plus {
                out.extend(value.to_le_bytes());
            } else {
                out.extend((value as u32).to_le_bytes());
            }
        };
        let mut out = Vec::with_capacity(self.fixed_size());
        out.extend(if plus { 0x20B_u16 } else { 0x10B }.to_le_bytes());
        out.extend([self.linker_version.0, self.linker_version.1]);
        for value in [
            self.size_of_code,
            self.size_of_initialized_data,
            self.size_of_uninitialized_data,
            self.address_of_entry_point,
            self.base_of_code,
        ] {
            out.extend(value.to_le_bytes());
        }
        if !plus {
            out.extend(self.base_of_data.unwrap_or(0).to_le_bytes());
        }
        address(&mut out, self.image_base);
        out.extend(self.section_alignment.to_le_bytes());
        out.extend(self.file_alignment.to_le_bytes());
        for (major, minor) in [
            self.operating_system_version,
            self.image_version,
            self.subsystem_version,
        ] {
            out.extend(major.to_le_bytes());
            out.extend(minor.to_le_bytes());
        }
        for value in [
            self.win32_version_value,
            self.size_of_image,
            self.size_of_headers,
            self.check_sum,
        ] {
            out.extend(value.to_le_bytes());
        }
        out.extend(self.subsystem.0.to_le_bytes());
        out.extend(self.dll_characteristics.0.to_le_bytes());
        for value in [
            self.size_of_stack_reserve,
            self.size_of_stack_commit,
            self.size_of_heap_reserve,
            self.size_of_heap_commit,
        ] {
            address(&mut out, value);
        }
        out.extend(self.loader_flags.to_le_bytes());
        out.extend(self.number_of_rva_and_sizes.to_le_bytes());
        out
    }
}

impl SectionHeader {
    /// The header as the section table stores it.
    #[must_use]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        filled(
            self.name
                .into_iter()
                .chain(self.virtual_size.to_le_bytes())
                .chain(self.virtual_address.to_le_bytes())
                .chain(self.size_of_raw_data.to_le_bytes())
                .chain(self.pointer_to_raw_data.to_le_bytes())
                .chain(self.pointer_to_relocations.to_le_bytes())
                .chain(self.pointer_to_linenumbers.to_le_bytes())
                .chain(self.number_of_relocations.to_le_bytes())
                .chain(self.number_of_linenumbers.to_le_bytes())
                .chain(self.characteristics.0.to_le_bytes()),
        )
    }
}

impl DataDirectory {
    /// The entry as the data directory array stores it.
    #[must_use]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        filled(
            self.virtual_address
                .to_le_bytes()
                .into_iter()
                .chain(self.size.to_le_bytes()),
        )
    }
}

impl CliHeader {
    /// The header as the `ClrRuntime` directory points at it.
    #[must_use]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        let (major, minor) = self.runtime_version;
        filled(
            self.cb
                .to_le_bytes()
                .into_iter()
                .chain(major.to_le_bytes())
                .chain(minor.to_le_bytes())
                .chain(self.metadata.encode())
                .chain(self.flags.0.to_le_bytes())
                .chain(self.entry_point.to_le_bytes())
                .chain(self.resources.encode())
                .chain(self.strong_name_signature.encode())
                .chain(self.code_manager_table.encode())
                .chain(self.vtable_fixups.encode())
                .chain(self.export_address_table_jumps.encode())
                .chain(self.managed_native_header.encode()),
        )
    }
}

/// A DOS header without a DOS program, whose `e_lfanew` is `nt_headers`.
#[must_use]
pub fn dos_header(nt_headers: u32) -> [u8; PeHeaders::DOS_HEADER_LEN] {
    filled(
        DOS_MAGIC
            .to_le_bytes()
            .into_iter()
            .chain(iter::repeat_n(0, E_LFANEW - size_of::<u16>()))
            .chain(nt_headers.to_le_bytes()),
    )
}

impl HeaderOffsets {
    /// `NumberOfSections` in the file header.
    #[must_use]
    pub const fn number_of_sections(&self) -> usize {
        self.file_header + FileHeader::NUMBER_OF_SECTIONS
    }

    /// `Characteristics` in the file header.
    #[must_use]
    pub const fn characteristics(&self) -> usize {
        self.file_header + FileHeader::CHARACTERISTICS
    }

    /// `SizeOfCode` in the optional header.
    #[must_use]
    pub const fn size_of_code(&self) -> usize {
        self.optional_header + OptionalHeader::SIZE_OF_CODE
    }

    /// `SizeOfInitializedData` in the optional header.
    #[must_use]
    pub const fn size_of_initialized_data(&self) -> usize {
        self.optional_header + OptionalHeader::SIZE_OF_INITIALIZED_DATA
    }

    /// `AddressOfEntryPoint` in the optional header.
    #[must_use]
    pub const fn address_of_entry_point(&self) -> usize {
        self.optional_header + OptionalHeader::ADDRESS_OF_ENTRY_POINT
    }

    /// `ImageBase` in an optional header of `kind`.
    #[must_use]
    pub const fn image_base(&self, kind: OptionalHeaderKind) -> usize {
        self.optional_header + OptionalHeader::image_base_offset(kind)
    }

    /// `SizeOfImage` in the optional header.
    #[must_use]
    pub const fn size_of_image(&self) -> usize {
        self.optional_header + OptionalHeader::SIZE_OF_IMAGE
    }

    /// `SizeOfHeaders` in the optional header.
    #[must_use]
    pub const fn size_of_headers(&self) -> usize {
        self.optional_header + OptionalHeader::SIZE_OF_HEADERS
    }

    /// `CheckSum` in the optional header.
    #[must_use]
    pub const fn check_sum(&self) -> usize {
        self.optional_header + OptionalHeader::CHECK_SUM
    }

    /// `DllCharacteristics` in the optional header.
    #[must_use]
    pub const fn dll_characteristics(&self) -> usize {
        self.optional_header + OptionalHeader::DLL_CHARACTERISTICS
    }

    /// `LoaderFlags` in the optional header.
    #[must_use]
    pub const fn loader_flags(&self) -> usize {
        self.number_of_rva_and_sizes() - size_of::<u32>()
    }

    /// `NumberOfRvaAndSizes` in the optional header.
    #[must_use]
    pub const fn number_of_rva_and_sizes(&self) -> usize {
        self.data_directories - size_of::<u32>()
    }

    /// The data directory entry `index`; the optional header holds it only when
    /// `NumberOfRvaAndSizes` is above the index.
    #[must_use]
    pub const fn data_directory(&self, index: DirectoryIndex) -> usize {
        self.data_directories + index as usize * DataDirectory::SIZE
    }

    /// The section header at `index` in the section table; at or past `NumberOfSections`
    /// it is a slot after the table.
    #[must_use]
    pub const fn section_header(&self, index: u16) -> usize {
        self.section_table + index as usize * SectionHeader::SIZE
    }
}

/// A base relocation table being built. Blocks follow in page order; within a block entries are
/// sorted stably by offset and type, and an odd count is padded with
/// [`RelocationKind::ABSOLUTE`] so every block size is a multiple of four.
#[derive(Debug, Clone, Default)]
pub struct RelocationTable {
    pages: BTreeMap<u32, Vec<BaseRelocation>>,
}

impl RelocationTable {
    /// An empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `relocation`.
    ///
    /// # Errors
    ///
    /// Returns an error tagged [`Structure::BaseRelocations`] when the type does not fit in
    /// four bits, or when the relocation has a low half but is not
    /// [`RelocationKind::HIGHADJ`], or the reverse.
    pub fn push(&mut self, relocation: BaseRelocation) -> Result<()> {
        let RelocationKind(kind) = relocation.kind;
        let high_adj = relocation.kind == RelocationKind::HIGHADJ;
        if kind > 0xF || relocation.high_adj_low.is_some() != high_adj {
            return Err(PeError::new(
                Structure::BaseRelocations,
                ErrorKind::InvalidValue(kind.into()),
            ));
        }
        self.pages
            .entry(relocation.rva & !(PAGE_SIZE - 1))
            .or_default()
            .push(relocation);
        Ok(())
    }

    /// The length of the table [`Self::encode`] returns, in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pages.values().map(|entries| block_len(entries)).sum()
    }

    /// Whether no relocation was added.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pages.is_empty()
    }

    /// The table, [`Self::len`] bytes.
    ///
    /// # Errors
    ///
    /// Returns an error tagged [`Structure::BaseRelocations`] when a block is too large for
    /// its 32-bit size.
    pub fn encode(mut self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.len());
        for (page, entries) in &mut self.pages {
            entries.sort_by_key(|entry| (entry.rva & (PAGE_SIZE - 1), entry.kind.0));
            let size = u32::try_from(block_len(entries))
                .map_err(|_| PeError::new(Structure::BaseRelocations, ErrorKind::Overflow))?;
            out.extend_from_slice(&page.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            let start = out.len();
            for entry in entries.iter() {
                let [low, high, ..] = entry.rva.to_le_bytes();
                // `push` keeps the type within four bits.
                let word =
                    (u16::from(entry.kind.0) << 12) | (u16::from_le_bytes([low, high]) & 0x0FFF);
                out.extend_from_slice(&word.to_le_bytes());
                if let Some(low) = entry.high_adj_low {
                    out.extend_from_slice(&low.to_le_bytes());
                }
            }
            if !(out.len() - start).is_multiple_of(4) {
                out.extend_from_slice(&0_u16.to_le_bytes());
            }
        }
        Ok(out)
    }
}

fn block_len(entries: &[BaseRelocation]) -> usize {
    let words: usize = entries
        .iter()
        .map(|entry| 1 + usize::from(entry.high_adj_low.is_some()))
        .sum();
    BLOCK_HEADER_SIZE + 2 * words.next_multiple_of(2)
}

/// The fields of an x64 TLS directory (`IMAGE_TLS_DIRECTORY64`) to encode; the addresses
/// are VAs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsDirectory64 {
    /// `StartAddressOfRawData`.
    pub start_address_of_raw_data: u64,
    /// `EndAddressOfRawData`.
    pub end_address_of_raw_data: u64,
    /// `AddressOfIndex`.
    pub address_of_index: u64,
    /// `AddressOfCallBacks`.
    pub address_of_callbacks: u64,
    /// `SizeOfZeroFill`.
    pub size_of_zero_fill: u32,
    /// `Characteristics`.
    pub characteristics: u32,
}

impl TlsDirectory64 {
    /// Size of `IMAGE_TLS_DIRECTORY64` in bytes.
    pub const SIZE: usize = 40;

    /// The four addresses with their offsets in the directory: the values a relocation
    /// must fix up when they are not zero.
    #[must_use]
    pub const fn addresses(&self) -> [(u32, u64); 4] {
        [
            (0, self.start_address_of_raw_data),
            (8, self.end_address_of_raw_data),
            (16, self.address_of_index),
            (24, self.address_of_callbacks),
        ]
    }

    /// The directory as stored.
    #[must_use]
    pub fn encode(&self) -> [u8; Self::SIZE] {
        filled(
            self.addresses()
                .into_iter()
                .flat_map(|(_, address)| address.to_le_bytes())
                .chain(self.size_of_zero_fill.to_le_bytes())
                .chain(self.characteristics.to_le_bytes()),
        )
    }
}

/// The image checksum (`CheckSumMappedFile`) of a file fed in consecutive pieces of any
/// size: the 16-bit one's-complement sum of the file's little-endian words, with the four
/// bytes of the `CheckSum` field taken as zero and an odd last byte padded with zero, plus
/// the file length.
#[derive(Debug, Clone)]
pub struct Checksum {
    field: Range<u64>,
    /// File offset of the next byte.
    position: u64,
    /// The sum so far, folded to 16 bits: congruent to the one's-complement sum modulo
    /// `0xFFFF`, and zero only while every byte summed is.
    sum: u64,
}

impl Checksum {
    /// A checksum of a file whose `CheckSum` field lies at `check_sum_offset`
    /// ([`HeaderOffsets::check_sum`]), before any of its bytes.
    #[must_use]
    pub const fn new(check_sum_offset: u64) -> Self {
        Self {
            field: check_sum_offset..check_sum_offset.saturating_add(4),
            position: 0,
            sum: 0,
        }
    }

    /// Adds the next bytes of the file.
    pub fn update(&mut self, bytes: &[u8]) {
        let start = self.position;
        let end = start + bytes.len() as u64;
        // Both are at most `bytes.len()`.
        let split = |at: u64| usize::try_from(at.clamp(start, end) - start).unwrap_or(bytes.len());
        let (before, after) = (split(self.field.start), split(self.field.end));
        self.add(start, bytes.get(..before).unwrap_or_default());
        self.add(start + after as u64, bytes.get(after..).unwrap_or_default());
        self.position = end;
    }

    /// The checksum of the bytes fed, which make up the whole file.
    #[must_use]
    pub fn finish(&self) -> u32 {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the sum is folded to 16 bits, and CheckSumMappedFile adds the length \
                      modulo 2^32"
        )]
        let (sum, len) = (fold(self.sum) as u32, self.position as u32);
        sum.wrapping_add(len)
    }

    fn add(&mut self, offset: u64, bytes: &[u8]) {
        for block in bytes.chunks(CHECKSUM_BLOCK_LEN) {
            let (words, last) = block.as_chunks::<2>();
            // At most 2^16 words of at most 0xFFFF each.
            let words: u32 = words
                .iter()
                .map(|&word| u32::from(u16::from_le_bytes(word)))
                .sum();
            let mut sum = u64::from(words) + last.first().map_or(0, |&byte| u64::from(byte));
            // At an odd offset each word holds the high byte first: the swapped sum times 256
            // is congruent to the true one modulo 0xFFFF, as 0x10000 is to 1, and zero only
            // when the bytes are.
            if offset % 2 == 1 {
                sum <<= 8;
            }
            self.sum = fold(self.sum + sum);
        }
    }
}

/// Folds `sum` to 16 bits by end-around carry, which keeps it modulo `0xFFFF` and keeps a
/// non-zero sum non-zero.
const fn fold(mut sum: u64) -> u64 {
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum
}

/// The image checksum of `file`, whose `CheckSum` field lies at `check_sum_offset`; see
/// [`Checksum`].
#[must_use]
pub fn checksum(file: &[u8], check_sum_offset: usize) -> u32 {
    let mut checksum = Checksum::new(check_sum_offset as u64);
    checksum.update(file);
    checksum.finish()
}

/// An array of the first `N` of `bytes`, which yield exactly as many.
fn filled<const N: usize>(bytes: impl IntoIterator<Item = u8>) -> [u8; N] {
    let mut bytes = bytes.into_iter();
    array::from_fn(|_| bytes.next().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use velamen_testkit::package::noise;

    use super::*;
    use crate::clr::CliFlags;
    use crate::headers::{
        DllCharacteristics, FileCharacteristics, Machine, SectionCharacteristics, Subsystem,
    };
    use crate::view::View;

    /// The definition, word by word, folding after every word.
    fn reference(data: &[u8], checksum_offset: usize) -> u32 {
        let field = checksum_offset..checksum_offset.saturating_add(4);
        let mut sum: u32 = 0;
        for (index, pair) in data.chunks(2).enumerate() {
            let at = index * 2;
            let byte = |i: usize| {
                if field.contains(&(at + i)) {
                    0
                } else {
                    pair.get(i).copied().unwrap_or(0)
                }
            };
            sum += u32::from(u16::from_le_bytes([byte(0), byte(1)]));
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        sum.wrapping_add(u32::try_from(data.len()).unwrap())
    }

    fn streamed(data: &[u8], checksum_offset: usize, cuts: &[usize]) -> u32 {
        let mut checksum = Checksum::new(checksum_offset as u64);
        let mut start = 0;
        for &cut in cuts.iter().chain([&data.len()]) {
            checksum.update(&data[start..cut]);
            start = cut;
        }
        checksum.finish()
    }

    #[test]
    fn checksum_matches_reference_values() {
        assert_eq!(checksum(&[0; 0x200], 0x40), 0x200);
        // The checksum field is ignored, odd trailing bytes are zero-padded.
        let data = [0xFF; 9];
        let mut cleared = data;
        cleared[4..8].fill(0);
        assert_eq!(checksum(&data, 4), checksum(&cleared, 4));
        // 0xFFFF + 0x0001 folds to 0x0001; plus the length 4.
        assert_eq!(checksum(&[0xFF, 0xFF, 0x01, 0x00], 100), 1 + 4);
        // A non-zero sum congruent to zero is 0xFFFF, not zero.
        assert_eq!(checksum(&[0xFF, 0xFF], 100), 0xFFFF + 2);
    }

    #[test]
    fn pieces_of_any_size_give_the_checksum_of_the_whole() {
        for len in [0, 1, 2, 3, 4, 5, 7, 8, 9, 63, 64, 65, 130, 131] {
            for (seed, data) in [
                (1, noise(len, 0x9E37_79B9_7F4A_7C15)),
                (2, vec![0xFF; len]),
                (3, vec![0; len]),
            ] {
                // The field at both parities, across the start and the end of the file.
                let mut offsets = vec![0, 1, 2, 3, len, len + 1, 1000];
                offsets.extend((1..=4).filter_map(|back| len.checked_sub(back)));
                for checksum_offset in offsets {
                    let expected = reference(&data, checksum_offset);
                    assert_eq!(
                        checksum(&data, checksum_offset),
                        expected,
                        "data {seed}, length {len}, field at {checksum_offset}"
                    );
                    for cut in 0..=len {
                        assert_eq!(streamed(&data, checksum_offset, &[cut]), expected);
                        if cut < len {
                            assert_eq!(streamed(&data, checksum_offset, &[cut, cut + 1]), expected);
                        }
                    }
                    let each: Vec<usize> = (1..len).collect();
                    assert_eq!(streamed(&data, checksum_offset, &each), expected);
                }
            }
        }
    }

    #[test]
    fn long_pieces_fold_in_blocks() {
        let data = noise(3 * CHECKSUM_BLOCK_LEN + 5, 7);
        let ones = vec![0xFF; 2 * CHECKSUM_BLOCK_LEN + 3];
        for (data, checksum_offset) in [
            (&data, 0x1_0001),
            (&data, CHECKSUM_BLOCK_LEN - 2),
            (&data, CHECKSUM_BLOCK_LEN - 1),
            (&ones, CHECKSUM_BLOCK_LEN + 1),
        ] {
            let expected = reference(data, checksum_offset);
            assert_eq!(checksum(data, checksum_offset), expected);
            for cuts in [
                &[1][..],
                &[CHECKSUM_BLOCK_LEN - 1, CHECKSUM_BLOCK_LEN + 2],
                &[3, 0x1_0000 + 3, 2 * CHECKSUM_BLOCK_LEN + 1],
            ] {
                assert_eq!(streamed(data, checksum_offset, cuts), expected);
            }
        }
    }

    #[test]
    fn a_file_header_encodes_every_field_in_place() {
        let header = FileHeader {
            machine: Machine(0x0201),
            number_of_sections: 0x0403,
            time_date_stamp: 0x0807_0605,
            pointer_to_symbol_table: 0x0C0B_0A09,
            number_of_symbols: 0x100F_0E0D,
            size_of_optional_header: 0x1211,
            characteristics: FileCharacteristics(0x1413),
        };
        assert_eq!(header.encode().to_vec(), (1..=0x14_u8).collect::<Vec<_>>());
    }

    #[test]
    fn an_optional_header_reads_back_as_encoded() {
        for (kind, base_of_data, high) in [
            (OptionalHeaderKind::Pe32Plus, None, 1 << 32),
            (OptionalHeaderKind::Pe32, Some(0x3000), 0),
        ] {
            let header = OptionalHeader {
                kind,
                linker_version: (14, 1),
                size_of_code: 0x1001,
                size_of_initialized_data: 0x1002,
                size_of_uninitialized_data: 0x1003,
                address_of_entry_point: 0x1004,
                base_of_code: 0x1005,
                base_of_data,
                image_base: high | 0x40_0000,
                section_alignment: 0x1000,
                file_alignment: 0x200,
                operating_system_version: (6, 1),
                image_version: (2, 3),
                subsystem_version: (6, 2),
                win32_version_value: 0x1006,
                size_of_image: 0x1007,
                size_of_headers: 0x1008,
                check_sum: 0x1009,
                subsystem: Subsystem::WINDOWS_GUI,
                dll_characteristics: DllCharacteristics(0x8160),
                size_of_stack_reserve: high | 0x10_0000,
                size_of_stack_commit: high | 0x1000,
                size_of_heap_reserve: high | 0x20_0000,
                size_of_heap_commit: high | 0x2000,
                loader_flags: 0x100A,
                number_of_rva_and_sizes: 16,
            };
            let bytes = header.encode();
            assert_eq!(bytes.len(), header.fixed_size(), "{kind:?}");
            let view = View::new(&bytes, Structure::OptionalHeader);
            assert_eq!(OptionalHeader::parse(view).unwrap(), header, "{kind:?}");
        }
    }

    #[test]
    fn a_section_header_encodes_every_field_in_place() {
        let header = SectionHeader {
            name: *b".vlmn\0\0\0",
            virtual_size: 0x0403_0201,
            virtual_address: 0x0807_0605,
            size_of_raw_data: 0x0C0B_0A09,
            pointer_to_raw_data: 0x100F_0E0D,
            pointer_to_relocations: 0x1413_1211,
            pointer_to_linenumbers: 0x1817_1615,
            number_of_relocations: 0x1A19,
            number_of_linenumbers: 0x1C1B,
            characteristics: SectionCharacteristics(0x201F_1E1D),
        };
        let mut expected = b".vlmn\0\0\0".to_vec();
        expected.extend(1..=0x1C_u8);
        expected.extend([0x1D, 0x1E, 0x1F, 0x20]);
        assert_eq!(header.encode().as_slice(), expected);
    }

    #[test]
    fn a_cli_header_encodes_every_field_in_place() {
        let directory = |virtual_address, size| DataDirectory {
            virtual_address,
            size,
        };
        let header = CliHeader {
            cb: 0x0403_0201,
            runtime_version: (0x0605, 0x0807),
            metadata: directory(0x0C0B_0A09, 0x100F_0E0D),
            flags: CliFlags(0x1413_1211),
            entry_point: 0x1817_1615,
            resources: directory(0x1C1B_1A19, 0x201F_1E1D),
            strong_name_signature: directory(0x2423_2221, 0x2827_2625),
            code_manager_table: directory(0x2C2B_2A29, 0x302F_2E2D),
            vtable_fixups: directory(0x3433_3231, 0x3837_3635),
            export_address_table_jumps: directory(0x3C3B_3A39, 0x403F_3E3D),
            managed_native_header: directory(0x4443_4241, 0x4847_4645),
        };
        assert_eq!(header.encode().to_vec(), (1..=0x48_u8).collect::<Vec<_>>());
    }

    #[test]
    fn a_dos_header_points_at_the_nt_headers() {
        let header = dos_header(0x0123_4567);
        assert_eq!(PeHeaders::nt_headers_offset(&header), Ok(0x0123_4567));
    }

    #[test]
    fn relocation_blocks_are_sorted_padded_and_sized() {
        let entry = |rva, kind, high_adj_low| BaseRelocation {
            rva,
            kind,
            high_adj_low,
        };
        let mut table = RelocationTable::new();
        for relocation in [
            entry(0x2010, RelocationKind::DIR64, None),
            entry(0x1008, RelocationKind::HIGHLOW, None),
            entry(0x2004, RelocationKind::HIGHADJ, Some(0xBEEF)),
            entry(0x1004, RelocationKind::DIR64, None),
        ] {
            table.push(relocation).unwrap();
        }
        let len = table.len();
        let bytes = table.encode().unwrap();
        assert_eq!(bytes.len(), len);
        let words = |words: &[u16]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        };
        let mut expected = Vec::new();
        expected.extend(
            0x1000_u32
                .to_le_bytes()
                .into_iter()
                .chain(12_u32.to_le_bytes()),
        );
        expected.extend(words(&[0xA004, 0x3008]));
        expected.extend(
            0x2000_u32
                .to_le_bytes()
                .into_iter()
                .chain(16_u32.to_le_bytes()),
        );
        expected.extend(words(&[0x4004, 0xBEEF, 0xA010, 0]));
        assert_eq!(bytes, expected);

        for wrong in [
            entry(0x1000, RelocationKind(0x10), None),
            entry(0x1000, RelocationKind::HIGHADJ, None),
            entry(0x1000, RelocationKind::DIR64, Some(1)),
        ] {
            assert!(RelocationTable::new().push(wrong).is_err(), "{wrong:?}");
        }
    }
}
