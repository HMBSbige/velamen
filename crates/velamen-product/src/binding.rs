//! The image the runtime has Windows load to bind the entry's redirected imports: an AMD64 DLL
//! without code whose import table asks for each of them as the entry's did. Windows then maps
//! what they reach, forwarder targets included, binds every import, initializes the modules in
//! its order and fails as it would for the entry; the runtime copies what it bound into the
//! resolved slots.

use std::error::Error;
use std::fmt;

use velamen_pe::write::dos_header;
use velamen_pe::{
    DataDirectory, DirectoryIndex, DllCharacteristics, FileCharacteristics, FileHeader, Machine,
    OptionalHeader, OptionalHeaderKind, PeHeaders, SectionCharacteristics, SectionHeader,
    Subsystem,
};

use crate::extension::{RedirectedImport, RedirectedSymbol};

const NT_HEADERS: u32 = 0x40;
const FILE_ALIGNMENT: u32 = 0x200;
const SECTION_ALIGNMENT: u32 = 0x1000;
const SECTION_RVA: u32 = SECTION_ALIGNMENT;
const DESCRIPTOR_LEN: usize = 20;
const THUNK_LEN: usize = 8;
const ORDINAL_FLAG: u64 = 1 << 63;

/// A DLL whose imports are the entry's redirected imports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingImage {
    /// The file.
    pub bytes: Vec<u8>,
    /// The RVA of each import's IAT slot, in the order of the imports.
    pub slots: Vec<u32>,
}

/// Why redirected imports have no binding image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingError {
    /// The import at this index names a module whose name is not ASCII, which Windows decodes
    /// with the process's code page.
    ModuleName(usize),
    /// The import table does not fit in an image.
    TooLarge,
}

impl fmt::Display for BindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ModuleName(index) => {
                write!(f, "entry import {index} names a module that is not ASCII")
            }
            Self::TooLarge => f.write_str("the entry's imports do not fit in an image"),
        }
    }
}

impl Error for BindingError {}

impl BindingImage {
    /// One import descriptor for each run of `imports` from one module, in their order, which
    /// is the order Windows loads the modules in.
    ///
    /// # Errors
    ///
    /// A module name is not ASCII, or the import table is too large for an image.
    pub fn new(imports: &[RedirectedImport]) -> Result<Self, BindingError> {
        let runs: Vec<_> = imports.chunk_by(|a, b| a.module == b.module).collect();
        let lookup = ((runs.len() + 1) * DESCRIPTOR_LEN).next_multiple_of(THUNK_LEN);
        let thunks_len = (imports.len() + runs.len()) * THUNK_LEN;
        let address = lookup + thunks_len;
        let names_at = address + thunks_len;
        let len = |len: usize| u32::try_from(len).map_err(|_| BindingError::TooLarge);
        let rva = |offset: usize| {
            len(offset)?
                .checked_add(SECTION_RVA)
                .ok_or(BindingError::TooLarge)
        };

        let mut descriptors = Vec::with_capacity(lookup);
        let mut thunks = Vec::with_capacity(imports.len() + runs.len());
        let mut names = Vec::new();
        let mut slots = Vec::with_capacity(imports.len());
        let mut first = 0;
        for run in runs {
            let module = run.first().map_or("", |import| import.module.as_str());
            if !module.is_ascii() {
                return Err(BindingError::ModuleName(first));
            }
            let run_thunks = thunks.len() * THUNK_LEN;
            for import in run {
                slots.push(rva(address + thunks.len() * THUNK_LEN)?);
                thunks.push(match &import.symbol {
                    RedirectedSymbol::Ordinal(ordinal) => ORDINAL_FLAG | u64::from(*ordinal),
                    RedirectedSymbol::Name { name, hint } => {
                        let entry = rva(names_at + names.len())?;
                        names.extend(hint.to_le_bytes());
                        names.extend(name);
                        names.push(0);
                        // Each entry starts on an even address.
                        names.resize(names.len().next_multiple_of(2), 0);
                        u64::from(entry)
                    }
                });
            }
            thunks.push(0);
            let name = rva(names_at + names.len())?;
            names.extend(module.as_bytes());
            names.push(0);
            for value in [
                rva(lookup + run_thunks)?,
                0,
                0,
                name,
                rva(address + run_thunks)?,
            ] {
                descriptors.extend(value.to_le_bytes());
            }
            first += run.len();
        }
        let descriptors_len = descriptors.len() + DESCRIPTOR_LEN;
        let mut section = descriptors;
        section.resize(lookup, 0);
        for _ in 0..2 {
            section.extend(thunks.iter().flat_map(|thunk| thunk.to_le_bytes()));
        }
        section.extend(names);

        let size = len(section.len())?;
        let raw = size
            .checked_next_multiple_of(FILE_ALIGNMENT)
            .ok_or(BindingError::TooLarge)?;
        let size_of_image = size
            .checked_next_multiple_of(SECTION_ALIGNMENT)
            .and_then(|extent| extent.checked_add(SECTION_RVA))
            .ok_or(BindingError::TooLarge)?;
        let import_directory = DataDirectory {
            virtual_address: SECTION_RVA,
            size: len(descriptors_len)?,
        };
        let address_directory = DataDirectory {
            virtual_address: rva(address)?,
            size: len(thunks_len)?,
        };
        let directories = DirectoryIndex::ALL.map(|index| match index {
            DirectoryIndex::Import => import_directory,
            DirectoryIndex::Iat => address_directory,
            _ => DataDirectory {
                virtual_address: 0,
                size: 0,
            },
        });

        let file_len = FILE_ALIGNMENT as usize + raw as usize;
        let mut bytes = Vec::with_capacity(file_len);
        bytes.extend(dos_header(NT_HEADERS));
        bytes.extend(PeHeaders::NT_SIGNATURE);
        bytes.extend(file_header().encode());
        bytes.extend(optional_header(raw, size_of_image).encode());
        bytes.extend(directories.iter().flat_map(DataDirectory::encode));
        bytes.extend(section_header(size, raw).encode());
        bytes.resize(FILE_ALIGNMENT as usize, 0);
        bytes.extend(section);
        bytes.resize(file_len, 0);
        Ok(Self { bytes, slots })
    }
}

fn file_header() -> FileHeader {
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the PE32+ optional header with its 16 directories is 240 bytes"
    )]
    let size_of_optional_header = (OptionalHeader::PE32_PLUS_FIXED_SIZE
        + DirectoryIndex::COUNT as usize * DataDirectory::SIZE)
        as u16;
    FileHeader {
        machine: Machine::AMD64,
        number_of_sections: 1,
        time_date_stamp: 0,
        pointer_to_symbol_table: 0,
        number_of_symbols: 0,
        size_of_optional_header,
        characteristics: FileCharacteristics(
            FileCharacteristics::EXECUTABLE_IMAGE.0
                | FileCharacteristics::LARGE_ADDRESS_AWARE.0
                | FileCharacteristics::DLL.0,
        ),
    }
}

fn optional_header(initialized: u32, size_of_image: u32) -> OptionalHeader {
    OptionalHeader {
        kind: OptionalHeaderKind::Pe32Plus,
        linker_version: (0, 0),
        size_of_code: 0,
        size_of_initialized_data: initialized,
        size_of_uninitialized_data: 0,
        address_of_entry_point: 0,
        base_of_code: 0,
        base_of_data: None,
        image_base: 0x1_8000_0000,
        section_alignment: SECTION_ALIGNMENT,
        file_alignment: FILE_ALIGNMENT,
        operating_system_version: (6, 0),
        image_version: (0, 0),
        subsystem_version: (6, 0),
        win32_version_value: 0,
        size_of_image,
        size_of_headers: FILE_ALIGNMENT,
        check_sum: 0,
        subsystem: Subsystem::WINDOWS_GUI,
        dll_characteristics: DllCharacteristics(
            DllCharacteristics::HIGH_ENTROPY_VA.0
                | DllCharacteristics::DYNAMIC_BASE.0
                | DllCharacteristics::NX_COMPAT.0,
        ),
        size_of_stack_reserve: 0x10_0000,
        size_of_stack_commit: 0x1000,
        size_of_heap_reserve: 0x10_0000,
        size_of_heap_commit: 0x1000,
        loader_flags: 0,
        number_of_rva_and_sizes: DirectoryIndex::COUNT,
    }
}

/// The loader writes the address table, so the section is writable.
fn section_header(size: u32, raw: u32) -> SectionHeader {
    SectionHeader {
        name: *b".idata\0\0",
        virtual_size: size,
        virtual_address: SECTION_RVA,
        size_of_raw_data: raw,
        pointer_to_raw_data: FILE_ALIGNMENT,
        pointer_to_relocations: 0,
        pointer_to_linenumbers: 0,
        number_of_relocations: 0,
        number_of_linenumbers: 0,
        characteristics: SectionCharacteristics(
            SectionCharacteristics::INITIALIZED_DATA.0
                | SectionCharacteristics::READ.0
                | SectionCharacteristics::WRITE.0,
        ),
    }
}

#[cfg(test)]
mod tests {
    use velamen_pe::{ImportedSymbol, PeFile};

    use super::*;

    fn import(module: &str, symbol: RedirectedSymbol) -> RedirectedImport {
        RedirectedImport {
            module: module.to_owned(),
            symbol,
            iat_rva: 0,
            resolved_slot_rva: 0,
        }
    }

    fn named(name: &[u8], hint: u16) -> RedirectedSymbol {
        RedirectedSymbol::Name {
            name: name.to_vec(),
            hint,
        }
    }

    #[test]
    fn each_run_of_one_module_imports_as_the_entry_did() {
        let imports = [
            import("a.dll", named(b"First", 3)),
            import("a.dll", RedirectedSymbol::Ordinal(7)),
            import("B", named(b"caf\xE9", 0)),
            import("a.dll", named(b"Second", 65_535)),
        ];
        let image = BindingImage::new(&imports).unwrap();
        let pe = PeFile::parse(&image.bytes).unwrap();
        assert_eq!(pe.file_header().machine, Machine::AMD64);
        assert!(
            pe.file_header()
                .characteristics
                .contains(FileCharacteristics::DLL)
        );
        assert_eq!(pe.optional_header().address_of_entry_point, 0);
        let found: Vec<_> = pe
            .imports()
            .unwrap()
            .map(Result::unwrap)
            .flat_map(|descriptor| {
                let entries = descriptor.entries().unwrap().map(Result::unwrap);
                entries.map(move |entry| (descriptor.name.to_bytes(), entry))
            })
            .collect();
        let name = |hint, name| ImportedSymbol::Name { hint, name };
        let expected = [
            (&b"a.dll"[..], name(3, c"First")),
            (b"a.dll", ImportedSymbol::Ordinal(7)),
            (b"B", name(0, c"caf\xE9")),
            (b"a.dll", name(65_535, c"Second")),
        ];
        let symbols: Vec<_> = found
            .iter()
            .map(|(module, entry)| (*module, entry.symbol))
            .collect();
        assert_eq!(symbols, expected);
        let slots: Vec<_> = found.iter().map(|(_, entry)| entry.iat_rva).collect();
        assert_eq!(slots, image.slots);
    }

    #[test]
    fn a_module_name_windows_would_decode_is_refused() {
        let imports = [
            import("a.dll", named(b"First", 0)),
            import("caf\u{e9}.dll", named(b"Second", 0)),
        ];
        assert_eq!(
            BindingImage::new(&imports),
            Err(BindingError::ModuleName(1))
        );
    }
}
