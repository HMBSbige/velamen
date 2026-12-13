//! Synthetic PE images built in memory, so that whatever reads them is tested on any host.
//! Every image has its NT headers at [`NT_HEADERS`] and [`HEADERS_SIZE`] bytes of headers;
//! sections follow in table order like linker output.

use velamen_pe::{
    DataDirectory, DirectoryIndex, DllCharacteristics, FileCharacteristics, Machine, PeFile,
};

mod blob;
mod image;
mod module;
pub mod resources;

pub use blob::Blob;
pub use image::{Image, Section};
pub use module::{ExportDef, GuardCf, Pe, Sym};

/// `IMAGE_FILE_MACHINE_AMD64`.
pub const AMD64: u16 = Machine::AMD64.0;
/// `IMAGE_FILE_MACHINE_ARM64`.
pub const ARM64: u16 = Machine::ARM64.0;
/// `IMAGE_FILE_MACHINE_I386`, which gets a PE32 optional header.
pub const I386: u16 = Machine::I386.0;

/// The file offset of the NT headers (`e_lfanew`).
pub const NT_HEADERS: usize = 0x80;
/// The file offset of the file header.
pub const FILE_HEADER: usize = NT_HEADERS + 4;
/// The file offset of the optional header.
pub const OPTIONAL_HEADER: usize = FILE_HEADER + 20;
/// `SizeOfHeaders`, where the first section's raw data starts.
pub const HEADERS_SIZE: u32 = 0x400;
/// `FileAlignment`.
pub(crate) const FILE_ALIGNMENT: u32 = 0x200;
/// `SectionAlignment`.
pub const SECTION_ALIGNMENT: u32 = 0x1000;

const EXE: u16 =
    FileCharacteristics::EXECUTABLE_IMAGE.0 | FileCharacteristics::LARGE_ADDRESS_AWARE.0;
const DLL_CHARACTERISTICS: u16 = DllCharacteristics::HIGH_ENTROPY_VA.0
    | DllCharacteristics::DYNAMIC_BASE.0
    | DllCharacteristics::NX_COMPAT.0
    | DllCharacteristics::TERMINAL_SERVER_AWARE.0;

/// An image for `machine` with one data section at RVA 0x1000 holding `data`.
pub fn with_data(machine: u16, data: &Blob) -> Image {
    Image::new(machine).section(".data", 0x1000, data.0.clone())
}

/// Narrows a test value that is known to fit.
pub fn n32(value: usize) -> u32 {
    u32::try_from(value).unwrap()
}

/// Points the TLS callback array of the PE32+ image `image` at the VA `array` and drops the
/// base relocation of that pointer, so the array stays at `array` wherever the image loads.
pub fn move_tls_callbacks(image: &mut [u8], array: u64) {
    let pe = PeFile::parse(image).unwrap();
    let callbacks = pe.directory(DirectoryIndex::Tls).unwrap().virtual_address + 24;
    let field = pe.rva_to_offset(callbacks).unwrap();
    let relocations = pe.directory(DirectoryIndex::BaseReloc).unwrap();
    let mut block = pe.rva_to_offset(relocations.virtual_address).unwrap();
    let end = block + relocations.size as usize;
    let mut entry = None;
    while entry.is_none() && block < end {
        let word = |at: usize| u32::from_le_bytes(*image[at..].first_chunk().unwrap());
        let (page, size) = (word(block), word(block + 4) as usize);
        entry = (block + 8..block + size).step_by(2).find(|&at| {
            let value = u16::from_le_bytes(*image[at..].first_chunk().unwrap());
            value >> 12 == 10 && page + u32::from(value & 0x0FFF) == callbacks
        });
        block += size;
    }
    let Some(entry) = entry else {
        panic!("the pointer to the TLS callbacks has no base relocation");
    };
    // `IMAGE_REL_BASED_ABSOLUTE`: padding.
    image[entry..entry + 2].fill(0);
    image[field..field + 8].copy_from_slice(&array.to_le_bytes());
}

/// Appends a certificate table of one `WIN_CERTIFICATE` holding `payload`, padded to 8
/// bytes, and points the security directory at it; returns the payload's file offset.
pub fn sign(image: &mut Vec<u8>, payload: &[u8]) -> usize {
    let directory = PeFile::parse(image)
        .unwrap()
        .header_offsets()
        .data_directory(DirectoryIndex::Security);
    image.resize(image.len().next_multiple_of(8), 0);
    let start = image.len();
    image.extend_from_slice(&n32(8 + payload.len()).to_le_bytes());
    // WIN_CERT_REVISION_2_0, WIN_CERT_TYPE_PKCS_SIGNED_DATA.
    image.extend_from_slice(&0x0200_u16.to_le_bytes());
    image.extend_from_slice(&0x0002_u16.to_le_bytes());
    image.extend_from_slice(payload);
    image.resize(image.len().next_multiple_of(8), 0);
    let table = DataDirectory {
        virtual_address: n32(start),
        size: n32(image.len() - start),
    };
    image[directory..directory + DataDirectory::SIZE].copy_from_slice(&table.encode());
    start + 8
}
