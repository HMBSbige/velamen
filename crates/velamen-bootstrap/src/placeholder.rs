//! The placeholder: the image the bootstrap writes for Windows to load, and how the map hook
//! recognizes its view. Its entry point is zero, so a placeholder that the hook does not
//! recognize loads harmlessly and fails at export lookup instead of executing zeroed code.

mod path;

use core::sync::atomic::{AtomicBool, AtomicU32};

pub(crate) use path::{MAX_PATH_UNITS, PlaceholderPath};

use crate::api::Api;
use crate::error::BootstrapError;
use crate::foreign::DirectoryName;
use crate::nt::{
    IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE, IMAGE_DLLCHARACTERISTICS_GUARD_CF,
    IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA, IMAGE_FILE_MACHINE_AMD64, MEM_COMMIT,
    MemoryBasicInformation, PAGE_GUARD, PAGE_NOACCESS, PAGE_SIZE,
};
use crate::pe::{
    DIRECTORY_BASE_RELOC, DIRECTORY_COUNT, DIRECTORY_IMPORT, DIRECTORY_LEN, DOS_HEADER_LEN,
    DOS_SIGNATURE, E_LFANEW, FILE_HEADER_LEN, NT_HEADERS_FIXED_LEN, NT_SIGNATURE,
    OPTIONAL_HEADER_MIN, PE_SIGNATURE_LEN, PE32_PLUS_MAGIC, PeImage, RealImage, file_header,
    optional_header, section_header, to_usize,
};
use crate::protocol::{
    self, IMPORTS, MARKER, NONCE_MAGIC, NONCE_OFFSET, PE_HEADER_OFFSET, RELOCATIONS,
    SECTION_CHARACTERISTICS, SECTION_NAME, SECTION_RAW_SIZE,
};
use crate::view::ImageView;

pub(crate) const MAX_LEN: usize = 0x2000;

#[derive(Debug)]
pub(crate) struct PendingState {
    pub(crate) real: RealImage,
    pub(crate) nonce: u64,
    pub(crate) placeholder_image_base: u64,
    pub(crate) cfg_enabled: bool,
    #[cfg(feature = "test-hooks")]
    pub(crate) faults: crate::test_hooks::Faults,
    pub(crate) fill_error: AtomicU32,
    pub(crate) directory: DirectoryName,
    /// A module of the load was mapped from elsewhere than its name in the directory says.
    pub(crate) refused: AtomicBool,
}

#[expect(
    clippy::too_many_lines,
    reason = "the placeholder is one fixed byte layout; splitting it obscures the offsets"
)]
pub(crate) fn build(
    real: &RealImage,
    nonce: u64,
    image_base: u64,
    buffer: &mut [u8],
) -> Result<usize, BootstrapError> {
    let headers = real.placeholder_headers;
    let section_rva = real.placeholder_section_rva;
    let file_len = to_usize(headers)
        .checked_add(to_usize(SECTION_RAW_SIZE))
        .ok_or(BootstrapError::PlaceholderShape)?;
    let destination = buffer
        .get_mut(..file_len)
        .ok_or(BootstrapError::PlaceholderShape)?;
    destination.fill(0);
    put_u16(destination, 0, DOS_SIGNATURE)?;
    put_u32(
        destination,
        E_LFANEW,
        u32::try_from(PE_HEADER_OFFSET).unwrap_or(0),
    )?;
    put(destination, PE_HEADER_OFFSET, &NT_SIGNATURE)?;

    let real_file_header = real.file_header_bytes();
    if real_file_header.len() != FILE_HEADER_LEN {
        return Err(BootstrapError::PlaceholderShape);
    }
    let file = PE_HEADER_OFFSET + PE_SIGNATURE_LEN;
    put(destination, file, real_file_header)?;
    put_u16(destination, file + file_header::NUMBER_OF_SECTIONS, 1)?;

    let optional = real.optional_header_bytes();
    if optional.len() != real.fields.optional_size {
        return Err(BootstrapError::PlaceholderShape);
    }
    let optional_offset = PE_HEADER_OFFSET + NT_HEADERS_FIXED_LEN;
    put(destination, optional_offset, optional)?;
    let field = |offset: usize| optional_offset + offset;

    put_u32(
        destination,
        field(optional_header::ADDRESS_OF_ENTRY_POINT),
        0,
    )?;
    put_u64(destination, field(optional_header::IMAGE_BASE), image_base)?;
    put_u32(
        destination,
        field(optional_header::SIZE_OF_IMAGE),
        real.fields.size_of_image,
    )?;
    put_u32(
        destination,
        field(optional_header::SIZE_OF_HEADERS),
        headers,
    )?;
    put_u32(destination, field(optional_header::CHECK_SUM), 0)?;
    let mut characteristics = real.fields.dll_characteristics & !IMAGE_DLLCHARACTERISTICS_GUARD_CF;
    // A placeholder away from the inner module's preferred base loads at its own, without ASLR.
    if image_base != real.fields.image_base {
        characteristics &=
            !(IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE | IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA);
    }
    put_u16(
        destination,
        field(optional_header::DLL_CHARACTERISTICS),
        characteristics,
    )?;
    put_u32(destination, field(optional_header::LOADER_FLAGS), MARKER)?;
    put_u32(
        destination,
        field(optional_header::NUMBER_OF_RVA_AND_SIZES),
        u32::try_from(DIRECTORY_COUNT).unwrap_or(0),
    )?;
    let directory = |index: usize| field(optional_header::DATA_DIRECTORIES) + index * DIRECTORY_LEN;
    put(
        destination,
        directory(0),
        &[0; DIRECTORY_COUNT * DIRECTORY_LEN],
    )?;
    for (index, (offset, size)) in [
        (DIRECTORY_IMPORT, IMPORTS),
        (DIRECTORY_BASE_RELOC, RELOCATIONS),
    ] {
        put_u32(
            destination,
            directory(index),
            section_rva.saturating_add(offset),
        )?;
        put_u32(destination, directory(index) + 4, size)?;
    }

    let section = optional_offset + real.fields.optional_size;
    put(destination, section, &SECTION_NAME)?;
    put_u32(
        destination,
        section + section_header::VIRTUAL_SIZE,
        real.fields.size_of_image.saturating_sub(section_rva),
    )?;
    put_u32(
        destination,
        section + section_header::VIRTUAL_ADDRESS,
        section_rva,
    )?;
    put_u32(
        destination,
        section + section_header::SIZE_OF_RAW_DATA,
        SECTION_RAW_SIZE,
    )?;
    put_u32(
        destination,
        section + section_header::POINTER_TO_RAW_DATA,
        headers,
    )?;
    put_u32(
        destination,
        section + section_header::CHARACTERISTICS,
        SECTION_CHARACTERISTICS,
    )?;

    put(
        destination,
        to_usize(headers),
        &protocol::section(section_rva, nonce),
    )?;

    // Self-check the generated shape with the same parser the fill trusts.
    PeImage::parse(destination).map_err(|_| BootstrapError::PlaceholderShape)?;
    Ok(file_len)
}

pub(crate) fn recognize(api: &Api, base: *mut u8, size: usize, pending: &PendingState) -> bool {
    if base.is_null() || size < PAGE_SIZE {
        return false;
    }
    let mut info = MemoryBasicInformation::EMPTY;
    // SAFETY: `info` is writable for its size and `base` is a mapped view.
    let written = unsafe {
        (api.virtual_query)(
            base.cast(),
            &raw mut info,
            size_of::<MemoryBasicInformation>(),
        )
    };
    // `NtMapViewOfSection` commits a view it maps without access or guarded all the same
    // (measured on build 26300), which a read would fault on or take the guard of.
    if written != size_of::<MemoryBasicInformation>()
        || info.state != MEM_COMMIT
        || info.protect & (PAGE_NOACCESS | PAGE_GUARD) != 0
    {
        return false;
    }
    let Some(view) = ImageView::new(base.addr(), size) else {
        return false;
    };
    let Some(nt) = view.u32(E_LFANEW).map(to_usize) else {
        return false;
    };
    if view.u16(0) != Some(DOS_SIGNATURE)
        || nt < DOS_HEADER_LEN
        || nt
            .checked_add(NT_HEADERS_FIXED_LEN)
            .is_none_or(|end| end > size)
        || view.bytes(nt, PE_SIGNATURE_LEN) != Some(NT_SIGNATURE.as_slice())
    {
        return false;
    }
    let file = nt + PE_SIGNATURE_LEN;
    let optional = nt + NT_HEADERS_FIXED_LEN;
    let file_field = |offset| view.u16(file + offset);
    let optional_field = |offset| view.u32(optional + offset);
    let Some(optional_size) = file_field(file_header::SIZE_OF_OPTIONAL_HEADER).map(usize::from)
    else {
        return false;
    };
    if optional_size < OPTIONAL_HEADER_MIN
        || optional
            .checked_add(optional_size)
            .is_none_or(|end| end > size)
        || file_field(file_header::MACHINE) != Some(IMAGE_FILE_MACHINE_AMD64)
        || view.u16(optional + optional_header::MAGIC) != Some(PE32_PLUS_MAGIC)
    {
        return false;
    }
    if file_field(file_header::NUMBER_OF_SECTIONS) != Some(1)
        || optional_field(optional_header::LOADER_FLAGS) != Some(MARKER)
        || optional_field(optional_header::ADDRESS_OF_ENTRY_POINT) != Some(0)
        || optional_field(optional_header::SIZE_OF_IMAGE) != Some(pending.real.fields.size_of_image)
    {
        return false;
    }
    let Some(image_base) = view.u64(optional + optional_header::IMAGE_BASE) else {
        return false;
    };
    if image_base != pending.placeholder_image_base && image_base != base as u64 {
        return false;
    }
    let section = optional + optional_size;
    let section_field = |offset| view.u32(section.saturating_add(offset));
    let (Some(section_va), Some(section_size)) = (
        section_field(section_header::VIRTUAL_ADDRESS),
        section_field(section_header::VIRTUAL_SIZE),
    ) else {
        return false;
    };
    if view.bytes(section, SECTION_NAME.len()) != Some(SECTION_NAME.as_slice())
        || section_va != pending.real.placeholder_section_rva
        || section_field(section_header::CHARACTERISTICS) != Some(SECTION_CHARACTERISTICS)
    {
        return false;
    }
    let Some(nonce_rva) = section_va.checked_add(NONCE_OFFSET) else {
        return false;
    };
    if nonce_rva.saturating_add(16).saturating_sub(section_va) > section_size {
        return false;
    }
    let nonce_rva = to_usize(nonce_rva);
    view.u64(nonce_rva) == Some(NONCE_MAGIC)
        && view.u64(nonce_rva.saturating_add(8)) == Some(pending.nonce)
}

fn put(buffer: &mut [u8], offset: usize, bytes: &[u8]) -> Result<(), BootstrapError> {
    let end = offset
        .checked_add(bytes.len())
        .ok_or(BootstrapError::PlaceholderShape)?;
    let destination = buffer
        .get_mut(offset..end)
        .ok_or(BootstrapError::PlaceholderShape)?;
    destination.copy_from_slice(bytes);
    Ok(())
}

fn put_u16(buffer: &mut [u8], offset: usize, value: u16) -> Result<(), BootstrapError> {
    put(buffer, offset, &value.to_le_bytes())
}

fn put_u32(buffer: &mut [u8], offset: usize, value: u32) -> Result<(), BootstrapError> {
    put(buffer, offset, &value.to_le_bytes())
}

fn put_u64(buffer: &mut [u8], offset: usize, value: u64) -> Result<(), BootstrapError> {
    put(buffer, offset, &value.to_le_bytes())
}
