use std::collections::TryReserveError;
use std::ops::Range;

use velamen_format::{DESCRIPTOR_LEN, Descriptor, DescriptorError, MAX_FILE_LEN, descriptor_flags};
use velamen_pe::{OptionalHeader, PeFile, PeHeaders, SectionCharacteristics, SectionHeader};

use crate::{
    DESCRIPTOR_SECTION, IMPORT_METADATA_SECTION, ProductError, RESOLVED_SLOTS_SECTION,
    RUNTIME_CODE_OFFSET,
};

/// A product's parts, located in memory by [`locate()`].
#[derive(Debug, Clone, Copy)]
pub struct Located<'a> {
    /// The product image.
    pub pe: PeFile<'a>,
    /// The descriptor section.
    pub section: SectionHeader,
    /// The descriptor at the start of the section.
    pub descriptor: Descriptor,
    /// The package bytes, exactly [`Descriptor::package_len`] long.
    pub package: &'a [u8],
    /// The runtime code.
    pub runtime_code: &'a [u8],
}

/// Checks as the [crate documentation](crate#locating) describes.
///
/// # Errors
///
/// Returns the first [`ProductError`] that applies.
pub fn locate(product: &[u8]) -> Result<Located<'_>, ProductError> {
    check_len(product.len() as u64)?;
    let pe = PeFile::parse(product).map_err(ProductError::InvalidPe)?;
    let (section, raw) = product_section(&pe)?;
    let record =
        file_slice(product, descriptor_range(&raw)).ok_or(ProductError::NoDescriptorSection)?;
    let placement = place(&pe, section, &raw, record)?;
    // `place` keeps both ranges inside the file.
    let package = file_slice(product, placement.package).ok_or(ProductError::PackageOutsideFile)?;
    let runtime_code = file_slice(product, placement.runtime_code)
        .ok_or(ProductError::Descriptor(DescriptorError::RuntimeRange))?;
    Ok(Located {
        pe,
        section,
        descriptor: placement.descriptor,
        package,
        runtime_code,
    })
}

/// Where the parts of a product lie, as file ranges, found from its PE headers and its
/// descriptor alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// The descriptor at the start of the descriptor section.
    pub descriptor: Descriptor,
    /// The package: [`Descriptor::package_len`] bytes from
    /// [`Descriptor::package_offset`], in the file, after the headers and every section's
    /// raw data and before the certificate table.
    pub package: Range<u64>,
    /// The runtime code, in the descriptor section's raw data; empty without code.
    pub runtime_code: Range<u64>,
}

/// A product file located by [`locate_in`]: its PE headers and where its parts lie, before
/// any part is read.
#[derive(Debug, Clone)]
pub struct ProductHeaders<'a> {
    /// The PE headers.
    pub pe: PeHeaders<'a>,
    /// The descriptor section.
    pub section: SectionHeader,
    /// Where the descriptor, the package and the runtime code lie.
    pub placement: Placement,
}

impl ProductHeaders<'_> {
    /// Where the image's file-backed sections end before `.vlmn`: after the headers and
    /// the raw data of every other section, including `.vlmnt` and `.vlmnd` when entry
    /// imports are redirected.
    #[must_use]
    pub fn entry_image_end(&self) -> u64 {
        entry_image_end(&self.pe)
    }

    /// Where the entry ends: at the first packer-added section's raw data, which follows
    /// the entry's image data, its overlay (such as a .NET single-file bundle) and zero
    /// padding. With redirected entry imports this is `.vlmnt`, not the last section.
    #[must_use]
    pub fn entry_end(&self) -> u64 {
        let first_added = self
            .pe
            .sections()
            .find(|section| section.name == IMPORT_METADATA_SECTION)
            .or_else(|| {
                self.pe
                    .sections()
                    .find(|section| section.name == RESOLVED_SLOTS_SECTION)
            })
            .unwrap_or(self.section);
        u64::from(first_added.pointer_to_raw_data)
    }
}

/// [`locate()`] on a file of `file_len` bytes, which `read(offset, buf)` fills `buf` from.
///
/// Reads only the DOS header, the NT headers (as [`PeHeaders::read_from`] does, skipping the
/// DOS stub) and the descriptor, each sized by the bytes before it and none past
/// `file_len`; never zero bytes, and nothing of a file at or above the 4 GiB limit. `nt`
/// receives the NT headers, which the result borrows.
///
/// # Errors
///
/// The outer error is the first failure of `read` or of reserving memory for `nt`; nothing is
/// read after it. The inner one is the [`ProductError`] [`locate()`] reports on the same bytes.
pub fn locate_in<E: From<TryReserveError>>(
    file_len: u64,
    nt: &mut Vec<u8>,
    mut read: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
) -> Result<Result<ProductHeaders<'_>, ProductError>, E> {
    if let Err(error) = check_len(file_len) {
        nt.clear();
        return Ok(Err(error));
    }
    let pe = match PeHeaders::read_from(file_len, nt, &mut read)? {
        Ok(pe) => pe,
        Err(error) => return Ok(Err(ProductError::InvalidPe(error))),
    };
    let (section, raw) = match product_section(&pe) {
        Ok(found) => found,
        Err(error) => return Ok(Err(error)),
    };
    let range = descriptor_range(&raw);
    let mut record = [0; DESCRIPTOR_LEN];
    // The range is at most DESCRIPTOR_LEN long and not empty: the section has raw data.
    let record = prefix(&mut record, range.end - range.start);
    read(range.start, record)?;
    let headers = place(&pe, section, &raw, record).map(|placement| ProductHeaders {
        pe,
        section,
        placement,
    });
    Ok(headers)
}

fn prefix(buf: &mut [u8], len: u64) -> &mut [u8] {
    let len = usize::try_from(len).map_or(buf.len(), |len| len.min(buf.len()));
    buf.get_mut(..len).unwrap_or_default()
}

fn check_len(file_len: u64) -> Result<(), ProductError> {
    if file_len >= MAX_FILE_LEN {
        Err(ProductError::TooLarge)
    } else {
        Ok(())
    }
}

fn entry_image_end(pe: &PeHeaders<'_>) -> u64 {
    let originals = usize::from(pe.file_header().number_of_sections.saturating_sub(1));
    // `validate_layout` keeps the headers and all raw data inside the file.
    pe.sections()
        .take(originals)
        .filter_map(|s| s.raw_range())
        .map(|raw| raw.end)
        .fold(u64::from(pe.optional_header().size_of_headers), u64::max)
}

fn product_section(pe: &PeHeaders<'_>) -> Result<(SectionHeader, Range<u64>), ProductError> {
    pe.validate_layout().map_err(ProductError::InvalidLayout)?;
    let section = pe
        .sections()
        .last()
        .filter(|s| s.name == DESCRIPTOR_SECTION)
        .ok_or(ProductError::NoDescriptorSection)?;
    let raw = section
        .raw_range()
        .ok_or(ProductError::NoDescriptorSection)?;
    // Only the descriptor section's place is checked: the entry's own sections keep theirs,
    // in whatever order and overlap the entry had.
    if raw.start < entry_image_end(pe) {
        return Err(ProductError::SectionNotAppended);
    }
    Ok((section, raw))
}

fn descriptor_range(raw: &Range<u64>) -> Range<u64> {
    raw.start..raw.end.min(raw.start + DESCRIPTOR_LEN as u64)
}

fn place(
    pe: &PeHeaders<'_>,
    section: SectionHeader,
    raw: &Range<u64>,
    record: &[u8],
) -> Result<Placement, ProductError> {
    let descriptor = Descriptor::parse(record).map_err(ProductError::Descriptor)?;
    if descriptor.machine != pe.file_header().machine.0 {
        return Err(ProductError::MachineMismatch);
    }
    let certificates = pe
        .certificate_range()
        .map_err(ProductError::InvalidPe)?
        .map(|table| table.start);
    // The descriptor section's raw data follows the headers and every other section's, so it
    // ends the image data.
    let package = package_range(
        descriptor.package_offset,
        descriptor.package_len,
        raw.end,
        certificates,
        pe.file_len(),
    )?;
    let code_start = raw.start + u64::from(RUNTIME_CODE_OFFSET);
    let runtime_code = code_start..code_start + u64::from(descriptor.runtime_len);
    // Code past the section's virtual extent is in the file but not in the mapped image.
    let code_placed = descriptor.runtime_len == 0
        || (descriptor.runtime_rva.checked_sub(section.virtual_address)
            == Some(RUNTIME_CODE_OFFSET)
            && u64::from(RUNTIME_CODE_OFFSET) + u64::from(descriptor.runtime_len)
                <= u64::from(section.virtual_extent()));
    if runtime_code.end > raw.end || !code_placed {
        return Err(ProductError::Descriptor(DescriptorError::RuntimeRange));
    }
    check_entry(pe.optional_header(), &section, &descriptor)?;
    Ok(Placement {
        descriptor,
        package,
        runtime_code,
    })
}

fn check_entry(
    header: &OptionalHeader,
    section: &SectionHeader,
    descriptor: &Descriptor,
) -> Result<(), ProductError> {
    // The descriptor section begins at or past the original SizeOfImage.
    if descriptor.original_entry_point >= section.virtual_address {
        return Err(ProductError::OriginalEntryOutsideImage);
    }
    if descriptor.tls_callback >= section.virtual_address {
        return Err(ProductError::TlsCallbackOutsideImage);
    }
    let entry_point = header.address_of_entry_point;
    let runtime_entry = descriptor.flags & descriptor_flags::RUNTIME_ENTRY != 0;
    let tls_entry = descriptor.flags & descriptor_flags::TLS_ENTRY != 0;
    if runtime_entry {
        if !runtime_rvas(descriptor).contains(&entry_point) {
            return Err(ProductError::EntryPointMismatch);
        }
    } else {
        if entry_point != descriptor.original_entry_point {
            return Err(ProductError::EntryPointMismatch);
        }
        if !tls_entry {
            return Ok(());
        }
    }
    let access = section.characteristics;
    if access.contains(SectionCharacteristics::EXECUTE)
        && access.contains(SectionCharacteristics::READ)
        && !access.contains(SectionCharacteristics::WRITE)
    {
        Ok(())
    } else {
        Err(ProductError::RuntimeNotExecutable)
    }
}

/// The RVAs of the runtime code, a range `Descriptor::parse` keeps from overflowing.
pub(crate) const fn runtime_rvas(descriptor: &Descriptor) -> Range<u32> {
    descriptor.runtime_rva..descriptor.runtime_rva + descriptor.runtime_len
}

fn file_slice(bytes: &[u8], range: Range<u64>) -> Option<&[u8]> {
    bytes.get(usize::try_from(range.start).ok()?..usize::try_from(range.end).ok()?)
}

fn package_range(
    offset: u64,
    len: u64,
    image_end: u64,
    certificates: Option<u64>,
    file_len: u64,
) -> Result<Range<u64>, ProductError> {
    let end = offset
        .checked_add(len)
        .filter(|&end| end <= file_len)
        .ok_or(ProductError::PackageOutsideFile)?;
    if offset < image_end {
        return Err(ProductError::PackageOverlapsImage);
    }
    if certificates.is_some_and(|start| end > start) {
        return Err(ProductError::PackageOverlapsCertificates);
    }
    Ok(offset..end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_lies_between_image_data_and_certificates() {
        const IMAGE_END: u64 = 0x1_0000;
        const FILE_LEN: u64 = 0x4_0000;
        let range = |offset, len, certificates| {
            package_range(offset, len, IMAGE_END, certificates, FILE_LEN)
        };
        assert_eq!(range(IMAGE_END, 0x1000, None), Ok(IMAGE_END..0x1_1000));
        assert_eq!(
            range(IMAGE_END, 0x1000, Some(0x1_1000)),
            Ok(IMAGE_END..0x1_1000)
        );
        assert_eq!(range(0x2_0000, 0x2_0000, None), Ok(0x2_0000..FILE_LEN));
        assert_eq!(
            range(0, 0x1000, None),
            Err(ProductError::PackageOverlapsImage)
        );
        assert_eq!(
            range(IMAGE_END - 1, 0x1000, None),
            Err(ProductError::PackageOverlapsImage)
        );
        assert_eq!(
            range(IMAGE_END, 0x1000, Some(0x1_0FFF)),
            Err(ProductError::PackageOverlapsCertificates)
        );
        // A table before the package (inside the image data, say) overlaps it too.
        assert_eq!(
            range(IMAGE_END, 0x1000, Some(0x200)),
            Err(ProductError::PackageOverlapsCertificates)
        );
        assert_eq!(
            range(0x3_0000, 0x1_0001, None),
            Err(ProductError::PackageOutsideFile)
        );
        assert_eq!(
            range(u64::MAX, 1, None),
            Err(ProductError::PackageOutsideFile)
        );
    }
}
