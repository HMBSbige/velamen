use std::collections::TryReserveError;
use std::ops::{Deref, Range};

use crate::error::{ErrorKind, PeError, Result, Structure};
use crate::headers::{
    DataDirectory, DirectoryIndex, FileHeader, OptionalHeader, OptionalHeaderKind,
    SectionCharacteristics, SectionHeader,
};
use crate::view::{View, offset, table_len};

pub(crate) const DOS_MAGIC: u16 = 0x5A4D;
/// The page size the loader maps sections in, unless their alignment is lower.
pub const PAGE_SIZE: u32 = 0x1000;
pub(crate) const E_LFANEW: usize = 0x3C;
const NT_FIXED_LEN: usize = PeHeaders::NT_SIGNATURE.len() + FileHeader::SIZE;

/// File offsets of the header structures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeaderOffsets {
    /// The `PE\0\0` signature (`e_lfanew`).
    pub nt_headers: usize,
    /// `IMAGE_FILE_HEADER`.
    pub file_header: usize,
    /// The optional header.
    pub optional_header: usize,
    /// The first data directory.
    pub data_directories: usize,
    /// The first section header.
    pub section_table: usize,
    /// One past the last section header.
    pub section_table_end: usize,
}

/// What the address translation needs, small enough to copy into every iterator.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Mapping<'a> {
    pub(crate) data: &'a [u8],
    section_table: &'a [u8],
    size_of_headers: u32,
    section_alignment: u32,
    pub(crate) image_base: u64,
    pub(crate) pe32_plus: bool,
}

impl<'a> Mapping<'a> {
    pub(crate) fn sections(self) -> impl Iterator<Item = SectionHeader> + Clone + 'a {
        section_headers(self.section_table)
    }

    pub(crate) fn rva_to_offset(self, rva: u32) -> Option<usize> {
        let (start, _) = locate(self.section_table, self.size_of_headers, rva).ok()?;
        usize::try_from(start)
            .ok()
            .filter(|&start| start < self.data.len())
    }

    /// The address-sized value the loader maps at `rva`; see [`PeHeaders::loaded_from`].
    pub(crate) fn loaded_address(self, rva: u32, what: Structure) -> Result<u64> {
        let width = self.address_size();
        let from = loaded_from(
            self.section_table,
            self.size_of_headers,
            self.section_alignment,
            rva,
            width,
        )
        .map_err(|kind| PeError::new(what, kind))?;
        match from {
            Some(offset) => View::new(self.data, what).address(
                usize::try_from(offset).map_err(|_| PeError::new(what, ErrorKind::Truncated))?,
                self.pe32_plus,
            ),
            None => Ok(0),
        }
    }

    pub(crate) fn tail(self, rva: u32, what: Structure) -> Result<&'a [u8]> {
        let err = |kind| PeError::new(what, kind);
        let (start, len) = locate(self.section_table, self.size_of_headers, rva).map_err(err)?;
        let start = usize::try_from(start).map_err(|_| err(ErrorKind::Truncated))?;
        let rest = self.data.get(start..).ok_or(err(ErrorKind::Truncated))?;
        Ok(rest.get(..offset(len)).unwrap_or(rest))
    }

    pub(crate) fn view(self, rva: u32, what: Structure) -> Result<View<'a>> {
        self.tail(rva, what).map(|bytes| View::new(bytes, what))
    }

    pub(crate) fn slice(self, rva: u32, len: usize, what: Structure) -> Result<&'a [u8]> {
        self.view(rva, what)?.slice(0, len)
    }

    pub(crate) fn va_to_rva(self, va: u64) -> Option<u32> {
        va_to_rva(self.image_base, va)
    }

    pub(crate) fn va_view(self, va: u64, what: Structure) -> Result<View<'a>> {
        let rva = self
            .va_to_rva(va)
            .ok_or(PeError::new(what, ErrorKind::InvalidVa(va)))?;
        self.view(rva, what)
    }

    pub(crate) const fn address_size(self) -> usize {
        if self.pe32_plus { 8 } else { 4 }
    }
}

/// File offset of `rva` and the number of file-backed bytes from there on, which may run past the
/// end of a truncated file.
fn locate(
    section_table: &[u8],
    size_of_headers: u32,
    rva: u32,
) -> std::result::Result<(u64, u32), ErrorKind> {
    if let Some(section) = section_headers(section_table).find(|s| s.contains_rva(rva)) {
        let delta = rva - section.virtual_address;
        if delta >= section.file_backed_size() {
            return Err(ErrorKind::RvaNotInFile(rva));
        }
        Ok((
            u64::from(section.pointer_to_raw_data) + u64::from(delta),
            section.file_backed_size() - delta,
        ))
    } else if rva < size_of_headers {
        // The loader maps `SizeOfHeaders` bytes at the image base, so the headers have RVAs.
        Ok((u64::from(rva), size_of_headers - rva))
    } else {
        Err(ErrorKind::UnmappedRva(rva))
    }
}

/// Where the loader takes the `len` bytes at `rva` from: the file offset, or `None` for zeros.
/// From a page-sized section alignment on, it maps a section's virtual size rounded up to a page,
/// leaving the rest up to the section alignment reserved, and in that range the section's raw
/// data, as far as it reaches, whatever the virtual size; the rest is zeros.
fn loaded_from(
    section_table: &[u8],
    size_of_headers: u32,
    section_alignment: u32,
    rva: u32,
    len: usize,
) -> std::result::Result<Option<u64>, ErrorKind> {
    let len = u32::try_from(len).map_err(|_| ErrorKind::Overflow)?;
    let end = rva.checked_add(len).ok_or(ErrorKind::Overflow)?;
    let Some((section, mapped)) = mapped_section(section_table, section_alignment, rva) else {
        return if end <= size_of_headers {
            Ok(Some(u64::from(rva)))
        } else {
            Err(ErrorKind::UnmappedRva(rva))
        };
    };
    let (delta, end) = (rva - section.virtual_address, end - section.virtual_address);
    let raw = section.size_of_raw_data;
    if end > mapped {
        Err(ErrorKind::Truncated)
    } else if delta >= raw {
        Ok(None)
    } else if end <= raw {
        Ok(Some(
            u64::from(section.pointer_to_raw_data) + u64::from(delta),
        ))
    } else {
        Err(ErrorKind::Truncated)
    }
}

/// The section the loader maps `rva` in and how many bytes of it it maps, as
/// [`loaded_from`] describes.
fn mapped_section(
    section_table: &[u8],
    section_alignment: u32,
    rva: u32,
) -> Option<(SectionHeader, u32)> {
    section_headers(section_table).find_map(|section| {
        let extent = section.virtual_extent();
        let mapped = if section_alignment >= PAGE_SIZE {
            extent.checked_next_multiple_of(PAGE_SIZE)?
        } else {
            extent
        };
        (rva.checked_sub(section.virtual_address)? < mapped).then_some((section, mapped))
    })
}

fn section_headers(table: &[u8]) -> impl Iterator<Item = SectionHeader> + Clone + '_ {
    let (headers, _) = table.as_chunks::<{ SectionHeader::SIZE }>();
    // Every chunk is a whole header, so decoding cannot fail and `map_while` never stops early.
    headers
        .iter()
        .map_while(|h| SectionHeader::parse(View::new(h, Structure::SectionTable)).ok())
}

fn va_to_rva(image_base: u64, va: u64) -> Option<u32> {
    va.checked_sub(image_base)
        .and_then(|rva| u32::try_from(rva).ok())
}

fn file_header(nt: &[u8]) -> Result<FileHeader> {
    let signature = View::new(nt, Structure::NtSignature);
    if signature.array::<4>(0)? != PeHeaders::NT_SIGNATURE {
        return Err(signature.err(ErrorKind::BadSignature));
    }
    FileHeader::parse(
        View::new(nt, Structure::FileHeader)
            .sub(PeHeaders::NT_SIGNATURE.len(), FileHeader::SIZE)?,
    )
}

/// The optional header after `file_header` in `nt`, and its data directories.
fn optional_header<'a>(
    nt: &'a [u8],
    file_header: &FileHeader,
) -> Result<(OptionalHeader, &'a [u8])> {
    let optional = View::new(nt, Structure::OptionalHeader)
        .sub(NT_FIXED_LEN, file_header.size_of_optional_header.into())?;
    let header = OptionalHeader::parse(optional)?;
    let count = header.number_of_rva_and_sizes.min(DirectoryIndex::COUNT);
    let len = table_len(count, DataDirectory::SIZE, Structure::DataDirectories)?;
    let directories = View::new(optional.bytes(), Structure::DataDirectories)
        .slice(header.fixed_size(), len)
        .map_err(|_| {
            PeError::new(
                Structure::DataDirectories,
                ErrorKind::InvalidSize(header.number_of_rva_and_sizes.into()),
            )
        })?;
    Ok((header, directories))
}

/// The length of the NT headers through the section table as far as their first bytes `nt` tell;
/// more than `nt.len()` until the bytes that give the rest are at hand.
fn nt_headers_len(nt: &[u8]) -> Result<usize> {
    if nt.len() < NT_FIXED_LEN {
        return Ok(NT_FIXED_LEN);
    }
    let file_header = file_header(nt)?;
    let optional_end = NT_FIXED_LEN + usize::from(file_header.size_of_optional_header);
    if nt.len() < optional_end {
        return Ok(optional_end);
    }
    optional_header(nt, &file_header)?;
    Ok(optional_end + usize::from(file_header.number_of_sections) * SectionHeader::SIZE)
}

/// The headers of a PE file and its length: what [`PeFile::parse`] checks. [`PeHeaders::parse`]
/// takes the DOS and NT headers separately, and [`PeHeaders::read_from`] reads only them, so a
/// reader can check a file it does not load.
#[derive(Debug, Clone, Copy)]
pub struct PeHeaders<'a> {
    file_len: u64,
    offsets: HeaderOffsets,
    file_header: FileHeader,
    optional_header: OptionalHeader,
    directories: &'a [u8],
    section_table: &'a [u8],
}

impl<'a> PeHeaders<'a> {
    /// Length of `IMAGE_DOS_HEADER`.
    pub const DOS_HEADER_LEN: usize = 64;
    /// The signature that starts the NT headers.
    pub const NT_SIGNATURE: [u8; 4] = *b"PE\0\0";

    /// The file offset of the NT headers (`e_lfanew`) recorded in `dos_header`.
    ///
    /// # Errors
    ///
    /// Returns an error tagged [`Structure::DosHeader`] when `dos_header` is shorter than
    /// [`Self::DOS_HEADER_LEN`] or lacks the `MZ` signature.
    pub fn nt_headers_offset(dos_header: &[u8]) -> Result<u32> {
        let dos = View::new(dos_header, Structure::DosHeader).sub(0, Self::DOS_HEADER_LEN)?;
        if dos.u16(0)? != DOS_MAGIC {
            return Err(dos.err(ErrorKind::BadSignature));
        }
        dos.u32(E_LFANEW)
    }

    /// The file range to read next for [`Self::parse`], given `nt`, the bytes read so far from
    /// `nt_offset` of a file of `file_len` bytes; `None` once `nt` holds all [`Self::parse`]
    /// reads. Each range continues `nt`, never reaches past `file_len` and never follows an
    /// invalid or short part, so [`Self::parse`] reports the same error as [`PeFile::parse`] on
    /// the whole file.
    fn next_nt_read(nt_offset: u32, nt: &[u8], file_len: u64) -> Option<Range<u64>> {
        let need = nt_headers_len(nt).ok()?;
        let start = u64::from(nt_offset) + nt.len() as u64;
        let end = (u64::from(nt_offset) + need as u64).min(file_len);
        (start < end).then_some(start..end)
    }

    /// Parses the headers of a file of `file_len` bytes from its first bytes `dos_header` and
    /// `nt_headers`, its bytes from [`Self::nt_headers_offset`] on through the section table.
    /// Bytes past `file_len` are ignored.
    ///
    /// # Errors
    ///
    /// Returns an error when the DOS header, NT signature, file header, optional header, data
    /// directories or section table are missing, truncated or have an unsupported format.
    pub fn parse(dos_header: &[u8], nt_headers: &'a [u8], file_len: u64) -> Result<Self> {
        let dos_header = dos_header.get(..offset(file_len)).unwrap_or(dos_header);
        let nt_offset = Self::nt_headers_offset(dos_header)?;
        let room = offset(file_len.saturating_sub(u64::from(nt_offset)));
        let nt = nt_headers.get(..room).unwrap_or(nt_headers);

        let file_header = file_header(nt)?;
        let (optional_header, directories) = optional_header(nt, &file_header)?;
        let table = NT_FIXED_LEN + usize::from(file_header.size_of_optional_header);
        let table_len = usize::from(file_header.number_of_sections) * SectionHeader::SIZE;
        let section_table = View::new(nt, Structure::SectionTable).slice(table, table_len)?;

        let base = offset(nt_offset);
        let section_table_end = base
            .checked_add(table + table_len)
            .ok_or(PeError::new(Structure::SectionTable, ErrorKind::Overflow))?;
        // Every other header starts before the end of the section table.
        let offsets = HeaderOffsets {
            nt_headers: base,
            file_header: base + Self::NT_SIGNATURE.len(),
            optional_header: base + NT_FIXED_LEN,
            data_directories: base + NT_FIXED_LEN + optional_header.fixed_size(),
            section_table: base + table,
            section_table_end,
        };
        Ok(Self {
            file_len,
            offsets,
            file_header,
            optional_header,
            directories,
            section_table,
        })
    }

    /// Reads the headers of a file of `file_len` bytes through `read(offset, buf)` into `nt`,
    /// which is cleared first, and parses them. It reads the DOS header, then the NT headers in
    /// the steps the parts already read give, skipping the DOS stub: each range continues the
    /// last, never follows an invalid or short part and lies inside the file, so a source that
    /// cannot fill one has failed, and the result is what [`PeFile::parse`] reports on the whole
    /// file.
    ///
    /// # Errors
    ///
    /// The outer error is a failed read or allocation; the inner error is what
    /// [`Self::parse`] reports for malformed file contents.
    pub fn read_from<E: From<TryReserveError>>(
        file_len: u64,
        nt: &'a mut Vec<u8>,
        mut read: impl FnMut(u64, &mut [u8]) -> std::result::Result<(), E>,
    ) -> std::result::Result<Result<Self>, E> {
        nt.clear();
        let mut dos = [0; Self::DOS_HEADER_LEN];
        let dos = dos
            .get_mut(..offset(file_len).min(Self::DOS_HEADER_LEN))
            .unwrap_or_default();
        if !dos.is_empty() {
            read(0, dos)?;
        }
        let nt_offset = match Self::nt_headers_offset(dos) {
            Ok(offset) => offset,
            Err(error) => return Ok(Err(error)),
        };
        // Each range is non-empty and continues `nt`, so every pass makes progress.
        while let Some(range) = Self::next_nt_read(nt_offset, nt, file_len) {
            let start = nt.len();
            let Some(end) = usize::try_from(range.end - range.start)
                .ok()
                .and_then(|len| start.checked_add(len))
            else {
                break;
            };
            nt.try_reserve_exact(end - start)?;
            nt.resize(end, 0);
            read(range.start, nt.get_mut(start..).unwrap_or_default())?;
        }
        let nt: &'a [u8] = nt;
        Ok(Self::parse(dos, nt, file_len))
    }

    /// Length of the whole file.
    #[must_use]
    pub const fn file_len(&self) -> u64 {
        self.file_len
    }

    /// The COFF file header.
    #[must_use]
    pub const fn file_header(&self) -> &FileHeader {
        &self.file_header
    }

    /// The optional header.
    #[must_use]
    pub const fn optional_header(&self) -> &OptionalHeader {
        &self.optional_header
    }

    /// Whether the image uses the PE32+ (64-bit) optional header.
    #[must_use]
    pub const fn is_pe32_plus(&self) -> bool {
        matches!(self.optional_header.kind, OptionalHeaderKind::Pe32Plus)
    }

    /// Whether `IMAGE_FILE_DLL` is set.
    #[must_use]
    pub const fn is_dll(&self) -> bool {
        self.file_header
            .characteristics
            .contains(crate::FileCharacteristics::DLL)
    }

    /// File offsets of the header structures.
    #[must_use]
    pub const fn header_offsets(&self) -> &HeaderOffsets {
        &self.offsets
    }

    /// A data directory, or `None` when the optional header has fewer entries or its address is
    /// zero.
    #[must_use]
    pub fn directory(&self, index: DirectoryIndex) -> Option<DataDirectory> {
        let view = View::new(self.directories, Structure::DataDirectories);
        DataDirectory::parse(view, usize::from(index as u8) * DataDirectory::SIZE)
            .ok()
            .filter(|dir| dir.virtual_address != 0)
    }

    /// The section headers in table order.
    pub fn sections(&self) -> impl Iterator<Item = SectionHeader> + Clone + 'a {
        section_headers(self.section_table)
    }

    /// The section containing `rva` in memory and its zero-based index.
    #[must_use]
    pub fn section_for_rva(&self, rva: u32) -> Option<(usize, SectionHeader)> {
        self.sections()
            .enumerate()
            .find(|(_, s)| s.contains_rva(rva))
    }

    /// The file offset of `rva` and the number of file bytes from there to the end of its
    /// section's file-backed part or of the headers, cut at the end of the file: the bytes
    /// [`PeFile`] would give for `rva`.
    ///
    /// # Errors
    ///
    /// An error tagged `what` when `rva` has no bytes in the file.
    pub fn file_span(&self, rva: u32, what: Structure) -> Result<(u64, u64)> {
        let err = |kind| PeError::new(what, kind);
        let (start, len) = locate(
            self.section_table,
            self.optional_header.size_of_headers,
            rva,
        )
        .map_err(err)?;
        let room = self
            .file_len
            .checked_sub(start)
            .ok_or(err(ErrorKind::Truncated))?;
        Ok((start, u64::from(len).min(room)))
    }

    /// Where the loader takes the `len` bytes at `rva` from: the file offset, or `None` where
    /// it maps zeros.
    ///
    /// # Errors
    ///
    /// An error tagged `what` when the loader does not map the range, maps part of it from the
    /// file and part as zeros, or the file ends before it.
    pub fn loaded_from(&self, rva: u32, len: usize, what: Structure) -> Result<Option<u64>> {
        let err = |kind| PeError::new(what, kind);
        let from = loaded_from(
            self.section_table,
            self.optional_header.size_of_headers,
            self.optional_header.section_alignment,
            rva,
            len,
        )
        .map_err(err)?;
        if from.is_some_and(|start| {
            u64::try_from(len)
                .ok()
                .and_then(|len| start.checked_add(len))
                .is_none_or(|end| end > self.file_len)
        }) {
            return Err(err(ErrorKind::Truncated));
        }
        Ok(from)
    }

    /// Whether Windows maps the `len` bytes at `rva` in pages it can read from the start: in the
    /// headers, or in a section with `MEM_READ`, `MEM_WRITE` or `MEM_EXECUTE`. A section with
    /// none of them it maps no-access; one with `MEM_EXECUTE` alone `PAGE_EXECUTE`, which x64
    /// reads although Windows documents it as unreadable.
    #[must_use]
    pub fn maps_readable(&self, rva: u32, len: usize) -> bool {
        let header = &self.optional_header;
        let from = loaded_from(
            self.section_table,
            header.size_of_headers,
            header.section_alignment,
            rva,
            len,
        );
        from.is_ok()
            && mapped_section(self.section_table, header.section_alignment, rva).is_none_or(
                |(section, _)| {
                    let access = section.characteristics;
                    [
                        SectionCharacteristics::READ,
                        SectionCharacteristics::WRITE,
                        SectionCharacteristics::EXECUTE,
                    ]
                    .into_iter()
                    .any(|flag| access.contains(flag))
                },
            )
    }

    /// The translation for these headers over `data`, the file from its start.
    pub(crate) const fn mapping(&self, data: &'a [u8]) -> Mapping<'a> {
        Mapping {
            data,
            section_table: self.section_table,
            size_of_headers: self.optional_header.size_of_headers,
            section_alignment: self.optional_header.section_alignment,
            image_base: self.optional_header.image_base,
            pe32_plus: self.is_pe32_plus(),
        }
    }

    /// The RVA of a virtual address, or `None` when it is below the image base or too far above.
    #[must_use]
    pub fn va_to_rva(&self, va: u64) -> Option<u32> {
        va_to_rva(self.optional_header.image_base, va)
    }

    /// Where the bytes the loader maps end: the furthest of `SizeOfHeaders` and the end of any
    /// section's raw data, clamped to the file length.
    #[must_use]
    pub fn end_of_image_data(&self) -> usize {
        let headers = u64::from(self.optional_header.size_of_headers);
        let end = self
            .sections()
            .filter_map(|s| s.raw_range())
            .map(|r| r.end)
            .fold(headers, u64::max);
        offset(end.min(self.file_len))
    }

    /// File range after [`Self::end_of_image_data`], or `None` when nothing follows it. It
    /// includes an appended certificate table ([`Self::certificate_range`]).
    #[must_use]
    pub fn overlay(&self) -> Option<Range<usize>> {
        let (start, end) = (self.end_of_image_data(), offset(self.file_len));
        (start < end).then_some(start..end)
    }
}

/// A PE image parsed from untrusted bytes. [`PeFile::parse`] checks only what every query
/// depends on; each directory accessor reports its own errors, so one malformed directory does
/// not hide the rest.
///
/// Section contents start at `PointerToRawData` as stored, without the loader's rounding of
/// misaligned values; [`PeHeaders::validate_layout`] checks the rules under which the loader
/// places them at the same offsets.
#[derive(Debug, Clone, Copy)]
pub struct PeFile<'a> {
    headers: PeHeaders<'a>,
    data: &'a [u8],
}

impl<'a> PeFile<'a> {
    /// Parses the headers of an image.
    ///
    /// # Errors
    ///
    /// Returns an error when the DOS header, NT signature, file header, optional header, data
    /// directories or section table are missing, truncated or have an unsupported format.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let nt_offset = PeHeaders::nt_headers_offset(data)?;
        let nt_headers = data.get(offset(nt_offset)..).unwrap_or_default();
        let headers = PeHeaders::parse(data, nt_headers, data.len() as u64)?;
        Ok(Self { headers, data })
    }

    pub(crate) const fn mapping(&self) -> Mapping<'a> {
        self.headers.mapping(self.data)
    }

    /// The whole file, [`PeHeaders::file_len`] bytes.
    #[must_use]
    pub const fn data(&self) -> &'a [u8] {
        self.data
    }

    /// The file offset holding the byte at `rva`, or `None` when it is not in the file.
    #[must_use]
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        self.mapping().rva_to_offset(rva)
    }

    /// The address-sized value the loader maps at `rva`
    /// ([`loaded_from`](PeHeaders::loaded_from)): from the file, or zero.
    ///
    /// # Errors
    ///
    /// An error tagged `what` when the loader does not map the whole value, or maps part of it
    /// from the file and part as zeros.
    pub fn loaded_address(&self, rva: u32, what: Structure) -> Result<u64> {
        self.mapping().loaded_address(rva, what)
    }

    /// `len` file bytes starting at `rva`, all within one section or the headers.
    ///
    /// # Errors
    ///
    /// Returns an error tagged [`Structure::SectionTable`] when the range is not entirely
    /// backed by file data.
    pub fn read_rva(&self, rva: u32, len: usize) -> Result<&'a [u8]> {
        self.mapping().slice(rva, len, Structure::SectionTable)
    }

    /// File bytes from `rva` to the end of the file-backed part of its section or the headers.
    ///
    /// # Errors
    ///
    /// Returns an error tagged [`Structure::SectionTable`] when `rva` has no file data.
    pub fn read_rva_tail(&self, rva: u32) -> Result<&'a [u8]> {
        self.mapping().tail(rva, Structure::SectionTable)
    }
}

impl<'a> Deref for PeFile<'a> {
    type Target = PeHeaders<'a>;

    fn deref(&self) -> &PeHeaders<'a> {
        &self.headers
    }
}
