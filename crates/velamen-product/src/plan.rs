//! Added sections follow the image: RVAs from the image end aligned to `SectionAlignment`, raw
//! data from the kept length aligned to `FileAlignment`, so they follow any overlay (such as a
//! .NET single-file bundle) whose absolute offsets stay valid.
//!
//! Every header change is in place; no data is moved to make room. The added section headers
//! take the free slots right after the section table, which must be zero, inside
//! `SizeOfHeaders`, before every section's raw data, outside every data directory and within
//! the loader's limit of 96 sections.

use std::borrow::Cow;
use std::fmt;
use std::ops::Range;

use velamen_format::{
    DATA_ALIGNMENT, DESCRIPTOR_LEN, DIGEST_LEN, Descriptor, check_placement, descriptor_flags,
};
use velamen_pe::{
    DataDirectory, DirectoryIndex, FileHeader, LayoutError, PAGE_SIZE, PeError, PeFile,
    SectionCharacteristics, SectionHeader,
};

use crate::cfg::{CfgTable, GuardCfgError};
use crate::imports::{ImportRedirectError, plan_redirect, plan_tls};
use crate::{DESCRIPTOR_SECTION, RUNTIME_CODE_OFFSET};

mod section;

pub(crate) use section::SectionContent;

pub(crate) const CODE_SECTION: u32 = SectionCharacteristics::CODE.0
    | SectionCharacteristics::EXECUTE.0
    | SectionCharacteristics::READ.0;
pub(crate) const INITIALIZED_DATA_SECTION: u32 =
    SectionCharacteristics::INITIALIZED_DATA.0 | SectionCharacteristics::READ.0;

/// The runtime a product carries: its code, and where in the code it starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeCode<'a> {
    /// Carried verbatim at [`RUNTIME_CODE_OFFSET`]; empty for a layout-only product.
    pub code: &'a [u8],
    /// Offset in `code` of the bootstrap entry. The product starts the runtime there, at
    /// the entry point, unless it starts it from the preloader.
    pub entry: Option<u32>,
    /// Offset in `code` of the TLS preloader, which starts the runtime from a TLS callback
    /// before the entry's own, when its imports are redirected or it has TLS callbacks.
    pub preloader: Option<u32>,
}

/// Why an entry cannot become a product without moving data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    /// The certificate table is malformed.
    Certificate(PeError),
    /// The certificate table is not at the end of the file, so leaving it out would move
    /// bytes.
    CertificateNotAtEnd,
    /// The certificate table overlaps the headers or section data.
    CertificateOverlapsImage,
    /// `SectionAlignment` is below a page, so file and memory layouts coincide.
    SectionAlignment,
    /// The section table has no free slots for the added sections.
    NoFreeSectionSlot,
    /// An address or a size in the image would overflow its field.
    ImageTooLarge,
    /// The product would reach the 4 GiB file limit.
    TooLarge,
    /// Two changes overlap, or a part does not fill the place planned for it; only a
    /// malformed entry gets here.
    Overlap,
    /// The entry is guarded, but its Control Flow Guard metadata cannot be carried.
    GuardCfg(GuardCfgError),
    /// The entry's imports of package modules cannot be redirected.
    ImportRedirect(ImportRedirectError),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Certificate(error) => write!(f, "the certificate table is malformed: {error}"),
            Self::CertificateNotAtEnd => {
                f.write_str("the certificate table is not at the end of the file")
            }
            Self::CertificateOverlapsImage => {
                f.write_str("the certificate table overlaps the PE headers or section data")
            }
            Self::SectionAlignment => f.write_str(
                "section alignment is below a page, so file and memory layouts coincide",
            ),
            Self::NoFreeSectionSlot => {
                f.write_str("the section table has no free slot for the added sections")
            }
            Self::ImageTooLarge => {
                f.write_str("an address or a size in the image would overflow its field")
            }
            Self::TooLarge => f.write_str("the product would reach the 4 GiB limit"),
            Self::Overlap => f.write_str(
                "two changes to the entry overlap, or a part does not fill its planned place",
            ),
            Self::GuardCfg(error) => error.fmt(f),
            Self::ImportRedirect(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for PlanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Certificate(error) => Some(error),
            Self::GuardCfg(error) => Some(error),
            Self::ImportRedirect(error) => Some(error),
            _ => None,
        }
    }
}

/// Every change a product makes to its entry EXE. [`Self::pieces`] lists the product's bytes
/// before the package: a writer writes them, a reader compares a product with them.
#[derive(Debug, Clone)]
pub struct ProductPlan<'a> {
    kept_len: usize,
    certificate_removed: bool,
    sections: Vec<SectionHeader>,
    /// Sorted by offset and disjoint.
    writes: Vec<Write<'a>>,
    descriptor: Descriptor,
    descriptor_bytes: [u8; DESCRIPTOR_LEN],
    descriptor_offset: u64,
    check_sum_offset: Option<u64>,
}

impl ProductPlan<'_> {
    /// Entry bytes the product keeps at their offsets: all of them, or those before a
    /// certificate table at the end of the file.
    #[must_use]
    pub const fn kept_len(&self) -> usize {
        self.kept_len
    }

    /// Whether the entry's certificate table is left out.
    #[must_use]
    pub const fn certificate_removed(&self) -> bool {
        self.certificate_removed
    }

    /// The added section headers, in table order; the last is [`DESCRIPTOR_SECTION`].
    #[must_use]
    pub fn sections(&self) -> &[SectionHeader] {
        &self.sections
    }

    /// The descriptor, with the index digest [`Self::set_index_digest`] stored.
    #[must_use]
    pub const fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    /// File offset of the descriptor, the first bytes of `.vlmn`'s raw data.
    #[must_use]
    pub const fn descriptor_offset(&self) -> u64 {
        self.descriptor_offset
    }

    /// Records the digest of the package index, which is known once the package is written.
    pub fn set_index_digest(&mut self, digest: [u8; DIGEST_LEN]) {
        self.descriptor.index_digest = digest;
        self.descriptor_bytes = self.descriptor.encode();
    }

    /// File offset of `CheckSum`, when the product carries a checksum: the entry had one.
    #[must_use]
    pub const fn check_sum_offset(&self) -> Option<u64> {
        self.check_sum_offset
    }

    /// The length of the product: the package ends it.
    #[must_use]
    pub const fn product_len(&self) -> u64 {
        self.descriptor.package_offset + self.descriptor.package_len
    }

    /// The product's bytes before the package, in file order, for the entry the plan was
    /// made for.
    #[must_use]
    pub fn pieces<'p>(&'p self, entry: &'p [u8]) -> Vec<Piece<'p>> {
        let kept = entry.get(..self.kept_len).unwrap_or(entry);
        let mut pieces = Vec::with_capacity(2 * self.writes.len() + 2);
        let mut position = 0;
        for write in &self.writes {
            gap(&mut pieces, kept, position..write.offset);
            let kind = match &write.bytes {
                Bytes::Data(bytes) => PieceKind::Planned {
                    bytes,
                    what: write.what,
                },
                Bytes::Descriptor => PieceKind::Planned {
                    bytes: &self.descriptor_bytes,
                    what: write.what,
                },
                Bytes::CheckSum => PieceKind::CheckSum,
            };
            pieces.push(Piece {
                offset: write.offset,
                kind,
            });
            position = write.offset + write.len();
        }
        gap(&mut pieces, kept, position..self.descriptor.package_offset);
        pieces
    }
}

fn gap<'p>(pieces: &mut Vec<Piece<'p>>, kept: &'p [u8], range: Range<u64>) {
    let kept_end = (kept.len() as u64).clamp(range.start, range.end);
    if range.start < kept_end
        && let Some(bytes) = usize::try_from(range.start)
            .ok()
            .zip(usize::try_from(kept_end).ok())
            .and_then(|(start, end)| kept.get(start..end))
    {
        pieces.push(Piece {
            offset: range.start,
            kind: PieceKind::Entry(bytes),
        });
    }
    if kept_end < range.end {
        pieces.push(Piece {
            offset: kept_end,
            kind: PieceKind::Zeros(range.end - kept_end),
        });
    }
}

/// A run of a product's bytes before the package, as [`ProductPlan::pieces`] lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Piece<'p> {
    /// File offset of the first byte.
    pub offset: u64,
    /// What the bytes are.
    pub kind: PieceKind<'p>,
}

impl Piece<'_> {
    /// The file range the piece covers.
    #[must_use]
    pub const fn range(&self) -> Range<u64> {
        let len = match self.kind {
            PieceKind::Entry(bytes) | PieceKind::Planned { bytes, .. } => bytes.len() as u64,
            PieceKind::Zeros(len) => len,
            PieceKind::CheckSum => 4,
        };
        self.offset..self.offset + len
    }
}

/// What the bytes of a [`Piece`] are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PieceKind<'p> {
    /// Entry bytes kept at their offsets.
    Entry(&'p [u8]),
    /// Bytes the plan writes.
    Planned {
        /// The bytes.
        bytes: &'p [u8],
        /// What they are, for messages: "the runtime code", "`SizeOfImage`", and so on.
        what: &'static str,
    },
    /// This many zeros.
    Zeros(u64),
    /// The 4-byte `CheckSum`, computed over the finished file.
    CheckSum,
}

#[derive(Debug, Clone)]
pub(crate) struct Write<'a> {
    offset: u64,
    what: &'static str,
    bytes: Bytes<'a>,
}

#[derive(Debug, Clone)]
enum Bytes<'a> {
    Data(Cow<'a, [u8]>),
    /// [`ProductPlan::descriptor_bytes`], which change once the index digest is known.
    Descriptor,
    CheckSum,
}

impl<'a> Write<'a> {
    pub(crate) fn new(offset: usize, bytes: impl Into<Cow<'a, [u8]>>, what: &'static str) -> Self {
        Self {
            offset: offset as u64,
            what,
            bytes: Bytes::Data(bytes.into()),
        }
    }

    fn len(&self) -> u64 {
        match &self.bytes {
            Bytes::Data(bytes) => bytes.len() as u64,
            Bytes::Descriptor => DESCRIPTOR_LEN as u64,
            Bytes::CheckSum => 4,
        }
    }
}

/// An entry EXE whose headers pass
/// [`PeHeaders::validate_layout`](velamen_pe::PeHeaders::validate_layout), which planning
/// relies on to put the added sections after the headers and every entry section.
#[derive(Debug, Clone, Copy)]
pub struct EntryImage<'a>(PeFile<'a>);

impl<'a> EntryImage<'a> {
    /// `pe`, once its layout is checked.
    ///
    /// # Errors
    ///
    /// The first rule the headers break.
    pub fn new(pe: PeFile<'a>) -> Result<Self, LayoutError> {
        pe.validate_layout()?;
        Ok(Self(pe))
    }

    /// The image.
    #[must_use]
    pub const fn pe(&self) -> &PeFile<'a> {
        &self.0
    }
}

/// `package_modules` are compared by bare DLL name, ignoring ASCII case and a trailing `.dll`.
/// When the runtime has an entry and the entry imports any of them, those imports are
/// redirected to trampolines, which its preloader, else its entry, fills before they are
/// called. A layout-only product has no runtime to resolve trampolines, so it keeps its entry's
/// imports. The preloader starts the runtime before the entry's own TLS callbacks, so the hooks
/// see what they do.
///
/// # Errors
///
/// The [`PlanError`] that makes the product impossible without moving data.
pub fn plan_product<'a>(
    entry: &EntryImage<'_>,
    runtime: RuntimeCode<'a>,
    package_modules: &[&str],
    package_len: u64,
) -> Result<ProductPlan<'a>, PlanError> {
    let entry = entry.pe();
    let (kept_len, certificate_removed) = kept_entry(entry)?;
    // Below a page, the loader maps the file as one block, so file and memory layouts coincide
    // and nothing can be appended without moving data.
    if entry.optional_header().section_alignment < PAGE_SIZE {
        return Err(PlanError::SectionAlignment);
    }
    let planner = Planner {
        entry,
        runtime,
        kept_len,
        certificate_removed,
        package_len,
    };
    if let Some(runtime_entry) = runtime.entry
        && !package_modules.is_empty()
        && let Some(plan) = plan_redirect(&planner, runtime_entry, package_modules)?
    {
        return Ok(plan);
    }
    planner.plain()
}

fn kept_entry(entry: &PeFile<'_>) -> Result<(usize, bool), PlanError> {
    match entry.certificate_range().map_err(PlanError::Certificate)? {
        Some(range) => {
            if range.end != entry.data().len() as u64 {
                return Err(PlanError::CertificateNotAtEnd);
            }
            if range.start < entry.end_of_image_data() as u64 {
                return Err(PlanError::CertificateOverlapsImage);
            }
            // The range ends at the end of the data, so its start fits.
            Ok((usize::try_from(range.start).unwrap_or(usize::MAX), true))
        }
        None => Ok((entry.data().len(), false)),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Start {
    /// A layout-only product starts as its entry.
    Never,
    /// At the runtime entry at this offset in the code.
    EntryPoint(u32),
    Tls(PreloaderSlot),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreloaderSlot {
    /// The first of an array of its own.
    Own,
    /// The entry's empty first slot.
    Empty,
    /// The entry's first slot, which held the callback at this RVA.
    Callback(u32),
}

impl Start {
    fn descriptor_fields(self, runtime_rva: u32) -> Result<(u8, Option<u32>), PlanError> {
        Ok(match self {
            Self::Never => (0, None),
            Self::EntryPoint(offset) => (
                descriptor_flags::RUNTIME_ENTRY,
                Some(
                    runtime_rva
                        .checked_add(offset)
                        .ok_or(PlanError::ImageTooLarge)?,
                ),
            ),
            Self::Tls(PreloaderSlot::Empty) => (
                descriptor_flags::TLS_ENTRY | descriptor_flags::EMPTY_TLS_SLOT,
                None,
            ),
            Self::Tls(_) => (descriptor_flags::TLS_ENTRY, None),
        })
    }
}

#[derive(Debug)]
pub(crate) struct Added<'a> {
    pub(crate) header: SectionHeader,
    pub(crate) content: SectionContent<'a>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Planner<'e, 'a> {
    pub(crate) entry: &'e PeFile<'e>,
    pub(crate) runtime: RuntimeCode<'a>,
    kept_len: usize,
    certificate_removed: bool,
    package_len: u64,
}

impl<'a> Planner<'_, 'a> {
    /// The product with `.vlmn` alone. Where the runtime has a preloader and the entry TLS
    /// callbacks, the preloader takes the first slot of their array, whose relocation stays
    /// right for it; an entry without callbacks, or whose TLS cannot be read, starts the
    /// runtime at its entry point.
    fn plain(&self) -> Result<ProductPlan<'a>, PlanError> {
        self.free_slots(1)?;
        let (rva, raw) = self.place(None)?;
        let mut content = self.runtime_content()?;
        let mut writes = Vec::new();
        let code_rva = |offset: u32| {
            rva.checked_add(RUNTIME_CODE_OFFSET)
                .and_then(|rva| rva.checked_add(offset))
                .ok_or(PlanError::ImageTooLarge)
        };
        let image_base = self.entry.optional_header().image_base;
        let va = |rva: u32| {
            image_base
                .checked_add(u64::from(rva))
                .ok_or(PlanError::ImageTooLarge)
        };
        let chained = self.runtime.preloader.and_then(|preloader| {
            let first = plan_tls(self.entry).ok()?.first()?;
            (first.callback_rva != 0).then_some((preloader, first))
        });
        let (start, target) = match (self.runtime.entry, chained) {
            (None, _) => (Start::Never, None),
            (Some(_), Some((preloader, first))) => {
                let preloader = code_rva(preloader)?;
                writes.push(Write::new(
                    first.slot_offset,
                    va(preloader)?.to_le_bytes().to_vec(),
                    "the first TLS callback",
                ));
                let start = Start::Tls(PreloaderSlot::Callback(first.callback_rva));
                (start, Some(preloader))
            }
            (Some(entry), None) => (Start::EntryPoint(entry), Some(code_rva(entry)?)),
        };
        if let Some(target) = target
            && let Some(cfg) =
                CfgTable::of(self.entry, self.image_end()).map_err(PlanError::GuardCfg)?
        {
            let (table, count) = cfg.with_targets(&[target]);
            let table_rva = content.push(4, table, "the CFG function table")?.rva(rva)?;
            writes.extend(
                cfg.fields(va(table_rva)?, count)
                    .map_err(PlanError::GuardCfg)?,
            );
        }
        let characteristics = if self.runtime.code.is_empty() {
            INITIALIZED_DATA_SECTION
        } else {
            CODE_SECTION
        };
        let vlmn = self.section(DESCRIPTOR_SECTION, rva, raw, content, characteristics)?;
        self.finish(Vec::new(), vlmn, writes, start)
    }

    pub(crate) fn free_slots(&self, count: u16) -> Result<(), PlanError> {
        let entry = self.entry;
        let first = entry.header_offsets().section_table_end;
        let end = first + usize::from(count) * SectionHeader::SIZE;
        let free = entry
            .file_header()
            .number_of_sections
            .checked_add(count)
            .is_some_and(|sections| sections <= FileHeader::MAX_SECTIONS)
            && end <= entry.optional_header().size_of_headers as usize
            && entry
                .data()
                .get(first..end)
                .is_some_and(|slots| slots.iter().all(|&byte| byte == 0))
            && entry.sections().all(|section| {
                section
                    .raw_range()
                    .is_none_or(|raw| raw.start >= end as u64)
            })
            && DirectoryIndex::ALL
                .into_iter()
                .filter(|&index| index != DirectoryIndex::Security)
                .filter_map(|index| entry.directory(index))
                .all(|directory| {
                    let start = directory.virtual_address as usize;
                    start >= end || start.saturating_add(directory.size as usize) <= first
                });
        if free {
            Ok(())
        } else {
            Err(PlanError::NoFreeSectionSlot)
        }
    }

    pub(crate) fn image_end(&self) -> u64 {
        self.entry
            .sections()
            .map(|section| u64::from(section.virtual_address) + u64::from(section.virtual_extent()))
            .fold(
                u64::from(self.entry.optional_header().size_of_image),
                u64::max,
            )
    }

    /// The RVA and raw offset of the next added section.
    pub(crate) fn place(&self, previous: Option<&SectionHeader>) -> Result<(u32, u32), PlanError> {
        let header = self.entry.optional_header();
        let (rva, raw) = match previous {
            Some(section) => (
                u64::from(section.virtual_address) + u64::from(section.virtual_size),
                u64::from(section.pointer_to_raw_data) + u64::from(section.size_of_raw_data),
            ),
            None => (self.image_end(), self.kept_len as u64),
        };
        let rva = rva
            .checked_next_multiple_of(u64::from(header.section_alignment))
            .and_then(|rva| u32::try_from(rva).ok())
            .ok_or(PlanError::ImageTooLarge)?;
        let raw = raw
            .checked_next_multiple_of(u64::from(header.file_alignment))
            .and_then(|raw| u32::try_from(raw).ok())
            .ok_or(PlanError::TooLarge)?;
        Ok((rva, raw))
    }

    pub(crate) fn runtime_content(&self) -> Result<SectionContent<'a>, PlanError> {
        let mut content = SectionContent::new();
        content.reserve(1, DESCRIPTOR_LEN, "the descriptor")?;
        content.push(1, self.runtime.code, "the runtime code")?;
        Ok(content)
    }

    pub(crate) fn section(
        &self,
        name: [u8; 8],
        rva: u32,
        raw: u32,
        content: SectionContent<'a>,
        characteristics: u32,
    ) -> Result<Added<'a>, PlanError> {
        let virtual_size = content.len();
        let size_of_raw_data = virtual_size
            .checked_next_multiple_of(self.entry.optional_header().file_alignment)
            .ok_or(PlanError::TooLarge)?;
        rva.checked_add(virtual_size)
            .ok_or(PlanError::ImageTooLarge)?;
        raw.checked_add(size_of_raw_data)
            .ok_or(PlanError::TooLarge)?;
        Ok(Added {
            header: SectionHeader {
                name,
                virtual_size,
                virtual_address: rva,
                size_of_raw_data,
                pointer_to_raw_data: raw,
                pointer_to_relocations: 0,
                pointer_to_linenumbers: 0,
                number_of_relocations: 0,
                number_of_linenumbers: 0,
                characteristics: SectionCharacteristics(characteristics),
            },
            content,
        })
    }

    pub(crate) fn finish(
        &self,
        data: Vec<Added<'a>>,
        vlmn: Added<'a>,
        mut writes: Vec<Write<'a>>,
        start: Start,
    ) -> Result<ProductPlan<'a>, PlanError> {
        let entry = self.entry;
        let offsets = entry.header_offsets();
        let vlmn_header = vlmn.header;
        let sections: Vec<Added<'a>> = data.into_iter().chain([vlmn]).collect();
        let runtime_rva = if self.runtime.code.is_empty() {
            0
        } else {
            vlmn_header.virtual_address + RUNTIME_CODE_OFFSET
        };
        let (flags, check_sum_offset) =
            self.header_fields(&sections, start, runtime_rva, &mut writes)?;

        let mut headers = Vec::with_capacity(sections.len());
        for (slot, section) in (entry.file_header().number_of_sections..).zip(sections) {
            let raw = u64::from(section.header.pointer_to_raw_data);
            writes.push(Write::new(
                offsets.section_header(slot),
                section.header.encode().to_vec(),
                "a section header",
            ));
            writes.extend(
                section
                    .content
                    .into_parts()
                    .map(|(offset, what, bytes)| Write {
                        offset: raw + u64::from(offset),
                        what,
                        bytes: Bytes::Data(bytes),
                    }),
            );
            headers.push(section.header);
        }
        let descriptor_offset = u64::from(vlmn_header.pointer_to_raw_data);
        writes.push(Write {
            offset: descriptor_offset,
            what: "the descriptor",
            bytes: Bytes::Descriptor,
        });
        writes.sort_by_key(|write| write.offset);
        if writes
            .array_windows()
            .any(|[first, second]| first.offset + first.len() > second.offset)
        {
            return Err(PlanError::Overlap);
        }

        let package_offset = (descriptor_offset + u64::from(vlmn_header.size_of_raw_data))
            .checked_next_multiple_of(DATA_ALIGNMENT)
            .ok_or(PlanError::TooLarge)?;
        check_placement(package_offset, self.package_len).map_err(|_| PlanError::TooLarge)?;
        let descriptor = Descriptor {
            machine: entry.file_header().machine.0,
            flags,
            original_entry_point: entry.optional_header().address_of_entry_point,
            runtime_rva,
            runtime_len: u32::try_from(self.runtime.code.len()).map_err(|_| PlanError::TooLarge)?,
            tls_callback: match start {
                Start::Tls(PreloaderSlot::Callback(rva)) => rva,
                _ => 0,
            },
            package_offset,
            package_len: self.package_len,
            index_digest: [0; DIGEST_LEN],
        };
        Ok(ProductPlan {
            kept_len: self.kept_len,
            certificate_removed: self.certificate_removed,
            sections: headers,
            writes,
            descriptor_bytes: descriptor.encode(),
            descriptor,
            descriptor_offset,
            check_sum_offset,
        })
    }

    fn header_fields(
        &self,
        sections: &[Added<'a>],
        start: Start,
        runtime_rva: u32,
        writes: &mut Vec<Write<'a>>,
    ) -> Result<(u8, Option<u64>), PlanError> {
        let header = self.entry.optional_header();
        let offsets = self.entry.header_offsets();
        let count = u16::try_from(sections.len())
            .ok()
            .and_then(|added| {
                self.entry
                    .file_header()
                    .number_of_sections
                    .checked_add(added)
            })
            .ok_or(PlanError::NoFreeSectionSlot)?;
        writes.push(Write::new(
            offsets.number_of_sections(),
            count.to_le_bytes().to_vec(),
            "NumberOfSections",
        ));
        let mut code = u64::from(header.size_of_code);
        let mut initialized = u64::from(header.size_of_initialized_data);
        for section in sections {
            let raw = u64::from(section.header.size_of_raw_data);
            if section
                .header
                .characteristics
                .contains(SectionCharacteristics::CODE)
            {
                code += raw;
            } else {
                initialized += raw;
            }
        }
        for (value, original, offset, what) in [
            (
                code,
                header.size_of_code,
                offsets.size_of_code(),
                "SizeOfCode",
            ),
            (
                initialized,
                header.size_of_initialized_data,
                offsets.size_of_initialized_data(),
                "SizeOfInitializedData",
            ),
        ] {
            if value != u64::from(original) {
                let value = u32::try_from(value).map_err(|_| PlanError::ImageTooLarge)?;
                writes.push(Write::new(offset, value.to_le_bytes().to_vec(), what));
            }
        }
        let size_of_image = sections
            .last()
            .map(|last| {
                u64::from(last.header.virtual_address) + u64::from(last.header.virtual_size)
            })
            .and_then(|end| end.checked_next_multiple_of(u64::from(header.section_alignment)))
            .and_then(|size| u32::try_from(size).ok())
            .ok_or(PlanError::ImageTooLarge)?;
        writes.push(Write::new(
            offsets.size_of_image(),
            size_of_image.to_le_bytes().to_vec(),
            "SizeOfImage",
        ));

        let (flags, entry_point) = start.descriptor_fields(runtime_rva)?;
        if let Some(entry_point) = entry_point {
            writes.push(Write::new(
                offsets.address_of_entry_point(),
                entry_point.to_le_bytes().to_vec(),
                "AddressOfEntryPoint",
            ));
        }
        if self.certificate_removed {
            let none = DataDirectory {
                virtual_address: 0,
                size: 0,
            };
            writes.push(Write::new(
                offsets.data_directory(DirectoryIndex::Security),
                none.encode().to_vec(),
                "the security directory",
            ));
        }
        let check_sum_offset = (header.check_sum != 0).then_some(offsets.check_sum() as u64);
        if let Some(offset) = check_sum_offset {
            writes.push(Write {
                offset,
                what: "CheckSum",
                bytes: Bytes::CheckSum,
            });
        }
        Ok((flags, check_sum_offset))
    }
}
