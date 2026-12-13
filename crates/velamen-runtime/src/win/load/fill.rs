//! Filling runs inside `NtMapViewOfSection`, so it does no I/O and allocates nothing: the real
//! image is parsed when its placeholder is created.
//!
//! A filled view gets the page protections Windows gives a mapping of the real image file, so
//! the loader and the module see the same protections as from disk. Windows only reserves the
//! pages from the end of the headers or a section to the next section alignment, and those past
//! the last section; the placeholder's view commits them, so they become `PAGE_NOACCESS`
//! instead. An image aligned below a page Windows maps from its file as it is, to the end of the
//! last page, bytes outside its sections and past `SizeOfImage` included, and zeroes what the
//! file does not reach; so does the fill (measured on build 26300).

use std::fmt;
use std::io;
use std::ptr;
use std::sync::Arc;

use velamen_bootstrap::protocol::section_protection;
use velamen_pe::{
    CliFlags, FileCharacteristics, LayoutError, Machine, OptionalHeaderKind, PeError, PeFile,
    RelocationKind,
};
use windows_sys::Wdk::System::SystemServices::PAGE_SIZE;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    PAGE_GUARD, PAGE_NOACCESS, PAGE_PROTECTION_FLAGS, PAGE_READONLY, VirtualQuery,
};

use crate::win::hook::memory;

/// A placeholder has one section, so its mapping has only a few regions: headers, section,
/// and possibly a guard or uncommitted tail.
const MAX_REGIONS: usize = 32;

#[derive(Debug, Clone, Copy)]
struct SectionCopy {
    virtual_address: u32,
    extent: u32,
    raw_offset: u32,
    file_bytes: u32,
}

#[derive(Debug, Clone, Copy)]
struct Relocation {
    rva: u32,
    kind: RelocationKind,
}

/// A page-aligned range of RVAs. An image's ranges are sorted and disjoint and cover it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PageProtection {
    start: u32,
    end: u32,
    protection: PAGE_PROTECTION_FLAGS,
}

#[derive(Debug, Clone, Copy)]
struct Region {
    start: usize,
    len: usize,
}

impl Region {
    const EMPTY: Self = Self { start: 0, len: 0 };
}

#[derive(Debug)]
pub(crate) struct RealImage {
    pub(crate) data: Arc<Vec<u8>>,
    pub(crate) machine: Machine,
    pub(crate) kind: OptionalHeaderKind,
    pub(crate) nt_offset: usize,
    pub(crate) optional_header_offset: usize,
    pub(crate) optional_header_size: usize,
    pub(crate) image_base: u64,
    pub(crate) size_of_image: u32,
    pub(crate) size_of_headers: u32,
    pub(crate) entry: u32,
    pub(crate) section_alignment: u32,
    pub(crate) file_alignment: u32,
    pub(crate) dll_characteristics: u16,
    pub(crate) file_characteristics_offset: usize,
    pub(crate) needs_dll_flag: bool,
    pub(crate) is_managed: bool,
    pub(crate) relocs_stripped: bool,
    image_base_offset: usize,
    image_base_width: usize,
    sections: Vec<SectionCopy>,
    relocations: Vec<Relocation>,
    protections: Vec<PageProtection>,
}

impl RealImage {
    /// A 64-bit process loads a PE32 I386 image only when its CLI header marks it IL-only
    /// (`AnyCPU`); native images must be PE32+ AMD64.
    pub(crate) fn new(data: impl Into<Arc<Vec<u8>>>) -> Result<Self, FillError> {
        let data = data.into();
        let file = PeFile::parse(&data)?;
        file.validate_layout()?;
        let header = *file.optional_header();
        match (file.file_header().machine, header.kind) {
            (Machine::AMD64, OptionalHeaderKind::Pe32Plus) => {}
            (Machine::I386, OptionalHeaderKind::Pe32) => {
                let cli = file.cli_header()?.ok_or(FillError::NotX64)?;
                if !cli.flags.contains(CliFlags::IL_ONLY) {
                    return Err(FillError::NotX64);
                }
            }
            _ => return Err(FillError::NotX64),
        }
        if !file.is_dll() && file.cli_header()?.is_none() {
            return Err(FillError::NotDll);
        }
        if header.size_of_headers > header.size_of_image {
            return Err(FillError::TruncatedHeaders);
        }
        // Windows refuses an image without sections, which a placeholder would give one, and
        // maps the file of an image aligned below a page as it is, refusing one whose section is
        // larger than its raw data (measured on build 26300).
        if file.file_header().number_of_sections == 0 {
            return Err(FillError::NoSections);
        }
        if header.section_alignment < PAGE_SIZE
            && let Some(section) = file
                .sections()
                .find(|section| section.virtual_size > section.size_of_raw_data)
        {
            return Err(FillError::SectionPastRawData(section.virtual_address));
        }
        let machine = file.file_header().machine;
        let offsets = *file.header_offsets();
        let image_base_offset = offsets.image_base(header.kind);
        let image_base_width = match header.kind {
            OptionalHeaderKind::Pe32 => size_of::<u32>(),
            OptionalHeaderKind::Pe32Plus => size_of::<u64>(),
        };
        let headers_end = image_base_offset
            .checked_add(image_base_width)
            .ok_or(FillError::TruncatedHeaders)?;
        if headers_end > usize::try_from(header.size_of_headers)? {
            return Err(FillError::TruncatedHeaders);
        }

        let sections = parse_sections(&file, header.size_of_image, data.len())?;
        let relocations = parse_relocations(&file, header.size_of_image)?;
        let cli = file.cli_header()?;
        let il_only = cli.is_some_and(|cli| cli.flags.contains(CliFlags::IL_ONLY));
        let protections = page_protections(&file, il_only)?;

        let optional_header_size = usize::from(file.file_header().size_of_optional_header);
        let relocs_stripped = file
            .file_header()
            .characteristics
            .contains(FileCharacteristics::RELOCS_STRIPPED);
        let is_managed = cli.is_some();
        let needs_dll_flag = !file.is_dll();
        Ok(Self {
            data,
            machine,
            kind: header.kind,
            nt_offset: offsets.nt_headers,
            optional_header_offset: offsets.optional_header,
            optional_header_size,
            image_base: header.image_base,
            size_of_image: header.size_of_image,
            size_of_headers: header.size_of_headers,
            entry: header.address_of_entry_point,
            section_alignment: header.section_alignment,
            file_alignment: header.file_alignment,
            dll_characteristics: header.dll_characteristics.0,
            file_characteristics_offset: offsets.characteristics(),
            needs_dll_flag,
            is_managed,
            relocs_stripped,
            image_base_offset,
            image_base_width,
            sections,
            relocations,
            protections,
        })
    }

    /// Whether the sections are aligned below a page, so that Windows maps the file as it is.
    pub(crate) fn is_aligned_below_a_page(&self) -> bool {
        self.section_alignment < PAGE_SIZE
    }
}

/// The protection of every page of `file` mapped from disk, measured on build 26300: Windows
/// makes the headers read-only and each section's pages up to its extent what its
/// characteristics ask for, except that an IL-only image is read-only throughout and an image
/// aligned below a page is one copy-on-write executable block.
fn page_protections(file: &PeFile<'_>, il_only: bool) -> Result<Vec<PageProtection>, FillError> {
    let header = file.optional_header();
    let page_end = |rva: u32| {
        rva.checked_next_multiple_of(PAGE_SIZE)
            .ok_or(FillError::AddressOverflow)
    };
    let image_end = page_end(header.size_of_image)?;
    if header.section_alignment < PAGE_SIZE {
        let protection = if il_only {
            PAGE_READONLY
        } else {
            PAGE_EXECUTE_WRITECOPY
        };
        return Ok(vec![PageProtection {
            start: 0,
            end: image_end,
            protection,
        }]);
    }
    let sections = usize::from(file.file_header().number_of_sections);
    let mut protections: Vec<PageProtection> = Vec::with_capacity(2 * sections + 2);
    let mut push = |start: u32, end: u32, protection| {
        if start >= end {
            return;
        }
        if let Some(last) = protections.last_mut()
            && last.end == start
            && last.protection == protection
        {
            last.end = end;
        } else {
            protections.push(PageProtection {
                start,
                end,
                protection,
            });
        }
    };
    let mut cursor = page_end(header.size_of_headers)?;
    push(0, cursor, PAGE_READONLY);
    for section in file.sections() {
        let start = section.virtual_address;
        let end = start
            .checked_add(section.virtual_extent())
            .ok_or(FillError::SectionOutOfImage(start))
            .and_then(page_end)?;
        push(cursor, start, PAGE_NOACCESS);
        let protection = if il_only {
            PAGE_READONLY
        } else {
            section_protection(section.characteristics.0)
        };
        push(start, end, protection);
        cursor = end;
    }
    push(cursor, image_end, PAGE_NOACCESS);
    Ok(protections)
}

fn parse_sections(
    file: &PeFile<'_>,
    size_of_image: u32,
    file_len: usize,
) -> Result<Vec<SectionCopy>, FillError> {
    let mut sections = Vec::new();
    for section in file.sections() {
        let start = usize::try_from(section.virtual_address)?;
        let extent = usize::try_from(section.virtual_extent())?;
        let end = start
            .checked_add(extent)
            .ok_or(FillError::SectionOutOfImage(section.virtual_address))?;
        if end > usize::try_from(size_of_image)? {
            return Err(FillError::SectionOutOfImage(section.virtual_address));
        }
        let raw_offset = section.pointer_to_raw_data;
        let file_bytes = section.file_backed_size();
        let raw_end = (raw_offset as usize)
            .checked_add(file_bytes as usize)
            .ok_or(FillError::SectionOutOfFile(section.virtual_address))?;
        if raw_end > file_len {
            return Err(FillError::SectionOutOfFile(section.virtual_address));
        }
        sections.push(SectionCopy {
            virtual_address: section.virtual_address,
            extent: section.virtual_extent(),
            raw_offset,
            file_bytes,
        });
    }
    Ok(sections)
}

fn parse_relocations(file: &PeFile<'_>, size_of_image: u32) -> Result<Vec<Relocation>, FillError> {
    let mut relocations = Vec::new();
    for relocation in file.base_relocations()? {
        let relocation = relocation?;
        let width = match relocation.kind {
            RelocationKind::DIR64 => Some(8),
            RelocationKind::HIGHLOW => Some(4),
            RelocationKind::ABSOLUTE => continue,
            // Kept so a moved mapping can report the exact kind; a mapping at the preferred
            // base never interprets it.
            _ => None,
        };
        if width.is_some_and(|width| u64::from(relocation.rva) + width > u64::from(size_of_image)) {
            return Err(FillError::RelocationOutOfImage(relocation.rva));
        }
        relocations.push(Relocation {
            rva: relocation.rva,
            kind: relocation.kind,
        });
    }
    Ok(relocations)
}

/// Only committed, non-guard regions are written: Windows may leave the placeholder's last
/// page as a guard or uncommitted page, where one `VirtualProtect` over `SizeOfImage` fails
/// with `ERROR_INVALID_ADDRESS`.
///
/// # Errors
///
/// The caller must unmap the view after an error; its contents and page protections are
/// unspecified then.
///
/// # Safety
///
/// `base` must be the base of a committed `SEC_IMAGE` view of at least `view_size` bytes in
/// this process, and no other thread may execute from it until this function returns.
pub(crate) unsafe fn fill(
    base: *mut u8,
    view_size: usize,
    image: &RealImage,
) -> Result<(), FillError> {
    let image_size = usize::try_from(image.size_of_image)?;
    if view_size < image_size {
        return Err(FillError::ViewTooSmall {
            needed: image_size,
            actual: view_size,
        });
    }
    let flat = image.is_aligned_below_a_page();
    // A view is page-granular, so it reaches the end of the last page.
    let end = if flat {
        image_size.next_multiple_of(memory::PAGE_LEN).min(view_size)
    } else {
        image_size
    };
    let writable = Writable::new(base, end)?;
    let regions = writable.regions();
    if flat {
        let file = image
            .data
            .get(..end.min(image.data.len()))
            .unwrap_or_default();
        write_bytes(base, regions, 0, file)?;
        zero_region(base, regions, file.len(), end - file.len())?;
    } else {
        copy_headers(base, image, regions)?;
        for section in &image.sections {
            let start = usize::try_from(section.virtual_address)?;
            let extent = usize::try_from(section.extent)?;
            zero_region(base, regions, start, extent)?;

            let source = image
                .data
                .get(usize::try_from(section.raw_offset)?..)
                .and_then(|rest| rest.get(..usize::try_from(section.file_bytes).ok()?))
                .ok_or(FillError::SectionOutOfFile(section.virtual_address))?;
            if !source.is_empty() {
                write_bytes(base, regions, start, source)?;
            }
        }
    }

    if image
        .image_base_offset
        .checked_add(image.image_base_width)
        .is_none_or(|end| end > image_size)
    {
        return Err(FillError::TruncatedHeaders);
    }
    if image.needs_dll_flag {
        let slot = base.wrapping_add(image.file_characteristics_offset);
        // SAFETY: the file header lies inside `SizeOfHeaders`, inside the writable view.
        let value = unsafe { ptr::read_unaligned(slot.cast::<u16>()) };
        // SAFETY: the same two bytes are writable.
        unsafe { ptr::write_unaligned(slot.cast::<u16>(), value | FileCharacteristics::DLL.0) };
    }
    let actual = (base as u64).to_le_bytes();
    let actual = actual
        .get(..image.image_base_width)
        .ok_or(FillError::TruncatedHeaders)?;
    write_bytes(base, regions, image.image_base_offset, actual)?;

    let delta = (base as u64).wrapping_sub(image.image_base);
    if delta != 0 {
        if image.relocs_stripped {
            return Err(FillError::RelocationsStripped);
        }
        if !image.relocations.is_empty() {
            apply_relocations(base, image_size, &image.relocations, delta, regions)?;
        }
    }
    writable.protect(base, &image.protections)?;
    memory::flush_instruction_cache(base.cast_const(), image_size).map_err(FillError::Flush)?;
    Ok(())
}

struct Writable {
    entries: [Region; MAX_REGIONS],
    len: usize,
}

impl Writable {
    fn new(base: *mut u8, size: usize) -> Result<Self, FillError> {
        let mut writable = Self {
            entries: [Region::EMPTY; MAX_REGIONS],
            len: 0,
        };
        let start = base as usize;
        let end = start.checked_add(size).ok_or(FillError::AddressOverflow)?;
        let mut cursor = start;
        while cursor < end {
            let mut info = MEMORY_BASIC_INFORMATION::default();
            // SAFETY: `info` is writable for the size passed.
            let written = unsafe {
                VirtualQuery(
                    cursor as *const _,
                    &raw mut info,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            };
            if written == 0 {
                return Err(FillError::Query(io::Error::last_os_error()));
            }
            let region_start = info.BaseAddress as usize;
            let region_end = region_start
                .checked_add(info.RegionSize)
                .ok_or(FillError::AddressOverflow)?;
            let segment_start = cursor.max(region_start);
            let segment_end = region_end.min(end);
            if segment_end <= cursor {
                return Err(FillError::Query(io::Error::other(
                    "VirtualQuery did not advance over the view",
                )));
            }
            if info.State == MEM_COMMIT
                && info.Protect & PAGE_GUARD == 0
                && segment_start < segment_end
            {
                if writable.len == MAX_REGIONS {
                    return Err(FillError::TooManyRegions);
                }
                memory::protect(
                    segment_start as *mut u8,
                    segment_end - segment_start,
                    PAGE_EXECUTE_READWRITE,
                )
                .map_err(FillError::Protect)?;
                if let Some(slot) = writable.entries.get_mut(writable.len) {
                    *slot = Region {
                        start: segment_start,
                        len: segment_end - segment_start,
                    };
                    writable.len += 1;
                }
            }
            cursor = segment_end;
        }
        Ok(writable)
    }

    fn regions(&self) -> &[Region] {
        self.entries.get(..self.len).unwrap_or_default()
    }

    fn protect(&self, base: *mut u8, protections: &[PageProtection]) -> Result<(), FillError> {
        for region in self.regions() {
            let region_end = region.start.saturating_add(region.len);
            for range in protections {
                let start = (base as usize).saturating_add(range.start as usize);
                let end = (base as usize).saturating_add(range.end as usize);
                let (start, end) = (start.max(region.start), end.min(region_end));
                if start < end {
                    memory::protect(start as *mut u8, end - start, range.protection)
                        .map_err(FillError::Protect)?;
                }
            }
        }
        Ok(())
    }
}

fn copy_headers(base: *mut u8, image: &RealImage, regions: &[Region]) -> Result<(), FillError> {
    let len = usize::try_from(image.size_of_headers)?;
    let headers = image.data.get(..len).ok_or(FillError::TruncatedHeaders)?;
    write_bytes(base, regions, 0, headers)
}

fn write_bytes(
    base: *mut u8,
    regions: &[Region],
    offset: usize,
    source: &[u8],
) -> Result<(), FillError> {
    let start = (base as usize)
        .checked_add(offset)
        .ok_or(FillError::AddressOverflow)?;
    let end = start
        .checked_add(source.len())
        .ok_or(FillError::AddressOverflow)?;
    let mut cursor = start;
    for region in regions {
        if region.start >= end {
            break;
        }
        let region_end = region.start.saturating_add(region.len);
        if region_end <= cursor {
            continue;
        }
        let write_start = cursor.max(region.start);
        let write_end = region_end.min(end);
        if write_start < write_end {
            let source_offset = write_start - start;
            let source_end = source_offset + (write_end - write_start);
            let chunk = source
                .get(source_offset..source_end)
                .ok_or(FillError::AddressOverflow)?;
            // SAFETY: the region was made writable for its length, and `chunk` lies in
            // `source`, which cannot overlap the mapped view.
            unsafe {
                ptr::copy_nonoverlapping(chunk.as_ptr(), write_start as *mut u8, chunk.len());
            }
            cursor = write_end;
        }
        if cursor >= end {
            break;
        }
    }
    if cursor < end {
        return Err(FillError::PageNotWritable {
            rva: u32::try_from(offset).unwrap_or(u32::MAX),
        });
    }
    Ok(())
}

/// Unlike `write_bytes`, skips bytes outside writable regions instead of failing.
fn zero_region(
    base: *mut u8,
    regions: &[Region],
    offset: usize,
    len: usize,
) -> Result<(), FillError> {
    let start = (base as usize)
        .checked_add(offset)
        .ok_or(FillError::AddressOverflow)?;
    let end = start.checked_add(len).ok_or(FillError::AddressOverflow)?;
    for region in regions {
        if region.start >= end {
            break;
        }
        let region_end = region.start.saturating_add(region.len);
        if region_end <= start {
            continue;
        }
        let write_start = start.max(region.start);
        let write_end = region_end.min(end);
        if write_start < write_end {
            // SAFETY: the region was made writable for its length, and the range lies
            // entirely inside it.
            unsafe { ptr::write_bytes(write_start as *mut u8, 0, write_end - write_start) };
        }
    }
    Ok(())
}

fn apply_relocations(
    base: *mut u8,
    image_size: usize,
    relocations: &[Relocation],
    delta: u64,
    regions: &[Region],
) -> Result<(), FillError> {
    for relocation in relocations {
        let start = usize::try_from(relocation.rva)?;
        let width = match relocation.kind {
            RelocationKind::DIR64 => 8,
            RelocationKind::HIGHLOW => 4,
            other => return Err(FillError::UnsupportedRelocation(other.0)),
        };
        let end = start.checked_add(width);
        if end.is_none_or(|end| end > image_size) {
            return Err(FillError::RelocationOutOfImage(relocation.rva));
        }
        let address = (base as usize)
            .checked_add(start)
            .ok_or(FillError::AddressOverflow)?;
        if !range_writable(regions, address, width) {
            return Err(FillError::PageNotWritable {
                rva: relocation.rva,
            });
        }
        let slot = base.wrapping_add(start);
        match relocation.kind {
            RelocationKind::DIR64 => {
                // SAFETY: the 8-byte slot is inside a writable region of the view.
                let value = unsafe { ptr::read_unaligned(slot.cast::<u64>()) };
                // SAFETY: the same slot is writable.
                unsafe { ptr::write_unaligned(slot.cast::<u64>(), value.wrapping_add(delta)) };
            }
            RelocationKind::HIGHLOW => {
                // SAFETY: the 4-byte slot is inside a writable region of the view.
                let value = unsafe { ptr::read_unaligned(slot.cast::<u32>()) };
                // Only the low 32 bits, as the loader does for a PE32 header; an IL-only
                // image runs no code that could see a 64-bit addend.
                let addend = (delta & 0xFFFF_FFFF) as u32;
                // SAFETY: the same slot is writable.
                unsafe { ptr::write_unaligned(slot.cast::<u32>(), value.wrapping_add(addend)) };
            }
            _ => return Err(FillError::UnsupportedRelocation(relocation.kind.0)),
        }
    }
    Ok(())
}

fn range_writable(regions: &[Region], start: usize, len: usize) -> bool {
    let Some(end) = start.checked_add(len) else {
        return false;
    };
    let mut cursor = start;
    for region in regions {
        if region.start > cursor {
            return false;
        }
        let region_end = region.start.saturating_add(region.len);
        if region_end > cursor {
            cursor = region_end;
        }
        if cursor >= end {
            return true;
        }
    }
    cursor >= end
}

#[derive(Debug)]
pub enum FillError {
    /// The real image is not a valid PE image.
    Pe(PeError),
    /// The real image breaks a layout rule the loader depends on.
    Layout(LayoutError),
    /// The real image is neither an x64 PE32+ image nor an IL-only managed PE32 assembly.
    NotX64,
    NotDll,
    /// The headers do not contain the fields this module patches.
    TruncatedHeaders,
    /// The mapped view is smaller than the real image.
    ViewTooSmall {
        /// Bytes needed.
        needed: usize,
        /// Bytes available.
        actual: usize,
    },
    /// The image has no sections.
    NoSections,
    /// A section's raw data lies past the end of the real file.
    SectionOutOfFile(u32),
    /// A section lies past `SizeOfImage`.
    SectionOutOfImage(u32),
    /// A section of an image aligned below a page is larger than its raw data.
    SectionPastRawData(u32),
    /// The image has no base relocations but must be moved.
    RelocationsStripped,
    /// A relocation has a kind this module does not apply.
    UnsupportedRelocation(u8),
    /// A relocation target lies outside `SizeOfImage`.
    RelocationOutOfImage(u32),
    /// A write or relocation target lies in a page the view did not commit, or a guard page.
    PageNotWritable {
        /// RVA of the first byte the fill needed.
        rva: u32,
    },
    /// The placeholder mapping has more distinct protection regions than this module
    /// tracks.
    TooManyRegions,
    AddressOverflow,
    /// A page protection could not be changed.
    Protect(io::Error),
    /// The memory state of the view could not be queried.
    Query(io::Error),
    /// The instruction cache could not be flushed.
    Flush(io::Error),
}

impl fmt::Display for FillError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pe(error) => write!(f, "the real image is malformed: {error}"),
            Self::Layout(error) => write!(f, "the real image layout is unsupported: {error}"),
            Self::NotX64 => f.write_str(
                "the real image is neither an x64 PE32+ image nor an IL-only managed PE32 assembly",
            ),
            Self::NotDll => f.write_str("the real image is not a DLL"),
            Self::TruncatedHeaders => f.write_str("the real image headers are truncated"),
            Self::ViewTooSmall { needed, actual } => {
                write!(
                    f,
                    "the mapped view has {actual} bytes, but {needed} are needed"
                )
            }
            Self::NoSections => f.write_str("the image has no sections"),
            Self::SectionOutOfFile(rva) => {
                write!(
                    f,
                    "section data at RVA {rva:#x} lies past the end of the file"
                )
            }
            Self::SectionOutOfImage(rva) => {
                write!(f, "section at RVA {rva:#x} lies past SizeOfImage")
            }
            Self::SectionPastRawData(rva) => write!(
                f,
                "section at RVA {rva:#x} of an image aligned below a page is larger than its raw data"
            ),
            Self::RelocationsStripped => {
                f.write_str("the image has no base relocations but was mapped away from its base")
            }
            Self::UnsupportedRelocation(kind) => {
                write!(f, "relocation kind {kind} is not supported on x64")
            }
            Self::RelocationOutOfImage(rva) => {
                write!(f, "relocation at RVA {rva:#x} lies outside SizeOfImage")
            }
            Self::PageNotWritable { rva } => {
                write!(
                    f,
                    "the bytes at RVA {rva:#x} are not in a writable mapped page"
                )
            }
            Self::TooManyRegions => {
                f.write_str("the placeholder mapping has too many protection regions")
            }
            Self::AddressOverflow => f.write_str("an image address computation overflowed"),
            Self::Protect(error) => write!(f, "changing page protection failed: {error}"),
            Self::Query(error) => write!(f, "querying the mapped view failed: {error}"),
            Self::Flush(error) => write!(f, "flushing the instruction cache failed: {error}"),
        }
    }
}

impl std::error::Error for FillError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Pe(error) => Some(error),
            Self::Layout(error) => Some(error),
            Self::Protect(error) | Self::Query(error) | Self::Flush(error) => Some(error),
            _ => None,
        }
    }
}

impl From<PeError> for FillError {
    fn from(error: PeError) -> Self {
        Self::Pe(error)
    }
}

impl From<LayoutError> for FillError {
    fn from(error: LayoutError) -> Self {
        Self::Layout(error)
    }
}

impl From<std::num::TryFromIntError> for FillError {
    fn from(_: std::num::TryFromIntError) -> Self {
        Self::TruncatedHeaders
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use velamen_testkit::pe::{AMD64, Image, Section};
    use windows_sys::Win32::System::Memory::{
        MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_READWRITE, PAGE_WRITECOPY, VirtualAlloc,
        VirtualProtect,
    };

    use crate::win::load::test_support::{Allocation, kernel32};

    fn avalonia_base() -> RealImage {
        let data =
            velamen_testkit::samples::read("x64/avalonia/net10.0/multifile-scd/Avalonia.Base.dll");
        RealImage::new(data).expect("Avalonia.Base.dll is not a usable managed image")
    }

    /// Code at 0x2000 that ends a page before the next section alignment, copy-on-write data
    /// at 0x4000 spanning two pages, and a `SizeOfImage` two pages past it.
    fn aligned_to(section_alignment: u32) -> Vec<u8> {
        let mut bytes = Image::new(AMD64)
            .with_section(
                Section::new(".text", 0x2000, vec![0xC3; 0x800]).characteristics(0x6000_0020),
            )
            .with_section(
                Section::new(".data", 0x4000, vec![1; 0x200])
                    .virtual_size(0x1800)
                    .characteristics(0xC000_0040),
            )
            .build();
        let offsets = *PeFile::parse(&bytes)
            .expect("the image parses")
            .header_offsets();
        let mut put = |offset: usize, value: u32| {
            bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        };
        put(offsets.optional_header + 32, section_alignment);
        put(offsets.size_of_image(), 0x8000);
        bytes
    }

    fn protections(bytes: &[u8], il_only: bool) -> Vec<(u32, u32, PAGE_PROTECTION_FLAGS)> {
        let file = PeFile::parse(bytes).expect("the image parses");
        page_protections(&file, il_only)
            .expect("the image has page protections")
            .into_iter()
            .map(|range| (range.start, range.end, range.protection))
            .collect()
    }

    #[test]
    fn pages_get_the_protection_of_a_mapped_image_file() {
        let bytes = aligned_to(0x2000);
        assert_eq!(
            protections(&bytes, false),
            [
                (0, 0x1000, PAGE_READONLY),
                (0x1000, 0x2000, PAGE_NOACCESS),
                (0x2000, 0x3000, PAGE_EXECUTE_READ),
                (0x3000, 0x4000, PAGE_NOACCESS),
                (0x4000, 0x6000, PAGE_WRITECOPY),
                (0x6000, 0x8000, PAGE_NOACCESS),
            ]
        );
        assert_eq!(
            protections(&bytes, true),
            [
                (0, 0x1000, PAGE_READONLY),
                (0x1000, 0x2000, PAGE_NOACCESS),
                (0x2000, 0x3000, PAGE_READONLY),
                (0x3000, 0x4000, PAGE_NOACCESS),
                (0x4000, 0x6000, PAGE_READONLY),
                (0x6000, 0x8000, PAGE_NOACCESS),
            ],
            "an IL-only image is read-only"
        );
    }

    /// A DLL aligned to 512 bytes, whose code lies at 0x400 in the file and in memory.
    fn code_at_0x400(virtual_size: u32) -> Vec<u8> {
        Image::new(AMD64)
            .characteristics(FileCharacteristics::EXECUTABLE_IMAGE.0 | FileCharacteristics::DLL.0)
            .section_alignment(0x200)
            .with_section(
                Section::new(".text", 0x400, vec![0xC3; 0x200])
                    .raw(0x400, 0x200)
                    .virtual_size(virtual_size)
                    .characteristics(0x6000_0020),
            )
            .build()
    }

    #[test]
    fn a_section_larger_than_its_raw_data_is_refused_below_a_page() {
        assert!(RealImage::new(code_at_0x400(0x200)).is_ok());
        let refused = RealImage::new(code_at_0x400(0x201));
        assert!(
            matches!(refused, Err(FillError::SectionPastRawData(0x400))),
            "{refused:?}"
        );
    }

    #[test]
    fn an_image_without_sections_is_refused() {
        let image = Image::new(AMD64)
            .characteristics(FileCharacteristics::EXECUTABLE_IMAGE.0 | FileCharacteristics::DLL.0)
            .build();
        let refused = RealImage::new(image);
        assert!(matches!(refused, Err(FillError::NoSections)), "{refused:?}");
    }

    #[test]
    fn an_image_aligned_below_a_page_is_one_block() {
        let bytes = aligned_to(0x200);
        assert_eq!(
            protections(&bytes, false),
            [(0, 0x8000, PAGE_EXECUTE_WRITECOPY)]
        );
        assert_eq!(protections(&bytes, true), [(0, 0x8000, PAGE_READONLY)]);
    }

    #[test]
    fn a_protection_the_view_refuses_fails_the_fill() {
        let image = kernel32();
        let size = usize::try_from(image.size_of_image).unwrap();
        let view = Allocation::new(size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        // SAFETY: `view` is a committed range of `size` bytes and no thread executes from it.
        let result = unsafe { fill(view.0, size, &image) };
        assert!(
            matches!(result, Err(FillError::Protect(_))),
            "private memory cannot be copy-on-write, so kernel32's data must fail: {result:?}"
        );
    }

    #[test]
    fn a_view_smaller_than_the_image_is_rejected_before_writing() {
        let image = kernel32();
        let page = Allocation::new(0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        let too_small = usize::try_from(image.size_of_image)
            .unwrap()
            .saturating_sub(1);
        // SAFETY: `page` is a committed 0x1000-byte writable allocation; the view size
        // passed is deliberately smaller than the image.
        let result = unsafe { fill(page.0, too_small.min(0x1000), &image) };
        assert!(matches!(result, Err(FillError::ViewTooSmall { .. })));
    }

    #[test]
    fn a_section_out_of_file_fails_without_panicking() {
        let mut image = kernel32();
        image.sections[0].raw_offset = u32::MAX;
        let size = usize::try_from(image.size_of_image).unwrap();
        let view = Allocation::new(size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        // SAFETY: `view` is a committed range of `size` bytes and no thread executes from it.
        let result = unsafe { fill(view.0, size, &image) };
        assert!(matches!(result, Err(FillError::SectionOutOfFile(_))));
    }

    #[test]
    #[ignore = "needs the built x64 Avalonia sample: cargo xtask samples build --arch x64 --sample avalonia --dotnet 10"]
    fn a_pe32_managed_image_uses_the_pe32_offsets() {
        let image = avalonia_base();
        assert_eq!(image.machine, Machine::I386);
        assert_eq!(image.kind, OptionalHeaderKind::Pe32);
        assert_eq!(image.image_base_width, 4);
        assert_eq!(image.image_base_offset, image.optional_header_offset + 28);
        let file = PeFile::parse(image.data.as_slice()).expect("the real image parses");
        assert_eq!(
            image.image_base,
            file.optional_header().image_base,
            "the 32-bit ImageBase is widened without changing its value"
        );
    }

    #[test]
    #[ignore = "needs the built x64 Avalonia sample: cargo xtask samples build --arch x64 --sample avalonia --dotnet 10"]
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the reads use read_unaligned, which accepts an unaligned pointer"
    )]
    fn a_pe32_image_is_filled_at_a_foreign_base() {
        let image = avalonia_base();
        let size = usize::try_from(image.size_of_image).unwrap();
        let allocation = Allocation::new(size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        let view = allocation.0;
        if view as u64 == image.image_base {
            eprintln!("skipping the PE32 fill test: the preferred base was allocated");
            return;
        }
        // SAFETY: `view` is a committed range of `size` bytes and no thread executes from it.
        let result = unsafe { fill(view, size, &image) };
        assert!(result.is_ok(), "{result:?}");

        let field = view.wrapping_add(image.image_base_offset).cast::<u32>();
        // SAFETY: `image_base_offset + 4` was checked against the image size, which the view
        // covers.
        let written = unsafe { ptr::read_unaligned(field) };
        assert_eq!(
            written,
            u32::try_from((view as u64) & u64::from(u32::MAX)).unwrap(),
            "the PE32 ImageBase field"
        );

        let file = PeFile::parse(image.data.as_slice()).expect("the real image parses");
        let relocation = image
            .relocations
            .iter()
            .find(|relocation| relocation.kind == RelocationKind::HIGHLOW)
            .expect("Avalonia.Base has a HIGHLOW relocation");
        let offset = file
            .rva_to_offset(relocation.rva)
            .expect("the relocation is file-backed");
        let original = u32::from_le_bytes(*image.data[offset..].first_chunk().expect("four bytes"));
        let slot = view
            .wrapping_add(usize::try_from(relocation.rva).unwrap())
            .cast::<u32>();
        // SAFETY: the relocation lies inside the image and the view covers it.
        let actual = unsafe { ptr::read_unaligned(slot) };
        let delta = u32::try_from((view as u64 - image.image_base) & u64::from(u32::MAX))
            .unwrap_or_default();
        assert_eq!(
            actual,
            original.wrapping_add(delta),
            "the HIGHLOW relocation was not applied"
        );
    }

    #[test]
    #[ignore = "needs the built x64 Avalonia sample: cargo xtask samples build --arch x64 --sample avalonia --dotnet 10"]
    fn uncommitted_and_guard_pages_are_skipped() {
        let image = avalonia_base();
        let size = usize::try_from(image.size_of_image).unwrap();
        let last_page = size - 0x1000;

        let reserved = Allocation::new(size, MEM_RESERVE, PAGE_READWRITE);
        let view = reserved.0;
        // SAFETY: the range is reserved and `last_page` bytes of it are committed here.
        let committed = unsafe { VirtualAlloc(view.cast(), last_page, MEM_COMMIT, PAGE_READWRITE) };
        assert_eq!(committed, view.cast());
        // SAFETY: the committed part and the view size are valid; no thread executes it.
        let reserved_fill = unsafe { fill(view, size, &image) };
        assert!(reserved_fill.is_ok(), "{reserved_fill:?}");
        drop(reserved);

        let guarded = Allocation::new(size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        let view = guarded.0;
        let mut previous = 0;
        // SAFETY: the whole range is committed and only the last page's protection changes.
        let marked = unsafe {
            VirtualProtect(
                view.wrapping_add(last_page).cast(),
                0x1000,
                PAGE_READWRITE | PAGE_GUARD,
                &raw mut previous,
            )
        };
        assert_ne!(marked, 0, "marking the guard page failed");
        // SAFETY: the committed part and the view size are valid; no thread executes it.
        let guarded_fill = unsafe { fill(view, size, &image) };
        assert!(guarded_fill.is_ok(), "{guarded_fill:?}");

        let mut info = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: `info` is writable and the address is inside the allocation.
        let written = unsafe {
            VirtualQuery(
                view.wrapping_add(last_page).cast(),
                &raw mut info,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        assert_ne!(written, 0);
        assert_ne!(info.Protect & PAGE_GUARD, 0, "the guard page was cleared");
    }
}
