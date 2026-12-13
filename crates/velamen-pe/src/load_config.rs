use std::ops::Range;

use crate::error::{ErrorKind, PeError, Result, Structure};
use crate::headers::DirectoryIndex;
use crate::image::{Mapping, PeFile, PeHeaders};
use crate::view::{View, offset, table_len};

#[derive(Clone, Copy)]
struct Field {
    pe32: usize,
    pe32_plus: usize,
    width: Width,
}

#[derive(Clone, Copy)]
enum Width {
    U16,
    U32,
    Address,
}

const fn field(pe32: usize, pe32_plus: usize, width: Width) -> Field {
    Field {
        pe32,
        pe32_plus,
        width,
    }
}

const GUARD_CF_FUNCTION_TABLE: Field = field(80, 128, Width::Address);
const GUARD_CF_FUNCTION_COUNT: Field = field(84, 136, Width::Address);
const GUARD_FLAGS: Field = field(88, 144, Width::U32);
const DYNAMIC_VALUE_RELOC_TABLE: Field = field(120, 192, Width::Address);
const CHPE_METADATA_POINTER: Field = field(124, 200, Width::Address);
const DYNAMIC_VALUE_RELOC_TABLE_OFFSET: Field = field(136, 224, Width::U32);
const DYNAMIC_VALUE_RELOC_TABLE_SECTION: Field = field(140, 228, Width::U16);

/// `IMAGE_GUARD_*` bits of the load configuration `GuardFlags` field.
pub mod guard_flags {
    /// `IMAGE_GUARD_CF_INSTRUMENTED`.
    pub const CF_INSTRUMENTED: u32 = 0x0000_0100;
    /// `IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT`.
    pub const CF_FUNCTION_TABLE_PRESENT: u32 = 0x0000_0400;
    /// Shift of `IMAGE_GUARD_CF_FUNCTION_TABLE_SIZE_MASK`: extra bytes after each table RVA.
    pub const CF_FUNCTION_TABLE_SIZE_SHIFT: u32 = 28;
}

/// `IMAGE_LOAD_CONFIG_DIRECTORY32` or `IMAGE_LOAD_CONFIG_DIRECTORY64`. A field exists only when
/// the stored `Size` covers it, so accessors return `None` for fields the image predates.
#[derive(Debug, Clone, Copy)]
pub struct LoadConfig<'a> {
    view: View<'a>,
    map: Mapping<'a>,
}

impl<'a> PeFile<'a> {
    /// The load configuration directory, or `None` when the image has none.
    ///
    /// # Errors
    ///
    /// Returns an error when the directory's address has no file data or the stored `Size`
    /// is smaller than the `Size` field itself or runs past the data.
    pub fn load_config(&self) -> Result<Option<LoadConfig<'a>>> {
        let Some(dir) = self.directory(DirectoryIndex::LoadConfig) else {
            return Ok(None);
        };
        let map = self.mapping();
        LoadConfig::parse(map.view(dir.virtual_address, Structure::LoadConfig)?, map).map(Some)
    }
}

impl<'a> PeHeaders<'a> {
    /// The load configuration directory in `bytes`, the file bytes from its RVA, for a reader
    /// that does not hold the file. Its own fields read as from [`PeFile::load_config`]; the
    /// methods that follow its addresses find no file data.
    ///
    /// # Errors
    ///
    /// As [`PeFile::load_config`] for the stored `Size`.
    pub fn load_config_from(&self, bytes: &'a [u8]) -> Result<LoadConfig<'a>> {
        LoadConfig::parse(View::new(bytes, Structure::LoadConfig), self.mapping(&[]))
    }
}

impl<'a> LoadConfig<'a> {
    fn parse(view: View<'a>, map: Mapping<'a>) -> Result<Self> {
        // Linkers keep the directory size at the legacy 64 bytes, so the structure's own `Size`
        // is what the loader trusts.
        let size = view.u32(0)?;
        if size < 4 {
            return Err(view.err(ErrorKind::InvalidSize(size.into())));
        }
        Ok(Self {
            view: view.sub(0, offset(size))?,
            map,
        })
    }

    fn read(&self, field: Field) -> Option<u64> {
        let plus = self.map.pe32_plus;
        let at = if plus { field.pe32_plus } else { field.pe32 };
        match field.width {
            Width::U16 => self.view.u16(at).ok().map(u64::from),
            Width::U32 => self.view.u32(at).ok().map(u64::from),
            Width::Address => self.view.address(at, plus).ok(),
        }
    }

    fn read_u32(&self, field: Field) -> Option<u32> {
        self.read(field).and_then(|v| u32::try_from(v).ok())
    }

    fn field(&self, field: Field) -> Option<Range<usize>> {
        let plus = self.map.pe32_plus;
        let at = if plus { field.pe32_plus } else { field.pe32 };
        let width = match field.width {
            Width::Address if plus => 8,
            Width::U16 => 2,
            Width::U32 | Width::Address => 4,
        };
        let end = at.checked_add(width)?;
        (end <= self.view.bytes().len()).then_some(at..end)
    }

    /// The stored `Size` of the structure.
    #[must_use]
    pub fn size(&self) -> u32 {
        u32::try_from(self.view.bytes().len()).unwrap_or(u32::MAX)
    }

    /// `GuardCFFunctionTable` (VA).
    #[must_use]
    pub fn guard_cf_function_table(&self) -> Option<u64> {
        self.read(GUARD_CF_FUNCTION_TABLE)
    }

    /// `GuardCFFunctionCount`.
    #[must_use]
    pub fn guard_cf_function_count(&self) -> Option<u64> {
        self.read(GUARD_CF_FUNCTION_COUNT)
    }

    /// The byte range of `GuardCFFunctionTable` within the structure, when `Size` covers it.
    #[must_use]
    pub fn guard_cf_function_table_field(&self) -> Option<Range<usize>> {
        self.field(GUARD_CF_FUNCTION_TABLE)
    }

    /// The byte range of `GuardCFFunctionCount` within the structure, when `Size` covers it.
    #[must_use]
    pub fn guard_cf_function_count_field(&self) -> Option<Range<usize>> {
        self.field(GUARD_CF_FUNCTION_COUNT)
    }

    /// `GuardFlags`; see [`guard_flags`].
    #[must_use]
    pub fn guard_flags(&self) -> Option<u32> {
        self.read_u32(GUARD_FLAGS)
    }

    /// The CFG function table, empty when the image has none.
    ///
    /// # Errors
    ///
    /// Returns an error when the table address is invalid or the table runs past its data.
    pub fn guard_cf_functions(&self) -> Result<GuardFunctions<'a>> {
        let what = Structure::GuardFunctionTable;
        let (Some(va), Some(count)) = (
            self.guard_cf_function_table(),
            self.guard_cf_function_count(),
        ) else {
            return Ok(GuardFunctions::default());
        };
        if va == 0 || count == 0 {
            return Ok(GuardFunctions::default());
        }
        let extra = self.guard_flags().unwrap_or(0) >> guard_flags::CF_FUNCTION_TABLE_SIZE_SHIFT;
        let stride = 4 + offset(extra);
        let count =
            u32::try_from(count).map_err(|_| PeError::new(what, ErrorKind::InvalidSize(count)))?;
        let bytes = self
            .map
            .va_view(va, what)?
            .slice(0, table_len(count, stride, what)?)?;
        Ok(GuardFunctions { bytes, stride })
    }

    /// Whether `CHPEMetadataPointer` is present and nonzero, which only hybrid images have.
    pub(crate) fn has_chpe_metadata(&self) -> Result<bool> {
        let Some(va) = self.read(CHPE_METADATA_POINTER).filter(|&va| va != 0) else {
            return Ok(false);
        };
        // Version, CodeMap and CodeMapCount are common to every CHPE metadata version.
        self.map
            .va_view(va, Structure::ChpeMetadata)?
            .slice(0, 12)?;
        Ok(true)
    }

    /// Found through `DynamicValueRelocTableSection` and `DynamicValueRelocTableOffset`, falling
    /// back to the older `DynamicValueRelocTable` VA.
    pub(crate) fn dynamic_relocations(&self) -> Result<Option<DynamicRelocations<'a>>> {
        let what = Structure::DynamicRelocations;
        let section = self.read(DYNAMIC_VALUE_RELOC_TABLE_SECTION).unwrap_or(0);
        let view = if section != 0 {
            let index = u32::try_from(section).unwrap_or(u32::MAX);
            let header = self
                .map
                .sections()
                .nth(offset(index - 1))
                .ok_or(PeError::new(what, ErrorKind::InvalidSectionIndex(index)))?;
            let within = self.read_u32(DYNAMIC_VALUE_RELOC_TABLE_OFFSET).unwrap_or(0);
            let rva = header
                .virtual_address
                .checked_add(within)
                .ok_or(PeError::new(what, ErrorKind::Overflow))?;
            self.map.view(rva, what)?
        } else if let Some(va) = self.read(DYNAMIC_VALUE_RELOC_TABLE).filter(|&va| va != 0) {
            self.map.va_view(va, what)?
        } else {
            return Ok(None);
        };
        let version = view.u32(0)?;
        if !matches!(version, 1 | 2) {
            return Err(view.err(ErrorKind::UnsupportedVersion(version)));
        }
        let size = view.u32(4)?;
        Ok(Some(DynamicRelocations {
            version,
            entries: view.slice(8, offset(size))?,
            pe32_plus: self.map.pe32_plus,
        }))
    }
}

/// The CFG function table.
#[derive(Debug, Clone, Default)]
pub struct GuardFunctions<'a> {
    bytes: &'a [u8],
    stride: usize,
}

/// One entry of the CFG function table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuardFunction {
    /// RVA of a valid indirect call target.
    pub rva: u32,
    /// The first metadata byte (`IMAGE_GUARD_FLAG_*`), or zero when entries carry none.
    pub flags: u8,
}

impl<'a> GuardFunctions<'a> {
    /// The table bytes as stored: `GuardCFFunctionCount` entries of [`Self::stride`] bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Bytes per entry: the 4-byte RVA plus the metadata bytes `GuardFlags` declares.
    #[must_use]
    pub const fn stride(&self) -> usize {
        self.stride
    }
}

impl Iterator for GuardFunctions<'_> {
    type Item = GuardFunction;

    fn next(&mut self) -> Option<GuardFunction> {
        let (entry, rest) = self.bytes.split_at_checked(self.stride)?;
        self.bytes = rest;
        let view = View::new(entry, Structure::GuardFunctionTable);
        Some(GuardFunction {
            rva: view.u32(0).ok()?,
            flags: view.u8(4).unwrap_or(0),
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let len = self.bytes.len().checked_div(self.stride).unwrap_or(0);
        (len, Some(len))
    }
}

impl ExactSizeIterator for GuardFunctions<'_> {}

/// `IMAGE_DYNAMIC_RELOCATION_ARM64X`: the `Symbol` of the fixups that rewrite an ARM64X image
/// into its other view.
const DYNAMIC_RELOCATION_ARM64X: u64 = 6;

/// `IMAGE_DYNAMIC_RELOCATION_TABLE` and the entries after it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DynamicRelocations<'a> {
    version: u32,
    entries: &'a [u8],
    pe32_plus: bool,
}

impl DynamicRelocations<'_> {
    /// Whether any entry carries ARM64X fixups, which only ARM64X images have; the entries after
    /// the first such one are not read.
    pub(crate) fn has_arm64x(&self) -> Result<bool> {
        let mut rest = self.entries;
        while !rest.is_empty() {
            let (symbol, len) = self.entry(rest)?;
            if symbol == DYNAMIC_RELOCATION_ARM64X {
                return Ok(true);
            }
            rest = rest.get(len..).unwrap_or_default();
        }
        Ok(false)
    }

    /// The `Symbol` of the entry that starts `rest`, and the entry's length.
    fn entry(&self, rest: &[u8]) -> Result<(u64, usize)> {
        let view = View::new(rest, Structure::DynamicRelocations);
        let address = if self.pe32_plus { 8 } else { 4 };
        if self.version == 1 {
            // IMAGE_DYNAMIC_RELOCATION{32,64}: Symbol, BaseRelocSize.
            let symbol = view.address(0, self.pe32_plus)?;
            let header = address + 4;
            let size = offset(view.u32(address)?);
            view.slice(header, size)?;
            Ok((symbol, header + size))
        } else {
            // IMAGE_DYNAMIC_RELOCATION{32,64}_V2: HeaderSize, FixupInfoSize, Symbol, SymbolGroup,
            // Flags.
            let header = offset(view.u32(0)?);
            let fixup_size = offset(view.u32(4)?);
            let minimum = 8 + address + 8;
            if header < minimum {
                return Err(view.err(ErrorKind::InvalidSize(view.u32(0)?.into())));
            }
            let symbol = view.address(8, self.pe32_plus)?;
            view.slice(header, fixup_size)?;
            Ok((symbol, header + fixup_size))
        }
    }
}
