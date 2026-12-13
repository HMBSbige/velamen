use std::collections::{HashSet, TryReserveError};
use std::fmt;

use velamen_pe::{
    BaseRelocations, DataDirectory, DirectoryIndex, DllCharacteristics, ErrorKind, Machine,
    PeError, PeFile, PeHeaders, RelocationKind, SectionCharacteristics, SectionHeader, Structure,
    guard_flags,
};

use super::{
    IMPORTS_MALFORMED, NOT_PE32_PLUS, NOT_X64, RELOCATIONS_MALFORMED, TLS_CALLBACKS_MALFORMED,
    TLS_DIRECTORY_LEN, TLS_MALFORMED,
};
use crate::cfg::GuardCfgError;
use crate::extension::{
    ExtensionError, ExtensionSections, ImportExtension, RedirectedImport, SLOT_LEN,
};
use crate::{DESCRIPTOR_SECTION, IMPORT_METADATA_SECTION, RESOLVED_SLOTS_SECTION};

/// Why a product's redirected entry imports cannot be read, or disagree with its image.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RedirectedImportsError {
    /// The image has the extension but is not PE32+.
    NotPe32Plus,
    /// The image has the extension but is not an AMD64 image.
    NotX64,
    /// The `.vlmnt` extension is malformed.
    Extension(ExtensionError),
    /// A structure the check reads is truncated; the string names it.
    Truncated(&'static str),
    /// Offset or size arithmetic overflowed; the string names the calculation.
    Overflow(&'static str),
    /// An IAT slot, trampoline or resolved slot cannot be read.
    Imports(PeError),
    /// The base relocation table is malformed.
    Relocations(PeError),
    /// The TLS directory is malformed.
    Tls(PeError),
    /// A TLS callback entry is malformed.
    TlsCallbacks(PeError),
    /// The Control Flow Guard metadata cannot be read.
    GuardCfg(GuardCfgError),
    /// A part of the image does not match the redirected imports; the string names it.
    Mismatch(&'static str),
}

impl fmt::Display for RedirectedImportsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPe32Plus => f.write_str(NOT_PE32_PLUS),
            Self::NotX64 => f.write_str(NOT_X64),
            Self::Extension(error) => error.fmt(f),
            Self::Truncated(what) => write!(f, "{what} is truncated"),
            Self::Overflow(what) => write!(f, "{what} overflows"),
            Self::Imports(error) => write!(f, "{IMPORTS_MALFORMED}: {error}"),
            Self::Relocations(error) => write!(f, "{RELOCATIONS_MALFORMED}: {error}"),
            Self::Tls(error) => write!(f, "{TLS_MALFORMED}: {error}"),
            Self::TlsCallbacks(error) => write!(f, "{TLS_CALLBACKS_MALFORMED}: {error}"),
            Self::GuardCfg(error) => error.fmt(f),
            Self::Mismatch(what) => write!(f, "{what} does not match the redirected imports"),
        }
    }
}

impl std::error::Error for RedirectedImportsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Imports(error)
            | Self::Relocations(error)
            | Self::Tls(error)
            | Self::TlsCallbacks(error) => Some(error),
            Self::GuardCfg(error) => Some(error),
            _ => None,
        }
    }
}

fn read_u64(bytes: &[u8], offset: usize) -> Result<u64, RedirectedImportsError> {
    bytes
        .get(offset..)
        .and_then(<[u8]>::first_chunk)
        .copied()
        .map(u64::from_le_bytes)
        .ok_or(RedirectedImportsError::Truncated("a 64-bit field"))
}

/// A product image read through `read(offset, buf)`: the headers are at hand, and a check
/// reads only the bytes it names.
pub(crate) struct Image<'a, R> {
    pub(crate) pe: PeHeaders<'a>,
    read: R,
}

/// Why a check of an [`Image`] stopped.
pub(crate) enum Failure<E> {
    Read(E),
    /// The image disagrees with itself.
    Found(RedirectedImportsError),
}

impl<E> From<RedirectedImportsError> for Failure<E> {
    fn from(error: RedirectedImportsError) -> Self {
        Self::Found(error)
    }
}

pub(crate) struct Tls {
    pub(crate) directory: [u8; TLS_DIRECTORY_LEN as usize],
    /// The RVA `AddressOfCallBacks` names, or `None` when it is zero.
    pub(crate) callbacks_rva: Option<u32>,
}

impl Tls {
    fn field(&self, offset: usize) -> Result<u64, RedirectedImportsError> {
        read_u64(&self.directory, offset)
    }
}

impl<'a, R, E> Image<'a, R>
where
    R: FnMut(u64, &mut [u8]) -> Result<(), E>,
    E: From<TryReserveError>,
{
    pub(crate) const fn new(pe: PeHeaders<'a>, read: R) -> Self {
        Self { pe, read }
    }

    /// Fills `buf` from `rva`, whose bytes must all lie in the file-backed part of one section
    /// or of the headers; `error` tags a range that does not.
    fn fill(
        &mut self,
        rva: u32,
        buf: &mut [u8],
        what: Structure,
        error: fn(PeError) -> RedirectedImportsError,
    ) -> Result<(), Failure<E>> {
        let (start, room) = self.pe.file_span(rva, what).map_err(error)?;
        if u64::try_from(buf.len()).is_ok_and(|len| len <= room) {
            (self.read)(start, buf).map_err(Failure::Read)
        } else {
            Err(error(PeError::new(what, ErrorKind::Truncated)).into())
        }
    }

    fn bytes(
        &mut self,
        rva: u32,
        len: u32,
        what: Structure,
        error: fn(PeError) -> RedirectedImportsError,
    ) -> Result<Vec<u8>, Failure<E>> {
        // A length past what `rva` has in the file fails before anything is reserved.
        let (_, room) = self.pe.file_span(rva, what).map_err(error)?;
        if u64::from(len) > room {
            return Err(error(PeError::new(what, ErrorKind::Truncated)).into());
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(len as usize)
            .map_err(|error| Failure::Read(error.into()))?;
        bytes.resize(len as usize, 0);
        self.fill(rva, &mut bytes, what, error)?;
        Ok(bytes)
    }

    fn u64(
        &mut self,
        rva: u32,
        what: Structure,
        error: fn(PeError) -> RedirectedImportsError,
    ) -> Result<u64, Failure<E>> {
        let mut bytes = [0; 8];
        self.fill(rva, &mut bytes, what, error)?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// The PE32+ TLS directory.
    pub(crate) fn tls(&mut self) -> Result<Option<Tls>, Failure<E>> {
        let Some(entry) = self.pe.directory(DirectoryIndex::Tls) else {
            return Ok(None);
        };
        let mut directory = [0; TLS_DIRECTORY_LEN as usize];
        self.fill(
            entry.virtual_address,
            &mut directory,
            Structure::TlsDirectory,
            RedirectedImportsError::Tls,
        )?;
        let callbacks = read_u64(&directory, 24)?;
        let callbacks_rva =
            match callbacks {
                0 => None,
                va => Some(self.pe.va_to_rva(va).ok_or(RedirectedImportsError::Tls(
                    PeError::new(Structure::TlsDirectory, ErrorKind::InvalidVa(va)),
                ))?),
            };
        Ok(Some(Tls {
            directory,
            callbacks_rva,
        }))
    }

    /// The TLS callback in slot `index` of the array at `callbacks_rva`, as the loader reads it
    /// ([`PeHeaders::loaded_from`]).
    pub(crate) fn tls_callback(
        &mut self,
        callbacks_rva: u32,
        index: u32,
    ) -> Result<u64, Failure<E>> {
        let rva = index
            .checked_mul(SLOT_LEN)
            .and_then(|offset| callbacks_rva.checked_add(offset))
            .ok_or(RedirectedImportsError::Overflow("a TLS callback"))?;
        let from = self
            .pe
            .loaded_from(rva, SLOT_LEN as usize, Structure::TlsDirectory)
            .map_err(RedirectedImportsError::TlsCallbacks)?;
        let Some(offset) = from else {
            return Ok(0);
        };
        let mut slot = [0; SLOT_LEN as usize];
        (self.read)(offset, &mut slot).map_err(Failure::Read)?;
        Ok(u64::from_le_bytes(slot))
    }
}

fn section_content<'a>(
    pe: &PeFile<'a>,
    section: &SectionHeader,
) -> Result<&'a [u8], RedirectedImportsError> {
    let start = usize::try_from(section.pointer_to_raw_data)
        .map_err(|_| RedirectedImportsError::Overflow("a section's raw offset"))?;
    let len = usize::try_from(section.size_of_raw_data)
        .map_err(|_| RedirectedImportsError::Overflow("a section's raw size"))?;
    let end = start
        .checked_add(len)
        .ok_or(RedirectedImportsError::Overflow("a section's raw range"))?;
    pe.data()
        .get(start..end)
        .ok_or(RedirectedImportsError::Truncated("a section's raw data"))
}

/// The redirected imports of `image` (a product's image through at least the raw data of
/// `.vlmnt`), in the order the planner wrote them; `Ok(None)` without an extension, whatever
/// the machine.
///
/// # Errors
///
/// An image with the extension is not PE32+ x64, or the extension is malformed.
pub fn read_redirected_imports(
    image: &PeFile<'_>,
) -> Result<Option<Vec<RedirectedImport>>, RedirectedImportsError> {
    let Some(sections) = extension_sections(image)? else {
        return Ok(None);
    };
    let section = section_content(image, &sections.metadata)?;
    ImportExtension::parse(sections, section)
        .map_err(RedirectedImportsError::Extension)?
        .imports()
        .collect::<Result<_, _>>()
        .map(Some)
        .map_err(RedirectedImportsError::Extension)
}

fn extension_sections(
    pe: &PeHeaders<'_>,
) -> Result<Option<ExtensionSections>, RedirectedImportsError> {
    let Some(sections) = ExtensionSections::find(pe) else {
        return Ok(None);
    };
    if !pe.is_pe32_plus() {
        return Err(RedirectedImportsError::NotPe32Plus);
    }
    if pe.file_header().machine != Machine::AMD64 {
        return Err(RedirectedImportsError::NotX64);
    }
    Ok(Some(sections))
}

/// Every redirected IAT slot must point at a trampoline that jumps through its resolved slot,
/// every resolved slot must start at the fail thunk, the relocation, TLS and CFG tables must
/// cover the new pointers, and the sections must keep their places and access. A preloader is
/// the first TLS callback, in the callback array of the TLS directory the extension records or
/// in the entry's own. An image without an extension passes.
#[expect(
    clippy::too_many_lines,
    reason = "one pass over the extension, its trampolines, relocations, TLS and CFG"
)]
pub(crate) fn verify_redirected_imports<R, E>(image: &mut Image<'_, R>) -> Result<(), Failure<E>>
where
    R: FnMut(u64, &mut [u8]) -> Result<(), E>,
    E: From<TryReserveError>,
{
    let pe = image.pe;
    let Some(sections) = extension_sections(&pe)? else {
        return Ok(());
    };
    let content = image.bytes(
        sections.metadata.virtual_address,
        sections.metadata.file_backed_size(),
        Structure::SectionTable,
        |_| RedirectedImportsError::Truncated("a section's raw data"),
    )?;
    let extension =
        ImportExtension::parse(sections, &content).map_err(RedirectedImportsError::Extension)?;
    let header = extension.header();
    let imports = extension
        .imports()
        .collect::<Result<Vec<_>, _>>()
        .map_err(RedirectedImportsError::Extension)?;
    if pe.directory(DirectoryIndex::BoundImport).is_some() {
        return Err(RedirectedImportsError::Mismatch("the bound import directory").into());
    }
    let Some(vlmn) = pe
        .sections()
        .last()
        .filter(|section| section.name == DESCRIPTOR_SECTION)
    else {
        return Err(RedirectedImportsError::Mismatch("the .vlmn section").into());
    };
    let count = usize::from(pe.file_header().number_of_sections);
    let (metadata, slots) = (
        count
            .checked_sub(3)
            .and_then(|index| pe.sections().nth(index)),
        count
            .checked_sub(2)
            .and_then(|index| pe.sections().nth(index)),
    );
    let (Some(metadata_section), Some(slots_section)) = (metadata, slots) else {
        return Err(RedirectedImportsError::Mismatch("the import section order").into());
    };
    if metadata_section.name != IMPORT_METADATA_SECTION
        || slots_section.name != RESOLVED_SLOTS_SECTION
    {
        return Err(RedirectedImportsError::Mismatch("the import section order").into());
    }
    if metadata_section
        .characteristics
        .contains(SectionCharacteristics::WRITE)
        || !metadata_section
            .characteristics
            .contains(SectionCharacteristics::READ)
    {
        return Err(RedirectedImportsError::Mismatch("the .vlmnt access").into());
    }
    if !slots_section
        .characteristics
        .contains(SectionCharacteristics::WRITE)
    {
        return Err(RedirectedImportsError::Mismatch("the .vlmnd access").into());
    }
    if !vlmn
        .characteristics
        .contains(SectionCharacteristics::EXECUTE)
        || vlmn.characteristics.contains(SectionCharacteristics::WRITE)
    {
        return Err(RedirectedImportsError::Mismatch("the .vlmn access").into());
    }
    if metadata_section.pointer_to_raw_data >= slots_section.pointer_to_raw_data
        || slots_section.pointer_to_raw_data >= vlmn.pointer_to_raw_data
        || metadata_section.virtual_address >= slots_section.virtual_address
        || slots_section.virtual_address >= vlmn.virtual_address
    {
        return Err(RedirectedImportsError::Mismatch("the import section layout").into());
    }
    let image_base = pe.optional_header().image_base;
    let mut trampolines = Vec::new();
    let mut resolved = None;
    for &RedirectedImport {
        iat_rva,
        resolved_slot_rva,
        ..
    } in &imports
    {
        let target = image
            .u64(iat_rva, Structure::Imports, RedirectedImportsError::Imports)?
            .checked_sub(image_base)
            .and_then(|rva| u32::try_from(rva).ok())
            .ok_or(RedirectedImportsError::Mismatch("an IAT slot"))?;
        if !vlmn.contains_rva(target) {
            return Err(RedirectedImportsError::Mismatch("an IAT slot's trampoline").into());
        }
        let mut trampoline = [0; 6];
        image.fill(
            target,
            &mut trampoline,
            Structure::Imports,
            RedirectedImportsError::Imports,
        )?;
        let [0xFF, 0x25, displacement @ ..] = trampoline else {
            return Err(RedirectedImportsError::Mismatch("a trampoline").into());
        };
        let jump = i64::from(target) + 6 + i64::from(i32::from_le_bytes(displacement));
        if jump != i64::from(resolved_slot_rva) {
            return Err(RedirectedImportsError::Mismatch("a trampoline target").into());
        }
        trampolines.push(target);
        let value = image.u64(
            resolved_slot_rva,
            Structure::Imports,
            RedirectedImportsError::Imports,
        )?;
        if resolved.is_some_and(|first| first != value) {
            return Err(RedirectedImportsError::Mismatch("a resolved slot's value").into());
        }
        resolved.get_or_insert(value);
    }
    if let Some(first) = resolved {
        let fail_rva = first
            .checked_sub(image_base)
            .and_then(|rva| u32::try_from(rva).ok())
            .ok_or(RedirectedImportsError::Mismatch("a resolved slot"))?;
        if !vlmn.contains_rva(fail_rva) {
            return Err(RedirectedImportsError::Mismatch("a resolved slot's fail thunk").into());
        }
    }

    let expected_relocation = DataDirectory {
        virtual_address: header.reloc,
        size: header.reloc_size,
    };
    let relocation = pe.directory(DirectoryIndex::BaseReloc);
    if header.reloc != 0 && relocation != Some(expected_relocation) {
        return Err(RedirectedImportsError::Mismatch("the relocation directory").into());
    }
    let mut dir64 = HashSet::new();
    if let Some(directory) = relocation.filter(|directory| directory.size != 0) {
        let table = image.bytes(
            directory.virtual_address,
            directory.size,
            Structure::BaseRelocations,
            RedirectedImportsError::Relocations,
        )?;
        for relocation in BaseRelocations::parse(&table, directory.virtual_address) {
            let relocation = relocation.map_err(RedirectedImportsError::Relocations)?;
            if relocation.kind == RelocationKind::DIR64 {
                dir64.insert(relocation.rva);
            }
        }
    }
    for import in &imports {
        for rva in [import.iat_rva, import.resolved_slot_rva] {
            if !dir64.contains(&rva) {
                return Err(RedirectedImportsError::Mismatch("a required relocation").into());
            }
        }
    }

    let preloader = verify_tls(image, header.tls, &metadata_section, &vlmn, &dir64)?;

    if let Some(cfg) = guard_cf_table(image)? {
        if !pe
            .va_to_rva(cfg.address)
            .is_some_and(|rva| metadata_section.contains_rva(rva))
        {
            return Err(RedirectedImportsError::Mismatch("GuardCFFunctionTable").into());
        }
        if !dir64.contains(&cfg.table_field_rva) {
            return Err(RedirectedImportsError::Mismatch("a CFG relocation").into());
        }
        if !cfg.targets.is_sorted() {
            return Err(RedirectedImportsError::Mismatch("the CFG function order").into());
        }
        let mut targets = trampolines;
        targets.extend(preloader);
        let entry_point = pe.optional_header().address_of_entry_point;
        if vlmn.contains_rva(entry_point) {
            targets.push(entry_point);
        }
        for rva in targets {
            if !cfg.targets.contains(&rva) {
                return Err(RedirectedImportsError::Mismatch("a CFG function entry").into());
            }
        }
    }
    Ok(())
}

struct GuardTable {
    /// The VA in `GuardCFFunctionTable`.
    address: u64,
    table_field_rva: u32,
    /// The function RVAs, in table order.
    targets: Vec<u32>,
}

/// The CFG function table, as `CfgTable::read` finds it in a whole image; `None` without
/// `GUARD_CF`.
fn guard_cf_table<R, E>(image: &mut Image<'_, R>) -> Result<Option<GuardTable>, Failure<E>>
where
    R: FnMut(u64, &mut [u8]) -> Result<(), E>,
    E: From<TryReserveError>,
{
    let cfg = RedirectedImportsError::GuardCfg;
    let pe = image.pe;
    if !pe
        .optional_header()
        .dll_characteristics
        .contains(DllCharacteristics::GUARD_CF)
    {
        return Ok(None);
    }
    let directory = pe
        .directory(DirectoryIndex::LoadConfig)
        .ok_or(cfg(GuardCfgError::NoLoadConfig))?;
    let load_config = |error| RedirectedImportsError::GuardCfg(GuardCfgError::LoadConfig(error));
    let mut size = [0; 4];
    image.fill(
        directory.virtual_address,
        &mut size,
        Structure::LoadConfig,
        load_config,
    )?;
    let bytes = image.bytes(
        directory.virtual_address,
        u32::from_le_bytes(size),
        Structure::LoadConfig,
        load_config,
    )?;
    let config = pe.load_config_from(&bytes).map_err(load_config)?;
    let (Some(address), Some(count), Some(field)) = (
        config.guard_cf_function_table(),
        config.guard_cf_function_count(),
        config.guard_cf_function_table_field(),
    ) else {
        return Err(cfg(GuardCfgError::MissingFields).into());
    };
    if address == 0 || count == 0 {
        return Err(cfg(GuardCfgError::NoFunctionTable).into());
    }
    let flags = config
        .guard_flags()
        .ok_or(cfg(GuardCfgError::MissingGuardFlags))?;
    let stride = 4 + (flags >> guard_flags::CF_FUNCTION_TABLE_SIZE_SHIFT);
    let function_table =
        |error| RedirectedImportsError::GuardCfg(GuardCfgError::FunctionTable(error));
    let invalid = |value| function_table(PeError::new(Structure::GuardFunctionTable, value));
    let rva = pe
        .va_to_rva(address)
        .ok_or(invalid(ErrorKind::InvalidVa(address)))?;
    let len = u32::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(stride))
        .ok_or(invalid(ErrorKind::InvalidSize(count)))?;
    let table = image.bytes(rva, len, Structure::GuardFunctionTable, function_table)?;
    let table_field_rva = u32::try_from(field.start)
        .ok()
        .and_then(|offset| directory.virtual_address.checked_add(offset))
        .ok_or(cfg(GuardCfgError::LoadConfigLocation))?;
    Ok(Some(GuardTable {
        address,
        table_field_rva,
        targets: table
            .chunks_exact(stride as usize)
            .filter_map(<[u8]>::first_chunk)
            .map(|rva| u32::from_le_bytes(*rva))
            .collect(),
    }))
}

/// Checks the TLS directory the extension records at `recorded`, if any, and returns the
/// preloader, the first TLS callback where it lies in `.vlmn`.
fn verify_tls<R, E>(
    image: &mut Image<'_, R>,
    recorded: u32,
    metadata: &SectionHeader,
    vlmn: &SectionHeader,
    dir64: &HashSet<u32>,
) -> Result<Option<u32>, Failure<E>>
where
    R: FnMut(u64, &mut [u8]) -> Result<(), E>,
    E: From<TryReserveError>,
{
    let pe = image.pe;
    let expected = DataDirectory {
        virtual_address: recorded,
        size: TLS_DIRECTORY_LEN,
    };
    if recorded != 0 && pe.directory(DirectoryIndex::Tls) != Some(expected) {
        return Err(RedirectedImportsError::Mismatch("the TLS directory entry").into());
    }
    let Some(tls) = image.tls()? else {
        return Ok(None);
    };
    let mut callbacks = Vec::new();
    if let Some(callbacks_rva) = tls.callbacks_rva {
        for index in 0.. {
            match image.tls_callback(callbacks_rva, index)? {
                0 => break,
                callback => callbacks.push(callback),
            }
        }
    }
    let preloader = callbacks
        .first()
        .and_then(|&first| pe.va_to_rva(first))
        .filter(|&rva| vlmn.contains_rva(rva));
    let callbacks_rva = || {
        tls.callbacks_rva
            .ok_or(RedirectedImportsError::Mismatch("AddressOfCallbacks"))
    };
    if recorded == 0 {
        // The entry's own directory: only the preloader's slot changed.
        if preloader.is_some() && !dir64.contains(&callbacks_rva()?) {
            return Err(RedirectedImportsError::Mismatch("a TLS callback relocation").into());
        }
        return Ok(preloader);
    }
    let callbacks_rva = callbacks_rva()?;
    let address_of_index = tls.field(16)?;
    if address_of_index == 0 {
        return Err(RedirectedImportsError::Mismatch("AddressOfIndex").into());
    }
    let index_rva = pe
        .va_to_rva(address_of_index)
        .ok_or(RedirectedImportsError::Mismatch("AddressOfIndex"))?;
    let index_writable = pe.section_for_rva(index_rva).is_some_and(|(_, section)| {
        section
            .characteristics
            .contains(SectionCharacteristics::WRITE)
    });
    if !index_writable {
        return Err(RedirectedImportsError::Mismatch("AddressOfIndex").into());
    }
    if !metadata.contains_rva(callbacks_rva) {
        return Err(RedirectedImportsError::Mismatch("AddressOfCallbacks").into());
    }
    if preloader.is_none() {
        return Err(RedirectedImportsError::Mismatch("the TLS preloader").into());
    }
    // Every callback is non-zero and its slot lies inside the array read above.
    for index in (0_u32..).take(callbacks.len()) {
        let rva = index
            .checked_mul(SLOT_LEN)
            .and_then(|offset| callbacks_rva.checked_add(offset))
            .ok_or(RedirectedImportsError::Overflow("a TLS callback"))?;
        if !dir64.contains(&rva) {
            return Err(RedirectedImportsError::Mismatch("a TLS callback relocation").into());
        }
    }
    for field in [0u32, 8, 16, 24] {
        let value = tls.field(field as usize)?;
        if value != 0 && !dir64.contains(&(recorded + field)) {
            return Err(RedirectedImportsError::Mismatch("a TLS relocation").into());
        }
    }
    Ok(preloader)
}
