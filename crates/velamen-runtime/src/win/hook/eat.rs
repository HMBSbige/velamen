//! Export address table patches: the slot gets the RVA of a thunk, so both `GetProcAddress`
//! and the loader hand out the thunk.

use std::ffi::{CStr, CString};
use std::fmt;
use std::io;
use std::ptr;

use velamen_pe::{DirectoryIndex, search_export_names};
use windows_sys::Win32::System::LibraryLoader::GetProcAddress;

use super::memory;
use super::module::{MAX_SYMBOL_NAME, Module, ModuleError, ModuleReference};
use super::thunk::{Thunk, ThunkError};

const MAX_FORWARDER: usize = 4096;

/// What an export pointed at before it was patched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginalExport {
    /// A function or data address, available from [`ExportPatch::original_address`].
    Address,
    /// A forwarder string such as `KERNEL32.VerLanguageNameA`.
    Forwarder(CString),
}

impl OriginalExport {
    #[must_use]
    pub fn forwarder(&self) -> Option<&CStr> {
        match self {
            Self::Address => None,
            Self::Forwarder(string) => Some(string.as_c_str()),
        }
    }
}

/// One patched export, which holds its module. Dropping it restores the slot best-effort;
/// [`Self::restore`] reports failures.
pub struct ExportPatch {
    module: ModuleReference,
    name: CString,
    slot: *mut u32,
    original_rva: u32,
    original: OriginalExport,
    resolved: *const (),
    thunk: Thunk,
}

impl ExportPatch {
    /// Replaces the export `name` of `module` with a thunk forwarding to `target`.
    ///
    /// # Safety
    ///
    /// `target` must be a function with the signature and calling convention of the export,
    /// and must stay valid while the patch is applied.
    pub unsafe fn patch(
        module: ModuleReference,
        name: &str,
        target: *const (),
    ) -> Result<Self, ExportError> {
        if target.is_null() {
            return Err(ExportError::NullTarget);
        }
        let name = CString::new(name).map_err(|_| ExportError::InvalidName)?;
        let found = find_export(&module, ExportSymbol::Name(name.to_bytes()))?
            .ok_or(ExportError::NotFound)?;
        let (slot, original_rva) = (found.slot, found.original_rva);
        if !slot.is_aligned() {
            return Err(ExportError::Misaligned);
        }
        let original = found
            .forwarder
            .map_or(OriginalExport::Address, |forwarder| {
                OriginalExport::Forwarder(forwarder.to_owned())
            });
        // SAFETY: `module` is a loaded image and `name` is a NUL-terminated byte string.
        let resolved = unsafe { GetProcAddress(module.base().cast(), name.as_ptr().cast::<u8>()) };
        let Some(resolved) = resolved else {
            return Err(ExportError::Unresolved(io::Error::last_os_error()));
        };
        let resolved = resolved as *const ();
        let thunk = Thunk::new(module.base(), target)?;
        let rva = thunk
            .rva_from(module.base())
            .ok_or(ExportError::ThunkOutOfRange)?;
        if memory::read_slot(slot) != original_rva {
            return Err(ExportError::SlotChanged);
        }
        memory::write_slot(slot, rva).map_err(ExportError::Write)?;
        // SAFETY: as above; the slot now holds the thunk's RVA.
        let visible = unsafe { GetProcAddress(module.base().cast(), name.as_ptr().cast::<u8>()) }
            .is_some_and(|function| function as *const () == thunk.address());
        if !visible {
            let _ = memory::write_slot(slot, original_rva);
            return Err(ExportError::NotVisible);
        }
        Ok(Self {
            module,
            name,
            slot,
            original_rva,
            original,
            resolved,
            thunk,
        })
    }

    /// The thunk `GetProcAddress` now returns.
    #[must_use]
    pub fn thunk(&self) -> *const () {
        self.thunk.address()
    }

    /// The address `GetProcAddress` returned before the patch.
    #[must_use]
    pub fn original_address(&self) -> *const () {
        self.resolved
    }

    #[must_use]
    pub fn original(&self) -> &OriginalExport {
        &self.original
    }

    fn slot_mapped(&self) -> bool {
        memory::image_contains(
            self.module.base_address(),
            self.module.size(),
            self.slot as usize,
            size_of::<u32>(),
        )
    }

    /// Writes the original RVA back and verifies that `GetProcAddress` resolves it again.
    pub fn restore(&mut self) -> Result<(), ExportError> {
        if self.slot.is_null() {
            return Ok(());
        }
        if !self.slot_mapped() {
            return Err(ExportError::ModuleUnloaded);
        }
        let current = memory::read_slot(self.slot);
        if current == self.original_rva {
            self.slot = ptr::null_mut();
            return Ok(());
        }
        let ours = self.thunk.rva_from(self.module.base());
        if Some(current) != ours {
            return Err(ExportError::SlotChanged);
        }
        memory::write_slot(self.slot, self.original_rva).map_err(ExportError::Write)?;
        self.slot = ptr::null_mut();
        // SAFETY: the module is still loaded (checked above) and `name` is terminated.
        let restored =
            unsafe { GetProcAddress(self.module.base().cast(), self.name.as_ptr().cast::<u8>()) }
                .is_some_and(|function| function as *const () == self.resolved);
        if !restored {
            return Err(ExportError::RestoreMismatch);
        }
        Ok(())
    }
}

impl Drop for ExportPatch {
    fn drop(&mut self) {
        if self.slot.is_null() || !self.slot_mapped() {
            return;
        }
        let current = memory::read_slot(self.slot);
        if Some(current) == self.thunk.rva_from(self.module.base()) {
            let _ = memory::write_slot(self.slot, self.original_rva);
        }
    }
}

impl fmt::Debug for ExportPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportPatch")
            .field("module", &self.module)
            .field("name", &self.name)
            .field("slot", &self.slot)
            .field("original_rva", &self.original_rva)
            .field("original", &self.original)
            .field("resolved", &self.resolved)
            .field("thunk", &self.thunk)
            .finish()
    }
}

/// An export as `GetProcAddress` looks it up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportSymbol<'a> {
    Name(&'a [u8]),
    Ordinal(u16),
}

/// The forwarder string of the export of `module` a lookup of `symbol` finds; `None` where it
/// finds none, or one that is no forwarder.
#[must_use]
pub fn export_forwarder<'m>(module: &'m Module, symbol: ExportSymbol<'_>) -> Option<&'m CStr> {
    find_export(module, symbol).ok()??.forwarder
}

struct FoundExport<'m> {
    slot: *mut u32,
    original_rva: u32,
    forwarder: Option<&'m CStr>,
}

fn find_export<'m>(
    module: &'m Module,
    symbol: ExportSymbol<'_>,
) -> Result<Option<FoundExport<'m>>, ExportError> {
    let headers = module.headers().ok_or(ExportError::Image)?;
    let Some(directory) = headers.directory(DirectoryIndex::Export) else {
        return Ok(None);
    };
    let base_rva = directory.virtual_address;
    let field = |offset: u32| {
        base_rva
            .checked_add(offset)
            .and_then(|rva| module.read_u32(rva))
            .ok_or(ExportError::Malformed)
    };
    let function_count = field(20)?;
    let functions = field(28)?;
    let directory_end = base_rva
        .checked_add(directory.size)
        .ok_or(ExportError::Malformed)?;

    let index = match symbol {
        ExportSymbol::Name(name) => {
            let name_count = field(24)?;
            let names = field(32)?;
            let ordinals = field(36)?;
            let Some(index) = NameTable::new(module, names, name_count)?.find(name) else {
                return Ok(None);
            };
            let ordinal_offset = u32::try_from(index)
                .ok()
                .and_then(|index| index.checked_mul(2))
                .ok_or(ExportError::Malformed)?;
            let index = module
                .read_u16(
                    ordinals
                        .checked_add(ordinal_offset)
                        .ok_or(ExportError::Malformed)?,
                )
                .ok_or(ExportError::Malformed)?;
            if u32::from(index) >= function_count {
                return Err(ExportError::Malformed);
            }
            u32::from(index)
        }
        ExportSymbol::Ordinal(ordinal) => {
            let Some(index) = u32::from(ordinal)
                .checked_sub(field(16)?)
                .filter(|&index| index < function_count)
            else {
                return Ok(None);
            };
            index
        }
    };
    let slot_rva = index
        .checked_mul(4)
        .and_then(|offset| functions.checked_add(offset))
        .ok_or(ExportError::Malformed)?;
    let original_rva = module.read_u32(slot_rva).ok_or(ExportError::Malformed)?;
    let slot: *mut u32 = module
        .address_of(slot_rva, 4)
        .ok_or(ExportError::Malformed)?
        .cast();
    let forwarder = if (base_rva..directory_end).contains(&original_rva) {
        Some(
            module
                .cstr(original_rva, MAX_FORWARDER)
                .ok_or(ExportError::Malformed)?,
        )
    } else {
        None
    };
    Ok(Some(FoundExport {
        slot,
        original_rva,
        forwarder,
    }))
}

/// `AddressOfNames`, read only where it lies in one section.
struct NameTable<'a> {
    module: &'a Module,
    rva: u32,
    /// `NumberOfNames`.
    count: usize,
    /// The entries up to the end of the table's section.
    available: usize,
}

impl<'a> NameTable<'a> {
    fn new(module: &'a Module, rva: u32, count: u32) -> Result<Self, ExportError> {
        Ok(Self {
            module,
            rva,
            count: usize::try_from(count).unwrap_or(usize::MAX),
            available: module.tail_len(rva).ok_or(ExportError::Malformed)? / 4,
        })
    }

    fn name(&self, index: usize) -> Option<&'a CStr> {
        let offset = u32::try_from(index).ok()?.checked_mul(4)?;
        let rva = self.module.read_u32(self.rva.checked_add(offset)?)?;
        self.module.cstr(rva, MAX_SYMBOL_NAME)
    }

    /// The index the loader's search finds, whose slot `GetProcAddress` reads. Where that search
    /// would read past the table's section or a name outside the image's sections, which the
    /// loader does not guard against, the first match in stored order instead.
    fn find(&self, name: &[u8]) -> Option<usize> {
        if self.count <= self.available
            && let Ok(found) =
                search_export_names(self.count, name, |index| self.name(index).ok_or(()))
        {
            return found.map(|(index, _)| index);
        }
        (0..self.count.min(self.available)).find(|&index| {
            self.name(index)
                .is_some_and(|stored| stored.to_bytes() == name)
        })
    }
}

#[derive(Debug)]
pub enum ExportError {
    Image,
    NotFound,
    InvalidName,
    NullTarget,
    Unresolved(io::Error),
    Malformed,
    Misaligned,
    Thunk(ThunkError),
    ThunkOutOfRange,
    Write(io::Error),
    SlotChanged,
    ModuleUnloaded,
    NotVisible,
    RestoreMismatch,
}

impl fmt::Display for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Image => f.write_str("the module image headers cannot be read"),
            Self::NotFound => f.write_str("the module exports no function with that name"),
            Self::InvalidName => f.write_str("the export name contains a NUL byte"),
            Self::NullTarget => f.write_str("a null address cannot be forwarded to"),
            Self::Unresolved(error) => write!(f, "resolving the original export failed: {error}"),
            Self::Malformed => f.write_str("the export directory is malformed"),
            Self::Misaligned => f.write_str("the export address table slot is misaligned"),
            Self::Thunk(error) => error.fmt(f),
            Self::ThunkOutOfRange => f.write_str("the thunk has no 32-bit RVA from the module"),
            Self::Write(error) => write!(f, "writing the export address table failed: {error}"),
            Self::SlotChanged => f.write_str("the export address table slot changed"),
            Self::ModuleUnloaded => f.write_str("the module was unloaded"),
            Self::NotVisible => f.write_str("GetProcAddress did not return the patched thunk"),
            Self::RestoreMismatch => {
                f.write_str("GetProcAddress did not return the original address after restoring")
            }
        }
    }
}

impl std::error::Error for ExportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unresolved(error) | Self::Write(error) => Some(error),
            Self::Thunk(error) => Some(error),
            Self::Image
            | Self::NotFound
            | Self::InvalidName
            | Self::NullTarget
            | Self::Malformed
            | Self::Misaligned
            | Self::ThunkOutOfRange
            | Self::SlotChanged
            | Self::ModuleUnloaded
            | Self::NotVisible
            | Self::RestoreMismatch => None,
        }
    }
}

impl From<ThunkError> for ExportError {
    fn from(error: ThunkError) -> Self {
        Self::Thunk(error)
    }
}

impl From<ModuleError> for ExportError {
    fn from(_: ModuleError) -> Self {
        Self::Image
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use velamen_pe::PeFile;
    use velamen_testkit::Scratch;
    use velamen_testkit::pe::{ExportDef, Pe};
    use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
    use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;

    use super::*;

    struct Library(HMODULE);

    impl Library {
        fn load(path: &Path) -> Self {
            let wide = velamen_testkit::wide_z(path.to_str().unwrap());
            // SAFETY: `wide` is NUL-terminated; the fixtures have no entry point.
            let module = unsafe { LoadLibraryW(wide.as_ptr()) };
            assert!(!module.is_null(), "{}", io::Error::last_os_error());
            Self(module)
        }
    }

    impl Drop for Library {
        fn drop(&mut self) {
            // SAFETY: the module came from LoadLibraryW and is released once.
            unsafe { FreeLibrary(self.0) };
        }
    }

    fn name_table(module: &Module) -> NameTable<'_> {
        let headers = module.headers().unwrap();
        let directory = headers.directory(DirectoryIndex::Export).unwrap();
        let field = |offset| module.read_u32(directory.virtual_address + offset).unwrap();
        NameTable::new(module, field(32), field(24)).unwrap()
    }

    #[test]
    fn system_exports_are_found_where_a_stored_order_scan_finds_them() {
        for name in ["ntdll", "kernelbase", "kernel32"] {
            let module = Module::by_name(name).unwrap();
            let table = name_table(&module);
            let names: Vec<&[u8]> = (0..table.count)
                .map(|index| table.name(index).unwrap().to_bytes())
                .collect();
            assert!(names.len() > 1000, "{name} exports {} names", names.len());
            for stored in &names {
                for wanted in [stored.to_vec(), [stored, &b"_"[..]].concat()] {
                    assert_eq!(
                        table.find(&wanted),
                        names.iter().position(|name| *name == wanted),
                        "{name}!{}",
                        wanted.escape_ascii()
                    );
                }
            }
        }
    }

    /// As the loader reads one: an address table at an RVA that is no multiple of 4, as
    /// `rust-lld` lays out some.
    #[test]
    fn a_forwarder_is_found_in_a_misaligned_address_table() {
        let mut image = Pe::dll()
            .export(ExportDef::Forward("Alpha", "elsewhere.Bravo"))
            .build();
        let (header, functions_rva, functions) = {
            let pe = PeFile::parse(&image).unwrap();
            let directory = pe.directory(DirectoryIndex::Export).unwrap();
            let header = pe.rva_to_offset(directory.virtual_address).unwrap();
            let functions_rva =
                u32::from_le_bytes(image[header + 28..header + 32].try_into().unwrap());
            (
                header,
                functions_rva,
                pe.rva_to_offset(functions_rva).unwrap(),
            )
        };
        // The one entry moves into the padding before the next table.
        image.copy_within(functions..functions + 4, functions + 2);
        image[header + 28..header + 32].copy_from_slice(&(functions_rva + 2).to_le_bytes());
        let scratch = Scratch::new("eat-misaligned");
        let _library = Library::load(&scratch.write("eatmisaligned.dll", &image));
        let module = Module::by_name("eatmisaligned.dll").unwrap();
        for symbol in [ExportSymbol::Name(b"Alpha"), ExportSymbol::Ordinal(1)] {
            assert_eq!(
                export_forwarder(&module, symbol),
                Some(c"elsewhere.Bravo"),
                "{symbol:?}"
            );
        }
    }

    #[test]
    fn a_name_table_the_search_cannot_read_is_scanned_in_stored_order() {
        let mut image = Pe::dll()
            .exports(&["Alpha", "Bravo", "Charlie", "Delta"])
            .build();
        let pe = PeFile::parse(&image).unwrap();
        let directory = pe.directory(DirectoryIndex::Export).unwrap();
        let header = pe.read_rva(directory.virtual_address, 40).unwrap();
        let names = pe
            .rva_to_offset(u32::from_le_bytes(header[32..36].try_into().unwrap()))
            .unwrap();
        // Charlie's name lies outside the image.
        image[names + 8..names + 12].copy_from_slice(&0x7FFF_0000_u32.to_le_bytes());
        let scratch = Scratch::new("eat-damaged");
        let _library = Library::load(&scratch.write("eatdamaged.dll", &image));
        let module = Module::by_name("eatdamaged.dll").unwrap();
        let table = name_table(&module);
        // The search reads Bravo, then the damaged entry.
        assert_eq!(table.find(b"Delta"), Some(3));
        // It reads Bravo, then Alpha.
        assert_eq!(table.find(b"Alpha"), Some(0));
        assert_eq!(table.find(b"Charlie"), None);
        let past_section = NameTable::new(&module, table.rva, u32::MAX).unwrap();
        assert_eq!(past_section.find(b"Delta"), Some(3));
    }
}
