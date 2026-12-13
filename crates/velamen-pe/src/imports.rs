use std::ffi::CStr;

use crate::error::{ErrorKind, PeError, Result, Structure};
use crate::headers::DirectoryIndex;
use crate::image::{Mapping, PeFile};
use crate::view::View;

const IMPORT_DESCRIPTOR_SIZE: usize = 20;
const DELAY_DESCRIPTOR_SIZE: usize = 32;

/// How an import names the symbol it wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportedSymbol<'a> {
    /// By ordinal (`IMAGE_ORDINAL_FLAG` set in the lookup entry).
    Ordinal(u16),
    /// By name, with the export table index the linker expected it at.
    Name {
        /// `Hint` of `IMAGE_IMPORT_BY_NAME`.
        hint: u16,
        /// `Name` of `IMAGE_IMPORT_BY_NAME`.
        name: &'a CStr,
    },
}

/// Steps a table iterator past `entry`, the entry at `index`: the iterator ends at the table's
/// terminator or after the first error.
fn advance<T>(entry: Result<Option<T>>, index: &mut usize, done: &mut bool) -> Option<Result<T>> {
    let entry = entry.transpose();
    match entry {
        Some(Ok(_)) => *index += 1,
        Some(Err(_)) | None => *done = true,
    }
    entry
}

/// One imported symbol and the IAT slot the loader writes its address to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Import<'a> {
    /// The symbol.
    pub symbol: ImportedSymbol<'a>,
    /// RVA of the IAT slot.
    pub iat_rva: u32,
}

/// Lookup entries of one module, ending at the first zero entry.
#[derive(Debug, Clone)]
pub struct ImportEntries<'a> {
    map: Mapping<'a>,
    table: View<'a>,
    index: usize,
    iat_rva: u32,
    // Old-style delay imports store VAs in their name table; everything else stores RVAs.
    names_are_vas: bool,
    what: Structure,
    done: bool,
}

impl<'a> ImportEntries<'a> {
    fn new(
        map: Mapping<'a>,
        lookup_rva: u32,
        iat_rva: u32,
        names_are_vas: bool,
        what: Structure,
    ) -> Result<Self> {
        Ok(Self {
            map,
            table: map.view(lookup_rva, what)?,
            index: 0,
            iat_rva,
            names_are_vas,
            what,
            done: false,
        })
    }

    fn entry(&self) -> Result<Option<Import<'a>>> {
        let size = self.map.address_size();
        let err = |kind| self.table.err(kind);
        let at = self
            .index
            .checked_mul(size)
            .ok_or(err(ErrorKind::Overflow))?;
        let value = self.table.address(at, self.map.pe32_plus)?;
        if value == 0 {
            return Ok(None);
        }
        let iat_rva = u32::try_from(at)
            .ok()
            .and_then(|at| self.iat_rva.checked_add(at))
            .ok_or(err(ErrorKind::Overflow))?;
        let ordinal_flag = if self.map.pe32_plus { 1 << 63 } else { 1 << 31 };
        let symbol = if value & ordinal_flag != 0 {
            // The ordinal is the low word; the bits between it and the flag are reserved.
            let [low, high, ..] = value.to_le_bytes();
            ImportedSymbol::Ordinal(u16::from_le_bytes([low, high]))
        } else {
            let rva = if self.names_are_vas {
                self.map.va_to_rva(value)
            } else {
                u32::try_from(value).ok()
            }
            .ok_or(err(ErrorKind::InvalidValue(value)))?;
            let view = self.map.view(rva, self.what)?;
            ImportedSymbol::Name {
                hint: view.u16(0)?,
                name: view.cstr(2)?,
            }
        };
        Ok(Some(Import { symbol, iat_rva }))
    }
}

impl<'a> Iterator for ImportEntries<'a> {
    type Item = Result<Import<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        advance(self.entry(), &mut self.index, &mut self.done)
    }
}

/// `IMAGE_IMPORT_DESCRIPTOR`: one module the image imports from.
#[derive(Debug, Clone, Copy)]
pub struct ImportDescriptor<'a> {
    /// `OriginalFirstThunk`: RVA of the import lookup table, or zero when only the IAT exists.
    pub original_first_thunk: u32,
    /// `TimeDateStamp`: nonzero when the IAT was bound.
    pub time_date_stamp: u32,
    /// `ForwarderChain`.
    pub forwarder_chain: u32,
    /// `FirstThunk`: RVA of the import address table.
    pub first_thunk: u32,
    /// The module name.
    pub name: &'a CStr,
    map: Mapping<'a>,
}

impl<'a> ImportDescriptor<'a> {
    /// The imported symbols, read from the lookup table, or from the IAT when the image has no
    /// separate lookup table.
    ///
    /// # Errors
    ///
    /// Returns an error when the lookup table address has no file data; errors in individual
    /// entries are yielded by the iterator, which then stops.
    pub fn entries(&self) -> Result<ImportEntries<'a>> {
        let lookup = if self.original_first_thunk == 0 {
            self.first_thunk
        } else {
            self.original_first_thunk
        };
        ImportEntries::new(
            self.map,
            lookup,
            self.first_thunk,
            false,
            Structure::Imports,
        )
    }
}

/// The import descriptors, ending where the loader stops: at the first one with a zero `Name`
/// or `FirstThunk`.
#[derive(Debug, Clone)]
pub struct ImportDescriptors<'a> {
    map: Mapping<'a>,
    table: View<'a>,
    index: usize,
    done: bool,
}

impl<'a> ImportDescriptors<'a> {
    fn descriptor(&self) -> Result<Option<ImportDescriptor<'a>>> {
        let at = self
            .index
            .checked_mul(IMPORT_DESCRIPTOR_SIZE)
            .ok_or(self.table.err(ErrorKind::Overflow))?;
        let view = self.table.sub(at, IMPORT_DESCRIPTOR_SIZE)?;
        let name_rva = view.u32(12)?;
        let first_thunk = view.u32(16)?;
        if name_rva == 0 || first_thunk == 0 {
            return Ok(None);
        }
        Ok(Some(ImportDescriptor {
            original_first_thunk: view.u32(0)?,
            time_date_stamp: view.u32(4)?,
            forwarder_chain: view.u32(8)?,
            first_thunk,
            name: self.map.view(name_rva, Structure::Imports)?.cstr(0)?,
            map: self.map,
        }))
    }
}

impl<'a> Iterator for ImportDescriptors<'a> {
    type Item = Result<ImportDescriptor<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        advance(self.descriptor(), &mut self.index, &mut self.done)
    }
}

/// `IMAGE_DELAYLOAD_DESCRIPTOR`: one module the image delay-loads, with addresses as RVAs.
#[derive(Debug, Clone, Copy)]
pub struct DelayImportDescriptor<'a> {
    /// `Attributes`; bit 0 clear marks the pre-VC7 layout that stores VAs.
    pub attributes: u32,
    /// The module name.
    pub name: &'a CStr,
    /// RVA of the slot holding the module handle.
    pub module_handle_rva: u32,
    /// RVA of the delay-load import address table.
    pub iat_rva: u32,
    /// RVA of the delay-load name table.
    pub name_table_rva: u32,
    /// RVA of the bound IAT, or zero.
    pub bound_iat_rva: u32,
    /// RVA of the unload IAT copy, or zero.
    pub unload_iat_rva: u32,
    /// `TimeDateStamp` of the bound module, or zero.
    pub time_date_stamp: u32,
    map: Mapping<'a>,
}

impl<'a> DelayImportDescriptor<'a> {
    /// The delay-loaded symbols from the name table.
    ///
    /// # Errors
    ///
    /// Returns an error when the name table address has no file data; errors in individual
    /// entries are yielded by the iterator, which then stops.
    pub fn entries(&self) -> Result<ImportEntries<'a>> {
        ImportEntries::new(
            self.map,
            self.name_table_rva,
            self.iat_rva,
            self.attributes & 1 == 0,
            Structure::DelayImports,
        )
    }
}

/// The delay-load descriptors, ending at the first one with a zero name.
#[derive(Debug, Clone)]
pub struct DelayImportDescriptors<'a> {
    map: Mapping<'a>,
    table: View<'a>,
    index: usize,
    done: bool,
}

impl<'a> DelayImportDescriptors<'a> {
    fn descriptor(&self) -> Result<Option<DelayImportDescriptor<'a>>> {
        let what = Structure::DelayImports;
        let at = self
            .index
            .checked_mul(DELAY_DESCRIPTOR_SIZE)
            .ok_or(self.table.err(ErrorKind::Overflow))?;
        let view = self.table.sub(at, DELAY_DESCRIPTOR_SIZE)?;
        let attributes = view.u32(0)?;
        let rva = |at: usize| -> Result<u32> {
            let value = view.u32(at)?;
            if attributes & 1 != 0 || value == 0 {
                return Ok(value);
            }
            self.map
                .va_to_rva(value.into())
                .ok_or(PeError::new(what, ErrorKind::InvalidVa(value.into())))
        };
        let name_rva = rva(4)?;
        if name_rva == 0 {
            return Ok(None);
        }
        Ok(Some(DelayImportDescriptor {
            attributes,
            name: self.map.view(name_rva, what)?.cstr(0)?,
            module_handle_rva: rva(8)?,
            iat_rva: rva(12)?,
            name_table_rva: rva(16)?,
            bound_iat_rva: rva(20)?,
            unload_iat_rva: rva(24)?,
            time_date_stamp: view.u32(28)?,
            map: self.map,
        }))
    }
}

impl<'a> Iterator for DelayImportDescriptors<'a> {
    type Item = Result<DelayImportDescriptor<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        advance(self.descriptor(), &mut self.index, &mut self.done)
    }
}

impl<'a> PeFile<'a> {
    /// The static import descriptors; empty when the image has no import directory.
    ///
    /// # Errors
    ///
    /// Returns an error when the import directory address has no file data; errors in
    /// individual descriptors are yielded by the iterator, which then stops.
    pub fn imports(&self) -> Result<ImportDescriptors<'a>> {
        let map = self.mapping();
        let (table, done) = match self.directory(DirectoryIndex::Import) {
            Some(dir) => (map.view(dir.virtual_address, Structure::Imports)?, false),
            None => (View::new(&[], Structure::Imports), true),
        };
        Ok(ImportDescriptors {
            map,
            table,
            index: 0,
            done,
        })
    }

    /// The delay-load import descriptors; empty when the image has no delay-load directory.
    ///
    /// # Errors
    ///
    /// Returns an error when the directory address has no file data; errors in individual
    /// descriptors are yielded by the iterator, which then stops.
    pub fn delay_imports(&self) -> Result<DelayImportDescriptors<'a>> {
        let map = self.mapping();
        let (table, done) = match self.directory(DirectoryIndex::DelayImport) {
            Some(dir) => (
                map.view(dir.virtual_address, Structure::DelayImports)?,
                false,
            ),
            None => (View::new(&[], Structure::DelayImports), true),
        };
        Ok(DelayImportDescriptors {
            map,
            table,
            index: 0,
            done,
        })
    }
}
