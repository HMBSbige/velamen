use crate::error::{ErrorKind, PeError, Result, Structure};
use crate::headers::DirectoryIndex;
use crate::image::{Mapping, PeFile};

const WHAT: Structure = Structure::TlsDirectory;

/// `IMAGE_TLS_DIRECTORY32` or `IMAGE_TLS_DIRECTORY64`; addresses are VAs.
#[derive(Debug, Clone, Copy)]
pub struct TlsDirectory<'a> {
    /// `StartAddressOfRawData`.
    pub start_address_of_raw_data: u64,
    /// `EndAddressOfRawData`.
    pub end_address_of_raw_data: u64,
    /// `AddressOfIndex`.
    pub address_of_index: u64,
    /// `AddressOfCallBacks`: a zero-terminated array of callback VAs, or zero.
    pub address_of_callbacks: u64,
    /// `SizeOfZeroFill`.
    pub size_of_zero_fill: u32,
    /// `Characteristics`.
    pub characteristics: u32,
    map: Mapping<'a>,
}

impl<'a> PeFile<'a> {
    /// The TLS directory, or `None` when the image has none.
    ///
    /// # Errors
    ///
    /// Returns an error when the directory is not in the file.
    pub fn tls(&self) -> Result<Option<TlsDirectory<'a>>> {
        let Some(dir) = self.directory(DirectoryIndex::Tls) else {
            return Ok(None);
        };
        let map = self.mapping();
        let view = map.view(dir.virtual_address, WHAT)?;
        let (plus, width) = (map.pe32_plus, map.address_size());
        Ok(Some(TlsDirectory {
            start_address_of_raw_data: view.address(0, plus)?,
            end_address_of_raw_data: view.address(width, plus)?,
            address_of_index: view.address(2 * width, plus)?,
            address_of_callbacks: view.address(3 * width, plus)?,
            size_of_zero_fill: view.u32(4 * width)?,
            characteristics: view.u32(4 * width + 4)?,
            map,
        }))
    }
}

impl<'a> TlsDirectory<'a> {
    /// The callback VAs, up to the terminating zero, as the loader reads them: a slot the
    /// loader maps as zeros, past a section's raw data, is zero
    /// ([`PeHeaders::loaded_from`](crate::PeHeaders::loaded_from)).
    ///
    /// # Errors
    ///
    /// Returns an error when the array address is invalid; a missing terminator is yielded by
    /// the iterator, which then stops.
    pub fn callbacks(&self) -> Result<TlsCallbacks<'a>> {
        let va = self.address_of_callbacks;
        let rva = if va == 0 {
            None
        } else {
            let rva = self
                .map
                .va_to_rva(va)
                .ok_or(PeError::new(WHAT, ErrorKind::InvalidVa(va)))?;
            self.map.loaded_address(rva, WHAT)?;
            Some(rva)
        };
        Ok(TlsCallbacks {
            rva,
            index: 0,
            map: self.map,
        })
    }
}

/// Iterator over TLS callback VAs.
#[derive(Debug, Clone)]
pub struct TlsCallbacks<'a> {
    /// The array's RVA, until the iterator stops.
    rva: Option<u32>,
    index: u32,
    map: Mapping<'a>,
}

impl Iterator for TlsCallbacks<'_> {
    type Item = Result<u64>;

    fn next(&mut self) -> Option<Self::Item> {
        let rva = self.rva?;
        let width = u32::try_from(self.map.address_size()).ok()?;
        let entry = self
            .index
            .checked_mul(width)
            .and_then(|at| rva.checked_add(at))
            .ok_or(PeError::new(WHAT, ErrorKind::Overflow))
            .and_then(|slot| self.map.loaded_address(slot, WHAT));
        match entry {
            Ok(0) => {
                self.rva = None;
                None
            }
            Ok(va) => {
                self.index += 1;
                Some(Ok(va))
            }
            Err(error) => {
                self.rva = None;
                Some(Err(error))
            }
        }
    }
}
