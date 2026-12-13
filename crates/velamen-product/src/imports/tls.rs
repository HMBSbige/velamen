use velamen_pe::write::TlsDirectory64;
use velamen_pe::{PeFile, Structure};

use super::ImportRedirectError;
use crate::extension::SLOT_LEN;

#[derive(Debug, Clone, Copy)]
struct TlsOriginal {
    start: u64,
    end: u64,
    index: u64,
    zero_fill: u32,
    characteristics: u32,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct TlsPlan {
    original: Option<TlsOriginal>,
    first: Option<FirstCallback>,
}

/// The first slot of the entry's TLS callback array, which the loader reads in place, so the
/// preloader takes it until the runtime gives it back: the entry's array, and any change the
/// entry makes to it, stays the one the loader runs.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FirstCallback {
    pub(crate) slot_rva: u32,
    pub(crate) slot_offset: usize,
    /// Zero for an empty slot, which has no relocation; only a product that adds one can take
    /// it. The loader goes on to the next slot after the preloader, where the runtime stands
    /// in for any that is not empty.
    pub(crate) callback_rva: u32,
}

pub(crate) fn plan_tls(pe: &PeFile<'_>) -> Result<TlsPlan, ImportRedirectError> {
    let Some(directory) = pe.tls().map_err(ImportRedirectError::Tls)? else {
        return Ok(TlsPlan {
            original: None,
            first: None,
        });
    };
    let callback = directory
        .callbacks()
        .map_err(ImportRedirectError::TlsCallbacks)?
        .next()
        .transpose()
        .map_err(ImportRedirectError::TlsCallbacks)?;
    // Windows reads the first slot before the preloader in it could run, and where it cannot
    // read the slot, it ends its walk there.
    let slot = pe
        .va_to_rva(directory.address_of_callbacks)
        .filter(|&rva| pe.maps_readable(rva, SLOT_LEN as usize))
        .and_then(|rva| {
            let offset = pe
                .loaded_from(rva, SLOT_LEN as usize, Structure::TlsDirectory)
                .ok()??;
            Some((rva, usize::try_from(offset).ok()?))
        });
    let first = match (callback, slot) {
        (_, None) => None,
        (Some(callback), Some((slot_rva, slot_offset))) => Some(FirstCallback {
            slot_rva,
            slot_offset,
            callback_rva: pe
                .va_to_rva(callback)
                .filter(|&rva| rva < pe.optional_header().size_of_image)
                .ok_or(ImportRedirectError::TlsCallbackOutsideImage(callback))?,
        }),
        (None, Some((slot_rva, slot_offset))) => empty_array(pe, slot_rva, slot_offset),
    };
    Ok(TlsPlan {
        original: Some(TlsOriginal {
            start: directory.start_address_of_raw_data,
            end: directory.end_address_of_raw_data,
            index: directory.address_of_index,
            zero_fill: directory.size_of_zero_fill,
            characteristics: directory.characteristics,
        }),
        first,
    })
}

/// The empty first slot at `slot_rva`, which the loader maps from `slot_offset`, when Windows maps
/// readable every slot the loader reads after it once the preloader takes it, up to an empty one.
/// The directory deployment never reads them, and whether a package module makes them readable
/// first is not known here.
fn empty_array(pe: &PeFile<'_>, slot_rva: u32, slot_offset: usize) -> Option<FirstCallback> {
    let mut next = slot_rva;
    loop {
        next = next.checked_add(SLOT_LEN)?;
        if !pe.maps_readable(next, SLOT_LEN as usize) {
            return None;
        }
        if pe.loaded_address(next, Structure::TlsDirectory).ok()? == 0 {
            break;
        }
    }
    Some(FirstCallback {
        slot_rva,
        slot_offset,
        callback_rva: 0,
    })
}

impl TlsPlan {
    pub(crate) const fn first(&self) -> Option<FirstCallback> {
        self.first
    }

    pub(super) const fn has_directory(&self) -> bool {
        self.original.is_some()
    }

    pub(super) fn directory(&self, index: u64, callbacks: u64) -> TlsDirectory64 {
        let original = self.original.unwrap_or(TlsOriginal {
            start: 0,
            end: 0,
            index,
            zero_fill: 0,
            characteristics: 0,
        });
        TlsDirectory64 {
            start_address_of_raw_data: original.start,
            end_address_of_raw_data: original.end,
            address_of_index: original.index,
            address_of_callbacks: callbacks,
            size_of_zero_fill: original.zero_fill,
            characteristics: original.characteristics,
        }
    }

    /// Offsets of the fields that hold a VA, which need relocations.
    pub(super) fn relocated_fields(&self) -> impl Iterator<Item = u32> {
        // A new directory's index and callback array lie in the added sections, so their
        // VAs are never zero, whatever the sections' places.
        self.directory(u64::MAX, u64::MAX)
            .addresses()
            .into_iter()
            .filter(|&(_, value)| value != 0)
            .map(|(offset, _)| offset)
    }
}

#[cfg(test)]
mod tests {
    use velamen_pe::DirectoryIndex;
    use velamen_testkit::pe::{AMD64, Blob, Image, Section};

    use super::*;

    /// `.data` with the TLS directory and one empty slot in the last bytes of its virtual size,
    /// whose alignment of two pages leaves the page after them reserved unless `mapped` adds a
    /// slot to the virtual size.
    fn entry(mapped: bool) -> Vec<u8> {
        let base = Image::new(AMD64).image_base();
        let mut d = Blob::new();
        d.u64(24, base + 0x2FF8).bytes(0xFF8, &[0; 0x10]);
        let size = if mapped { 0x1008 } else { 0x1000 };
        Image::new(AMD64)
            .section_alignment(0x2000)
            .with_section(Section::new(".data", 0x2000, d.0).virtual_size(size))
            .dir(DirectoryIndex::Tls as usize, 0x2000, 40)
            .build()
    }

    /// `.data` with the TLS directory, and `.tlsarr` with `slots` from offset 8 on, in its file
    /// data past its virtual size of `virtual_size` bytes, which the loader maps up to a page.
    fn past_virtual_size(slots: [u64; 2], virtual_size: u32) -> Vec<u8> {
        let base = Image::new(AMD64).image_base();
        let mut d = Blob::new();
        d.u64(24, base + 0x2008).bytes(32, &[0; 8]);
        let mut array = Blob::new();
        array.u64(8, slots[0]).u64(16, slots[1]).bytes(24, &[0; 8]);
        Image::new(AMD64)
            .with_section(Section::new(".data", 0x1000, d.0))
            .with_section(Section::new(".tlsarr", 0x2000, array.0).virtual_size(virtual_size))
            .dir(DirectoryIndex::Tls as usize, 0x1000, 40)
            .build()
    }

    #[test]
    fn a_first_slot_past_the_virtual_size_is_where_the_loader_maps_it() {
        let callback = Image::new(AMD64).image_base() + 0x1010;
        for virtual_size in [8, 12] {
            for (slots, callback_rva) in [([0, callback], 0), ([callback, 0], 0x1010)] {
                let bytes = past_virtual_size(slots, virtual_size);
                let pe = PeFile::parse(&bytes).unwrap();
                let raw = pe.sections().nth(1).unwrap().pointer_to_raw_data as usize;
                let first = plan_tls(&pe).unwrap().first().unwrap();
                assert_eq!(
                    (first.slot_rva, first.slot_offset, first.callback_rva),
                    (0x2008, raw + 8, callback_rva),
                    "{virtual_size}, {slots:x?}"
                );
            }
        }
    }

    /// `.data` with the TLS directory and one empty slot in its last bytes, followed by `.next`,
    /// whose access is `characteristics`.
    fn before(characteristics: u32) -> Vec<u8> {
        let base = Image::new(AMD64).image_base();
        let mut d = Blob::new();
        d.u64(24, base + 0x1FF8).bytes(0xFF8, &[0; 8]);
        Image::new(AMD64)
            .with_section(Section::new(".data", 0x1000, d.0))
            .with_section(
                Section::new(".next", 0x2000, vec![0; 0x10]).characteristics(characteristics),
            )
            .dir(DirectoryIndex::Tls as usize, 0x1000, 40)
            .build()
    }

    #[test]
    fn a_first_slot_is_taken_only_where_windows_reads_it_from_the_start() {
        let base = Image::new(AMD64).image_base();
        // Readable, execute-only, which x64 reads, and no access, where Windows faults and ends
        // its walk before a preloader in the slot could run.
        for (characteristics, taken) in [
            (0x4000_0040, true),
            (0x2000_0020, true),
            (0x0000_0040, false),
        ] {
            let mut d = Blob::new();
            d.u64(24, base + 0x2000).bytes(32, &[0; 8]);
            let mut array = Blob::new();
            array.u64(0, base + 0x1010).bytes(8, &[0; 8]);
            let bytes = Image::new(AMD64)
                .with_section(Section::new(".data", 0x1000, d.0))
                .with_section(
                    Section::new(".tlsx", 0x2000, array.0).characteristics(characteristics),
                )
                .dir(DirectoryIndex::Tls as usize, 0x1000, 40)
                .build();
            let pe = PeFile::parse(&bytes).unwrap();
            let raw = pe.sections().nth(1).unwrap().pointer_to_raw_data as usize;
            let first = plan_tls(&pe).unwrap().first();
            assert_eq!(
                first.map(|first| (first.slot_rva, first.callback_rva)),
                taken.then_some((0x2000, 0x1010)),
                "{characteristics:#x}"
            );
            let mut empty = bytes;
            empty[raw..raw + 8].fill(0);
            let pe = PeFile::parse(&empty).unwrap();
            let first = plan_tls(&pe).unwrap().first();
            assert_eq!(
                first.map(|first| first.slot_rva),
                taken.then_some(0x2000),
                "{characteristics:#x}"
            );
        }
    }

    #[test]
    fn an_empty_slot_is_taken_only_where_the_loader_can_read_the_next() {
        // Readable, writable, execute-only and no access.
        for (characteristics, taken) in [
            (0x4000_0040, true),
            (0x8000_0040, true),
            (0x2000_0020, true),
            (0x0000_0040, false),
        ] {
            let bytes = before(characteristics);
            let pe = PeFile::parse(&bytes).unwrap();
            let first = plan_tls(&pe).unwrap().first();
            assert_eq!(
                first.map(|first| first.slot_rva),
                taken.then_some(0x1FF8),
                "{characteristics:#x}"
            );
        }
    }

    #[test]
    fn an_empty_slot_is_taken_only_where_the_loader_maps_the_next() {
        for mapped in [false, true] {
            let bytes = entry(mapped);
            let pe = PeFile::parse(&bytes).unwrap();
            let first = plan_tls(&pe).unwrap().first();
            assert_eq!(first.map(|first| first.slot_rva), mapped.then_some(0x2FF8));
        }
    }
}
