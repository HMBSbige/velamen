use std::collections::TryReserveError;
use std::fmt;

use velamen_format::descriptor_flags;

use crate::extension::SLOT_LEN;
use crate::imports::{Failure, Image, verify_redirected_imports};
use crate::locate::runtime_rvas;
use crate::{ExtensionSections, ProductHeaders, RedirectedImportsError};

/// A way the parts of a located product disagree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inconsistency {
    /// The redirected entry imports disagree with the image.
    Imports(RedirectedImportsError),
    /// The descriptor records a TLS entry, but the first TLS callback is not inside the
    /// runtime code.
    PreloaderOutsideRuntime,
    /// The preloader's slot is in a section Windows maps no-access, where it ends its walk of
    /// the array before the preloader could run.
    UnreadablePreloaderSlot,
    /// The descriptor's TLS callback or [`EMPTY_TLS_SLOT`](descriptor_flags::EMPTY_TLS_SLOT)
    /// flag does not fit the slot the preloader took: in the entry's array, a callback outside
    /// the entry's sections, or none without the flag or with it but without `.vlmnt`; in an
    /// array of its own, a callback or the flag.
    TlsCallback,
}

impl fmt::Display for Inconsistency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Imports(error) => error.fmt(f),
            Self::PreloaderOutsideRuntime => {
                f.write_str("the TLS preloader is not inside the runtime code")
            }
            Self::UnreadablePreloaderSlot => {
                f.write_str("the TLS preloader's slot is not readable as Windows maps it")
            }
            Self::TlsCallback => f.write_str(
                "the descriptor's TLS callback does not match the slot the preloader took",
            ),
        }
    }
}

impl std::error::Error for Inconsistency {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Imports(error) => Some(error),
            Self::PreloaderOutsideRuntime | Self::UnreadablePreloaderSlot | Self::TlsCallback => {
                None
            }
        }
    }
}

impl ProductHeaders<'_> {
    /// Every [`Inconsistency`] among the located product's parts, in check order: the redirected
    /// imports of `.vlmnt` must agree with the image, a TLS entry's preloader (the first TLS
    /// callback) must lie in the runtime code, in a slot Windows can read from the start
    /// ([`PeHeaders::maps_readable`](velamen_pe::PeHeaders::maps_readable)), and the
    /// descriptor's `tls_callback` and
    /// [`EMPTY_TLS_SLOT`](descriptor_flags::EMPTY_TLS_SLOT) flag must fit the preloader's slot.
    ///
    /// Reads through `read(offset, buf)` only what the checks name: `.vlmnt`, the relocation
    /// table and the slots, directories and tables the product changes. Other section data and
    /// any overlay are not read.
    ///
    /// # Errors
    ///
    /// The failure of `read`, or of reserving memory for what it reads.
    pub fn inconsistencies<E: From<TryReserveError>>(
        &self,
        read: impl FnMut(u64, &mut [u8]) -> Result<(), E>,
    ) -> Result<Vec<Inconsistency>, E> {
        let descriptor = &self.placement.descriptor;
        let mut image = Image::new(self.pe, read);
        let mut found = Vec::new();
        match verify_redirected_imports(&mut image) {
            Ok(()) => {}
            Err(Failure::Found(error)) => found.push(Inconsistency::Imports(error)),
            Err(Failure::Read(error)) => return Err(error),
        }
        if descriptor.flags & descriptor_flags::TLS_ENTRY != 0 {
            let code = runtime_rvas(descriptor);
            let first = match first_tls_callback(&mut image) {
                Ok(first) => first,
                Err(Failure::Found(_)) => None,
                Err(Failure::Read(error)) => return Err(error),
            };
            match first.and_then(|(slot, va)| Some((slot, self.pe.va_to_rva(va)?))) {
                Some((slot, preloader)) if code.contains(&preloader) => {
                    if !self.pe.maps_readable(slot, SLOT_LEN as usize) {
                        found.push(Inconsistency::UnreadablePreloaderSlot);
                    }
                    if !self.fits_tls_callback(slot) {
                        found.push(Inconsistency::TlsCallback);
                    }
                }
                _ => found.push(Inconsistency::PreloaderOutsideRuntime),
            }
        }
        Ok(found)
    }

    fn fits_tls_callback(&self, slot: u32) -> bool {
        let descriptor = &self.placement.descriptor;
        let empty = descriptor.flags & descriptor_flags::EMPTY_TLS_SLOT != 0;
        let extension = ExtensionSections::find(&self.pe);
        let entry_end = extension
            .as_ref()
            .map_or(self.section.virtual_address, |sections| {
                sections.metadata.virtual_address
            });
        // `Descriptor::parse` keeps the callback zero with the flag.
        match (&extension, descriptor.tls_callback) {
            (Some(sections), saved) if sections.metadata.contains_rva(slot) => saved == 0 && !empty,
            (_, 0) => empty && extension.is_some(),
            (_, saved) => self
                .pe
                .section_for_rva(saved)
                .is_some_and(|(_, section)| section.virtual_address < entry_end),
        }
    }
}

/// The RVA of the first slot of the PE32+ TLS callback array and the VA it holds, or `None`
/// without a callback there.
fn first_tls_callback<R, E>(image: &mut Image<'_, R>) -> Result<Option<(u32, u64)>, Failure<E>>
where
    R: FnMut(u64, &mut [u8]) -> Result<(), E>,
    E: From<TryReserveError>,
{
    if !image.pe.is_pe32_plus() {
        return Ok(None);
    }
    let Some(callbacks_rva) = image.tls()?.and_then(|tls| tls.callbacks_rva) else {
        return Ok(None);
    };
    image
        .tls_callback(callbacks_rva, 0)
        .map(|callback| (callback != 0).then_some((callbacks_rva, callback)))
}
