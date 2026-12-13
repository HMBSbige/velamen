use std::fmt;

use crate::error::PlacementError;
use crate::layout::{DIGEST_LEN, Fields, Header, check_placement};

/// First eight bytes of every descriptor.
pub const DESCRIPTOR_MAGIC: [u8; 8] = *b"VLMNPROD";
/// The only descriptor version this crate reads and writes.
pub const DESCRIPTOR_VERSION: u32 = 1;
/// Length of the descriptor in bytes.
pub const DESCRIPTOR_LEN: usize = 80;
/// Offset of [`Descriptor::original_entry_point`] in the record, for the runtime's entry
/// code.
pub const DESCRIPTOR_ORIGINAL_ENTRY_POINT: usize = 16;

/// Bits of [`Descriptor::flags`].
pub mod descriptor_flags {
    /// `AddressOfEntryPoint` was redirected into the runtime code, which continues at
    /// [`Descriptor::original_entry_point`](crate::Descriptor). Requires runtime code.
    pub const RUNTIME_ENTRY: u8 = 0x1;
    /// The runtime starts from a TLS callback before the original entry point. Requires
    /// runtime code and excludes [`RUNTIME_ENTRY`].
    pub const TLS_ENTRY: u8 = 0x2;
    /// The TLS callback took the first slot of the entry's callback array, which held none, so
    /// [`Descriptor::tls_callback`](crate::Descriptor) is zero. Requires [`TLS_ENTRY`].
    pub const EMPTY_TLS_SLOT: u8 = 0x4;
    /// Every defined bit.
    pub(crate) const ALL: u8 = RUNTIME_ENTRY | TLS_ENTRY | EMPTY_TLS_SLOT;
}

/// Why a descriptor is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescriptorError {
    /// Fewer than [`DESCRIPTOR_LEN`] bytes.
    Truncated,
    /// The record does not start with [`DESCRIPTOR_MAGIC`].
    BadMagic,
    /// The version is not [`DESCRIPTOR_VERSION`].
    UnsupportedVersion(u32),
    /// The flags contain undefined bits, [`descriptor_flags::RUNTIME_ENTRY`] and
    /// [`descriptor_flags::TLS_ENTRY`] together, either without runtime code, or
    /// [`descriptor_flags::EMPTY_TLS_SLOT`] without [`descriptor_flags::TLS_ENTRY`].
    InvalidFlags(u8),
    /// A zero field is not zero, or a [`Descriptor::tls_callback`] is recorded without
    /// [`descriptor_flags::TLS_ENTRY`] or with [`descriptor_flags::EMPTY_TLS_SLOT`].
    NonZeroField,
    /// The runtime code range overflows 32 bits.
    RuntimeRange,
    /// The package cannot lie where the descriptor places it.
    Placement(PlacementError),
    /// The package found at the recorded offset is not the one the descriptor records.
    PackageMismatch,
}

impl fmt::Display for DescriptorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("product descriptor is truncated"),
            Self::BadMagic => f.write_str("not a product descriptor"),
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported product descriptor version {version}")
            }
            Self::InvalidFlags(flags) => {
                write!(f, "invalid product descriptor flags {flags:#04x}")
            }
            Self::NonZeroField => {
                f.write_str("product descriptor has a non-zero field that must be zero")
            }
            Self::RuntimeRange => f.write_str("runtime code range overflows"),
            Self::Placement(error) => write!(f, "package placement: {error}"),
            Self::PackageMismatch => {
                f.write_str("package length or index digest differs from the product descriptor")
            }
        }
    }
}

impl std::error::Error for DescriptorError {}

/// The product descriptor, format version 1.
///
/// Stored at the start of a section the packer adds to the entry EXE (`velamen-product`
/// defines which). All integers are little-endian:
///
/// | Offset | Size | Field |
/// | --- | --- | --- |
/// | 0 | 8 | magic, [`DESCRIPTOR_MAGIC`] (`VLMNPROD`) |
/// | 8 | 4 | version, [`DESCRIPTOR_VERSION`] |
/// | 12 | 2 | [`machine`](Self::machine) |
/// | 14 | 1 | zero |
/// | 15 | 1 | [`flags`](Self::flags) |
/// | 16 | 4 | [`original_entry_point`](Self::original_entry_point) |
/// | 20 | 4 | [`runtime_rva`](Self::runtime_rva) |
/// | 24 | 4 | [`runtime_len`](Self::runtime_len) |
/// | 28 | 4 | [`tls_callback`](Self::tls_callback) |
/// | 32 | 8 | [`package_offset`](Self::package_offset) |
/// | 40 | 8 | [`package_len`](Self::package_len) |
/// | 48 | 32 | [`index_digest`](Self::index_digest) |
///
/// The index digest binds the descriptor to one package ([`Self::check_package`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Descriptor {
    /// `IMAGE_FILE_MACHINE_*` of the product.
    pub machine: u16,
    /// [`descriptor_flags`] bits.
    pub flags: u8,
    /// The entry EXE's `AddressOfEntryPoint` before packing.
    pub original_entry_point: u32,
    /// RVA of the runtime code in the product image; zero when there is none.
    pub runtime_rva: u32,
    /// Length of the runtime code in bytes; zero when there is none.
    pub runtime_len: u32,
    /// With [`descriptor_flags::TLS_ENTRY`], the RVA of the entry's TLS callback whose slot
    /// the preloader took, first in the entry's callback array, which the runtime puts back in
    /// the slot before the preloader continues to what the slot holds; zero when the slot was
    /// empty ([`descriptor_flags::EMPTY_TLS_SLOT`]) or the preloader is first in a callback
    /// array of its own.
    pub tls_callback: u32,
    /// File offset of the package in the product.
    pub package_offset: u64,
    /// [`Header::package_len`] of the package.
    pub package_len: u64,
    /// [`Header::index_digest`] of the package.
    pub index_digest: [u8; DIGEST_LEN],
}

impl Descriptor {
    /// Decodes and checks the first [`DESCRIPTOR_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// Returns the first [`DescriptorError`] that applies.
    pub fn parse(bytes: &[u8]) -> Result<Self, DescriptorError> {
        let record = bytes
            .first_chunk::<DESCRIPTOR_LEN>()
            .ok_or(DescriptorError::Truncated)?;
        let mut fields = Fields(record);
        if fields.take::<8>() != DESCRIPTOR_MAGIC {
            return Err(DescriptorError::BadMagic);
        }
        let version = fields.u32();
        if version != DESCRIPTOR_VERSION {
            return Err(DescriptorError::UnsupportedVersion(version));
        }
        let machine = fields.u16();
        let zero = fields.u8();
        let flags = fields.u8();
        let original_entry_point = fields.u32();
        let runtime_rva = fields.u32();
        let runtime_len = fields.u32();
        let tls_callback = fields.u32();
        let descriptor = Self {
            machine,
            flags,
            original_entry_point,
            runtime_rva,
            runtime_len,
            tls_callback,
            package_offset: fields.u64(),
            package_len: fields.u64(),
            index_digest: fields.take(),
        };
        let entry_flags = flags & (descriptor_flags::RUNTIME_ENTRY | descriptor_flags::TLS_ENTRY);
        let empty_slot = flags & descriptor_flags::EMPTY_TLS_SLOT != 0;
        if flags & !descriptor_flags::ALL != 0
            || entry_flags == descriptor_flags::RUNTIME_ENTRY | descriptor_flags::TLS_ENTRY
            || (entry_flags != 0 && runtime_len == 0)
            || (empty_slot && entry_flags != descriptor_flags::TLS_ENTRY)
        {
            return Err(DescriptorError::InvalidFlags(flags));
        }
        if zero != 0
            || (tls_callback != 0 && (entry_flags != descriptor_flags::TLS_ENTRY || empty_slot))
        {
            return Err(DescriptorError::NonZeroField);
        }
        if runtime_rva.checked_add(runtime_len).is_none() {
            return Err(DescriptorError::RuntimeRange);
        }
        check_placement(descriptor.package_offset, descriptor.package_len)
            .map_err(DescriptorError::Placement)?;
        Ok(descriptor)
    }

    /// The encoded record.
    #[must_use]
    pub fn encode(&self) -> [u8; DESCRIPTOR_LEN] {
        let mut out = [0; DESCRIPTOR_LEN];
        let parts: [&[u8]; 11] = [
            &DESCRIPTOR_MAGIC,
            &DESCRIPTOR_VERSION.to_le_bytes(),
            &self.machine.to_le_bytes(),
            &[0, self.flags],
            &self.original_entry_point.to_le_bytes(),
            &self.runtime_rva.to_le_bytes(),
            &self.runtime_len.to_le_bytes(),
            &self.tls_callback.to_le_bytes(),
            &self.package_offset.to_le_bytes(),
            &self.package_len.to_le_bytes(),
            &self.index_digest,
        ];
        let mut rest = &mut out[..];
        for part in parts {
            let (head, tail) = rest.split_at_mut(part.len());
            head.copy_from_slice(part);
            rest = tail;
        }
        out
    }

    /// Checks that `header`, read at [`Self::package_offset`], is the package this
    /// descriptor records.
    ///
    /// # Errors
    ///
    /// Returns [`DescriptorError::PackageMismatch`] when the length or the index digest
    /// differs.
    pub fn check_package(&self, header: &Header) -> Result<(), DescriptorError> {
        if header.package_len() == self.package_len && header.index_digest() == self.index_digest {
            Ok(())
        } else {
            Err(DescriptorError::PackageMismatch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::DATA_ALIGNMENT;

    fn sample() -> Descriptor {
        Descriptor {
            machine: 0x8664,
            flags: descriptor_flags::RUNTIME_ENTRY,
            original_entry_point: 0x1234,
            runtime_rva: 0x9_0080,
            runtime_len: 0x200,
            tls_callback: 0,
            package_offset: 3 * DATA_ALIGNMENT,
            package_len: 2 * DATA_ALIGNMENT,
            index_digest: [7; DIGEST_LEN],
        }
    }

    #[test]
    fn round_trips() {
        let encoded = sample().encode();
        assert_eq!(&encoded[..8], b"VLMNPROD");
        assert_eq!(
            encoded[DESCRIPTOR_ORIGINAL_ENTRY_POINT..][..4],
            0x1234_u32.to_le_bytes()
        );
        assert_eq!(&encoded[28..32], &[0; 4]);
        assert_eq!(Descriptor::parse(&encoded), Ok(sample()));
    }

    #[test]
    fn rejects_each_rule() {
        let encoded = sample().encode();
        assert_eq!(
            Descriptor::parse(&encoded[..DESCRIPTOR_LEN - 1]),
            Err(DescriptorError::Truncated)
        );
        let mutate = |at: usize, value: u8| {
            let mut bytes = encoded;
            bytes[at] = value;
            Descriptor::parse(&bytes)
        };
        assert_eq!(mutate(0, b'X'), Err(DescriptorError::BadMagic));
        assert_eq!(mutate(8, 2), Err(DescriptorError::UnsupportedVersion(2)));
        assert_eq!(mutate(14, 1), Err(DescriptorError::NonZeroField));
        assert_eq!(mutate(15, 0x81), Err(DescriptorError::InvalidFlags(0x81)));
        assert_eq!(mutate(29, 1), Err(DescriptorError::NonZeroField));
        let wrapping = Descriptor {
            runtime_rva: u32::MAX,
            ..sample()
        };
        assert_eq!(
            Descriptor::parse(&wrapping.encode()),
            Err(DescriptorError::RuntimeRange)
        );
        assert!(matches!(
            mutate(32, 1),
            Err(DescriptorError::Placement(
                PlacementError::Misaligned { .. }
            ))
        ));
        assert!(matches!(
            mutate(44, 1),
            Err(DescriptorError::Placement(PlacementError::TooLarge))
        ));

        let without_code = Descriptor {
            runtime_rva: 0,
            runtime_len: 0,
            ..sample()
        };
        assert_eq!(
            Descriptor::parse(&without_code.encode()),
            Err(DescriptorError::InvalidFlags(
                descriptor_flags::RUNTIME_ENTRY
            ))
        );
        let tls_without_code = Descriptor {
            flags: descriptor_flags::TLS_ENTRY,
            ..without_code
        };
        assert_eq!(
            Descriptor::parse(&tls_without_code.encode()),
            Err(DescriptorError::InvalidFlags(descriptor_flags::TLS_ENTRY))
        );
        let both = Descriptor {
            flags: descriptor_flags::RUNTIME_ENTRY | descriptor_flags::TLS_ENTRY,
            ..sample()
        };
        assert_eq!(
            Descriptor::parse(&both.encode()),
            Err(DescriptorError::InvalidFlags(
                descriptor_flags::RUNTIME_ENTRY | descriptor_flags::TLS_ENTRY
            ))
        );
        let tls = Descriptor {
            flags: descriptor_flags::TLS_ENTRY,
            tls_callback: 0x1010,
            ..sample()
        };
        let encoded = tls.encode();
        assert_eq!(encoded[28..32], 0x1010_u32.to_le_bytes());
        assert_eq!(Descriptor::parse(&encoded), Ok(tls));
        let empty_slot = Descriptor {
            flags: descriptor_flags::TLS_ENTRY | descriptor_flags::EMPTY_TLS_SLOT,
            tls_callback: 0,
            ..tls
        };
        assert_eq!(Descriptor::parse(&empty_slot.encode()), Ok(empty_slot));
        assert_eq!(
            Descriptor::parse(
                &Descriptor {
                    tls_callback: 0x1010,
                    ..empty_slot
                }
                .encode()
            ),
            Err(DescriptorError::NonZeroField)
        );
        let flags = descriptor_flags::RUNTIME_ENTRY | descriptor_flags::EMPTY_TLS_SLOT;
        assert_eq!(
            Descriptor::parse(&Descriptor { flags, ..sample() }.encode()),
            Err(DescriptorError::InvalidFlags(flags))
        );
        let layout_only = Descriptor {
            flags: 0,
            ..without_code
        };
        assert_eq!(Descriptor::parse(&layout_only.encode()), Ok(layout_only));
    }
}
