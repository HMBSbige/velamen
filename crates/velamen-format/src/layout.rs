use crate::error::{FormatError, PlacementError};

/// First eight bytes of every package.
pub const MAGIC: [u8; 8] = *b"VLMNPACK";
/// The only format version this crate reads and writes.
pub const VERSION: u32 = 1;
/// Length of the header in bytes.
pub const HEADER_LEN: usize = 64;
/// Length of one entry record in bytes.
pub const ENTRY_LEN: usize = 88;
/// Alignment of every data slot within the package and of the package within the product.
pub const DATA_ALIGNMENT: u64 = 0x1_0000;
/// Exclusive limit of the package end in the product: the PE certificate table is located
/// by a 32-bit file offset.
pub const MAX_FILE_LEN: u64 = 0x1_0000_0000;
/// Length of a digest: BLAKE3's default output length.
pub const DIGEST_LEN: usize = 32;

/// Win32 `FILE_ATTRIBUTE_*` bits an entry may carry.
pub mod attributes {
    /// `FILE_ATTRIBUTE_READONLY`.
    pub const READONLY: u32 = 0x1;
    /// `FILE_ATTRIBUTE_HIDDEN`.
    pub const HIDDEN: u32 = 0x2;
    /// `FILE_ATTRIBUTE_SYSTEM`.
    pub const SYSTEM: u32 = 0x4;
    /// `FILE_ATTRIBUTE_ARCHIVE`.
    pub const ARCHIVE: u32 = 0x20;
    /// `FILE_ATTRIBUTE_NOT_CONTENT_INDEXED`.
    pub const NOT_CONTENT_INDEXED: u32 = 0x2000;
    /// Every bit an entry may carry; storage bits (compressed, sparse, reparse point, …)
    /// have no meaning in a package.
    pub const ALLOWED: u32 = READONLY | HIDDEN | SYSTEM | ARCHIVE | NOT_CONTENT_INDEXED;
    /// `FILE_ATTRIBUTE_DIRECTORY`, which a directory entry implies and never carries.
    pub const DIRECTORY: u32 = 0x10;
}

pub(crate) const DIGEST_OFFSET: usize = 32;
pub(crate) const NO_PARENT: u32 = u32::MAX;
pub(crate) const KIND_FILE: u8 = 1;
pub(crate) const KIND_DIRECTORY: u8 = 2;
pub(crate) const FLAG_MODULE: u8 = 0x1;
pub(crate) const FLAG_DLL_FLAG_ADDED: u8 = 0x2;

pub(crate) fn align_up(value: u64) -> Option<u64> {
    value.checked_next_multiple_of(DATA_ALIGNMENT)
}

/// Checks that a package of `package_len` bytes may start at `offset` of its containing
/// file: at a multiple of [`DATA_ALIGNMENT`], ending below [`MAX_FILE_LEN`].
///
/// # Errors
///
/// Returns the [`PlacementError`] that applies.
pub fn check_placement(offset: u64, package_len: u64) -> Result<(), PlacementError> {
    if !offset.is_multiple_of(DATA_ALIGNMENT) {
        return Err(PlacementError::Misaligned { offset });
    }
    match offset.checked_add(package_len) {
        Some(end) if end < MAX_FILE_LEN => Ok(()),
        _ => Err(PlacementError::TooLarge),
    }
}

pub(crate) struct Fields<'a>(pub(crate) &'a [u8]);

impl Fields<'_> {
    // Callers only read records that cover every field; the zero fallback avoids a panic
    // path.
    pub(crate) fn take<const N: usize>(&mut self) -> [u8; N] {
        match self.0.split_first_chunk::<N>() {
            Some((head, rest)) => {
                self.0 = rest;
                *head
            }
            None => [0; N],
        }
    }

    pub(crate) fn u8(&mut self) -> u8 {
        u8::from_le_bytes(self.take())
    }

    pub(crate) fn u16(&mut self) -> u16 {
        u16::from_le_bytes(self.take())
    }

    pub(crate) fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.take())
    }

    pub(crate) fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.take())
    }
}

/// The decoded package header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    entry_count: u32,
    package_len: u64,
    root_count: u32,
    names_len: u32,
    index_digest: [u8; DIGEST_LEN],
}

impl Header {
    /// Decodes the first [`HEADER_LEN`] bytes and checks the fields that do not depend on
    /// the index.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::Truncated`] for fewer than [`HEADER_LEN`] bytes, otherwise
    /// the first header-level [`FormatError`] that applies.
    pub fn parse(bytes: &[u8]) -> Result<Self, FormatError> {
        let record = bytes
            .first_chunk::<HEADER_LEN>()
            .ok_or(FormatError::Truncated)?;
        let mut fields = Fields(record);
        if fields.take::<8>() != MAGIC {
            return Err(FormatError::BadMagic);
        }
        let version = fields.u32();
        if version != VERSION {
            return Err(FormatError::UnsupportedVersion(version));
        }
        let header = Self {
            entry_count: fields.u32(),
            package_len: fields.u64(),
            root_count: fields.u32(),
            names_len: fields.u32(),
            index_digest: fields.take(),
        };
        if header.package_len >= MAX_FILE_LEN {
            return Err(FormatError::TooLarge(header.package_len));
        }
        if !header.names_len.is_multiple_of(2) {
            return Err(FormatError::OddNamesLength);
        }
        if header.root_count > header.entry_count {
            return Err(FormatError::RootCount);
        }
        if header.data_start() > header.package_len {
            return Err(FormatError::IndexOutOfBounds);
        }
        Ok(header)
    }

    pub(crate) fn new(entry_count: u32, package_len: u64, root_count: u32, names_len: u32) -> Self {
        Self {
            entry_count,
            package_len,
            root_count,
            names_len,
            index_digest: [0; DIGEST_LEN],
        }
    }

    /// Length of the package in bytes.
    #[must_use]
    pub fn package_len(&self) -> u64 {
        self.package_len
    }

    /// Number of entries, excluding the implicit root directory.
    #[must_use]
    pub fn entry_count(&self) -> u32 {
        self.entry_count
    }

    /// Bytes that must be available to parse an [`Index`](crate::Index).
    #[must_use]
    pub fn index_end(&self) -> u64 {
        // Cannot overflow: every operand is below 2^32 × 88.
        HEADER_LEN as u64
            + u64::from(self.entry_count) * ENTRY_LEN as u64
            + u64::from(self.names_len)
    }

    /// Offset of the first data slot.
    #[must_use]
    pub fn data_start(&self) -> u64 {
        self.index_end().next_multiple_of(DATA_ALIGNMENT)
    }

    /// The index digest recorded in the header.
    #[must_use]
    pub fn index_digest(&self) -> [u8; DIGEST_LEN] {
        self.index_digest
    }

    pub(crate) fn root_count(&self) -> u32 {
        self.root_count
    }

    pub(crate) fn encode_prefix(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(DIGEST_OFFSET);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&self.entry_count.to_le_bytes());
        out.extend_from_slice(&self.package_len.to_le_bytes());
        out.extend_from_slice(&self.root_count.to_le_bytes());
        out.extend_from_slice(&self.names_len.to_le_bytes());
        out
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RawEntry {
    pub(crate) name_offset: u32,
    pub(crate) name_len: u16,
    pub(crate) kind: u8,
    pub(crate) flags: u8,
    pub(crate) parent: u32,
    pub(crate) attributes: u32,
    pub(crate) creation_time: u64,
    pub(crate) last_write_time: u64,
    pub(crate) data_offset: u64,
    pub(crate) size: u64,
    pub(crate) first_child: u32,
    pub(crate) child_count: u32,
    pub(crate) digest: [u8; DIGEST_LEN],
}

impl RawEntry {
    pub(crate) fn decode(record: &[u8; ENTRY_LEN]) -> Self {
        let mut fields = Fields(record);
        Self {
            name_offset: fields.u32(),
            name_len: fields.u16(),
            kind: fields.u8(),
            flags: fields.u8(),
            parent: fields.u32(),
            attributes: fields.u32(),
            creation_time: fields.u64(),
            last_write_time: fields.u64(),
            data_offset: fields.u64(),
            size: fields.u64(),
            first_child: fields.u32(),
            child_count: fields.u32(),
            digest: fields.take(),
        }
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.name_offset.to_le_bytes());
        out.extend_from_slice(&self.name_len.to_le_bytes());
        out.push(self.kind);
        out.push(self.flags);
        out.extend_from_slice(&self.parent.to_le_bytes());
        out.extend_from_slice(&self.attributes.to_le_bytes());
        out.extend_from_slice(&self.creation_time.to_le_bytes());
        out.extend_from_slice(&self.last_write_time.to_le_bytes());
        out.extend_from_slice(&self.data_offset.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&self.first_child.to_le_bytes());
        out.extend_from_slice(&self.child_count.to_le_bytes());
        out.extend_from_slice(&self.digest);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_record_round_trips_at_documented_offsets() {
        let raw = RawEntry {
            name_offset: 0x0102_0304,
            name_len: 0x0506,
            kind: KIND_FILE,
            flags: FLAG_MODULE,
            parent: 0x0708_090A,
            attributes: 0x0B0C_0D0E,
            creation_time: 0x1112_1314_1516_1718,
            last_write_time: 0x2122_2324_2526_2728,
            data_offset: 0x3132_3334_3536_3738,
            size: 0x4142_4344_4546_4748,
            first_child: 0x5152_5354,
            child_count: 0x6162_6364,
            digest: [0xEE; DIGEST_LEN],
        };
        let mut bytes = Vec::new();
        raw.encode(&mut bytes);
        assert_eq!(bytes.len(), ENTRY_LEN);
        assert_eq!(bytes[0..4], [4, 3, 2, 1]);
        assert_eq!(bytes[6], KIND_FILE);
        assert_eq!(bytes[16..24], 0x1112_1314_1516_1718_u64.to_le_bytes());
        assert_eq!(bytes[32..40], 0x3132_3334_3536_3738_u64.to_le_bytes());
        assert_eq!(bytes[48..52], 0x5152_5354_u32.to_le_bytes());
        assert_eq!(bytes[56..], [0xEE; DIGEST_LEN]);
        assert_eq!(RawEntry::decode(bytes.as_slice().try_into().unwrap()), raw);
    }

    #[test]
    fn header_prefix_matches_documented_offsets() {
        let header = Header::new(3, 0x0003_0000, 2, 10);
        let prefix = header.encode_prefix();
        assert_eq!(prefix[0..8], MAGIC);
        assert_eq!(prefix[8..12], VERSION.to_le_bytes());
        assert_eq!(prefix[12..16], 3_u32.to_le_bytes());
        assert_eq!(prefix[16..24], 0x0003_0000_u64.to_le_bytes());
        assert_eq!(prefix[24..28], 2_u32.to_le_bytes());
        assert_eq!(prefix[28..32], 10_u32.to_le_bytes());
        let mut bytes = prefix;
        bytes.resize(HEADER_LEN, 0);
        assert_eq!(Header::parse(&bytes), Ok(header));
    }

    #[test]
    fn placement_requires_alignment_and_the_4_gib_limit() {
        assert_eq!(check_placement(0, 0x1_0000), Ok(()));
        assert_eq!(check_placement(0x20_0000, 0x1_0000), Ok(()));
        assert_eq!(
            check_placement(0x1000, 0x1_0000),
            Err(PlacementError::Misaligned { offset: 0x1000 })
        );
        assert_eq!(check_placement(0xFFFF_0000, 0xFFFF), Ok(()));
        assert_eq!(
            check_placement(0xFFFF_0000, 0x1_0000),
            Err(PlacementError::TooLarge)
        );
        assert_eq!(
            check_placement(0x1_0000, u64::MAX),
            Err(PlacementError::TooLarge)
        );
    }
}
