//! The Velamen package format: a read-only file tree appended to a product. This
//! documentation is the definition of format version 1; all input is untrusted.
//!
//! # Placement
//!
//! A package is one contiguous byte range of the product, starting at a multiple of
//! [`DATA_ALIGNMENT`] and ending below [`MAX_FILE_LEN`], because the PE certificate table
//! that may follow it is located by a 32-bit offset ([`check_placement`]). The product
//! also carries a [`Descriptor`] that gives the package's offset, length and index digest.
//!
//! # Layout
//!
//! All integers are little-endian and fixed-width. Offsets are relative to the package
//! start. The parts are contiguous and every byte that is not header, index or file data
//! is zero.
//!
//! ```text
//! 0                         header                  64 bytes
//! 64                        entry table             entry_count × 88 bytes
//! 64 + 88 × entry_count     name table              names_len bytes
//! index_end                 zero padding
//! data_start                data slots              one per non-empty file
//! package_len               (end)
//! ```
//!
//! The entry table and the name table form the *index*. `data_start` is `index_end`
//! rounded up to [`DATA_ALIGNMENT`].
//!
//! ## Header
//!
//! | Offset | Size | Field |
//! | --- | --- | --- |
//! | 0 | 8 | magic, [`MAGIC`] (`VLMNPACK`) |
//! | 8 | 4 | format version, [`VERSION`]; any other value is rejected |
//! | 12 | 4 | `entry_count` |
//! | 16 | 8 | `package_len`, less than [`MAX_FILE_LEN`] |
//! | 24 | 4 | `root_count`: number of entries directly under the root |
//! | 28 | 4 | `names_len`: length of the name table in bytes, even |
//! | 32 | 32 | index digest: BLAKE3 of header bytes 0–31 followed by the index |
//!
//! There are no reserved fields: a change of layout or meaning is a new version.
//!
//! ## Entries
//!
//! The root directory is implicit and has no record. Every other entry has an 88-byte
//! record:
//!
//! | Offset | Size | Field | Files | Directories |
//! | --- | --- | --- | --- | --- |
//! | 0 | 4 | `name_offset`, in UTF-16 units into the name table | ✓ | ✓ |
//! | 4 | 2 | `name_len`, in UTF-16 units (1–255) | ✓ | ✓ |
//! | 6 | 1 | kind: 1 = file, 2 = directory | ✓ | ✓ |
//! | 7 | 1 | flags: bit 0 = package module, bit 1 = `IMAGE_FILE_DLL` added by the packer | ✓ | 0 |
//! | 8 | 4 | parent id, `0xFFFF_FFFF` for the root | ✓ | ✓ |
//! | 12 | 4 | Win32 attributes, a subset of [`attributes::ALLOWED`] | ✓ | ✓ |
//! | 16 | 8 | creation time, `FILETIME` | ✓ | ✓ |
//! | 24 | 8 | last write time, `FILETIME` | ✓ | ✓ |
//! | 32 | 8 | data offset | ✓ | 0 |
//! | 40 | 8 | size in bytes | ✓ | 0 |
//! | 48 | 4 | first child id | 0 | ✓ |
//! | 52 | 4 | child count | 0 | ✓ |
//! | 56 | 32 | BLAKE3 of the data | ✓ | 0 |
//!
//! An entry's id is its position in the entry table. The table is in *canonical order*:
//!
//! - The root's children are ids `0..root_count`.
//! - Directories, in id order, own consecutive child ranges starting at `root_count` that
//!   together cover every id up to `entry_count` (breadth-first order).
//! - Siblings are strictly increasing under [`compare_ignore_case`]
//!   (`CompareStringOrdinal` ignore-case), so a directory cannot hold two names that
//!   differ only in case, and lookup is a binary search.
//!
//! [`compare_ignore_case`]: velamen_path::compare_ignore_case
//!
//! ## Names
//!
//! The name table is the concatenation of the entry names in id order, as UTF-16LE units
//! with no terminators and no other content. A name is one valid component
//! ([`validate_component`](velamen_path::validate_component)), and an entry's full path is
//! at most [`MAX_PATH_UNITS`](velamen_path::MAX_PATH_UNITS) units. Names keep their
//! original spelling, including unpaired surrogates.
//!
//! ## Data
//!
//! Each non-empty file owns one *slot*: its data starts at a multiple of
//! [`DATA_ALIGNMENT`] and is followed by zeros up to the next multiple. Slots follow one
//! another in id order starting at `data_start`, and `package_len` is the end of the last
//! slot (or `data_start`). Empty files have data offset 0 and no slot.
//!
//! # Design notes
//!
//! - **UTF-16LE names**, not WTF-8: Windows names need not be valid UTF-16; storing units
//!   as they are is lossless and lets lookup compare as `CompareStringOrdinal` does without
//!   transcoding on the runtime's hot path.
//! - **64 KiB data alignment.** The runtime serves `MapViewOfFile` on a package file by
//!   mapping the product itself, and views start at the 64 KiB allocation granularity. The
//!   zero padding makes the bytes after a file's end up to its page boundary read as zero,
//!   as past the end of a real file.
//! - **Canonical layout.** Every position is determined by the entries, so the reader
//!   checks equality instead of searching for overlaps, and identical inputs give
//!   identical bytes.
#![forbid(unsafe_code)]

mod contents;
mod descriptor;
mod digest;
mod error;
mod index;
mod layout;
mod name;
mod package;
mod write;

pub use contents::ContentVerifier;
pub use descriptor::{
    DESCRIPTOR_LEN, DESCRIPTOR_MAGIC, DESCRIPTOR_ORIGINAL_ENTRY_POINT, DESCRIPTOR_VERSION,
    Descriptor, DescriptorError, descriptor_flags,
};
pub use digest::Hasher;
pub use error::{
    BuildError, ContentError, EntryProblem, FormatError, IncompleteContents, PlacementError,
    WriteError,
};
pub use index::{Directory, Entry, EntryKind, Index, Lookup};
pub use layout::{
    DATA_ALIGNMENT, DIGEST_LEN, ENTRY_LEN, HEADER_LEN, Header, MAGIC, MAX_FILE_LEN, VERSION,
    attributes, check_placement,
};
pub use name::Name;
pub use package::Package;
pub use write::{InputEntry, InputKind, Layout};
