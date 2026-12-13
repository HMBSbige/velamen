//! The .NET single-file bundle, as dotnet/runtime v10.0.x and v11.0.x define it (unchanged
//! since .NET 6) in `src/native/corehost`: `apphost/bundle_marker.cpp` (marker),
//! `bundle/header.cpp` (header; the host accepts only versions 2.0 and 6.0),
//! `bundle/file_entry.cpp` (entries, `needs_extraction`) and `bundle/reader.cpp` (path
//! strings).

use std::fmt;
use std::ops::{ControlFlow, Range};

use serde::Serialize;

#[cfg(test)]
pub(crate) mod fixture;

/// The SHA-256 of ".net core bundle", which follows the header offset in an apphost.
pub(crate) const BUNDLE_SIGNATURE: [u8; 32] = [
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
];

const COMPAT_MODE: u64 = 0x1;

/// The bundle marker of an apphost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleMarker {
    /// File offset of the header offset, 8 bytes before the signature.
    pub position: usize,
    /// The header offset; zero when the apphost carries no bundle.
    pub header_offset: u64,
}

const MARKER_LEN: usize = 8 + BUNDLE_SIGNATURE.len();

/// The bundle marker at the first signature in `exe`; `None` if there is none or it leaves
/// no room for the header offset.
#[must_use]
pub fn find_marker(exe: &[u8]) -> Option<BundleMarker> {
    marker_at(exe, 0, find_signature(exe)?)
}

fn find_signature(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(BUNDLE_SIGNATURE.len())
        .position(|window| window == BUNDLE_SIGNATURE)
}

/// `bytes` starts at file offset `offset`.
fn marker_at(bytes: &[u8], offset: u64, signature: usize) -> Option<BundleMarker> {
    let start = signature.checked_sub(8)?;
    let header_offset = bytes.get(start..signature)?.as_array()?;
    Some(BundleMarker {
        position: usize::try_from(offset.checked_add(start as u64)?).ok()?,
        header_offset: u64::from_le_bytes(*header_offset),
    })
}

/// [`find_marker`] over consecutive pieces of a file.
#[derive(Debug)]
pub(crate) struct MarkerSearch {
    /// The last bytes fed, fewer than a marker.
    tail: Vec<u8>,
    /// File offset of `tail`.
    offset: u64,
}

impl MarkerSearch {
    pub(crate) const fn new() -> Self {
        Self {
            tail: Vec::new(),
            offset: 0,
        }
    }

    /// Breaks at the first signature, as [`find_marker`] would.
    pub(crate) fn start(first: &[u8]) -> ControlFlow<Option<BundleMarker>, Self> {
        if let Some(signature) = find_signature(first) {
            return ControlFlow::Break(marker_at(first, 0, signature));
        }
        let keep = first.len().saturating_sub(MARKER_LEN - 1);
        ControlFlow::Continue(Self {
            tail: first.get(keep..).unwrap_or_default().to_vec(),
            offset: keep as u64,
        })
    }

    pub(crate) fn feed(&mut self, piece: &[u8]) -> ControlFlow<Option<BundleMarker>> {
        self.tail.extend_from_slice(piece);
        if let Some(signature) = find_signature(&self.tail) {
            return ControlFlow::Break(marker_at(&self.tail, self.offset, signature));
        }
        let keep = self.tail.len().saturating_sub(MARKER_LEN - 1);
        self.tail.drain(..keep);
        self.offset += keep as u64;
        ControlFlow::Continue(())
    }
}

/// The type of a bundle entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleFileType {
    /// Other content.
    Unknown,
    /// A managed assembly.
    Assembly,
    /// A native library.
    NativeBinary,
    /// `deps.json`.
    DepsJson,
    /// `runtimeconfig.json`.
    RuntimeConfigJson,
    /// Debug symbols.
    Symbols,
}

impl BundleFileType {
    fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0 => Self::Unknown,
            1 => Self::Assembly,
            2 => Self::NativeBinary,
            3 => Self::DepsJson,
            4 => Self::RuntimeConfigJson,
            5 => Self::Symbols,
            _ => return None,
        })
    }
}

/// A `{offset, size}` location; zero size means absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Location {
    /// Absolute file offset.
    pub offset: u64,
    /// Size in bytes.
    pub size: u64,
}

/// One file of the bundle manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BundleEntry {
    /// Absolute file offset of the data.
    pub offset: u64,
    /// Uncompressed size.
    pub size: u64,
    /// Compressed size, zero when stored uncompressed.
    pub compressed_size: u64,
    /// The type.
    pub file_type: BundleFileType,
    /// The path relative to the application, as stored (forward slashes).
    pub path: String,
}

impl BundleEntry {
    /// The file bytes the entry occupies.
    #[must_use]
    pub fn stored_range(&self) -> Range<u64> {
        let stored = if self.compressed_size == 0 {
            self.size
        } else {
            self.compressed_size
        };
        self.offset..self.offset.saturating_add(stored)
    }
}

/// A parsed bundle header and manifest of a known version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Bundle {
    /// `major.minor`.
    pub version: (u32, u32),
    /// The header offset from the marker.
    pub header_offset: u64,
    /// The bundle id, part of the extraction path.
    pub bundle_id: String,
    /// Where `deps.json` is.
    pub deps_json: Location,
    /// Where `runtimeconfig.json` is.
    pub runtimeconfig_json: Location,
    /// The header flags.
    pub flags: u64,
    /// The manifest.
    pub entries: Vec<BundleEntry>,
}

impl Bundle {
    /// Whether the header requests .NET Core 3 compatibility: every entry is extracted.
    #[must_use]
    pub fn compat_mode(&self) -> bool {
        self.flags & COMPAT_MODE != 0
    }

    /// Whether the host extracts `entry` to disk before use.
    #[must_use]
    pub fn needs_extraction(&self, entry: &BundleEntry) -> bool {
        self.compat_mode()
            || !matches!(
                entry.file_type,
                BundleFileType::Assembly
                    | BundleFileType::DepsJson
                    | BundleFileType::RuntimeConfigJson
            )
    }

    /// Whether running the bundle extracts anything.
    #[must_use]
    pub fn extracts(&self) -> bool {
        self.entries
            .iter()
            .any(|entry| self.needs_extraction(entry))
    }
}

/// Why the bundle of an apphost cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleError {
    /// A header whose version the host of a supported .NET version would not accept.
    UnknownVersion {
        /// The major version.
        major: u32,
        /// The minor version.
        minor: u32,
    },
    /// A structure runs past the end of the file.
    Truncated,
    /// The file count is not positive.
    FileCount,
    /// A path string has a zero or three-group length or is not UTF-8.
    PathString,
    /// An entry has a non-positive offset, negative size or unknown type.
    Entry(usize),
    /// An entry's data or a JSON location lies outside the file.
    OutOfBounds,
}

impl fmt::Display for BundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownVersion { major, minor } => {
                write!(f, "bundle format {major}.{minor} is not one Velamen knows")
            }
            Self::Truncated => f.write_str("bundle header or manifest is truncated"),
            Self::FileCount => f.write_str("bundle file count is not positive"),
            Self::PathString => f.write_str("bundle path string is malformed"),
            Self::Entry(index) => write!(f, "bundle entry {index} is invalid"),
            Self::OutOfBounds => f.write_str("bundle data lies outside the file"),
        }
    }
}

impl std::error::Error for BundleError {}

struct Reader<'a> {
    /// The bytes at hand from the bundle header on.
    data: &'a [u8],
    /// File offset of `data`.
    offset: u64,
    position: usize,
    /// Every location must lie in the file, not just in `data`.
    file_len: u64,
    /// The file offset a read that ran past `data` needed, when the file goes on that far.
    wanted: Option<u64>,
}

impl<'a> Reader<'a> {
    fn bytes(&mut self, len: usize) -> Result<&'a [u8], BundleError> {
        let end = self
            .position
            .checked_add(len)
            .ok_or(BundleError::Truncated)?;
        let Some(bytes) = self.data.get(self.position..end) else {
            let file_end = u64::try_from(end)
                .ok()
                .and_then(|end| self.offset.checked_add(end));
            self.wanted = file_end.filter(|&file_end| file_end <= self.file_len);
            return Err(BundleError::Truncated);
        };
        self.position = end;
        Ok(bytes)
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.position)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], BundleError> {
        self.bytes(N)?
            .as_array()
            .copied()
            .ok_or(BundleError::Truncated)
    }

    fn u8(&mut self) -> Result<u8, BundleError> {
        let [byte] = self.array()?;
        Ok(byte)
    }

    fn u32(&mut self) -> Result<u32, BundleError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn i32(&mut self) -> Result<i32, BundleError> {
        Ok(i32::from_le_bytes(self.array()?))
    }

    fn i64(&mut self) -> Result<i64, BundleError> {
        Ok(i64::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64, BundleError> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn path(&mut self) -> Result<String, BundleError> {
        let first = self.u8()?;
        let len = if first & 0x80 == 0 {
            usize::from(first)
        } else {
            let second = self.u8()?;
            if second & 0x80 != 0 {
                return Err(BundleError::PathString);
            }
            (usize::from(second) << 7) | usize::from(first & 0x7F)
        };
        if len == 0 {
            return Err(BundleError::PathString);
        }
        String::from_utf8(self.bytes(len)?.to_vec()).map_err(|_| BundleError::PathString)
    }

    fn location(&mut self) -> Result<Location, BundleError> {
        let offset = self.i64()?;
        let size = self.i64()?;
        let (Ok(offset), Ok(size)) = (u64::try_from(offset), u64::try_from(size)) else {
            return Err(BundleError::OutOfBounds);
        };
        Ok(Location { offset, size })
    }
}

fn in_file(range: Range<u64>, len: u64) -> bool {
    range.start <= range.end && range.end <= len
}

/// Reads the bundle that `marker` points to in `exe`.
///
/// # Errors
///
/// Returns the [`BundleError`] that keeps the bundle from being read.
pub fn read_bundle(exe: &[u8], marker: BundleMarker) -> Result<Bundle, BundleError> {
    let header = usize::try_from(marker.header_offset)
        .ok()
        .and_then(|start| exe.get(start..))
        .unwrap_or_default();
    match read_bundle_part(header, exe.len() as u64, marker) {
        Partial::Read(read) => read,
        // The whole file is at hand.
        Partial::Wants(_) => Err(BundleError::Truncated),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Partial {
    /// The result [`read_bundle`] gives on the whole file.
    Read(Result<Bundle, BundleError>),
    /// The header or manifest goes on past the bytes at hand, to at least this file offset.
    Wants(u64),
}

/// [`read_bundle`] on the bytes at hand from the bundle header on, so that the header and
/// manifest can be read without the bundled files.
pub(crate) fn read_bundle_part(header: &[u8], file_len: u64, marker: BundleMarker) -> Partial {
    let mut reader = Reader {
        data: header,
        offset: marker.header_offset,
        position: 0,
        file_len,
        wanted: None,
    };
    let read = read_from(&mut reader, marker.header_offset);
    // Reading stops at the first read that fails, which sets `wanted` when more bytes help.
    match reader.wanted {
        Some(end) => Partial::Wants(end),
        None => Partial::Read(read),
    }
}

fn read_from(reader: &mut Reader<'_>, header_offset: u64) -> Result<Bundle, BundleError> {
    let version = (reader.u32()?, reader.u32()?);
    if !matches!(version, (2 | 6, 0)) {
        let (major, minor) = version;
        return Err(BundleError::UnknownVersion { major, minor });
    }
    let count = usize::try_from(reader.i32()?)
        .ok()
        .filter(|&count| count > 0)
        .ok_or(BundleError::FileCount)?;
    let bundle_id = reader.path()?;
    let deps_json = reader.location()?;
    let runtimeconfig_json = reader.location()?;
    let flags = reader.u64()?;
    let len = reader.file_len;
    for location in [deps_json, runtimeconfig_json] {
        let end = location.offset.checked_add(location.size);
        if end.is_none_or(|end| !in_file(location.offset..end, len)) {
            return Err(BundleError::OutOfBounds);
        }
    }
    // Bounds the initial allocation by the bytes at hand.
    let mut entries = Vec::with_capacity(count.min(reader.remaining() / 26));
    for index in 0..count {
        let offset = reader.i64()?;
        let size = reader.i64()?;
        let compressed_size = if version.0 >= 6 { reader.i64()? } else { 0 };
        let file_type = BundleFileType::from_byte(reader.u8()?);
        let (Ok(offset), Ok(size), Ok(compressed_size), Some(file_type)) = (
            u64::try_from(offset),
            u64::try_from(size),
            u64::try_from(compressed_size),
            file_type,
        ) else {
            return Err(BundleError::Entry(index));
        };
        if offset == 0 {
            return Err(BundleError::Entry(index));
        }
        let entry = BundleEntry {
            offset,
            size,
            compressed_size,
            file_type,
            path: reader.path()?,
        };
        if entry
            .offset
            .checked_add(size.max(compressed_size))
            .is_none()
            || !in_file(entry.stored_range(), len)
        {
            return Err(BundleError::OutOfBounds);
        }
        entries.push(entry);
    }
    Ok(Bundle {
        version,
        header_offset,
        bundle_id,
        deps_json,
        runtimeconfig_json,
        flags,
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::fixture::synthetic;
    use super::*;

    fn bundle(bytes: &[u8]) -> Result<Bundle, BundleError> {
        read_bundle(bytes, find_marker(bytes).unwrap())
    }

    #[test]
    fn reads_v6_and_v2() {
        let long = "d/".repeat(100) + "x.dll";
        let files: &[(&str, u8, &[u8])] = &[
            ("app.dll", 1, b"MZ-app"),
            ("app.runtimeconfig.json", 4, b"{}"),
            ("app.deps.json", 3, b"{ }"),
            (&long, 2, b"native"),
        ];
        let bytes = synthetic(b"MZ apphost", (6, 0), 0, files);
        let Ok(bundle) = bundle(&bytes) else {
            panic!("not read")
        };
        assert_eq!(bundle.version, (6, 0));
        assert_eq!(bundle.bundle_id, "BUNDLEID");
        assert_eq!(bundle.entries.len(), 4);
        assert_eq!(bundle.entries[3].path, long);
        assert_eq!(bundle.entries[3].file_type, BundleFileType::NativeBinary);
        assert_eq!(bundle.runtimeconfig_json.size, 2);
        let config = &bundle.entries[1];
        assert_eq!(
            &bytes[usize::try_from(config.offset).unwrap()
                ..usize::try_from(config.stored_range().end).unwrap()],
            b"{}"
        );
        assert!(bundle.extracts());
        assert!(!bundle.needs_extraction(&bundle.entries[0]));

        let v2 = synthetic(b"MZ", (2, 0), COMPAT_MODE, &files[..3]);
        let Ok(bundle) = self::bundle(&v2) else {
            panic!("not read")
        };
        assert!(bundle.compat_mode());
        assert!(bundle.needs_extraction(&bundle.entries[0]));
        assert!(bundle.extracts());
    }

    #[test]
    fn no_bundle_and_unknown_versions() {
        let mut apphost = b"MZ....".to_vec();
        apphost.extend_from_slice(&[0; 8]);
        apphost.extend_from_slice(&BUNDLE_SIGNATURE);
        assert_eq!(
            find_marker(&apphost),
            Some(BundleMarker {
                position: 6,
                header_offset: 0
            })
        );
        assert_eq!(find_marker(b"MZ plain exe"), None);
        let bytes = synthetic(b"MZ", (7, 0), 0, &[("a.dll", 1, b"x")]);
        assert_eq!(
            bundle(&bytes),
            Err(BundleError::UnknownVersion { major: 7, minor: 0 })
        );
    }

    fn assert_parts_agree(bytes: &[u8]) {
        let marker = find_marker(bytes).unwrap();
        let whole = read_bundle(bytes, marker);
        let start = usize::try_from(marker.header_offset)
            .unwrap()
            .min(bytes.len());
        let file_len = bytes.len() as u64;
        for end in start..=bytes.len() {
            match read_bundle_part(&bytes[start..end], file_len, marker) {
                Partial::Read(read) => assert_eq!(read, whole, "window to {end}"),
                Partial::Wants(wanted) => {
                    assert!(end < bytes.len(), "the whole file wants more");
                    assert!(wanted > end as u64 && wanted <= file_len, "window to {end}");
                }
            }
        }
    }

    #[test]
    fn marker_search_finds_the_marker_across_pieces() {
        let marker = |offset: u64| [&offset.to_le_bytes()[..], &BUNDLE_SIGNATURE].concat();
        let files = [
            [&[0x11; 100][..], &marker(0x1234), &[0; 50]].concat(),
            // The first signature wins, and one without room for the offset is no marker.
            [&[0x22; 70][..], &marker(0), &marker(0x1234)].concat(),
            [&BUNDLE_SIGNATURE[..], &marker(0x1234)].concat(),
            vec![0x33; 200],
        ];
        for bytes in &files {
            let expected = find_marker(bytes);
            for piece in [1, 7, 8, 31, 32, 33, 39, 40, 41, 64, 1000] {
                let mut search = MarkerSearch::new();
                let found = bytes
                    .chunks(piece)
                    .find_map(|p| search.feed(p).break_value());
                assert_eq!(found.flatten(), expected, "pieces of {piece}");
                let mut pieces = bytes.chunks(piece);
                let found = match MarkerSearch::start(pieces.next().unwrap_or_default()) {
                    ControlFlow::Break(found) => found,
                    ControlFlow::Continue(mut search) => {
                        pieces.find_map(|p| search.feed(p).break_value()).flatten()
                    }
                };
                assert_eq!(found, expected, "start, pieces of {piece}");
            }
        }
    }

    #[test]
    fn reads_from_the_bytes_at_hand() {
        let files: &[(&str, u8, &[u8])] = &[
            ("app.dll", 1, b"MZ-app"),
            ("app.runtimeconfig.json", 4, b"{}"),
        ];
        let good = synthetic(b"MZ apphost", (6, 0), 0, files);
        assert_parts_agree(&good);
        assert_parts_agree(&synthetic(b"MZ", (2, 0), COMPAT_MODE, files));
        assert_parts_agree(&synthetic(b"MZ", (7, 0), 0, files));
        // Cut short, the manifest is truncated however much of the file is at hand.
        assert_parts_agree(&good[..good.len() - 3]);
        let header = usize::try_from(find_marker(&good).unwrap().header_offset).unwrap();
        let mut huge_count = good;
        huge_count[header + 8..header + 12].copy_from_slice(&i32::MAX.to_le_bytes());
        assert_parts_agree(&huge_count);
        // Bounds depend on the file length, not on the bytes at hand.
        let mut far = synthetic(b"MZ", (6, 0), 0, &[("a.dll", 1, b"xyz")]);
        let entry = far.len() - (8 * 3 + 1 + 1 + 5);
        far[entry..entry + 8].copy_from_slice(&(1_u64 << 40).to_le_bytes());
        assert_parts_agree(&far);
        let marker = find_marker(&far).unwrap();
        let header = &far[usize::try_from(marker.header_offset).unwrap()..];
        assert_eq!(read_bundle(&far, marker), Err(BundleError::OutOfBounds));
        let Partial::Read(Ok(bundle)) = read_bundle_part(header, 1 << 41, marker) else {
            panic!("an entry inside a longer file is in bounds");
        };
        assert_eq!(bundle.entries[0].offset, 1 << 40);
    }

    #[test]
    fn rejects_malformed_bundles() {
        let good = synthetic(b"MZ", (6, 0), 0, &[("a.dll", 1, b"xyz")]);
        assert!(bundle(&good).is_ok());
        for cut in 1..60 {
            assert!(bundle(&good[..good.len() - cut]).is_err(), "cut {cut}");
        }
        let header = usize::try_from(find_marker(&good).unwrap().header_offset).unwrap();
        let mut zero_count = good.clone();
        zero_count[header + 8..header + 12].copy_from_slice(&0_i32.to_le_bytes());
        assert_eq!(bundle(&zero_count), Err(BundleError::FileCount));
        let mut huge_count = good.clone();
        huge_count[header + 8..header + 12].copy_from_slice(&i32::MAX.to_le_bytes());
        assert_eq!(bundle(&huge_count), Err(BundleError::Truncated));
        let entry = good.len() - (8 * 3 + 1 + 1 + 5);
        let mut bad_type = good.clone();
        bad_type[entry + 24] = 6;
        assert_eq!(bundle(&bad_type), Err(BundleError::Entry(0)));
        let mut far = good.clone();
        far[entry + 8..entry + 16].copy_from_slice(&(1_u64 << 40).to_le_bytes());
        assert_eq!(bundle(&far), Err(BundleError::OutOfBounds));
        let mut negative = good.clone();
        negative[entry..entry + 8].copy_from_slice(&(-1_i64).to_le_bytes());
        assert_eq!(bundle(&negative), Err(BundleError::Entry(0)));
        let mut three_groups = good;
        let id = header + 12;
        three_groups[id] = 0x88;
        three_groups[id + 1] = 0x80;
        assert_eq!(bundle(&three_groups), Err(BundleError::PathString));
    }
}
