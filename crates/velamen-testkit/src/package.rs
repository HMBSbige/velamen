//! Packages of test inputs written to real files: alone, or between filler bytes that stand
//! for the rest of a product.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};

use velamen_format::{Descriptor, HEADER_LEN, Header, InputEntry, InputKind, Layout, attributes};
use velamen_path::LogicalPath;

use crate::utf16;

const PREFIX_BYTE: u8 = 0xA5;
const TRAILER_BYTE: u8 = 0x5A;

/// The content of a package file.
#[derive(Debug, Clone)]
pub enum Data {
    /// These bytes.
    Bytes(Vec<u8>),
    /// `len` bytes of little-endian words, each its index in the file XOR `seed`, so that
    /// any range can be checked, and located, without storing the file.
    Words {
        /// The file's length.
        len: u64,
        /// What each word's index is combined with.
        seed: u64,
    },
}

impl Data {
    /// The file's length.
    pub fn len(&self) -> u64 {
        match self {
            Self::Bytes(bytes) => bytes.len() as u64,
            Self::Words { len, .. } => *len,
        }
    }

    /// Whether the file is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The bytes of `range`, clamped to the file.
    pub fn slice(&self, range: Range<u64>) -> Vec<u8> {
        let end = range.end.min(self.len());
        let start = range.start.min(end);
        match self {
            Self::Bytes(bytes) => bytes[to_usize(start)..to_usize(end)].to_vec(),
            Self::Words { seed, .. } => (start..end).map(|at| word_byte(*seed, at)).collect(),
        }
    }

    fn reader(&self) -> Box<dyn Read + '_> {
        match self {
            Self::Bytes(bytes) => Box::new(bytes.as_slice()),
            Self::Words { len, seed } => Box::new(WordReader {
                seed: *seed,
                position: 0,
                len: *len,
            }),
        }
    }
}

/// The byte at `at` of [`Data::Words`] with `seed`.
fn word_byte(seed: u64, at: u64) -> u8 {
    ((at / 8) ^ seed).to_le_bytes()[to_usize(at % 8)]
}

/// The file offset a chunk of [`Data::Words`] with `seed` starting on a word boundary came
/// from.
pub fn word_offset(seed: u64, chunk: &[u8]) -> u64 {
    (u64::from_le_bytes(*chunk.first_chunk().unwrap()) ^ seed) * 8
}

/// `len` reproducible bytes of an xorshift generator started from `seed`, made odd so that
/// the generator never sticks at zero.
pub fn noise(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect()
}

struct WordReader {
    seed: u64,
    position: u64,
    len: u64,
}

impl Read for WordReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = to_usize((self.len - self.position).min(buf.len() as u64));
        for (at, byte) in (self.position..).zip(&mut buf[..n]) {
            *byte = word_byte(self.seed, at);
        }
        self.position += n as u64;
        Ok(n)
    }
}

/// One input of a test package; directories have no data.
#[derive(Debug, Clone)]
pub struct Item {
    /// The package path, with `\` separators.
    pub path: &'static str,
    /// The content of a file, `None` for a directory.
    pub data: Option<Data>,
    /// Whether the file is a package module.
    pub module: bool,
    /// The stored attributes, a subset of [`attributes::ALLOWED`].
    pub attributes: u32,
}

/// The creation time of every item.
pub const CREATION_TIME: u64 = 0x01DB_1111_2222_3333;
/// The last write time of every item.
pub const LAST_WRITE_TIME: u64 = 0x01DB_4444_5555_6666;

/// A directory.
pub fn dir(path: &'static str) -> Item {
    Item {
        path,
        data: None,
        module: false,
        attributes: attributes::ARCHIVE,
    }
}

/// An ordinary file holding `bytes`.
pub fn file(path: &'static str, bytes: &[u8]) -> Item {
    Item {
        path,
        data: Some(Data::Bytes(bytes.to_vec())),
        module: false,
        attributes: attributes::ARCHIVE,
    }
}

/// A package module holding `bytes`.
pub fn module(path: &'static str, bytes: &[u8]) -> Item {
    Item {
        module: true,
        ..file(path, bytes)
    }
}

/// An ordinary file of [`Data::Words`].
pub fn words(path: &'static str, len: u64, seed: u64) -> Item {
    Item {
        path,
        data: Some(Data::Words { len, seed }),
        module: false,
        attributes: attributes::ARCHIVE,
    }
}

impl Item {
    /// The item with `attributes` instead of [`attributes::ARCHIVE`].
    #[must_use]
    pub fn with_attributes(self, attributes: u32) -> Self {
        Self { attributes, ..self }
    }

    /// The packer's input for the item: its attributes and fixed times.
    pub(crate) fn input(&self) -> InputEntry {
        InputEntry {
            path: LogicalPath::new(&utf16(self.path)).unwrap(),
            kind: match &self.data {
                Some(data) => InputKind::File {
                    size: data.len(),
                    module: self.module,
                    dll_flag_added: false,
                },
                None => InputKind::Directory,
            },
            attributes: self.attributes,
            creation_time: CREATION_TIME,
            last_write_time: LAST_WRITE_TIME,
        }
    }

    /// The content of the file.
    pub fn data(&self) -> &Data {
        self.data.as_ref().unwrap()
    }

    fn reader(&self) -> Box<dyn Read + '_> {
        self.data
            .as_ref()
            .map_or_else(|| Box::new(io::empty()) as Box<dyn Read>, Data::reader)
    }
}

fn write(out: &mut File, items: &[Item]) {
    let inputs: Vec<InputEntry> = items.iter().map(Item::input).collect();
    Layout::new(&inputs)
        .unwrap()
        .write(out, |input| Ok(items[input].reader()))
        .unwrap();
}

/// Writes a file at `path` that holds only the package of `items`.
pub fn write_package(path: &Path, items: &[Item]) {
    write(&mut File::create(path).unwrap(), items);
}

/// A product written to disk: a package between filler bytes.
#[derive(Debug, Clone)]
pub struct Product {
    /// The file.
    pub path: PathBuf,
    /// What the package holds.
    pub items: Vec<Item>,
    /// The descriptor of an x64 product without a runtime that records the package.
    pub descriptor: Descriptor,
}

impl Product {
    /// The package's length.
    pub fn package_len(&self) -> u64 {
        self.descriptor.package_len
    }

    /// The item at `path`.
    pub fn item(&self, path: &str) -> &Item {
        self.items.iter().find(|item| item.path == path).unwrap()
    }

    /// The file's bytes.
    pub fn bytes(&self) -> Vec<u8> {
        fs::read(&self.path).unwrap()
    }

    /// Replaces the file's bytes.
    pub fn rewrite(&self, bytes: &[u8]) {
        fs::write(&self.path, bytes).unwrap();
    }
}

/// Writes `prefix` filler bytes, the package of `items`, then `trailer` filler bytes.
pub fn write_product(path: &Path, prefix: u64, items: &[Item], trailer: u64) -> Product {
    let mut out = File::create(path).unwrap();
    io::copy(&mut io::repeat(PREFIX_BYTE).take(prefix), &mut out).unwrap();
    write(&mut out, items);
    io::copy(&mut io::repeat(TRAILER_BYTE).take(trailer), &mut out).unwrap();
    drop(out);

    let mut header = [0; HEADER_LEN];
    let mut file = File::open(path).unwrap();
    file.seek(SeekFrom::Start(prefix)).unwrap();
    file.read_exact(&mut header).unwrap();
    let header = Header::parse(&header).unwrap();
    Product {
        path: path.to_owned(),
        items: items.to_vec(),
        descriptor: Descriptor {
            machine: 0x8664,
            flags: 0,
            original_entry_point: 0x1000,
            runtime_rva: 0,
            runtime_len: 0,
            tls_callback: 0,
            package_offset: prefix,
            package_len: header.package_len(),
            index_digest: header.index_digest(),
        },
    }
}

fn to_usize(value: u64) -> usize {
    usize::try_from(value).unwrap()
}
