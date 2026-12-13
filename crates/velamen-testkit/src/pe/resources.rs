//! Resource trees laid out the way `cvtres` does: every directory first, then names, data
//! entries and data.

use std::ops::Range;

use super::{Blob, n32};

/// The high bit of a directory entry: a name string, or a subdirectory.
const HIGH_BIT: u32 = 0x8000_0000;

/// A resource tree: subdirectories by key, data at the leaves.
#[derive(Debug, Clone)]
pub enum Node {
    /// A directory of entries; callers list named entries first, each kind in the order the
    /// loader expects.
    Dir(Vec<(Key, Node)>),
    /// A resource's bytes.
    Data(Vec<u8>),
}

/// A directory entry's name, ordered as the loader searches a directory: names, then
/// identifiers.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    /// A name string.
    Name(String),
    /// A numeric identifier.
    Id(u16),
}

/// A directory of `entries`.
pub fn dir(entries: Vec<(Key, Node)>) -> Node {
    Node::Dir(entries)
}

/// A resource holding `bytes`.
pub fn data(bytes: &[u8]) -> Node {
    Node::Data(bytes.to_vec())
}

/// A name directory holding `bytes` in `language` only.
pub fn leaf(language: u16, bytes: &[u8]) -> Node {
    dir(vec![(Key::Id(language), data(bytes))])
}

/// A laid-out tree.
#[derive(Debug, Clone)]
pub struct Laid {
    /// The tree, starting with the root directory.
    pub bytes: Blob,
    /// Where each data entry's bytes are, relative to the root, in tree order.
    pub data: Vec<Range<usize>>,
}

/// Lays out `root`, a directory, for a resource directory at `rva`.
pub fn lay_out(root: &Node, rva: u32) -> Laid {
    fn tables(node: &Node) -> usize {
        match node {
            Node::Dir(entries) => {
                16 + 8 * entries.len() + entries.iter().map(|(_, n)| tables(n)).sum::<usize>()
            }
            Node::Data(_) => 0,
        }
    }
    let Node::Dir(entries) = root else {
        panic!("the root is a directory");
    };
    let mut out = Out {
        laid: Laid {
            bytes: Blob::new(),
            data: Vec::new(),
        },
        next_table: 0,
        next: tables(root),
        rva,
    };
    out.place(entries);
    out.laid
}

struct Out {
    laid: Laid,
    next_table: usize,
    next: usize,
    rva: u32,
}

impl Out {
    fn alloc(&mut self, len: usize) -> usize {
        let at = self.next;
        self.next = (at + len).next_multiple_of(4);
        at
    }

    fn place(&mut self, entries: &[(Key, Node)]) -> usize {
        let at = self.next_table;
        self.next_table += 16 + 8 * entries.len();
        let named = entries
            .iter()
            .filter(|(key, _)| matches!(key, Key::Name(_)))
            .count();
        let ids = entries.len() - named;
        self.laid
            .bytes
            .u16(at + 12, u16::try_from(named).unwrap())
            .u16(at + 14, u16::try_from(ids).unwrap());
        for (i, (key, node)) in entries.iter().enumerate() {
            let name = match key {
                Key::Id(id) => u32::from(*id),
                Key::Name(name) => {
                    let len = name.encode_utf16().count();
                    let o = self.alloc(2 + 2 * len);
                    self.laid
                        .bytes
                        .u16(o, u16::try_from(len).unwrap())
                        .utf16(o + 2, name);
                    HIGH_BIT | n32(o)
                }
            };
            let target = match node {
                Node::Dir(entries) => HIGH_BIT | n32(self.place(entries)),
                Node::Data(bytes) => {
                    let entry = self.alloc(16);
                    let o = self.alloc(bytes.len());
                    self.laid.bytes.bytes(o, bytes);
                    self.laid
                        .bytes
                        .u32(entry, self.rva + n32(o))
                        .u32(entry + 4, n32(bytes.len()));
                    self.laid.data.push(o..o + bytes.len());
                    n32(entry)
                }
            };
            let slot = at + 16 + 8 * i;
            self.laid.bytes.u32(slot, name).u32(slot + 4, target);
        }
        at
    }
}

/// An `RT_STRING` block holding `strings` at their positions and empty strings elsewhere.
pub fn string_block(strings: &[(usize, &str)]) -> Vec<u8> {
    let mut block = Vec::new();
    for position in 0..16 {
        let text = strings
            .iter()
            .find(|(at, _)| *at == position)
            .map_or("", |(_, text)| text);
        let units: Vec<u16> = text.encode_utf16().collect();
        block.extend(u16::try_from(units.len()).unwrap().to_le_bytes());
        block.extend(units.iter().flat_map(|u| u.to_le_bytes()));
    }
    block
}
