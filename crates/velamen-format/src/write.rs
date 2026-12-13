use std::collections::HashMap;
use std::collections::hash_map::Entry as MapEntry;
use std::io::{self, Read, Seek, SeekFrom, Write};

use velamen_path::units::BACKSLASH;
use velamen_path::{LogicalPath, compare_ignore_case, upcase_units};

use crate::digest::{Hasher, index_digest};
use crate::error::{BuildError, WriteError};
use crate::layout::{
    DIGEST_LEN, ENTRY_LEN, FLAG_DLL_FLAG_ADDED, FLAG_MODULE, Header, KIND_DIRECTORY, KIND_FILE,
    MAX_FILE_LEN, NO_PARENT, RawEntry, align_up, attributes, check_placement,
};

const COPY_BUFFER_LEN: usize = 0x1_0000;

/// One entry to put into a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputEntry {
    /// Every ancestor directory must be an input too.
    pub path: LogicalPath,
    /// File or directory, with the kind-specific properties.
    pub kind: InputKind,
    /// A subset of [`attributes::ALLOWED`].
    pub attributes: u32,
    /// Creation time as a `FILETIME`.
    pub creation_time: u64,
    /// Last write time as a `FILETIME`.
    pub last_write_time: u64,
}

/// The kind of an [`InputEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    /// A file whose data the source passed to [`Layout::write`] provides.
    File {
        /// Exact number of bytes the source yields.
        size: u64,
        /// Whether the file is a package module.
        module: bool,
        /// Whether the packer set `IMAGE_FILE_DLL` in a managed assembly, so the package's
        /// bytes differ from the input file's.
        dll_flag_added: bool,
    },
    /// A directory.
    Directory,
}

#[derive(Debug, Clone)]
struct Planned {
    input: usize,
    raw: RawEntry,
}

/// The placement of a package, computed from metadata alone so the package length is
/// known before any data is read. Input order does not affect the result.
#[derive(Debug, Clone)]
pub struct Layout {
    entries: Vec<Planned>,
    names: Vec<u16>,
    header: Header,
}

impl Layout {
    /// Validates the inputs and plans the package.
    ///
    /// # Errors
    ///
    /// Returns the first [`BuildError`] found, checking inputs in order.
    pub fn new(inputs: &[InputEntry]) -> Result<Self, BuildError> {
        let tree = Tree::new(inputs)?;
        let too_large = |_| BuildError::TooLarge;
        let names_units: usize = tree.order.iter().map(|&input| tree.name(input).len()).sum();
        let entry_count = u32::try_from(tree.order.len()).map_err(too_large)?;
        let names_len = u32::try_from(names_units * 2).map_err(too_large)?;
        let root_count = u32::try_from(tree.root_count).map_err(too_large)?;
        let mut ids = vec![0_u32; inputs.len()];
        for (id, &input) in tree.order.iter().enumerate() {
            if let Some(slot) = ids.get_mut(input) {
                *slot = u32::try_from(id).map_err(too_large)?;
            }
        }

        let mut entries = Vec::with_capacity(tree.order.len());
        let mut names = Vec::with_capacity(names_units);
        let mut next_child = root_count;
        let mut next_data = Header::new(entry_count, 0, root_count, names_len).data_start();
        for &input in &tree.order {
            let Some(entry) = inputs.get(input) else {
                continue;
            };
            let name = tree.name(input);
            let mut raw = RawEntry {
                name_offset: u32::try_from(names.len()).map_err(too_large)?,
                name_len: u16::try_from(name.len()).map_err(too_large)?,
                parent: tree
                    .parent(input)
                    .and_then(|parent| ids.get(parent).copied())
                    .unwrap_or(NO_PARENT),
                attributes: entry.attributes,
                creation_time: entry.creation_time,
                last_write_time: entry.last_write_time,
                ..RawEntry::default()
            };
            names.extend_from_slice(name);
            match entry.kind {
                InputKind::File {
                    size,
                    module,
                    dll_flag_added,
                } => {
                    raw.kind = KIND_FILE;
                    raw.flags = (if module { FLAG_MODULE } else { 0 })
                        | (if dll_flag_added {
                            FLAG_DLL_FLAG_ADDED
                        } else {
                            0
                        });
                    raw.size = size;
                    if size > 0 {
                        raw.data_offset = next_data;
                        next_data = next_data
                            .checked_add(size)
                            .and_then(align_up)
                            .ok_or(BuildError::TooLarge)?;
                    }
                }
                InputKind::Directory => {
                    raw.kind = KIND_DIRECTORY;
                    raw.first_child = next_child;
                    raw.child_count =
                        u32::try_from(tree.children(input).len()).map_err(too_large)?;
                    next_child += raw.child_count;
                }
            }
            entries.push(Planned { input, raw });
        }
        if next_data >= MAX_FILE_LEN {
            return Err(BuildError::TooLarge);
        }
        Ok(Self {
            entries,
            names,
            header: Header::new(entry_count, next_data, root_count, names_len),
        })
    }

    /// Length of the package this layout writes.
    #[must_use]
    pub fn package_len(&self) -> u64 {
        self.header.package_len()
    }

    /// Writes the package at the current position of `out`, which must be its offset in
    /// the product ([`check_placement`]), and leaves `out` at the package end.
    ///
    /// `open` is called once per file input, in package order, with the input's position
    /// in the slice given to [`Layout::new`], and must yield exactly the declared size.
    ///
    /// # Errors
    ///
    /// Returns a [`WriteError`]; `out` then holds a partial package.
    pub fn write<W, R>(
        &self,
        out: &mut W,
        mut open: impl FnMut(usize) -> io::Result<R>,
    ) -> Result<(), WriteError>
    where
        W: Write + Seek,
        R: Read,
    {
        let base = out.stream_position().map_err(WriteError::Output)?;
        check_placement(base, self.package_len())?;
        write_zeros(out, self.header.data_start())?;

        let mut buffer = vec![0_u8; COPY_BUFFER_LEN];
        let mut digests = Vec::with_capacity(self.entries.len());
        for planned in &self.entries {
            if planned.raw.kind != KIND_FILE {
                digests.push([0; DIGEST_LEN]);
                continue;
            }
            let input = planned.input;
            let mut source = open(input).map_err(|error| WriteError::Source { input, error })?;
            digests.push(copy_exact(
                &mut source,
                out,
                planned.raw.size,
                input,
                &mut buffer,
            )?);
            if planned.raw.size > 0 {
                let end = planned.raw.data_offset + planned.raw.size;
                write_zeros(out, align_up(end).unwrap_or(end) - end)?;
            }
        }

        let mut index = Vec::with_capacity(self.entries.len() * ENTRY_LEN + self.names.len() * 2);
        for (planned, digest) in self.entries.iter().zip(digests) {
            RawEntry {
                digest,
                ..planned.raw
            }
            .encode(&mut index);
        }
        for unit in &self.names {
            index.extend_from_slice(&unit.to_le_bytes());
        }
        let prefix = self.header.encode_prefix();
        let digest = index_digest(&prefix, &index);
        let mut write_index = || -> io::Result<()> {
            out.seek(SeekFrom::Start(base))?;
            for part in [&prefix[..], &digest, &index] {
                out.write_all(part)?;
            }
            out.seek(SeekFrom::Start(base + self.package_len()))?;
            Ok(())
        };
        write_index().map_err(WriteError::Output)
    }
}

fn conflict(inputs: &[InputEntry], input: usize, existing: usize) -> BuildError {
    let is_dir = |i: usize| inputs.get(i).map(|e| e.kind) == Some(InputKind::Directory);
    match (is_dir(input), is_dir(existing)) {
        (false, true) => BuildError::FileDirectoryConflict {
            file: input,
            directory: existing,
        },
        (true, false) => BuildError::FileDirectoryConflict {
            file: existing,
            directory: input,
        },
        _ => BuildError::DuplicatePath { input, existing },
    }
}

fn write_zeros(out: &mut impl Write, len: u64) -> Result<(), WriteError> {
    io::copy(&mut io::repeat(0).take(len), out)
        .map(drop)
        .map_err(WriteError::Output)
}

fn copy_exact(
    source: &mut impl Read,
    out: &mut impl Write,
    size: u64,
    input: usize,
    buffer: &mut [u8],
) -> Result<[u8; DIGEST_LEN], WriteError> {
    let source_error = |error| WriteError::Source { input, error };
    let mut hasher = Hasher::new();
    let mut copied = 0;
    while copied < size {
        let want =
            usize::try_from(size - copied).map_or(buffer.len(), |left| left.min(buffer.len()));
        let chunk = buffer.get_mut(..want).unwrap_or_default();
        let read = match source.read(chunk) {
            Ok(0) => {
                return Err(WriteError::SourceTooShort {
                    input,
                    expected: size,
                    actual: copied,
                });
            }
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(source_error(error)),
        };
        let data = chunk.get(..read).unwrap_or_default();
        hasher.update(data);
        out.write_all(data).map_err(WriteError::Output)?;
        copied += read as u64;
    }
    loop {
        match source.read(&mut [0]) {
            Ok(0) => break,
            Ok(_) => {
                return Err(WriteError::SourceTooLong {
                    input,
                    expected: size,
                });
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(source_error(error)),
        }
    }
    Ok(hasher.finalize())
}

struct Tree<'i> {
    inputs: &'i [InputEntry],
    parents: Vec<Option<usize>>,
    children: Vec<Vec<usize>>,
    order: Vec<usize>,
    root_count: usize,
}

impl<'i> Tree<'i> {
    fn new(inputs: &'i [InputEntry]) -> Result<Self, BuildError> {
        let mut by_key: HashMap<Vec<u16>, usize> = HashMap::with_capacity(inputs.len());
        for (input, entry) in inputs.iter().enumerate() {
            if entry.attributes & !attributes::ALLOWED != 0 {
                return Err(BuildError::InvalidAttributes { input });
            }
            match by_key.entry(upcase_units(entry.path.as_units()).collect()) {
                MapEntry::Occupied(slot) => return Err(conflict(inputs, input, *slot.get())),
                MapEntry::Vacant(slot) => {
                    slot.insert(input);
                }
            }
        }

        let mut tree = Self {
            inputs,
            parents: vec![None; inputs.len()],
            children: vec![Vec::new(); inputs.len()],
            order: Vec::with_capacity(inputs.len()),
            root_count: 0,
        };
        let mut parent_key = Vec::new();
        for (input, entry) in inputs.iter().enumerate() {
            parent_key.clear();
            let mut components = entry.path.components().peekable();
            while let Some(component) = components.next() {
                if components.peek().is_none() {
                    break;
                }
                if !parent_key.is_empty() {
                    parent_key.push(BACKSLASH);
                }
                parent_key.extend(upcase_units(component));
            }
            if parent_key.is_empty() {
                tree.order.push(input);
                continue;
            }
            let &parent = by_key
                .get(&parent_key)
                .ok_or(BuildError::MissingParent { input })?;
            if inputs.get(parent).map(|p| p.kind) != Some(InputKind::Directory) {
                return Err(BuildError::ParentIsFile { input, parent });
            }
            if let Some(list) = tree.children.get_mut(parent) {
                list.push(input);
            }
            if let Some(slot) = tree.parents.get_mut(input) {
                *slot = Some(parent);
            }
        }

        let by_name =
            |a: &usize, b: &usize| compare_ignore_case(name_of(inputs, *a), name_of(inputs, *b));
        tree.order.sort_unstable_by(by_name);
        for list in &mut tree.children {
            list.sort_unstable_by(by_name);
        }
        tree.root_count = tree.order.len();
        let mut position = 0;
        while let Some(&input) = tree.order.get(position) {
            let children = tree.children.get(input).map_or(&[][..], Vec::as_slice);
            tree.order.extend_from_slice(children);
            position += 1;
        }
        Ok(tree)
    }

    fn name(&self, input: usize) -> &'i [u16] {
        name_of(self.inputs, input)
    }

    fn parent(&self, input: usize) -> Option<usize> {
        self.parents.get(input).copied().flatten()
    }

    fn children(&self, input: usize) -> &[usize] {
        self.children.get(input).map_or(&[], Vec::as_slice)
    }
}

fn name_of(inputs: &[InputEntry], input: usize) -> &[u16] {
    inputs
        .get(input)
        .and_then(|entry| {
            entry
                .path
                .as_units()
                .rsplit(|&unit| unit == BACKSLASH)
                .next()
        })
        .unwrap_or_default()
}
