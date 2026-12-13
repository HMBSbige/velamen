use std::fmt;
use std::ops::Range;

use velamen_path::units::BACKSLASH;
use velamen_path::{LogicalNameError, MAX_COMPONENT_UNITS, MAX_PATH_UNITS, validate_component};

use crate::digest::index_digest;
use crate::error::{EntryProblem, FormatError};
use crate::layout::{
    DIGEST_LEN, DIGEST_OFFSET, ENTRY_LEN, FLAG_DLL_FLAG_ADDED, FLAG_MODULE, HEADER_LEN, Header,
    KIND_DIRECTORY, KIND_FILE, NO_PARENT, RawEntry, align_up, attributes,
};
use crate::name::Name;

#[derive(Clone, Copy)]
struct Tables<'a> {
    /// Borrowed only for its address: see [`Index#identity`].
    origin: &'a [u8; HEADER_LEN],
    entries: &'a [u8],
    names: &'a [u8],
}

impl<'a> Tables<'a> {
    fn same_origin(&self, other: &Tables<'_>) -> bool {
        std::ptr::eq(self.origin, other.origin)
    }

    fn raw(&self, id: u32) -> Option<RawEntry> {
        let start = usize::try_from(id).ok()?.checked_mul(ENTRY_LEN)?;
        let record = self.entries.get(start..)?.first_chunk::<ENTRY_LEN>()?;
        Some(RawEntry::decode(record))
    }

    fn name(&self, raw: &RawEntry) -> Option<Name<'a>> {
        let start = usize::try_from(raw.name_offset).ok()?.checked_mul(2)?;
        let end = start.checked_add(usize::from(raw.name_len) * 2)?;
        self.names.get(start..end).map(Name::new)
    }

    fn entry(self, id: u32) -> Option<Entry<'a>> {
        let raw = self.raw(id)?;
        let name = self.name(&raw)?;
        Some(Entry {
            tables: self,
            id,
            name,
            raw,
        })
    }
}

impl fmt::Debug for Tables<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tables")
            .field("entries_len", &self.entries.len())
            .field("names_len", &self.names.len())
            .finish()
    }
}

/// The header and index of a package, validated by [`Index::parse`].
///
/// Parsing checks every rule in the crate documentation.
///
/// # Identity
///
/// An index is the memory it was parsed from, not its contents: [`Self::owns`] and
/// [`Self::owns_directory`] compare the address of the parsed header bytes. Contents cannot
/// decide this, because two packages may have the same ids, names and data ranges with
/// other data. Repeated parses of the same borrowed bytes are the same index; equal bytes
/// in another allocation are another index.
#[derive(Debug, Clone, Copy)]
pub struct Index<'a> {
    header: Header,
    tables: Tables<'a>,
}

impl<'a> Index<'a> {
    /// Parses the header and index at the start of `bytes`, which must hold at least
    /// [`Header::index_end`] bytes; file data need not be present.
    ///
    /// # Errors
    ///
    /// Returns the first [`FormatError`] found: header errors, then
    /// [`FormatError::IndexDigestMismatch`], then structural errors.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, FormatError> {
        let header = Header::parse(bytes)?;
        let origin = bytes.first_chunk().ok_or(FormatError::Truncated)?;
        let index_end = usize::try_from(header.index_end()).map_err(|_| FormatError::Truncated)?;
        let index = bytes
            .get(HEADER_LEN..index_end)
            .ok_or(FormatError::Truncated)?;
        let prefix = bytes.get(..DIGEST_OFFSET).ok_or(FormatError::Truncated)?;
        if index_digest(prefix, index) != header.index_digest() {
            return Err(FormatError::IndexDigestMismatch);
        }
        let entries_len = (header.entry_count() as usize)
            .checked_mul(ENTRY_LEN)
            .ok_or(FormatError::Truncated)?;
        let (entries, names) = index
            .split_at_checked(entries_len)
            .ok_or(FormatError::Truncated)?;
        let parsed = Self {
            header,
            tables: Tables {
                origin,
                entries,
                names,
            },
        };
        parsed.validate()?;
        Ok(parsed)
    }

    /// The package header.
    #[must_use]
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// The root directory, which has no entry.
    #[must_use]
    pub fn root(&self) -> Directory<'a> {
        Directory {
            tables: self.tables,
            id: None,
            first: 0,
            len: self.header.root_count(),
        }
    }

    /// Whether `entry` was read from this index ([identity](#identity)).
    #[must_use]
    pub fn owns(&self, entry: &Entry<'_>) -> bool {
        self.tables.same_origin(&entry.tables)
    }

    /// Whether `directory`, the root included, was read from this index
    /// ([identity](#identity)).
    #[must_use]
    pub fn owns_directory(&self, directory: &Directory<'_>) -> bool {
        self.tables.same_origin(&directory.tables)
    }

    /// The entry at position `id`. Ids are dense and stable for a package, so they can
    /// serve as file indexes.
    #[must_use]
    pub fn entry(&self, id: u32) -> Option<Entry<'a>> {
        self.tables.entry(id)
    }

    /// Every entry in id order.
    pub fn entries(&self) -> impl DoubleEndedIterator<Item = Entry<'a>> + use<'a> {
        let tables = self.tables;
        (0..self.header.entry_count()).filter_map(move |id| tables.entry(id))
    }

    /// Looks up a root-relative path whose components are separated by single
    /// backslashes, such as [`LogicalPath::as_units`] or [`RootRelative::as_units`].
    ///
    /// [`LogicalPath::as_units`]: velamen_path::LogicalPath::as_units
    /// [`RootRelative::as_units`]: velamen_path::RootRelative::as_units
    #[must_use]
    pub fn find(&self, path: &[u16]) -> Lookup<'a> {
        if path.is_empty() {
            return Lookup::Root(self.root());
        }
        let mut directory = self.root();
        let mut components = path.split(|&unit| unit == BACKSLASH).peekable();
        while let Some(component) = components.next() {
            let Some(entry) = directory.find(component) else {
                return Lookup::NotFound;
            };
            if components.peek().is_none() {
                return Lookup::Entry(entry);
            }
            match entry.as_directory() {
                Some(child) => directory = child,
                None => return Lookup::ThroughFile(entry),
            }
        }
        Lookup::NotFound
    }

    fn validate(&self) -> Result<(), FormatError> {
        let mut validator = Validator {
            tables: self.tables,
            root_count: self.header.root_count(),
            entry_count: self.header.entry_count(),
            package_len: self.header.package_len(),
            path_lens: Vec::with_capacity(self.header.entry_count() as usize),
            next_child: u64::from(self.header.root_count()),
            next_name: 0,
            next_data: self.header.data_start(),
            previous: None,
            buffer: [0; MAX_COMPONENT_UNITS],
        };
        for id in 0..self.header.entry_count() {
            validator
                .check_entry(id)
                .map_err(|problem| FormatError::Entry { id, problem })?;
        }
        validator.finish(self.tables.names.len() / 2)
    }
}

struct Validator<'a> {
    tables: Tables<'a>,
    root_count: u32,
    entry_count: u32,
    package_len: u64,
    path_lens: Vec<u16>,
    next_child: u64,
    next_name: usize,
    next_data: u64,
    previous: Option<(RawEntry, Name<'a>)>,
    buffer: [u16; MAX_COMPONENT_UNITS],
}

impl<'a> Validator<'a> {
    fn check_entry(&mut self, id: u32) -> Result<(), EntryProblem> {
        let raw = self.tables.raw(id).ok_or(EntryProblem::NameSpan)?;
        let name = self.check_name(&raw)?;
        if raw.attributes & !attributes::ALLOWED != 0 {
            return Err(EntryProblem::InvalidAttributes(raw.attributes));
        }
        self.check_parent(id, &raw, name)?;
        if let Some((previous, previous_name)) = self.previous
            && previous.parent == raw.parent
            && previous_name.cmp_name_ignore_case(name).is_ge()
        {
            return Err(EntryProblem::NotSorted);
        }
        match raw.kind {
            KIND_FILE => self.check_file(&raw)?,
            KIND_DIRECTORY => self.check_directory(&raw)?,
            kind => return Err(EntryProblem::UnknownKind(kind)),
        }
        self.previous = Some((raw, name));
        Ok(())
    }

    fn check_name(&mut self, raw: &RawEntry) -> Result<Name<'a>, EntryProblem> {
        if raw.name_offset as usize != self.next_name {
            return Err(EntryProblem::NameSpan);
        }
        let name = self.tables.name(raw).ok_or(EntryProblem::NameSpan)?;
        self.next_name += name.len();
        let units = self
            .buffer
            .get_mut(..name.len())
            .ok_or(EntryProblem::InvalidName(
                LogicalNameError::ComponentTooLong,
            ))?;
        for (dst, src) in units.iter_mut().zip(name.units()) {
            *dst = src;
        }
        validate_component(units).map_err(EntryProblem::InvalidName)?;
        Ok(name)
    }

    fn check_parent(
        &mut self,
        id: u32,
        raw: &RawEntry,
        name: Name<'_>,
    ) -> Result<(), EntryProblem> {
        let parent_len = if id < self.root_count {
            if raw.parent != NO_PARENT {
                return Err(EntryProblem::Parent);
            }
            0
        } else {
            // Earlier parents rule out cycles; with the contiguous child ranges checked in
            // `check_directory`, each entry has exactly one owning directory.
            let owned = raw.parent < id
                && self.tables.raw(raw.parent).is_some_and(|parent| {
                    parent.kind == KIND_DIRECTORY
                        && parent.first_child <= id
                        && u64::from(id)
                            < u64::from(parent.first_child) + u64::from(parent.child_count)
                });
            if !owned {
                return Err(EntryProblem::Parent);
            }
            self.path_lens
                .get(raw.parent as usize)
                .map_or(0, |&len| usize::from(len) + 1)
        };
        let path_len = u16::try_from(parent_len + name.len())
            .ok()
            .filter(|&len| usize::from(len) <= MAX_PATH_UNITS)
            .ok_or(EntryProblem::PathTooLong)?;
        self.path_lens.push(path_len);
        Ok(())
    }

    fn check_file(&mut self, raw: &RawEntry) -> Result<(), EntryProblem> {
        if raw.flags & !(FLAG_MODULE | FLAG_DLL_FLAG_ADDED) != 0 {
            return Err(EntryProblem::InvalidFlags(raw.flags));
        }
        if raw.first_child != 0 || raw.child_count != 0 {
            return Err(EntryProblem::NonZeroField);
        }
        if raw.size == 0 {
            return if raw.data_offset == 0 {
                Ok(())
            } else {
                Err(EntryProblem::DataRange)
            };
        }
        if raw.data_offset != self.next_data {
            return Err(EntryProblem::DataRange);
        }
        self.next_data = raw
            .data_offset
            .checked_add(raw.size)
            .and_then(align_up)
            .filter(|&end| end <= self.package_len)
            .ok_or(EntryProblem::DataRange)?;
        Ok(())
    }

    fn check_directory(&mut self, raw: &RawEntry) -> Result<(), EntryProblem> {
        if raw.flags != 0 {
            return Err(EntryProblem::InvalidFlags(raw.flags));
        }
        if raw.data_offset != 0 || raw.size != 0 || raw.digest != [0; DIGEST_LEN] {
            return Err(EntryProblem::NonZeroField);
        }
        if u64::from(raw.first_child) != self.next_child {
            return Err(EntryProblem::ChildRange);
        }
        self.next_child += u64::from(raw.child_count);
        if self.next_child > u64::from(self.entry_count) {
            return Err(EntryProblem::ChildRange);
        }
        Ok(())
    }

    // Every entry past the root's children was found inside its parent's range, so child
    // range coverage needs no final check.
    fn finish(self, names_units: usize) -> Result<(), FormatError> {
        if self.next_name != names_units {
            return Err(FormatError::UnusedNames);
        }
        if self.next_data != self.package_len {
            return Err(FormatError::LengthMismatch {
                declared: self.package_len,
                expected: self.next_data,
            });
        }
        Ok(())
    }
}

/// Result of [`Index::find`].
#[derive(Debug, Clone, Copy)]
pub enum Lookup<'a> {
    /// The empty path.
    Root(Directory<'a>),
    /// The path names an entry.
    Entry(Entry<'a>),
    /// No entry has the path, and every proper prefix that exists is a directory.
    NotFound,
    /// A proper prefix of the path names a file, which cannot be traversed.
    ThroughFile(Entry<'a>),
}

/// Whether an entry is a file or a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// A file.
    File,
    /// A directory.
    Directory,
}

/// One entry of a parsed index.
#[derive(Debug, Clone, Copy)]
pub struct Entry<'a> {
    tables: Tables<'a>,
    id: u32,
    name: Name<'a>,
    raw: RawEntry,
}

impl<'a> Entry<'a> {
    /// Position in the entry table; see [`Index::entry`].
    #[must_use]
    pub fn id(&self) -> u32 {
        self.id
    }

    /// The name with its original spelling.
    #[must_use]
    pub fn name(&self) -> Name<'a> {
        self.name
    }

    /// File or directory.
    #[must_use]
    pub fn kind(&self) -> EntryKind {
        if self.raw.kind == KIND_DIRECTORY {
            EntryKind::Directory
        } else {
            EntryKind::File
        }
    }

    /// Whether the file is a package module, loadable from the package.
    #[must_use]
    pub fn is_module(&self) -> bool {
        self.raw.flags & FLAG_MODULE != 0
    }

    /// Whether the packer set `IMAGE_FILE_DLL` in this managed assembly, so its bytes in
    /// the package differ from the input file's.
    #[must_use]
    pub fn dll_flag_added(&self) -> bool {
        self.raw.flags & FLAG_DLL_FLAG_ADDED != 0
    }

    /// Win32 `FILE_ATTRIBUTE_*` bits from [`attributes::ALLOWED`].
    #[must_use]
    pub fn attributes(&self) -> u32 {
        self.raw.attributes
    }

    /// Creation time as a `FILETIME`.
    #[must_use]
    pub fn creation_time(&self) -> u64 {
        self.raw.creation_time
    }

    /// Last write time as a `FILETIME`.
    #[must_use]
    pub fn last_write_time(&self) -> u64 {
        self.raw.last_write_time
    }

    /// File size in bytes; zero for directories.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.raw.size
    }

    /// For a file, its data range relative to the package start; `0..0` when empty.
    #[must_use]
    pub fn data_range(&self) -> Option<Range<u64>> {
        (self.kind() == EntryKind::File)
            .then(|| self.raw.data_offset..self.raw.data_offset + self.raw.size)
    }

    /// For a file, the digest of its data.
    #[must_use]
    pub fn digest(&self) -> Option<[u8; DIGEST_LEN]> {
        (self.kind() == EntryKind::File).then_some(self.raw.digest)
    }

    /// The parent directory, or `None` for children of the root.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        self.tables.entry(self.raw.parent)
    }

    /// The entry as a directory, or `None` for files.
    #[must_use]
    pub fn as_directory(&self) -> Option<Directory<'a>> {
        (self.kind() == EntryKind::Directory).then_some(Directory {
            tables: self.tables,
            id: Some(self.id),
            first: self.raw.first_child,
            len: self.raw.child_count,
        })
    }

    /// The full logical path, components joined by backslashes.
    #[must_use]
    pub fn path(&self) -> Vec<u16> {
        let mut names = Vec::with_capacity(4);
        names.push(self.name);
        let mut len = self.name.len();
        let mut current = *self;
        while let Some(parent) = current.parent() {
            len = len.saturating_add(1 + parent.name.len());
            names.push(parent.name);
            current = parent;
        }
        let mut path = Vec::with_capacity(len);
        for name in names.iter().rev() {
            if !path.is_empty() {
                path.push(BACKSLASH);
            }
            path.extend(name.units());
        }
        path
    }
}

/// The root or a directory entry. Children are in ordinal ignore-case order, and a
/// position in that order is a stable enumeration cursor.
#[derive(Debug, Clone, Copy)]
pub struct Directory<'a> {
    tables: Tables<'a>,
    id: Option<u32>,
    first: u32,
    len: u32,
}

impl<'a> Directory<'a> {
    /// The directory's entry, or `None` for the root.
    #[must_use]
    pub fn entry(&self) -> Option<Entry<'a>> {
        self.id.and_then(|id| self.tables.entry(id))
    }

    /// Number of direct children.
    #[must_use]
    pub fn len(&self) -> u32 {
        self.len
    }

    /// Whether the directory has no children.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The child at `position` in sorted order.
    #[must_use]
    pub fn get(&self, position: u32) -> Option<Entry<'a>> {
        (position < self.len)
            .then(|| self.tables.entry(self.first + position))
            .flatten()
    }

    /// The direct children in sorted order.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = Entry<'a>> + use<'a> {
        let tables = self.tables;
        (self.first..self.first.saturating_add(self.len)).filter_map(move |id| tables.entry(id))
    }

    /// The child named `name` under ordinal ignore-case comparison.
    #[must_use]
    pub fn find(&self, name: &[u16]) -> Option<Entry<'a>> {
        let mut low = self.first;
        let mut high = self.first.saturating_add(self.len);
        while low < high {
            let middle = low.midpoint(high);
            let entry = self.tables.entry(middle)?;
            match entry.name.cmp_ignore_case(name) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return Some(entry),
            }
        }
        None
    }
}
