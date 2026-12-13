//! Lookups in memory and through [`PeHeaders::find_resource_in`], which reads only the parts of
//! the tree on the way, take the same path through the tree and report the same errors.

use std::ops::Range;

use crate::error::{ErrorKind, PeError, Result, Structure};
use crate::headers::DirectoryIndex;
use crate::image::{PeFile, PeHeaders};
use crate::view::{View, offset};

const WHAT: Structure = Structure::Resources;
const DIRECTORY_SIZE: usize = 16;
const ENTRY_SIZE: usize = 8;
const DATA_ENTRY_SIZE: usize = 16;
const HIGH_BIT: u32 = 0x8000_0000;
const ENTRIES_PER_READ: usize = 32;
const NAME_UNITS_PER_READ: usize = 128;
const STRING_WINDOW: usize = 256;
const STRINGS_PER_BLOCK: u16 = 16;
const PRIMARY_LANGUAGE: u16 = 0x3FF;

/// Levels of the tree the loader walks; rejecting deeper subdirectories also bounds the work a
/// self-referencing tree can cause.
const MAX_RESOURCE_DEPTH: u8 = 3;

/// A UTF-16LE resource name stored in the image, possibly with unpaired surrogates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceString<'a> {
    bytes: &'a [u8],
}

/// The name of a resource directory entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceName<'a> {
    /// A 16-bit identifier.
    Id(u16),
    /// A string.
    Name(ResourceString<'a>),
}

/// What to look up at one level of the tree. The loader searches named and identifier entries
/// apart, so a name is compared with the named entries only and an identifier with the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceKey<'k> {
    /// Match an identifier.
    Id(u16),
    /// Match a name exactly; `FindResource` upper-cases names before searching, so callers
    /// emulating it pass upper-cased units.
    Name(&'k [u16]),
}

impl ResourceKey<'_> {
    const fn kind(self) -> EntryKind {
        match self {
            Self::Name(_) => EntryKind::Named,
            Self::Id(_) => EntryKind::Id,
        }
    }
}

/// The name of a directory entry, owned: what an enumeration lists. It orders as the entries of
/// a directory are stored: named entries first, by their units, then identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ResourceId {
    /// A string, as stored.
    Name(Box<[u16]>),
    /// A 16-bit identifier.
    Id(u16),
}

impl ResourceId {
    /// The key that looks this entry up.
    #[must_use]
    pub fn key(&self) -> ResourceKey<'_> {
        match self {
            Self::Name(name) => ResourceKey::Name(name),
            Self::Id(id) => ResourceKey::Id(*id),
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum EntryKind {
    Named,
    Id,
}

impl EntryKind {
    fn range(self, named: u16, ids: u16) -> Range<usize> {
        let named = usize::from(named);
        match self {
            Self::Named => 0..named,
            Self::Id => named..named + usize::from(ids),
        }
    }
}

/// Which language of a resource a lookup takes: the first of the variant's order the resource
/// has (its first entry should it repeat); named language entries are never taken.
///
/// [`Self::Neutral`] and [`Self::Specific`] are the orders in which `FindResourceEx` tries
/// languages within one module loaded as a data file, measured on Windows 11; within a MUI
/// satellite file, the loader takes [`Self::First`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceLanguage<'a> {
    /// Exactly this `LANGID`, without fallback.
    Exact(u16),
    /// The resource's first language, whatever is requested: what `FindResourceEx`,
    /// `LoadString` and `FormatMessage` take from the satellite they chose, in any language and
    /// for any requested one (measured on Windows 11 build 26300).
    First,
    /// A request without a particular language ([`Self::is_neutral`]), such as the 0 that
    /// `FindResource` and `LoadString` pass. Tries `requested`, `ui_languages`, `thread_locale`,
    /// then the resource's first language. Measured with the user's and system's locales and
    /// en-US among the UI languages; whether Windows also tries them when they are not is not
    /// known.
    Neutral {
        /// The requested `LANGID`.
        requested: u16,
        /// What `GetThreadPreferredUILanguages(MUI_LANGUAGE_ID | MUI_UI_FALLBACK)` lists,
        /// unchanged.
        ui_languages: &'a [u16],
        /// `LANGIDFROMLCID(GetThreadLocale())`. Its parent locales are not tried.
        thread_locale: u16,
    },
    /// A request for a particular language. Tries `requested`, `parents`, `LANG_NEUTRAL`, then
    /// the primary language of `requested` with `SUBLANG_NEUTRAL`, and nothing else; the thread's
    /// languages play no part.
    Specific {
        /// The requested `LANGID`.
        requested: u16,
        /// The parent locales of `requested`, nearest first: the
        /// `LANGIDFROMLCID(LocaleNameToLCID)` of each `LOCALE_SPARENT` until a locale has no
        /// parent. A parent without an identifier of its own is `LOCALE_CUSTOM_UNSPECIFIED`
        /// (0x1000), which is tried but ends the chain. Empty when Windows does not know
        /// `requested`.
        parents: &'a [u16],
    },
}

impl ResourceLanguage<'_> {
    /// Whether [`Self::Neutral`] applies to `language` rather than [`Self::Specific`]: its
    /// primary language is `LANG_NEUTRAL`, whatever its sublanguage.
    #[must_use]
    pub const fn is_neutral(language: u16) -> bool {
        language & PRIMARY_LANGUAGE == 0
    }

    /// The languages to try, in order, and whether the resource's first language is taken
    /// when it has none of them.
    fn order(self) -> (impl Iterator<Item = u16> + Clone, bool) {
        let (first, middle, last, or_first): (_, &[u16], _, _) = match self {
            Self::Exact(language) => (Some(language), &[], [None, None], false),
            Self::First => (None, &[], [None, None], true),
            Self::Neutral {
                requested,
                ui_languages,
                thread_locale,
            } => (
                Some(requested),
                ui_languages,
                [Some(thread_locale), None],
                true,
            ),
            Self::Specific { requested, parents } => (
                Some(requested),
                parents,
                [Some(0), Some(requested & PRIMARY_LANGUAGE)],
                false,
            ),
        };
        let order = first
            .into_iter()
            .chain(middle.iter().copied())
            .chain(last.into_iter().flatten());
        (order, or_first)
    }
}

/// Predefined resource types (`RT_*`).
pub mod resource_type {
    /// `RT_ICON`.
    pub const ICON: u16 = 3;
    /// `RT_STRING`.
    pub const STRING: u16 = 6;
    /// `RT_RCDATA`.
    pub const RCDATA: u16 = 10;
    /// `RT_VERSION`.
    pub const VERSION: u16 = 16;
    /// `RT_MANIFEST`.
    pub const MANIFEST: u16 = 24;
}

/// The name of the `RT_STRING` block that holds string `id`.
#[must_use]
pub const fn string_block(id: u16) -> u16 {
    id / STRINGS_PER_BLOCK + 1
}

/// Where message `id` is in `table`, the data of a message table (`RT_MESSAGETABLE`): the range
/// of its `MESSAGE_RESOURCE_ENTRY`, which `RtlFindMessage` finds in the first block whose IDs
/// hold `id`, after the entries of the IDs before it. `None` when no block holds `id`, and when
/// the entries on the way or the entry itself do not lie whole in `table`.
#[must_use]
pub fn message_entry(table: &[u8], id: u32) -> Option<Range<usize>> {
    const BLOCK_SIZE: usize = 12;
    const ENTRY_HEADER: usize = 4;
    let view = View::new(table, WHAT);
    let (low, first) = (0..offset(view.u32(0).ok()?))
        .map_while(|index| {
            let at = index.checked_mul(BLOCK_SIZE)?.checked_add(4)?;
            view.sub(at, BLOCK_SIZE).ok()
        })
        .find_map(|block| {
            let (low, high, first) = (block.u32(0).ok()?, block.u32(4).ok()?, block.u32(8).ok()?);
            (low..=high).contains(&id).then(|| (low, offset(first)))
        })?;
    // Each entry is at least its header long, so the walk leaves the table before it can run
    // long.
    let entry = |at: usize| -> Option<Range<usize>> {
        let len = usize::from(view.u16(at).ok()?);
        let end = at.checked_add(len)?;
        (len >= ENTRY_HEADER && end <= table.len()).then_some(at..end)
    };
    let mut at = first;
    for _ in 0..id - low {
        at = entry(at)?.end;
    }
    entry(at)
}

/// The file ranges of one string of a string table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringRange {
    /// The block's [`ResourceData::entry_offset`].
    pub entry_offset: u32,
    /// The `RT_STRING` block that holds the string.
    pub block: Range<u64>,
    /// The string's UTF-16LE units, inside `block`.
    pub string: Range<u64>,
}

/// `IMAGE_RESOURCE_DATA_ENTRY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceData {
    /// Where the entry is, from the start of the resource directory. Entries may share their
    /// data, so this, not `rva`, tells resources apart.
    pub entry_offset: u32,
    /// `OffsetToData`, which despite its name is an RVA.
    pub rva: u32,
    /// `Size`.
    pub size: u32,
    /// `CodePage`.
    pub code_page: u32,
}

impl ResourceData {
    fn decode(entry_offset: u32, entry: [u8; DATA_ENTRY_SIZE]) -> Self {
        let [r0, r1, r2, r3, s0, s1, s2, s3, c0, c1, c2, c3, ..] = entry;
        Self {
            entry_offset,
            rva: u32::from_le_bytes([r0, r1, r2, r3]),
            size: u32::from_le_bytes([s0, s1, s2, s3]),
            code_page: u32::from_le_bytes([c0, c1, c2, c3]),
        }
    }
}

/// Where a directory entry leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceTarget<'a> {
    /// A subdirectory.
    Directory(ResourceDirectory<'a>),
    /// A data entry.
    Data(ResourceData),
}

/// `IMAGE_RESOURCE_DIRECTORY_ENTRY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResourceEntry<'a> {
    /// The name or identifier.
    pub name: ResourceName<'a>,
    /// The subdirectory or data entry.
    pub target: ResourceTarget<'a>,
}

/// A directory entry as stored: offsets count from the root directory.
#[derive(Debug, Clone, Copy)]
enum RawName {
    Id(u16),
    /// The offset of a length-prefixed string.
    String(usize),
}

#[derive(Debug, Clone, Copy)]
enum RawTarget {
    /// Kept as stored: it is also the data's [`ResourceData::entry_offset`].
    Data(u32),
    Directory(usize),
}

fn decode_entry(entry: [u8; ENTRY_SIZE]) -> (RawName, RawTarget) {
    let [n0, n1, n2, n3, t0, t1, t2, t3] = entry;
    let name = u32::from_le_bytes([n0, n1, n2, n3]);
    let target = u32::from_le_bytes([t0, t1, t2, t3]);
    let name = if name & HIGH_BIT == 0 {
        RawName::Id(u16::from_le_bytes([n0, n1]))
    } else {
        RawName::String(offset(name & !HIGH_BIT))
    };
    let target = if target & HIGH_BIT == 0 {
        RawTarget::Data(target)
    } else {
        RawTarget::Directory(offset(target & !HIGH_BIT))
    };
    (name, target)
}

/// `IMAGE_RESOURCE_DIRECTORY` with its entries.
#[derive(Debug, Clone, Copy)]
pub struct ResourceDirectory<'a> {
    root: View<'a>,
    at: usize,
    entries: &'a [u8],
    depth: u8,
    /// `TimeDateStamp`.
    pub time_date_stamp: u32,
    /// `MajorVersion`, `MinorVersion`.
    pub version: (u16, u16),
    /// `NumberOfNamedEntries`: named entries come first.
    pub named_entries: u16,
    /// `NumberOfIdEntries`.
    pub id_entries: u16,
}

impl PartialEq for ResourceDirectory<'_> {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.entries, other.entries) && self.depth == other.depth
    }
}

impl Eq for ResourceDirectory<'_> {}

impl<'a> ResourceDirectory<'a> {
    fn parse(root: View<'a>, at: usize, depth: u8) -> Result<Self> {
        if depth >= MAX_RESOURCE_DEPTH {
            return Err(root.err(ErrorKind::TooDeep));
        }
        let view = root.sub(at, DIRECTORY_SIZE)?;
        let named_entries = view.u16(12)?;
        let id_entries = view.u16(14)?;
        let count = usize::from(named_entries) + usize::from(id_entries);
        let entries_at = at
            .checked_add(DIRECTORY_SIZE)
            .ok_or(root.err(ErrorKind::Overflow))?;
        Ok(Self {
            root,
            at,
            entries: root.slice(entries_at, count * ENTRY_SIZE)?,
            depth,
            time_date_stamp: view.u32(4)?,
            version: (view.u16(8)?, view.u16(10)?),
            named_entries,
            id_entries,
        })
    }

    /// The entries in stored order.
    pub fn entries(&self) -> impl ExactSizeIterator<Item = Result<ResourceEntry<'a>>> + 'a {
        let this = *self;
        self.entries
            .as_chunks::<ENTRY_SIZE>()
            .0
            .iter()
            .map(move |&entry| {
                let (name, target) = decode_entry(entry);
                this.entry(name, target)
            })
    }

    /// The first entry matching `key` among the entries of its kind ([`ResourceKey`]).
    ///
    /// # Errors
    ///
    /// Returns an error when a name compared before the match, or the matching entry, is
    /// malformed.
    pub fn find(&self, key: ResourceKey<'_>) -> Result<Option<ResourceEntry<'a>>> {
        let bytes = self.root.bytes();
        let mut tree = Tree {
            start: 0,
            len: bytes.len(),
            read: read_bytes(bytes),
        };
        match tree.find_entry(self.at, key)? {
            Some((name, target)) => self.entry(name, target).map(Some),
            None => Ok(None),
        }
    }

    fn entry(self, name: RawName, target: RawTarget) -> Result<ResourceEntry<'a>> {
        let name = match name {
            RawName::Id(id) => ResourceName::Id(id),
            RawName::String(at) => {
                let len = usize::from(self.root.u16(at)?);
                ResourceName::Name(ResourceString {
                    bytes: self.root.slice(at + 2, len * 2)?,
                })
            }
        };
        let target = match target {
            RawTarget::Data(at) => {
                ResourceTarget::Data(ResourceData::decode(at, self.root.array(offset(at))?))
            }
            RawTarget::Directory(at) => {
                ResourceTarget::Directory(Self::parse(self.root, at, self.depth + 1)?)
            }
        };
        Ok(ResourceEntry { name, target })
    }
}

fn read_bytes(bytes: &[u8]) -> impl FnMut(u64, &mut [u8]) -> Result<()> + '_ {
    move |at: u64, buf: &mut [u8]| {
        buf.copy_from_slice(View::new(bytes, WHAT).slice(offset(at), buf.len())?);
        Ok(())
    }
}

/// A resource tree read through `read`. Offsets count from the root directory at file offset
/// `start` and stay below `len`, the bytes [`PeHeaders::file_span`] gives for the root: what a
/// [`ResourceDirectory`] in memory may reach.
struct Tree<R> {
    start: u64,
    len: usize,
    read: R,
}

impl<R, E> Tree<R>
where
    R: FnMut(u64, &mut [u8]) -> std::result::Result<(), E>,
    E: From<PeError>,
{
    fn check(&self, at: usize, len: usize) -> Result<()> {
        let end = at
            .checked_add(len)
            .ok_or(PeError::new(WHAT, ErrorKind::Overflow))?;
        if end > self.len {
            return Err(PeError::new(WHAT, ErrorKind::Truncated));
        }
        Ok(())
    }

    fn fill(&mut self, at: usize, buf: &mut [u8]) -> std::result::Result<(), E> {
        self.check(at, buf.len())?;
        // The tree ends inside the file, so this does not overflow.
        (self.read)(self.start + at as u64, buf)
    }

    fn array<const N: usize>(&mut self, at: usize) -> std::result::Result<[u8; N], E> {
        let mut bytes = [0; N];
        self.fill(at, &mut bytes)?;
        Ok(bytes)
    }

    fn find_path(
        &mut self,
        kind: ResourceKey<'_>,
        name: ResourceKey<'_>,
        language: ResourceLanguage<'_>,
    ) -> std::result::Result<Option<ResourceData>, E> {
        let Some(at) = self.walk(&[kind, name])? else {
            return Ok(None);
        };
        match self.find_language(at, language)? {
            None => Ok(None),
            Some(RawTarget::Data(at)) => self
                .array(offset(at))
                .map(|entry| Some(ResourceData::decode(at, entry))),
            // A directory below the language level would be a fourth level.
            Some(RawTarget::Directory(_)) => Err(PeError::new(WHAT, ErrorKind::TooDeep).into()),
        }
    }

    /// The whole entry array must be in the tree, as for a directory in memory.
    fn scan<T>(
        &mut self,
        at: usize,
        kind: EntryKind,
        mut visit: impl FnMut(&mut Self, RawName, RawTarget) -> std::result::Result<Option<T>, E>,
    ) -> std::result::Result<Option<T>, E> {
        let [.., n0, n1, i0, i1] = self.array::<DIRECTORY_SIZE>(at)?;
        let (named, ids) = (u16::from_le_bytes([n0, n1]), u16::from_le_bytes([i0, i1]));
        // The header is in the tree, so its end is too.
        let first = at + DIRECTORY_SIZE;
        self.check(first, (usize::from(named) + usize::from(ids)) * ENTRY_SIZE)?;
        let range = kind.range(named, ids);
        let mut chunk = [0; ENTRIES_PER_READ * ENTRY_SIZE];
        for start in range.clone().step_by(ENTRIES_PER_READ) {
            let count = (range.end - start).min(ENTRIES_PER_READ);
            let bytes = chunk.get_mut(..count * ENTRY_SIZE).unwrap_or_default();
            self.fill(first + start * ENTRY_SIZE, bytes)?;
            for &entry in bytes.as_chunks::<ENTRY_SIZE>().0 {
                let (name, target) = decode_entry(entry);
                if let Some(found) = visit(self, name, target)? {
                    return Ok(Some(found));
                }
            }
        }
        Ok(None)
    }

    fn ids_at(
        &mut self,
        path: &[ResourceKey<'_>],
    ) -> std::result::Result<Option<Vec<ResourceId>>, E> {
        if path.len() >= usize::from(MAX_RESOURCE_DEPTH) {
            return Err(PeError::new(WHAT, ErrorKind::TooDeep).into());
        }
        let Some(at) = self.walk(path)? else {
            return Ok(None);
        };
        let mut ids = Vec::new();
        for kind in [EntryKind::Named, EntryKind::Id] {
            self.scan::<()>(at, kind, |tree, name, _| {
                ids.push(match name {
                    RawName::Id(id) => ResourceId::Id(id),
                    RawName::String(at) => ResourceId::Name(tree.name(at)?),
                });
                Ok(None)
            })?;
        }
        Ok(Some(ids))
    }

    /// The directory `path` leads to from the root; `None` when a key on the way is missing.
    fn walk(&mut self, path: &[ResourceKey<'_>]) -> std::result::Result<Option<usize>, E> {
        let mut at = 0;
        for &key in path {
            match self.find_entry(at, key)? {
                None => return Ok(None),
                Some((_, RawTarget::Directory(next))) => at = next,
                Some((_, RawTarget::Data(_))) => {
                    return Err(PeError::new(WHAT, ErrorKind::MisplacedResourceEntry).into());
                }
            }
        }
        Ok(Some(at))
    }

    /// The units of the name at `at`, which must be whole in the tree.
    fn name(&mut self, at: usize) -> std::result::Result<Box<[u16]>, E> {
        let len = usize::from(u16::from_le_bytes(self.array(at)?));
        let mut bytes = vec![0; len * 2];
        self.fill(at + 2, &mut bytes)?;
        Ok(bytes
            .as_chunks()
            .0
            .iter()
            .map(|&unit| u16::from_le_bytes(unit))
            .collect())
    }

    /// Only names compared on the way are read.
    fn find_entry(
        &mut self,
        at: usize,
        key: ResourceKey<'_>,
    ) -> std::result::Result<Option<(RawName, RawTarget)>, E> {
        self.scan(at, key.kind(), |tree, name, target| {
            let matches = match (key, name) {
                (ResourceKey::Id(key), RawName::Id(id)) => key == id,
                (ResourceKey::Name(key), RawName::String(name)) => tree.name_is(name, key)?,
                _ => false,
            };
            Ok(matches.then_some((name, target)))
        })
    }

    /// A single pass keeps the best choice so far and stops at the first language to try, so
    /// each entry is read at most once whatever the number of languages.
    fn find_language(
        &mut self,
        at: usize,
        language: ResourceLanguage<'_>,
    ) -> std::result::Result<Option<RawTarget>, E> {
        let (order, or_first) = language.order();
        let mut first = None;
        let mut best: Option<(usize, RawTarget)> = None;
        let preferred = self.scan(at, EntryKind::Id, |_, name, target| {
            let RawName::Id(id) = name else {
                return Ok(None);
            };
            first.get_or_insert(target);
            match order.clone().position(|language| language == id) {
                Some(0) => return Ok(Some(target)),
                Some(rank) if best.is_none_or(|(best, _)| rank < best) => {
                    best = Some((rank, target));
                }
                _ => {}
            }
            Ok(None)
        })?;
        Ok(preferred
            .or_else(|| best.map(|(_, target)| target))
            .or_else(|| first.filter(|_| or_first)))
    }

    /// The whole name must be in the tree, as for a directory in memory, but its units are read
    /// only when the lengths agree.
    fn name_is(&mut self, at: usize, key: &[u16]) -> std::result::Result<bool, E> {
        let len = usize::from(u16::from_le_bytes(self.array(at)?));
        // The length is in the tree, so its end is too.
        let units = at + 2;
        self.check(units, len * 2)?;
        if len != key.len() {
            return Ok(false);
        }
        let mut chunk = [0; NAME_UNITS_PER_READ * 2];
        for (i, expected) in key.chunks(NAME_UNITS_PER_READ).enumerate() {
            let bytes = chunk.get_mut(..expected.len() * 2).unwrap_or_default();
            self.fill(units + i * NAME_UNITS_PER_READ * 2, bytes)?;
            let stored = bytes.as_chunks().0.iter().map(|&u| u16::from_le_bytes(u));
            if !stored.eq(expected.iter().copied()) {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl<'a> PeFile<'a> {
    /// The root (type level) of the resource tree, or `None` when the image has no resources.
    ///
    /// # Errors
    ///
    /// Returns an error when the root directory or its entry array is not in the file.
    pub fn resources(&self) -> Result<Option<ResourceDirectory<'a>>> {
        let Some(dir) = self.directory(DirectoryIndex::Resource) else {
            return Ok(None);
        };
        let root = self.mapping().view(dir.virtual_address, WHAT)?;
        ResourceDirectory::parse(root, 0, 0).map(Some)
    }

    /// The bytes of a data entry.
    ///
    /// # Errors
    ///
    /// Returns an error when the data is not entirely in the file.
    pub fn resource_bytes(&self, data: &ResourceData) -> Result<&'a [u8]> {
        if data.size == 0 {
            return Ok(&[]);
        }
        self.mapping().slice(data.rva, offset(data.size), WHAT)
    }
}

impl PeHeaders<'_> {
    /// Follows type and name keys to a resource and takes the language `language` chooses,
    /// reading the file through `read(offset, buf)`. Only the parts of the tree on the way are
    /// read, each checked first to lie in the file-backed bytes from the resource directory to
    /// the end of its section (or of the headers). Data bytes are not read
    /// ([`Self::resource_range`] locates them).
    ///
    /// # Errors
    ///
    /// The errors of `read`; an error tagged [`Structure::Resources`] when a directory,
    /// name or data entry on the way is not in those bytes, when a key leads to a data
    /// entry above the language level ([`ErrorKind::MisplacedResourceEntry`]), or the
    /// chosen language to a directory ([`ErrorKind::TooDeep`]); the address error when the
    /// resource directory's RVA has no file data.
    pub fn find_resource_in<E: From<PeError>>(
        &self,
        kind: ResourceKey<'_>,
        name: ResourceKey<'_>,
        language: ResourceLanguage<'_>,
        read: impl FnMut(u64, &mut [u8]) -> std::result::Result<(), E>,
    ) -> std::result::Result<Option<ResourceData>, E> {
        let Some(mut tree) = self.resource_tree(read)? else {
            return Ok(None);
        };
        tree.find_path(kind, name, language)
    }

    /// The entries of the directory `path` leads to, in stored order: the types for an empty
    /// path, the names of a type, the languages of a type and name. The tree is read through
    /// `read` as for [`Self::find_resource_in`]. `None` when the image has no resources or a key
    /// on the way is missing.
    ///
    /// # Errors
    ///
    /// As [`Self::find_resource_in`]; [`ErrorKind::TooDeep`] for a path past the language
    /// level, and an error tagged [`Structure::Resources`] for an entry name that is not in
    /// the tree.
    pub fn resource_ids_in<E: From<PeError>>(
        &self,
        path: &[ResourceKey<'_>],
        read: impl FnMut(u64, &mut [u8]) -> std::result::Result<(), E>,
    ) -> std::result::Result<Option<Vec<ResourceId>>, E> {
        let Some(mut tree) = self.resource_tree(read)? else {
            return Ok(None);
        };
        tree.ids_at(path)
    }

    /// The resource tree read through `read`, or `None` when the image has no resources.
    fn resource_tree<R>(&self, read: R) -> Result<Option<Tree<R>>> {
        let Some(dir) = self.directory(DirectoryIndex::Resource) else {
            return Ok(None);
        };
        let (start, len) = self.file_span(dir.virtual_address, WHAT)?;
        Ok(Some(Tree {
            start,
            len: offset(len),
            read,
        }))
    }

    /// The file range of a data entry's bytes, which must all lie in the file-backed part
    /// of one section or of the headers, as for [`PeFile::resource_bytes`]. Empty data gives
    /// `0..0` wherever it points.
    ///
    /// # Errors
    ///
    /// Returns an error tagged [`Structure::Resources`] when the data is not entirely in
    /// the file.
    pub fn resource_range(&self, data: &ResourceData) -> Result<Range<u64>> {
        if data.size == 0 {
            return Ok(0..0);
        }
        let (start, len) = self.file_span(data.rva, WHAT)?;
        let size = u64::from(data.size);
        if size > len {
            return Err(PeError::new(WHAT, ErrorKind::Truncated));
        }
        Ok(start..start + size)
    }

    /// Where string `id` is in the `RT_STRING` block of the language `language` chooses;
    /// `None` when there is no such block. Only the entry lengths up to `id` are read.
    ///
    /// `LoadString` also chooses the block's language before looking at the string: an empty
    /// string there is not looked for in other languages.
    ///
    /// # Errors
    ///
    /// As [`Self::find_resource_in`] and [`Self::resource_range`]; an error tagged
    /// [`Structure::Resources`] when the entries run past the end of the block.
    pub fn find_string_in<E: From<PeError>>(
        &self,
        id: u16,
        language: ResourceLanguage<'_>,
        mut read: impl FnMut(u64, &mut [u8]) -> std::result::Result<(), E>,
    ) -> std::result::Result<Option<StringRange>, E> {
        let Some(data) = self.find_resource_in(
            ResourceKey::Id(resource_type::STRING),
            ResourceKey::Id(string_block(id)),
            language,
            &mut read,
        )?
        else {
            return Ok(None);
        };
        let block = self.resource_range(&data)?;
        let truncated = || PeError::new(WHAT, ErrorKind::Truncated);
        let mut window = [0; STRING_WINDOW];
        let mut held = block.start..block.start;
        // The units of the entry whose length is at `at`.
        let mut entry_at = |at: u64| -> std::result::Result<Range<u64>, E> {
            let units = at
                .checked_add(2)
                .filter(|&units| units <= block.end)
                .ok_or_else(truncated)?;
            if at < held.start || units > held.end {
                let len = usize::try_from(block.end - at)
                    .map_or(STRING_WINDOW, |len| len.min(STRING_WINDOW));
                read(at, window.get_mut(..len).unwrap_or_default())?;
                held = at..at + len as u64;
            }
            let len = usize::try_from(at - held.start)
                .ok()
                .and_then(|i| window.get(i..)?.first_chunk())
                .map(|&len| u16::from_le_bytes(len))
                .ok_or_else(truncated)?;
            Ok(units..units + 2 * u64::from(len))
        };
        let mut at = block.start;
        for _ in 0..id % STRINGS_PER_BLOCK {
            at = entry_at(at)?.end;
        }
        let string = entry_at(at)?;
        if string.end > block.end {
            return Err(truncated().into());
        }
        Ok(Some(StringRange {
            entry_offset: data.entry_offset,
            block,
            string,
        }))
    }
}

impl<'a> ResourceEntry<'a> {
    /// The subdirectory, or `None` for a data entry.
    #[must_use]
    pub const fn directory(&self) -> Option<&ResourceDirectory<'a>> {
        match &self.target {
            ResourceTarget::Directory(directory) => Some(directory),
            ResourceTarget::Data(_) => None,
        }
    }

    /// The data entry, or `None` for a subdirectory.
    #[must_use]
    pub const fn data(&self) -> Option<&ResourceData> {
        match &self.target {
            ResourceTarget::Data(data) => Some(data),
            ResourceTarget::Directory(_) => None,
        }
    }
}
