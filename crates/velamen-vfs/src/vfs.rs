use std::iter::Peekable;

use velamen_format::{Directory, Entry, EntryKind, Index};
use velamen_path::units::{BACKSLASH, COLON, DOT, is_invalid_in_name};
use velamen_path::{CurrentDirectories, FullPath, Placement, VirtualRoot, full_path, join};

use crate::info::EntryInfo;
use crate::lock::LockTable;
use crate::request::{Disposition, OpenRequest, access, options};
use crate::sharing::ShareTable;
use crate::status::Error;
use crate::stream::{self, Stream};

const TILDE: u16 = 0x7E;
/// The longest 8.3 name: eight units, a dot and three units.
const SHORT_NAME_UNITS: usize = 12;

/// The decision for one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict<T> {
    /// The package owns the request.
    Package(T),
    /// Call Windows with the original arguments.
    PassThrough,
    /// The package owns the request and it fails with this error.
    Fail(Error),
}

impl<T> Verdict<T> {
    /// Chains a decision that applies only to package values.
    pub fn and_then<U>(self, f: impl FnOnce(T) -> Verdict<U>) -> Verdict<U> {
        match self {
            Self::Package(value) => f(value),
            Self::PassThrough => Verdict::PassThrough,
            Self::Fail(error) => Verdict::Fail(error),
        }
    }
}

impl<T> From<Result<T, Error>> for Verdict<T> {
    fn from(result: Result<T, Error>) -> Self {
        match result {
            Ok(value) => Self::Package(value),
            Err(error) => Self::Fail(error),
        }
    }
}

/// A path that names nothing in the package below a package directory. Whether that
/// directory is also a directory on disk decides the request, and only the runtime can tell.
#[derive(Debug, Clone, Copy)]
pub struct Miss<'a> {
    directory: Entry<'a>,
    error: Error,
}

impl<'a> Miss<'a> {
    /// The deepest package directory on the path; the rest of the path is not in the package.
    #[must_use]
    pub fn directory(&self) -> Entry<'a> {
        self.directory
    }

    /// How the request fails when [`Self::directory`] exists only in the package, as NTFS
    /// fails it in a directory without the name: [`Error::ObjectNameNotFound`] when the last
    /// component is missing, [`Error::ObjectPathNotFound`] for an earlier one, and
    /// [`Error::ObjectNameInvalid`] for a name NTFS rejects.
    #[must_use]
    pub fn error(&self) -> Error {
        self.error
    }

    /// Whether the path names a new entry directly in [`Self::directory`]: a request that
    /// creates its target then needs only that directory on disk.
    #[must_use]
    pub fn names_child(&self) -> bool {
        self.error == Error::ObjectNameNotFound
    }

    /// The miss of a path whose directory is wanted, as `FindFirstFile` opens the parent of
    /// its pattern: a missing last component is a missing directory too.
    pub(crate) fn as_directory(self) -> Self {
        let error = match self.error {
            Error::ObjectNameNotFound => Error::ObjectPathNotFound,
            other => other,
        };
        Self { error, ..self }
    }
}

/// How a request by name resolves in the package.
#[derive(Debug, Clone, Copy)]
pub enum Resolution<'a, T> {
    /// The package decides without the disk.
    Decided(Verdict<T>),
    /// The name is missing below a package directory: Windows answers when that directory is
    /// on disk, otherwise the request fails with [`Miss::error`].
    Missed(Miss<'a>),
}

impl<'a, T> Resolution<'a, T> {
    /// Chains a decision that applies only to package values.
    pub(crate) fn and_then<U>(self, f: impl FnOnce(T) -> Verdict<U>) -> Resolution<'a, U> {
        match self {
            Self::Decided(verdict) => Resolution::Decided(verdict.and_then(f)),
            Self::Missed(miss) => Resolution::Missed(miss),
        }
    }
}

impl<T> From<Verdict<T>> for Resolution<'_, T> {
    fn from(verdict: Verdict<T>) -> Self {
        Self::Decided(verdict)
    }
}

/// What a path owned by the package designates.
#[derive(Debug, Clone, Copy)]
pub enum Target<'a> {
    /// The virtual root, a real directory whose listing merges in the package root.
    Root(Directory<'a>),
    /// A package file, possibly spelled `name::$DATA`.
    File(Entry<'a>),
    /// A package directory, possibly spelled `name::$INDEX_ALLOCATION`.
    Directory(Entry<'a>),
    /// A stream or attribute of a package entry that the entry does not have.
    Attribute(Entry<'a>, Attribute),
}

impl Target<'_> {
    /// The metadata a path query reports for the target. The root is a real directory, so
    /// Windows answers for it.
    #[must_use]
    pub fn info(self) -> Verdict<EntryInfo> {
        match self {
            Self::Root(_) => Verdict::PassThrough,
            Self::File(entry) | Self::Directory(entry) => Verdict::Package(EntryInfo::of(&entry)),
            Self::Attribute(_, attribute) => Verdict::Fail(attribute.query_error()),
        }
    }
}

/// A stream or attribute spelling of a package entry other than the entry itself. The package
/// keeps neither streams nor attributes besides an entry's data or index, so each is absent,
/// and requests for it fail as NTFS fails them for an absent one (measured with
/// `NtCreateFile` and `NtQueryAttributesFile`, Windows 11 build 26300).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attribute {
    /// A named data stream (`name:stream`); creating one modifies the entry.
    Stream,
    /// The directory index of a file (`file::$INDEX_ALLOCATION`).
    FileIndex,
    /// The unnamed data stream of a directory (`directory::$DATA`).
    DirectoryData,
    /// An attribute type NTFS opens only to read attributes, and only where the entry has
    /// one: `$ATTRIBUTE_LIST`, `$BITMAP`, `$EA`, `$LOGGED_UTILITY_STREAM`, `$REPARSE_POINT`.
    /// A package directory keeps no index allocation, so it has no `$BITMAP` either, as an
    /// NTFS directory whose index fits in its root.
    Optional,
    /// An attribute type NTFS never opens, such as `$INDEX_ROOT` or
    /// `$STANDARD_INFORMATION`.
    Protected,
    /// An index attribute (`$INDEX_ALLOCATION`, `$BITMAP`) named other than `$I30`, which
    /// NTFS rejects as an invalid parameter.
    InvalidIndex,
}

impl Attribute {
    /// The failure of a path query, such as `NtQueryAttributesFile`.
    #[must_use]
    pub(crate) fn query_error(self) -> Error {
        match self {
            Self::Stream | Self::Optional => Error::ObjectNameNotFound,
            Self::FileIndex => Error::NotADirectory,
            Self::DirectoryData => Error::FileIsADirectory,
            Self::Protected => Error::AccessDenied,
            Self::InvalidIndex => Error::InvalidParameter,
        }
    }

    /// The failure of an open. An invalid index name comes first, then `FILE_DIRECTORY_FILE`:
    /// anything but an index is not a directory.
    pub(crate) fn open_error(self, request: &OpenRequest) -> Error {
        let disposition = request.disposition();
        if self == Self::InvalidIndex {
            return Error::InvalidParameter;
        }
        if self != Self::FileIndex && request.has_option(options::DIRECTORY_FILE) {
            return Error::NotADirectory;
        }
        match self {
            Self::Stream => match disposition {
                Disposition::Open | Disposition::Overwrite => Error::ObjectNameNotFound,
                _ => Error::AccessDenied,
            },
            // The file exists, and the index stands for a directory.
            Self::FileIndex if disposition == Disposition::Create => Error::ObjectNameCollision,
            Self::FileIndex if request.has_option(options::NON_DIRECTORY_FILE) => {
                Error::FileIsADirectory
            }
            Self::FileIndex => Error::NotADirectory,
            Self::DirectoryData => Error::FileIsADirectory,
            Self::Optional => {
                let reads_attributes = access::FILE_READ_ATTRIBUTES | access::SYNCHRONIZE;
                let granted = access::map_generic(request.access());
                if granted & !reads_attributes != 0 || disposition != Disposition::Open {
                    Error::AccessDenied
                } else {
                    Error::ObjectNameNotFound
                }
            }
            Self::Protected | Self::InvalidIndex => Error::AccessDenied,
        }
    }
}

/// What a native relative open (`NtCreateFile` with `RootDirectory`) starts from.
#[derive(Debug, Clone, Copy)]
pub enum Base<'a> {
    /// A real directory handle merged with this package directory: names the package
    /// lacks are opened by Windows.
    Merged(Directory<'a>),
    /// A package directory handle opened while the directory existed only in the package.
    PackageOnly(Directory<'a>),
    /// A package file handle: names relative to it are the file's own streams.
    File(Entry<'a>),
}

/// Asks the disk for the long name of the entry that the directory at the extended-length path
/// `directory` holds under the 8.3 name `short`; see [`Vfs::new`].
pub type LongName = fn(directory: &[u16], short: &[u16]) -> Option<Vec<u16>>;

/// The read-only file view of one product, meant to live for the whole process.
#[derive(Debug)]
pub struct Vfs<'a> {
    index: Index<'a>,
    root: VirtualRoot,
    volume_serial: u32,
    long_name: LongName,
    pub(crate) shares: ShareTable,
    pub(crate) locks: LockTable,
}

impl<'a> Vfs<'a> {
    /// A view of `index` mounted at `root`, the directory of the running product;
    /// package entries report `volume_serial`.
    ///
    /// Paths may spell the entries a package directory shares with the disk by the 8.3 names
    /// Windows made for them there: a component the package lacks that holds the `~` of those
    /// names is looked up with `long_name`, which answers `None` for a name the directory on
    /// disk lacks or holds as written, and for a junction or symbolic link, which leads
    /// elsewhere. The package keeps no 8.3 names of its own.
    #[must_use]
    pub fn new(
        index: Index<'a>,
        root: VirtualRoot,
        volume_serial: u32,
        long_name: LongName,
    ) -> Self {
        Self {
            index,
            root,
            volume_serial,
            long_name,
            shares: ShareTable::default(),
            locks: LockTable::default(),
        }
    }

    /// The package index.
    #[must_use]
    pub fn index(&self) -> &Index<'a> {
        &self.index
    }

    /// The virtual root.
    #[must_use]
    pub fn root(&self) -> &VirtualRoot {
        &self.root
    }

    /// The volume serial number package entries report.
    #[must_use]
    pub fn volume_serial(&self) -> u32 {
        self.volume_serial
    }

    /// The package entry the object name of an open by file identifier
    /// (`FILE_OPEN_BY_FILE_ID`) names: one whose [`EntryInfo::file_index`] the name holds,
    /// in the 64-bit form or in the 128-bit one whose high half is zero, as package entries
    /// report their identifiers. `None` for any other name, which Windows answers.
    #[must_use]
    pub fn target_by_file_id(&self, name: &[u16]) -> Option<Target<'a>> {
        let (low, high) = name.split_at_checked(4)?;
        if !(high.is_empty() || high == [0; 4]) {
            return None;
        }
        let file_index = low
            .iter()
            .rev()
            .fold(0u64, |index, &unit| index << 16 | u64::from(unit));
        let entry = self.index.entry(EntryInfo::entry_id(file_index)?)?;
        Some(match entry.kind() {
            EntryKind::File => Target::File(entry),
            EntryKind::Directory => Target::Directory(entry),
        })
    }

    /// Decides who owns a Win32 path, resolving it like `CreateFileW` against `dirs`.
    /// Paths that need system queries to resolve, lie outside the virtual root, or name
    /// nothing in the package root pass through.
    #[must_use]
    pub fn resolve(
        &self,
        path: &[u16],
        dirs: &impl CurrentDirectories,
    ) -> Resolution<'a, Target<'a>> {
        full_path(path, dirs).map_or(Resolution::Decided(Verdict::PassThrough), |full| {
            self.resolve_full(&full)
        })
    }

    /// [`Self::resolve`] for a path that is already resolved.
    #[must_use]
    pub fn resolve_full(&self, path: &FullPath) -> Resolution<'a, Target<'a>> {
        let Placement::Inside(relative) = self.root.place(path) else {
            return Verdict::PassThrough.into();
        };
        // The virtual root is always a real directory.
        walk(
            self,
            self.index.root(),
            relative.components().peekable(),
            relative.has_trailing_separator(),
            true,
        )
    }

    /// Resolves the object name of a native open relative to a handle, as the object
    /// manager receives it: without `.` or `..` processing; an empty name is the base itself,
    /// and a name starting with a colon one of its streams. A base of another index is
    /// [`Error::InvalidParameter`].
    #[must_use]
    pub fn resolve_relative(&self, base: Base<'a>, name: &[u16]) -> Resolution<'a, Target<'a>> {
        let (entry, directory) = match base {
            Base::Merged(directory) | Base::PackageOnly(directory) => {
                if !self.index.owns_directory(&directory) {
                    return Verdict::Fail(Error::InvalidParameter).into();
                }
                (directory.entry(), Some(directory))
            }
            Base::File(entry) => {
                if !self.index.owns(&entry) {
                    return Verdict::Fail(Error::InvalidParameter).into();
                }
                (Some(entry), None)
            }
        };
        match name.first() {
            Some(&BACKSLASH) => return Verdict::Fail(Error::InvalidParameter).into(),
            // The real handle has the streams of the disk directory.
            Some(&COLON) if matches!(base, Base::Merged(_)) => {
                return Verdict::PassThrough.into();
            }
            Some(&COLON) => {
                let Some(entry) = entry else {
                    return Verdict::Fail(Error::InvalidParameter).into();
                };
                let stream = name.get(1..).and_then(stream::designate);
                return Verdict::from(stream.ok_or(Error::ObjectNameInvalid))
                    .and_then(|stream| designated(entry, stream, false))
                    .into();
            }
            _ => {}
        }
        let Some(directory) = directory else {
            // NTFS looks a name up only in a directory (measured: also for `.`, `..` and
            // invalid names).
            return Verdict::from(match entry {
                Some(entry) if name.is_empty() => Ok(Target::File(entry)),
                _ => Err(Error::ObjectPathNotFound),
            })
            .into();
        };
        let (body, trailing_separator) = match name.strip_suffix(&[BACKSLASH]) {
            Some(body) => (body, true),
            None => (name, false),
        };
        let components = (!body.is_empty())
            .then(|| body.split(|&unit| unit == BACKSLASH))
            .into_iter()
            .flatten();
        let on_disk = matches!(base, Base::Merged(_));
        walk(
            self,
            directory,
            components.peekable(),
            trailing_separator,
            on_disk,
        )
    }

    /// The entry of `directory` that `name` names as the 8.3 name the disk has for it; see
    /// [`Self::new`]. A directory only in the package has no entries on disk to ask for.
    fn find_by_short_name(&self, directory: Directory<'a>, name: &[u16]) -> Option<Entry<'a>> {
        if name.len() > SHORT_NAME_UNITS || !name.contains(&TILDE) || !is_valid_name(name) {
            return None;
        }
        let root = self.root.directory().to_extended_length();
        let on_disk = match directory.entry() {
            Some(entry) => join(&root, &entry.path()),
            None => root,
        };
        directory.find(&(self.long_name)(&on_disk, name)?)
    }

    pub(crate) fn owns(&self, target: &Target<'_>) -> bool {
        match target {
            Target::Root(directory) => self.index.owns_directory(directory),
            Target::File(entry) | Target::Directory(entry) | Target::Attribute(entry, _) => {
                self.index.owns(entry)
            }
        }
    }
}

fn is_valid_name(component: &[u16]) -> bool {
    !matches!(component, [] | [DOT] | [DOT, DOT])
        && !component.iter().any(|&unit| is_invalid_in_name(unit))
}

/// What the last component designates in an entry that exists.
fn designated(entry: Entry<'_>, stream: Stream, trailing_separator: bool) -> Verdict<Target<'_>> {
    let attribute = |attribute| Verdict::Package(Target::Attribute(entry, attribute));
    match (entry.kind(), stream) {
        (EntryKind::File, Stream::None | Stream::DefaultData) if trailing_separator => {
            Verdict::Fail(Error::NotADirectory)
        }
        (EntryKind::File, Stream::None | Stream::DefaultData) => {
            Verdict::Package(Target::File(entry))
        }
        (EntryKind::Directory, Stream::None | Stream::DirectoryIndex) => {
            Verdict::Package(Target::Directory(entry))
        }
        (EntryKind::File, Stream::DirectoryIndex) => attribute(Attribute::FileIndex),
        (EntryKind::Directory, Stream::DefaultData) => attribute(Attribute::DirectoryData),
        (_, Stream::Named) => attribute(Attribute::Stream),
        (_, Stream::Optional) => attribute(Attribute::Optional),
        (_, Stream::Protected) => attribute(Attribute::Protected),
        (_, Stream::InvalidIndex) => attribute(Attribute::InvalidIndex),
    }
}

/// How NTFS fails a component that a directory lacks (measured with `CreateFileW` and
/// `NtQueryAttributesFile`): a name it rejects first, then a missing directory on the way,
/// which may carry only its index stream, then the missing name itself.
fn missing(component: &[u16], last: bool) -> Error {
    match stream::split(component) {
        Some((base, stream)) if is_valid_name(base) => {
            if last {
                Error::ObjectNameNotFound
            } else if matches!(stream, Stream::None | Stream::DirectoryIndex) {
                Error::ObjectPathNotFound
            } else {
                Error::ObjectNameInvalid
            }
        }
        _ => Error::ObjectNameInvalid,
    }
}

/// `start_on_disk` tells whether `start` is known to be a real directory, so that Windows
/// answers for names it lacks.
fn walk<'a, 'c>(
    view: &Vfs<'a>,
    start: Directory<'a>,
    mut components: Peekable<impl Iterator<Item = &'c [u16]>>,
    trailing_separator: bool,
    start_on_disk: bool,
) -> Resolution<'a, Target<'a>> {
    let mut directory = start;
    let mut descended = false;
    while let Some(component) = components.next() {
        let last = components.peek().is_none();
        let base = component
            .split(|&unit| unit == COLON)
            .next()
            .unwrap_or_default();
        let found = directory
            .find(base)
            .or_else(|| view.find_by_short_name(directory, base));
        let Some(entry) = found else {
            return match directory.entry() {
                Some(directory) if descended || !start_on_disk => Resolution::Missed(Miss {
                    directory,
                    error: missing(component, last),
                }),
                _ => Verdict::PassThrough.into(),
            };
        };
        let Some((_, stream)) = stream::split(component) else {
            return Verdict::Fail(Error::ObjectNameInvalid).into();
        };
        if last {
            return designated(entry, stream, trailing_separator).into();
        }
        match (entry.kind(), stream) {
            (EntryKind::Directory, Stream::None | Stream::DirectoryIndex) => {
                if let Some(child) = entry.as_directory() {
                    directory = child;
                    descended = true;
                }
            }
            (EntryKind::File, Stream::None) => {
                return Verdict::Fail(Error::ObjectPathNotFound).into();
            }
            _ => return Verdict::Fail(Error::ObjectNameInvalid).into(),
        }
    }
    let target = directory
        .entry()
        .map_or(Target::Root(directory), Target::Directory);
    Verdict::Package(target).into()
}
