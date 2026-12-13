use std::cmp::Ordering;

use velamen_format::{Directory, Entry, EntryKind, Name};
use velamen_path::units::DOT;
use velamen_path::{MAX_COMPONENT_UNITS, compare_ignore_case};

use crate::info::EntryInfo;
use crate::pattern::Expression;
use crate::status::Error;

/// A disk entry the runtime read from Windows for a merged directory.
pub trait DiskEntry {
    /// The entry name as Windows returned it.
    fn name(&self) -> &[u16];

    /// Whether the entry is a directory; `false` where the record does not tell.
    fn is_directory(&self) -> bool;
}

/// The name of a package item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemName<'a> {
    /// `.`
    Dot,
    /// `..`
    DotDot,
    /// A package entry's name.
    Entry(Name<'a>),
}

/// An item that only the package supplies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageItem<'a> {
    /// The name to report.
    pub name: ItemName<'a>,
    /// The metadata to report.
    pub info: EntryInfo,
}

/// One enumeration result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Item<'e, 'a, D> {
    /// From the package.
    Package(PackageItem<'a>),
    /// From the disk listing.
    Disk(&'e D),
}

/// Which entries a query call lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// The directory as the application sees it: a package entry wins a name over a disk
    /// entry.
    Merged,
    /// Only the entries on disk, also those a package entry shadows
    /// (`SL_RETURN_ON_DISK_ENTRIES_ONLY`, `FIND_FIRST_EX_ON_DISK_ENTRIES_ONLY`). A directory
    /// that exists only in the package has none, not even `.` and `..`.
    OnDisk,
}

/// The enumeration state of one directory handle or `FindFirstFile` search.
///
/// A listing is `.` and `..` (synthesized for a package-only directory, from disk for a
/// merged one), then the disk and package entries in one sequence ordered by
/// [`Name::cmp_ignore_case`], the order NTFS lists in. A package entry wins its name, except
/// that a directory on disk stands for a package directory of its name: its times and
/// attributes are those of the real directory, which its path and handles report too. The
/// position is a cursor into each sequence, so a listing continues after the names it has
/// passed, whichever [`View`] a call asks for.
///
/// One query call (`NtQueryDirectoryFile` or `FindNextFile`) goes:
///
/// 1. [`Self::begin`], unless the caller's buffer is too small for any record: Windows
///    refuses that call (`STATUS_INFO_LENGTH_MISMATCH`) before it reads the filter. When
///    `begin` returns `true`, read the real directory from its start with the filter in
///    force and pass the result to [`Self::set_disk`] (Windows also matches 8.3 names,
///    which package entries do not have). No matching name on disk is an empty listing,
///    not a failure; if the read does fail, fail the call, and the next `begin` asks again.
/// 2. Repeat [`Self::peek`]; if the item fits in the caller's buffer, write it and call
///    [`Self::advance`], else stop (a first item that does not fit stays pending, as on
///    NTFS, after a partial copy with `STATUS_BUFFER_OVERFLOW`).
/// 3. If nothing was written, fail with [`Self::exhausted`].
#[derive(Debug, Clone)]
pub struct Enumeration<'a, D> {
    directory: Directory<'a>,
    dots: Option<[EntryInfo; 2]>,
    merged: bool,
    disk: Disk<D>,
    /// The listing of the last start or restart still lacks its disk entries.
    disk_pending: bool,
    expression: Expression,
    query: Query,
    view: View,
    cursor: Cursor,
    head: Option<Head>,
}

/// The query call a listing is in. Windows fails the first one with `STATUS_NO_SUCH_FILE`
/// when it finds nothing, and every later one, a restart too, with `STATUS_NO_MORE_FILES`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Query {
    /// No call yet; the next one sets the filter.
    None,
    First,
    Later,
}

/// The items a listing has passed.
#[derive(Debug, Clone, Copy, Default)]
struct Cursor {
    /// Of `.` and `..`.
    dots: usize,
    /// Of the ordered disk entries after their dot entries.
    disk: usize,
    /// Of the package directory's children.
    package: u32,
}

#[derive(Debug, Clone, Copy)]
enum Head {
    Dot,
    Disk,
    Package,
}

/// The disk listing in merge order: `.`, `..`, then ordered like the package's children.
#[derive(Debug, Clone)]
struct Disk<D> {
    entries: Vec<D>,
    /// The merge order of `entries` when Windows did not list them in it: a volume's case
    /// table may differ from the NLS table the package is ordered by, and FAT lists in
    /// directory order. Sorting the positions keeps every comparison of the merge in one
    /// order, so a package entry still meets, and shadows, each disk entry of its name.
    order: Option<Vec<usize>>,
    /// How many dot entries lead the order.
    dots: usize,
}

impl<D> Default for Disk<D> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            order: None,
            dots: 0,
        }
    }
}

fn dot_rank(name: &[u16]) -> u8 {
    match name {
        [DOT] => 0,
        [DOT, DOT] => 1,
        _ => 2,
    }
}

fn merge_order(a: &[u16], b: &[u16]) -> Ordering {
    dot_rank(a)
        .cmp(&dot_rank(b))
        .then_with(|| compare_ignore_case(a, b))
}

impl<D: DiskEntry> Disk<D> {
    fn new(entries: Vec<D>) -> Self {
        let in_order =
            entries.is_sorted_by(|a, b| merge_order(a.name(), b.name()) != Ordering::Greater);
        let order = (!in_order).then(|| {
            let name = |index: usize| entries.get(index).map_or(&[][..], DiskEntry::name);
            let mut order: Vec<usize> = (0..entries.len()).collect();
            order.sort_by(|&a, &b| merge_order(name(a), name(b)));
            order
        });
        let mut disk = Self {
            entries,
            order,
            dots: 0,
        };
        disk.dots = (0..disk.entries.len())
            .take_while(|&position| {
                disk.get(position)
                    .is_some_and(|entry| dot_rank(entry.name()) < 2)
            })
            .count();
        disk
    }

    fn get(&self, position: usize) -> Option<&D> {
        let index = match &self.order {
            Some(order) => *order.get(position)?,
            None => position,
        };
        self.entries.get(index)
    }

    fn after_dots(&self, passed: usize) -> Option<&D> {
        self.get(self.dots + passed)
    }

    fn len_after_dots(&self) -> usize {
        self.entries.len() - self.dots
    }
}

impl<'a, D: DiskEntry> Enumeration<'a, D> {
    /// Enumerates a package directory merged with the disk directory of the same path.
    #[must_use]
    pub fn merged(directory: Directory<'a>) -> Self {
        Self::new(directory, None, true)
    }

    /// Enumerates a directory that exists only in the package. `..` reports the directory
    /// itself when the parent is the virtual root, whose metadata only Windows has.
    #[must_use]
    pub fn package_only(entry: Entry<'a>) -> Option<Self> {
        let directory = entry.as_directory()?;
        let own = EntryInfo::of(&entry);
        let parent = entry.parent().map_or(own, |parent| EntryInfo::of(&parent));
        Some(Self::new(directory, Some([own, parent]), false))
    }

    /// Makes the enumeration of a package-only directory that has become a directory on disk
    /// as well that of a merged one, from the next start or restart on, as a new handle of the
    /// directory would list it. A listing in progress goes on as it began.
    pub fn adopt_disk(&mut self) {
        self.merged = true;
    }

    fn new(directory: Directory<'a>, dots: Option<[EntryInfo; 2]>, merged: bool) -> Self {
        Self {
            directory,
            dots,
            merged,
            disk: Disk::default(),
            disk_pending: false,
            expression: Expression::all(),
            query: Query::None,
            view: View::Merged,
            cursor: Cursor::default(),
            head: None,
        }
    }

    /// Starts a native query call that lists `view` and returns whether the caller must
    /// now supply the disk listing: on the first call and on a restart of a merged
    /// directory, and on every call after one of those until [`Self::set_disk`] is called,
    /// so that a merged directory never lists the package alone. As on NTFS, the filter of
    /// the first call stays in force, and a restart replaces it only with a non-empty one.
    ///
    /// # Errors
    ///
    /// [`Expression::nt`] errors for a filter that would be used; the state is then
    /// unchanged.
    pub fn begin(
        &mut self,
        filter: Option<&[u16]>,
        restart: bool,
        view: View,
    ) -> Result<bool, Error> {
        let filter = filter.filter(|filter| !filter.is_empty());
        let expression = match filter {
            Some(filter) if self.query == Query::None || restart => Some(Expression::nt(filter)?),
            _ => None,
        };
        Ok(self.begin_with(expression, restart, view))
    }

    /// [`Self::begin`] with an expression already translated, as `FindFirstFile` uses;
    /// `None` keeps the current filter.
    pub fn begin_with(
        &mut self,
        expression: Option<Expression>,
        restart: bool,
        view: View,
    ) -> bool {
        let initial = self.query == Query::None;
        if let Some(expression) = expression
            && (initial || restart)
        {
            self.expression = expression;
        }
        // A first call that ended without its disk listing answered nothing, so this one
        // is the first as well.
        self.query = if initial || (self.query == Query::First && self.disk_pending) {
            Query::First
        } else {
            Query::Later
        };
        self.view = view;
        self.head = None;
        if initial || restart {
            self.cursor = Cursor::default();
            if self.merged {
                // The disk lists `.` and `..`, also for a directory that adopted it.
                self.dots = None;
                self.disk = Disk::default();
                self.disk_pending = true;
            }
        }
        self.disk_pending
    }

    /// Supplies the disk listing of a merged directory, filtered by Windows.
    pub fn set_disk(&mut self, entries: Vec<D>) {
        self.disk = Disk::new(entries);
        self.disk_pending = false;
    }

    /// Supplies the disk listing again in the middle of a listing, read with other details
    /// of each entry: the listing goes on after the last name it passed, so it also lists a
    /// name created since that orders after it.
    pub fn replace_disk(&mut self, entries: Vec<D>) {
        let disk = Disk::new(entries);
        let last_disk = self
            .cursor
            .disk
            .checked_sub(1)
            .and_then(|passed| self.disk.after_dots(passed));
        let last_package = self
            .cursor
            .package
            .checked_sub(1)
            .and_then(|passed| self.directory.get(passed));
        let passed = (0..disk.len_after_dots())
            .take_while(|&position| {
                disk.after_dots(position).is_some_and(|entry| {
                    last_disk.is_some_and(|last| {
                        compare_ignore_case(entry.name(), last.name()) != Ordering::Greater
                    }) || last_package.is_some_and(|last| {
                        last.name().cmp_ignore_case(entry.name()) != Ordering::Less
                    })
                })
            })
            .count();
        self.cursor.dots = if self.cursor.dots >= self.disk.dots {
            disk.dots
        } else {
            self.cursor.dots.min(disk.dots)
        };
        self.cursor.disk = passed;
        self.disk = disk;
        self.disk_pending = false;
        self.head = None;
    }

    /// The next item of the current query, without consuming it.
    pub fn peek(&mut self) -> Option<Item<'_, 'a, D>> {
        self.head = self.find_head();
        match self.head? {
            Head::Dot => match &self.dots {
                Some(dots) => {
                    let (name, info) = if self.cursor.dots == 0 {
                        (ItemName::Dot, dots.first()?)
                    } else {
                        (ItemName::DotDot, dots.get(1)?)
                    };
                    Some(Item::Package(PackageItem { name, info: *info }))
                }
                None => self.disk.get(self.cursor.dots).map(Item::Disk),
            },
            Head::Disk => self.disk.after_dots(self.cursor.disk).map(Item::Disk),
            Head::Package => {
                let entry = self.directory.get(self.cursor.package)?;
                Some(Item::Package(PackageItem {
                    name: ItemName::Entry(entry.name()),
                    info: EntryInfo::of(&entry),
                }))
            }
        }
    }

    /// Which sequence the next item comes from; skips package entries the filter rejects
    /// and disk entries a package entry shadows.
    fn find_head(&mut self) -> Option<Head> {
        if self.dots.is_some() {
            if self.view == View::OnDisk {
                return None;
            }
            if self.cursor.dots < 2 {
                // NTFS decides both `.` and `..` by matching `.` alone.
                if self.expression.matches(&[DOT]) {
                    return Some(Head::Dot);
                }
                self.cursor.dots = 2;
            }
        } else if self.cursor.dots < self.disk.dots {
            return Some(Head::Dot);
        }
        loop {
            let disk = self.disk.after_dots(self.cursor.disk);
            if self.view == View::OnDisk {
                return disk.map(|_| Head::Disk);
            }
            let Some(entry) = self.directory.get(self.cursor.package) else {
                return disk.map(|_| Head::Disk);
            };
            if let Some(disk) = disk {
                match entry.name().cmp_ignore_case(disk.name()) {
                    Ordering::Greater => return Some(Head::Disk),
                    // [`Self::advance`] passes the package directory too.
                    Ordering::Equal
                        if entry.kind() == EntryKind::Directory && disk.is_directory() =>
                    {
                        return Some(Head::Disk);
                    }
                    // Also a disk entry Windows matched by its short name, which the
                    // package entry need not match.
                    Ordering::Equal => {
                        self.cursor.disk += 1;
                        continue;
                    }
                    Ordering::Less => {}
                }
            }
            if self.matches(entry.name()) {
                return Some(Head::Package);
            }
            self.cursor.package += 1;
        }
    }

    fn matches(&self, name: Name<'_>) -> bool {
        if self.expression.matches_all() {
            return true;
        }
        let mut units = [0_u16; MAX_COMPONENT_UNITS];
        let length = name.len().min(units.len());
        let buffer = units.get_mut(..length).unwrap_or_default();
        for (slot, unit) in buffer.iter_mut().zip(name.units()) {
            *slot = unit;
        }
        self.expression.matches(buffer)
    }

    /// Consumes the item [`Self::peek`] returned.
    pub fn advance(&mut self) {
        match self.head.take() {
            Some(Head::Dot) => self.cursor.dots += 1,
            Some(Head::Disk) => {
                let listed = self.disk.after_dots(self.cursor.disk);
                self.cursor.disk += 1;
                // A later merged call goes on after this name, past the package entries an
                // on-disk view skipped or the package directory it stood for.
                if let Some(listed) = listed {
                    while self
                        .directory
                        .get(self.cursor.package)
                        .is_some_and(|entry| {
                            entry.name().cmp_ignore_case(listed.name()) != Ordering::Greater
                        })
                    {
                        self.cursor.package += 1;
                    }
                }
            }
            Some(Head::Package) => self.cursor.package += 1,
            None => {}
        }
    }

    /// The failure of a query call that produced nothing: [`Error::NoSuchFile`] for the first
    /// call that got its listing, also when that call restarts, and [`Error::NoMoreFiles`]
    /// for every later one, after a restart too.
    #[must_use]
    pub fn exhausted(&self) -> Error {
        if self.query == Query::First {
            Error::NoSuchFile
        } else {
            Error::NoMoreFiles
        }
    }
}
