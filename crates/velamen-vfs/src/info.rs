use velamen_format::{DATA_ALIGNMENT, Entry, EntryKind, attributes};

/// NTFS keeps a sequence number in the high 16 bits of file references that rarely
/// reaches this value, so package indexes are unlikely, not guaranteed, to differ from
/// disk files'.
const FILE_INDEX_TAG: u64 = 0xFFFF << 48;

/// What metadata queries and directory enumeration report for a package entry. Times are
/// `FILETIME` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryInfo {
    /// The stored attributes, plus [`attributes::READONLY`] for files.
    pub attributes: u32,
    /// Creation time of the input file.
    pub creation_time: u64,
    /// Equal to the last write time.
    pub last_access_time: u64,
    /// Last write time of the input file.
    pub last_write_time: u64,
    /// Equal to the last write time.
    pub change_time: u64,
    /// File size in bytes; zero for directories.
    pub size: u64,
    /// The size rounded up to [`DATA_ALIGNMENT`].
    pub allocation_size: u64,
    /// Stable within one product and distinct for every entry.
    pub file_index: u64,
    /// Always 1.
    pub number_of_links: u32,
    /// Whether the entry is a directory.
    pub directory: bool,
}

impl EntryInfo {
    /// The metadata of `entry`.
    #[must_use]
    pub fn of(entry: &Entry<'_>) -> Self {
        let directory = entry.kind() == EntryKind::Directory;
        let kind_bit = if directory {
            attributes::DIRECTORY
        } else {
            attributes::READONLY
        };
        let size = entry.size();
        Self {
            attributes: entry.attributes() | kind_bit,
            creation_time: entry.creation_time(),
            last_access_time: entry.last_write_time(),
            last_write_time: entry.last_write_time(),
            change_time: entry.last_write_time(),
            size,
            // A parsed index keeps every slot below 4 GiB, so the fallback is unreachable.
            allocation_size: size
                .checked_next_multiple_of(DATA_ALIGNMENT)
                .unwrap_or(u64::MAX),
            file_index: FILE_INDEX_TAG | u64::from(entry.id()),
            number_of_links: 1,
            directory,
        }
    }

    /// The id of the entry whose [`Self::file_index`] is `file_index`, which the entry table
    /// may not have; `None` for an index no package entry reports.
    pub(crate) fn entry_id(file_index: u64) -> Option<u32> {
        if file_index & FILE_INDEX_TAG != FILE_INDEX_TAG {
            return None;
        }
        u32::try_from(file_index & !FILE_INDEX_TAG).ok()
    }
}
