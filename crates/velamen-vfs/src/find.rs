use velamen_format::{Directory, Entry};
use velamen_path::units::DOT;
use velamen_path::{CurrentDirectories, full_path};

use crate::pattern::Expression;
use crate::status::Error;
use crate::vfs::{Resolution, Target, Verdict, Vfs};

/// The directory a package search enumerates.
#[derive(Debug, Clone, Copy)]
pub enum SearchDirectory<'a> {
    /// The virtual root, always merged with its disk listing.
    Root(Directory<'a>),
    /// A package directory, merged when the disk has a directory at the same path.
    Directory(Entry<'a>),
}

/// A `FindFirstFile[Ex]` search owned by the package.
#[derive(Debug, Clone)]
pub struct Search<'a> {
    /// Where the search runs.
    pub directory: SearchDirectory<'a>,
    /// The translated filter; pass it to [`crate::Enumeration::begin_with`].
    pub expression: Expression,
}

impl<'a> Vfs<'a> {
    /// Plans `FindFirstFileExW(path)` as `KernelBase` does: resolve the path, open its
    /// parent directory, then query it with the translated last component. Errors come in
    /// `KernelBase` order; a path ending with a separator is [`Error::NoSuchFile`]. A
    /// missing parent is a missing path, also when only its last component is missing.
    #[must_use]
    pub fn find(&self, path: &[u16], dirs: &impl CurrentDirectories) -> Resolution<'a, Search<'a>> {
        let Ok(full) = full_path(path, dirs) else {
            return Verdict::PassThrough.into();
        };
        let last = full
            .components()
            .last()
            .filter(|_| !full.has_trailing_separator());
        let directory = match (last, full.parent()) {
            (Some(_), Some(parent)) => self.resolve_full(&parent),
            _ => self.resolve_full(&full),
        };
        let path_ends_with_dot = path.last() == Some(&DOT);
        let directory = match directory {
            Resolution::Missed(miss) => return Resolution::Missed(miss.as_directory()),
            Resolution::Decided(verdict) => verdict,
        };
        directory
            .and_then(|target| {
                let directory = match target {
                    Target::Root(directory) => SearchDirectory::Root(directory),
                    Target::Directory(entry) => SearchDirectory::Directory(entry),
                    Target::File(_) => return Verdict::Fail(Error::NotADirectory),
                    Target::Attribute(_, attribute) => {
                        return Verdict::Fail(attribute.query_error());
                    }
                };
                let Some(pattern) = last else {
                    return Verdict::Fail(Error::NoSuchFile);
                };
                Expression::win32(pattern, path_ends_with_dot)
                    .map(|expression| Search {
                        directory,
                        expression,
                    })
                    .into()
            })
            .into()
    }
}
