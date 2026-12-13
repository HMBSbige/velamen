use std::fmt;

use crate::case::{eq_ignore_case, upcase};
use crate::full_path::{FullPath, Namespace, split_components};

/// A directory on a drive or a UNC share; paths are matched against it component by component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualRoot {
    directory: FullPath,
    /// Other names of the directory's components, by component index; see [`Self::add_alias`].
    aliases: Vec<(usize, Box<[u16]>)>,
}

/// Why a directory cannot be a [`VirtualRoot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootError {
    /// The directory is a device or named pipe path, not on a drive or a UNC share.
    NotFileSystem,
    /// The UNC directory lacks a server or a share name.
    IncompleteShare,
    /// An alias lies on another volume or has another number of components than the root.
    AliasMismatch,
}

impl fmt::Display for RootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotFileSystem => "virtual root is not a directory on a drive or a UNC share",
            Self::IncompleteShare => "virtual root lacks a UNC server or share name",
            Self::AliasMismatch => "alias does not spell the virtual root component by component",
        })
    }
}

impl std::error::Error for RootError {}

/// Where a resolved path lies relative to a [`VirtualRoot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement<'a> {
    /// The path is the root or lies under it.
    Inside(RootRelative<'a>),
    /// The path is on a drive or a UNC share but outside the root, including any UNC path
    /// under a drive root and any drive path under a UNC root.
    Outside,
    /// A device or named pipe path, which is left to Windows.
    Foreign,
}

/// The part of a path below a [`VirtualRoot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootRelative<'a> {
    path: &'a FullPath,
    units: &'a [u16],
    trailing_separator: bool,
    /// Where the root's spelling ends in the path, before the separator that follows it.
    root_end: usize,
    aliased: bool,
}

impl<'a> RootRelative<'a> {
    /// The components below the root, separated by backslashes; empty for the root itself.
    #[must_use]
    pub fn as_units(&self) -> &'a [u16] {
        self.units
    }

    /// The components below the root, in order.
    pub fn components(&self) -> impl Iterator<Item = &'a [u16]> + use<'a> {
        split_components(self.units)
    }

    /// Whether the path ended with a separator.
    #[must_use]
    pub fn has_trailing_separator(&self) -> bool {
        self.trailing_separator
    }

    /// Whether the path names a component of the root by an alias rather than as the root
    /// writes it, case aside.
    #[must_use]
    pub fn uses_alias(&self) -> bool {
        self.aliased
    }

    /// The root as the path spells it, in the path's form.
    #[must_use]
    pub fn spelled_root(&self) -> FullPath {
        self.path.prefix(self.root_end)
    }
}

impl VirtualRoot {
    /// Uses `directory` as the root. A trailing separator is ignored.
    ///
    /// # Errors
    ///
    /// Returns [`RootError`] unless `directory` is in [`Namespace::Drive`], or in
    /// [`Namespace::Unc`] with both a server and a share name.
    pub fn new(directory: FullPath) -> Result<Self, RootError> {
        match directory.namespace() {
            Namespace::Drive => {}
            Namespace::Unc => match directory.unc_share() {
                Some((server, share)) if !server.is_empty() && !share.is_empty() => {}
                _ => return Err(RootError::IncompleteShare),
            },
            Namespace::NamedPipe | Namespace::Device => return Err(RootError::NotFileSystem),
        }
        Ok(Self {
            directory,
            aliases: Vec::new(),
        })
    }

    /// Also places paths that spell components of the root as `alias` does: another spelling of
    /// the same directory that only I/O can find, such as its 8.3 short form. Each component may
    /// then be written either way, as Windows accepts any mix.
    ///
    /// # Errors
    ///
    /// [`RootError::AliasMismatch`] unless `alias` is on the root's drive or share and has as many
    /// components.
    pub fn add_alias(&mut self, alias: &FullPath) -> Result<(), RootError> {
        if !self.same_volume(alias)
            || alias.components().count() != self.directory.components().count()
        {
            return Err(RootError::AliasMismatch);
        }
        for (index, (own, other)) in self
            .directory
            .components()
            .zip(alias.components())
            .enumerate()
        {
            if !self.spells(index, own, other) {
                self.aliases.push((index, other.into()));
            }
        }
        Ok(())
    }

    /// The root directory.
    #[must_use]
    pub fn directory(&self) -> &FullPath {
        &self.directory
    }

    /// Places `path` relative to the root, comparing the drive, the UNC server and share and each
    /// component with [`eq_ignore_case`]. Names are compared as written or as an alias spells
    /// them: a mapped drive and its UNC path, or two names of one server, are different roots, as
    /// only I/O finds them equal.
    #[must_use]
    pub fn place<'a>(&self, path: &'a FullPath) -> Placement<'a> {
        if !matches!(path.namespace(), Namespace::Drive | Namespace::Unc) {
            return Placement::Foreign;
        }
        if !self.same_volume(path) {
            return Placement::Outside;
        }
        let (start, end, trailing_separator) = path.body();
        let mut components = path.components();
        let mut next = start;
        let mut aliased = false;
        for (index, expected) in self.directory.components().enumerate() {
            match components.next() {
                Some(actual) if self.spells(index, expected, actual) => {
                    aliased |= !eq_ignore_case(expected, actual);
                    next += actual.len() + 1;
                }
                _ => return Placement::Outside,
            }
        }
        Placement::Inside(RootRelative {
            path,
            units: path.as_units().get(next.min(end)..end).unwrap_or_default(),
            trailing_separator,
            root_end: if next > start { next - 1 } else { start },
            aliased,
        })
    }

    fn spells(&self, index: usize, expected: &[u16], actual: &[u16]) -> bool {
        eq_ignore_case(expected, actual)
            || self
                .aliases
                .iter()
                .any(|(at, alias)| *at == index && eq_ignore_case(alias, actual))
    }

    /// Server and SMB share names are case-insensitive, so the file-name ignore-case rule does not
    /// merge shares that Windows keeps apart.
    fn same_volume(&self, path: &FullPath) -> bool {
        match (self.directory.namespace(), path.namespace()) {
            (Namespace::Drive, Namespace::Drive) => matches!(
                (self.directory.drive(), path.drive()),
                (Some(a), Some(b)) if upcase(a) == upcase(b)
            ),
            (Namespace::Unc, Namespace::Unc) => matches!(
                (self.directory.unc_share(), path.unc_share()),
                (Some((server, share)), Some((other_server, other_share)))
                    if eq_ignore_case(server, other_server) && eq_ignore_case(share, other_share)
            ),
            _ => false,
        }
    }
}
