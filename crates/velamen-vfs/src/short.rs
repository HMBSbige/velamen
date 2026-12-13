use velamen_path::CurrentDirectories;
use velamen_path::units::is_separator;

use crate::vfs::{Resolution, Target, Verdict, Vfs};

impl<'a> Vfs<'a> {
    /// Plans `GetShortPathNameW(path)` for a path naming a package entry, whose components
    /// have no 8.3 names.
    ///
    /// Returns the length of the leading part of `path`, ending with a separator, that
    /// lies outside the package: the runtime shortens it with Windows, unless it is empty,
    /// and appends the rest of `path` unchanged.
    #[must_use]
    pub fn short_path(
        &self,
        path: &[u16],
        dirs: &impl CurrentDirectories,
    ) -> Resolution<'a, usize> {
        self.resolve(path, dirs).and_then(|target| match target {
            Target::File(_) | Target::Directory(_) => {
                let outside = |prefix| {
                    !matches!(
                        self.resolve(prefix, dirs),
                        Resolution::Decided(Verdict::Package(
                            Target::File(_) | Target::Directory(_)
                        ))
                    )
                };
                let split = path
                    .iter()
                    .enumerate()
                    .rev()
                    .find(|&(index, &unit)| {
                        is_separator(unit) && outside(path.get(..=index).unwrap_or_default())
                    })
                    .map_or(0, |(index, _)| index + 1);
                Verdict::Package(split)
            }
            Target::Root(_) => Verdict::PassThrough,
            Target::Attribute(_, attribute) => Verdict::Fail(attribute.query_error()),
        })
    }
}
