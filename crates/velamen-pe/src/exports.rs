use std::cmp::Ordering;
use std::ffi::CStr;

use crate::error::{ErrorKind, PeError, Result, Structure};
use crate::headers::{DataDirectory, DirectoryIndex};
use crate::image::{Mapping, PeFile};
use crate::view::{View, offset, table_len};

const WHAT: Structure = Structure::Exports;

/// Where an export leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportTarget<'a> {
    /// Code or data at this RVA.
    Rva(u32),
    /// Another module's export, named by a forwarder string such as `NTDLL.RtlAllocateHeap`.
    Forwarder(Forwarder<'a>),
}

/// A forwarder string split into module and symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Forwarder<'a> {
    /// The whole string.
    pub raw: &'a CStr,
    /// The module name before the last dot, without an extension.
    pub module: &'a [u8],
    /// The symbol after the last dot.
    pub symbol: ForwardedSymbol<'a>,
}

/// The symbol part of a forwarder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardedSymbol<'a> {
    /// `module.name`.
    Name(&'a [u8]),
    /// `module.#ordinal`.
    Ordinal(u16),
}

impl<'a> Forwarder<'a> {
    /// Splits a forwarder string at its last dot, as Wine does, since symbols never contain dots;
    /// `None` when the module or symbol is empty or the ordinal is malformed.
    #[must_use]
    pub fn parse(raw: &'a CStr) -> Option<Self> {
        let bytes = raw.to_bytes();
        let dot = bytes.iter().rposition(|&b| b == b'.')?;
        let (module, symbol) = (bytes.get(..dot)?, bytes.get(dot + 1..)?);
        let symbol = match symbol.strip_prefix(b"#") {
            Some(digits) => {
                if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                    return None;
                }
                ForwardedSymbol::Ordinal(std::str::from_utf8(digits).ok()?.parse().ok()?)
            }
            None => ForwardedSymbol::Name(symbol),
        };
        (!module.is_empty() && symbol != ForwardedSymbol::Name(b"")).then_some(Self {
            raw,
            module,
            symbol,
        })
    }
}

/// An export reached through the name table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamedExport<'a> {
    /// The exported name.
    pub name: &'a CStr,
    /// The biased ordinal (`Base` plus the index into the address table).
    pub ordinal: u32,
    /// Where it leads.
    pub target: ExportTarget<'a>,
}

/// `IMAGE_EXPORT_DIRECTORY` and its three tables.
#[derive(Debug, Clone, Copy)]
pub struct ExportDirectory<'a> {
    map: Mapping<'a>,
    directory: DataDirectory,
    /// `TimeDateStamp`.
    pub time_date_stamp: u32,
    /// `MajorVersion`, `MinorVersion`.
    pub version: (u16, u16),
    /// The module name the linker recorded, or `None` when `Name` is zero.
    pub name: Option<&'a CStr>,
    /// `Base`: the ordinal of the first address table entry.
    pub ordinal_base: u32,
    functions: &'a [u8],
    names: &'a [u8],
    name_ordinals: &'a [u8],
}

impl<'a> PeFile<'a> {
    /// The export directory, or `None` when the image exports nothing.
    ///
    /// # Errors
    ///
    /// Returns an error when the directory or any of its tables is not in the file; the table
    /// lengths come from the stored counts, so an inflated count is reported here.
    pub fn exports(&self) -> Result<Option<ExportDirectory<'a>>> {
        let Some(directory) = self.directory(DirectoryIndex::Export) else {
            return Ok(None);
        };
        let map = self.mapping();
        let view = map.view(directory.virtual_address, WHAT)?.sub(0, 40)?;
        let table = |rva_at: usize, count: u32, element: usize| -> Result<&'a [u8]> {
            if count == 0 {
                return Ok(&[]);
            }
            map.slice(view.u32(rva_at)?, table_len(count, element, WHAT)?, WHAT)
        };
        let function_count = view.u32(20)?;
        let name_count = view.u32(24)?;
        let name_rva = view.u32(12)?;
        Ok(Some(ExportDirectory {
            map,
            directory,
            time_date_stamp: view.u32(4)?,
            version: (view.u16(8)?, view.u16(10)?),
            name: if name_rva == 0 {
                None
            } else {
                Some(map.view(name_rva, WHAT)?.cstr(0)?)
            },
            ordinal_base: view.u32(16)?,
            functions: table(28, function_count, 4)?,
            names: table(32, name_count, 4)?,
            name_ordinals: table(36, name_count, 2)?,
        }))
    }
}

impl<'a> ExportDirectory<'a> {
    /// `NumberOfFunctions`: entries in the address table, including unused ones.
    const fn function_count(&self) -> usize {
        self.functions.len() / 4
    }

    /// `NumberOfNames`.
    const fn name_count(&self) -> usize {
        self.names.len() / 4
    }

    /// The export at an address table index, or `None` for an unused (zero) slot.
    ///
    /// # Errors
    ///
    /// Returns an error when the index is past the table or a forwarder string is not in the
    /// file or not NUL-terminated.
    pub fn by_index(&self, index: u32) -> Result<Option<ExportTarget<'a>>> {
        let at = offset(index)
            .checked_mul(4)
            .ok_or(PeError::new(WHAT, ErrorKind::Overflow))?;
        let rva = View::new(self.functions, WHAT)
            .u32(at)
            .map_err(|_| PeError::new(WHAT, ErrorKind::IndexOutOfRange(index)))?;
        if rva == 0 {
            return Ok(None);
        }
        if !self.directory.contains(rva) {
            return Ok(Some(ExportTarget::Rva(rva)));
        }
        let raw = self.map.view(rva, WHAT)?.cstr(0)?;
        Forwarder::parse(raw)
            .map(|f| Some(ExportTarget::Forwarder(f)))
            .ok_or(PeError::new(WHAT, ErrorKind::InvalidValue(rva.into())))
    }

    /// The export with a biased ordinal, or `None` when the ordinal is outside the table or
    /// its slot is unused.
    ///
    /// # Errors
    ///
    /// Returns an error when a forwarder string is malformed.
    pub fn by_ordinal(&self, ordinal: u32) -> Result<Option<ExportTarget<'a>>> {
        match ordinal.checked_sub(self.ordinal_base) {
            Some(index) if offset(index) < self.function_count() => self.by_index(index),
            _ => Ok(None),
        }
    }

    /// The export with this name, found as [`search_export_names`] finds it.
    ///
    /// # Errors
    ///
    /// Returns an error when a name or ordinal entry visited by the search is malformed.
    pub fn by_name(&self, name: &[u8]) -> Result<Option<NamedExport<'a>>> {
        search_export_names(self.name_count(), name, |index| self.name_at(index))?
            .map(|(index, candidate)| self.named(index, candidate))
            .transpose()
    }

    /// The export a static import of `name` with `hint` binds to. The loader compares the name
    /// at the hint first and takes it when it matches; otherwise it searches as
    /// [`search_export_names`] does, but only the names before the hint's when `name` sorts
    /// before it, or only those after it. With a hint past the table, it searches every name
    /// (measured on build 26300 for every hint into every order of up to five names, and into
    /// tables of up to ten names with duplicates).
    ///
    /// # Errors
    ///
    /// Returns an error when a name or ordinal entry the lookup visits is malformed.
    pub fn by_import(&self, hint: u16, name: &[u8]) -> Result<Option<NamedExport<'a>>> {
        let count = self.name_count();
        let index = usize::from(hint);
        let range = if index < count {
            let candidate = self.name_at(index)?;
            match name.cmp(candidate.to_bytes()) {
                Ordering::Equal => return self.named(index, candidate).map(Some),
                Ordering::Less => 0..index,
                Ordering::Greater => index + 1..count,
            }
        } else {
            0..count
        };
        // The search compares the same entries in any part of the table as in a table of its own.
        search_export_names(range.len(), name, |i| self.name_at(range.start + i))?
            .map(|(i, candidate)| self.named(range.start + i, candidate))
            .transpose()
    }

    /// The name table in stored order.
    pub fn names(&self) -> impl ExactSizeIterator<Item = Result<NamedExport<'a>>> + '_ {
        (0..self.name_count()).map(|i| self.named(i, self.name_at(i)?))
    }

    fn name_at(&self, index: usize) -> Result<&'a CStr> {
        let rva = View::new(self.names, WHAT).u32(index * 4)?;
        self.map.view(rva, WHAT)?.cstr(0)
    }

    fn named(&self, index: usize, name: &'a CStr) -> Result<NamedExport<'a>> {
        let slot = View::new(self.name_ordinals, WHAT).u16(index * 2)?;
        let target = self
            .by_index(slot.into())?
            .ok_or(PeError::new(WHAT, ErrorKind::IndexOutOfRange(slot.into())))?;
        let ordinal = self
            .ordinal_base
            .checked_add(slot.into())
            .ok_or(PeError::new(WHAT, ErrorKind::Overflow))?;
        Ok(NamedExport {
            name,
            ordinal,
            target,
        })
    }
}

/// The index and name of `name` in an export name table of `count` entries that `name_at`
/// reads, found by the binary search the loader does: each step compares the lower middle of
/// the remaining entries, so a table that is not sorted by byte value misses the names
/// `GetProcAddress` misses (measured on build 26300 for every order of up to six names).
///
/// # Errors
///
/// The first error of `name_at`, which reads only the entries the search visits.
pub fn search_export_names<'a, E>(
    count: usize,
    name: &[u8],
    mut name_at: impl FnMut(usize) -> std::result::Result<&'a CStr, E>,
) -> std::result::Result<Option<(usize, &'a CStr)>, E> {
    let (mut low, mut high) = (0, count);
    while low < high {
        // The loader keeps an inclusive upper bound, `high - 1` here.
        let mid = low + (high - 1 - low) / 2;
        let candidate = name_at(mid)?;
        match candidate.to_bytes().cmp(name) {
            Ordering::Less => low = mid + 1,
            Ordering::Greater => high = mid,
            Ordering::Equal => return Ok(Some((mid, candidate))),
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &CStr) -> Option<(&[u8], ForwardedSymbol<'_>)> {
        Forwarder::parse(s).map(|f| (f.module, f.symbol))
    }

    #[test]
    fn forwarders_split_at_the_last_dot() {
        assert_eq!(
            parse(c"NTDLL.RtlAllocateHeap"),
            Some((&b"NTDLL"[..], ForwardedSymbol::Name(b"RtlAllocateHeap")))
        );
        assert_eq!(
            parse(c"api-ms-win-core-file-l1-1-0.CreateFileW"),
            Some((
                &b"api-ms-win-core-file-l1-1-0"[..],
                ForwardedSymbol::Name(b"CreateFileW")
            ))
        );
        assert_eq!(
            parse(c"my.module.#12"),
            Some((&b"my.module"[..], ForwardedSymbol::Ordinal(12)))
        );
    }

    #[test]
    fn malformed_forwarders_are_rejected() {
        for raw in [c"NoDot", c".Name", c"M.", c"M.#", c"M.#1x", c"M.#70000"] {
            assert_eq!(Forwarder::parse(raw), None, "{raw:?}");
        }
    }

    const NAMES: [&CStr; 6] = [
        c"Alpha", c"Bravo", c"Charlie", c"Delta", c"Echo", c"Foxtrot",
    ];

    /// What `GetProcAddress` was measured to find (see [`search_export_names`]): a search with
    /// signed inclusive bounds.
    fn loader_finds(table: &[&CStr], name: &CStr) -> bool {
        let (mut low, mut high) = (0_i64, i64::try_from(table.len()).unwrap() - 1);
        while high >= low {
            let mid = (low + high) >> 1;
            match name.cmp(table[usize::try_from(mid).unwrap()]) {
                Ordering::Less => high = mid - 1,
                Ordering::Greater => low = mid + 1,
                Ordering::Equal => return true,
            }
        }
        false
    }

    fn orders(count: usize) -> Vec<Vec<usize>> {
        if count == 0 {
            return vec![Vec::new()];
        }
        let mut orders = Vec::new();
        for shorter in self::orders(count - 1) {
            for at in 0..=shorter.len() {
                let mut order = shorter.clone();
                order.insert(at, count - 1);
                orders.push(order);
            }
        }
        orders
    }

    #[test]
    fn the_search_misses_what_the_loader_misses_in_any_order() {
        for count in 0..=NAMES.len() {
            for order in orders(count) {
                let table: Vec<&CStr> = order.iter().map(|&i| NAMES[i]).collect();
                for name in &NAMES {
                    let found = search_export_names(table.len(), name.to_bytes(), |i| {
                        Ok::<_, ()>(table[i])
                    })
                    .unwrap();
                    assert_eq!(
                        found.is_some(),
                        loader_finds(&table, name),
                        "{name:?} in {table:?}"
                    );
                    if let Some((index, stored)) = found {
                        assert_eq!((table[index], stored), (*name, *name));
                    }
                }
            }
        }
    }

    #[test]
    fn a_damaged_entry_fails_only_the_searches_that_visit_it() {
        // Probes for four entries: 1, then 0 below it or 2 and 3 above it.
        let table = [Some(c"Alpha"), Some(c"Bravo"), None, Some(c"Delta")];
        let search =
            |name: &CStr| search_export_names(table.len(), name.to_bytes(), |i| table[i].ok_or(i));
        assert_eq!(search(c"Alpha"), Ok(Some((0, c"Alpha"))));
        assert_eq!(search(c"Bravo"), Ok(Some((1, c"Bravo"))));
        assert_eq!(search(c"Aardvark"), Ok(None));
        assert_eq!(search(c"Delta"), Err(2));
    }
}
