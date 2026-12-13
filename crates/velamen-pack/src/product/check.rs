//! The written product is read back from its file in one pass of bounded pieces; the
//! package's file data is never held in memory.

use std::io::{Read, Seek, SeekFrom};
use std::ops::{ControlFlow, Range};

use velamen_format::{ContentVerifier, EntryKind, Index, InputEntry, InputKind, Lookup};
use velamen_pe::write::Checksum;
use velamen_product::{PieceKind, Placement, ProductHeaders, ProductPlan};

use super::{Mismatch, ProductFailure, locate_in, parse_index, read_index};
use crate::dotnet::bundle::{Bundle, BundleError, BundleMarker, MarkerSearch};
use crate::dotnet::{EntryBundle, read_manifest};
use crate::source::Source;

/// `bundle` is the entry's bundle as .NET recognition read it.
pub(crate) fn check_product<F: Read + Seek>(
    file: &mut F,
    entry: &[u8],
    bundle: &EntryBundle,
    plan: &ProductPlan<'_>,
    inputs: &[InputEntry],
) -> Result<(), ProductFailure> {
    let len = file.seek(SeekFrom::End(0))?;
    let planned = plan.product_len();
    if len != planned {
        return Err(Mismatch::Length { len, planned }.into());
    }
    let mut source = Source::new(file, len);
    let mut nt = Vec::new();
    let headers = locate_in(&mut source, &mut nt)?.map_err(Mismatch::Product)?;
    if let Some(inconsistency) = headers
        .inconsistencies(|offset, buf| source.read_at(offset, buf))?
        .into_iter()
        .next()
    {
        return Err(Mismatch::Inconsistent(inconsistency).into());
    }
    let ProductHeaders { pe, placement, .. } = headers;
    let package = &placement.package;
    let index_bytes = read_index(&mut source, package)?;
    let index = parse_index(&index_bytes, package.end - package.start);
    let mut expected = Expectations::new(len);
    for piece in plan.pieces(entry) {
        let (expect, what) = match piece.kind {
            PieceKind::Entry(bytes) => (Expected::Bytes(bytes), What::Original),
            PieceKind::Planned { bytes, what } => (Expected::Bytes(bytes), What::Planned(what)),
            PieceKind::Zeros(_) => (Expected::Zeros, What::Padding),
            // Checked against the checksum of the file as read.
            PieceKind::CheckSum => continue,
        };
        expected.push(piece.range(), expect, what);
    }
    let mut bundle = BundleCheck::new(bundle);
    if let Some(bundle) = &bundle {
        bundle.expect(entry, &mut expected);
    }
    expected.sort();

    let mut checksum = plan.check_sum_offset().map(Checksum::new);
    let mut contents = index.map(|index| {
        let start = package.start + index.header().index_end();
        (index, ContentVerifier::new(index), start)
    });
    let mut offset = 0;
    source.for_each_piece(0..len, |piece| {
        if let Some(checksum) = &mut checksum {
            checksum.update(piece);
        }
        expected.update(offset, piece);
        if let Ok((_, verifier, start)) = &mut contents {
            let skip = usize::try_from(start.saturating_sub(offset)).unwrap_or(usize::MAX);
            if let Some(data) = piece.get(skip..) {
                verifier.update(data);
            }
        }
        if let Some(bundle) = &mut bundle {
            bundle.search(piece);
        }
        offset += piece.len() as u64;
    })?;

    if let Some(gap) = expected.first_failure(|what| what == What::Original) {
        return Err(Mismatch::Original(gap.range.clone()).into());
    }
    if let Some(planned) = expected.first_failure(|what| matches!(what, What::Planned(_)))
        && let What::Planned(what) = planned.what
    {
        return Err(Mismatch::Planned(what).into());
    }
    if let Some(padding) = expected.first_failure(|what| what == What::Padding) {
        return Err(Mismatch::Padding(padding.range.start).into());
    }
    if let Some(checksum) = checksum
        && pe.optional_header().check_sum != checksum.finish()
    {
        return Err(Mismatch::CheckSum.into());
    }
    let (index, contents, _) = contents.map_err(Mismatch::Index)?;
    check_package(&placement, index, contents, inputs)?;
    match bundle {
        Some(bundle) => bundle.check(&mut source, &expected),
        None => Ok(()),
    }
}

fn usize_range(range: &Range<u64>) -> Option<Range<usize>> {
    Some(usize::try_from(range.start).ok()?..usize::try_from(range.end).ok()?)
}

/// What `Package::parse` and `Package::verify_contents` check, then one entry per input.
fn check_package(
    placement: &Placement,
    index: Index<'_>,
    contents: ContentVerifier<'_>,
    inputs: &[InputEntry],
) -> Result<(), Mismatch> {
    placement
        .descriptor
        .check_package(index.header())
        .map_err(Mismatch::Package)?;
    // The pass fed every byte of the package, which ends inside the file.
    let problems = contents.finish().map_err(Mismatch::Incomplete)?;
    if let Some(&error) = problems.first() {
        return Err(Mismatch::Content(error));
    }
    if index.header().entry_count() as usize != inputs.len() {
        return Err(Mismatch::EntryCount);
    }
    for input in inputs {
        let Lookup::Entry(entry) = index.find(input.path.as_units()) else {
            return Err(Mismatch::MissingEntry(input.path.clone()));
        };
        let same_kind = match input.kind {
            InputKind::File {
                size,
                module,
                dll_flag_added,
            } => {
                entry.kind() == EntryKind::File
                    && entry.size() == size
                    && entry.is_module() == module
                    && entry.dll_flag_added() == dll_flag_added
            }
            InputKind::Directory => entry.kind() == EntryKind::Directory,
        };
        let same = same_kind
            && entry.name().to_units() == input.path.components().last().unwrap_or_default()
            && entry.attributes() == input.attributes
            && entry.creation_time() == input.creation_time
            && entry.last_write_time() == input.last_write_time;
        if !same {
            return Err(Mismatch::Entry(input.path.clone()));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    /// Entry bytes kept at their offsets.
    Original,
    Planned(&'static str),
    Padding,
    /// By manifest position.
    BundleEntry(usize),
}

#[derive(Debug, Clone, Copy)]
enum Expected<'a> {
    /// As many as the range is long.
    Bytes(&'a [u8]),
    Zeros,
    /// Bytes the input does not have, so the range fails.
    Missing,
}

#[derive(Debug)]
struct Expectation<'a> {
    range: Range<u64>,
    expected: Expected<'a>,
    what: What,
    holds: bool,
}

/// Compared while the file is read in order.
#[derive(Debug)]
struct Expectations<'a> {
    /// In the order they were added, which is the order their failures are reported in.
    items: Vec<Expectation<'a>>,
    /// Item positions by range start.
    by_start: Vec<usize>,
    /// The next position in `by_start` whose range has not started.
    next: usize,
    /// Items whose range overlaps the bytes read so far and goes on.
    open: Vec<usize>,
    file_len: u64,
}

impl<'a> Expectations<'a> {
    const fn new(file_len: u64) -> Self {
        Self {
            items: Vec::new(),
            by_start: Vec::new(),
            next: 0,
            open: Vec::new(),
            file_len,
        }
    }

    /// A range that is inverted, runs past the file, or does not fit `expected` fails
    /// without being read.
    fn push(&mut self, range: Range<u64>, expected: Expected<'a>, what: What) {
        let fits = match expected {
            Expected::Bytes(bytes) => {
                range.end.checked_sub(range.start) == Some(bytes.len() as u64)
            }
            Expected::Zeros => range.start <= range.end,
            Expected::Missing => false,
        };
        let holds = fits && range.end <= self.file_len;
        self.items.push(Expectation {
            range,
            expected,
            what,
            holds,
        });
    }

    /// Call once every range is added.
    fn sort(&mut self) {
        self.by_start = self
            .items
            .iter()
            .enumerate()
            .filter_map(|(i, item)| item.holds.then_some(i))
            .collect();
        let items = &self.items;
        self.by_start
            .sort_by_key(|&i| items.get(i).map_or(u64::MAX, |item| item.range.start));
    }

    /// `offset` must follow the bytes compared before.
    fn update(&mut self, offset: u64, piece: &[u8]) {
        let end = offset + piece.len() as u64;
        while let Some(&i) = self.by_start.get(self.next)
            && self.items.get(i).is_some_and(|item| item.range.start < end)
        {
            self.open.push(i);
            self.next += 1;
        }
        for &i in &self.open {
            let Some(item) = self.items.get_mut(i) else {
                continue;
            };
            let start = item.range.start.max(offset);
            let stop = item.range.end.min(end);
            if start >= stop || !item.holds {
                continue;
            }
            // Both lie inside `piece` and inside the item's range.
            let got = usize_range(&(start - offset..stop - offset)).and_then(|r| piece.get(r));
            let want = usize_range(&(start - item.range.start..stop - item.range.start));
            item.holds = match (item.expected, got, want) {
                (Expected::Bytes(bytes), Some(got), Some(want)) => bytes.get(want) == Some(got),
                (Expected::Zeros, Some(got), _) => got.iter().all(|&byte| byte == 0),
                _ => false,
            };
        }
        let items = &self.items;
        self.open
            .retain(|&i| items.get(i).is_some_and(|item| item.range.end > end));
    }

    fn first_failure(&self, what: impl Fn(What) -> bool) -> Option<&Expectation<'a>> {
        self.items
            .iter()
            .find(|item| what(item.what) && !item.holds)
    }
}

/// The entry's single-file bundle, which the product must carry unchanged.
#[derive(Debug)]
struct BundleCheck<'b> {
    marker: BundleMarker,
    read: &'b Result<Bundle, BundleError>,
    search: ControlFlow<Option<BundleMarker>, MarkerSearch>,
}

impl<'b> BundleCheck<'b> {
    fn new(bundle: &'b EntryBundle) -> Option<Self> {
        let EntryBundle::Bundled { marker, read, .. } = bundle else {
            return None;
        };
        Some(Self {
            marker: *marker,
            read,
            search: ControlFlow::Continue(MarkerSearch::new()),
        })
    }

    fn search(&mut self, piece: &[u8]) {
        if let ControlFlow::Continue(search) = &mut self.search
            && let ControlFlow::Break(found) = search.feed(piece)
        {
            self.search = ControlFlow::Break(found);
        }
    }

    fn expect<'a>(&self, entry: &'a [u8], expected: &mut Expectations<'a>) {
        if let Ok(bundle) = self.read {
            for (position, item) in bundle.entries.iter().enumerate() {
                let range = item.stored_range();
                let bytes = usize_range(&range)
                    .and_then(|range| entry.get(range))
                    .map_or(Expected::Missing, Expected::Bytes);
                expected.push(range, bytes, What::BundleEntry(position));
            }
        }
    }

    fn check<R: Read + Seek>(
        &self,
        source: &mut Source<R>,
        expected: &Expectations<'_>,
    ) -> Result<(), ProductFailure> {
        if !matches!(self.search, ControlFlow::Break(Some(found)) if found == self.marker) {
            return Err(Mismatch::BundleMarker.into());
        }
        let len = source.len();
        if read_manifest(source, self.marker, len)? != *self.read {
            return Err(Mismatch::BundleManifest.into());
        }
        let Ok(bundle) = self.read else {
            return Ok(());
        };
        let failed = expected
            .first_failure(|what| matches!(what, What::BundleEntry(_)))
            .and_then(|item| match item.what {
                What::BundleEntry(position) => bundle.entries.get(position),
                _ => None,
            });
        match failed {
            Some(item) => Err(Mismatch::BundleEntry(item.path.clone()).into()),
            None => Ok(()),
        }
    }
}
