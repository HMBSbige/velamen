use std::cell::{Cell, RefCell};
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::rc::Rc;

use velamen_format::{
    BuildError, ContentError, ContentVerifier, DATA_ALIGNMENT, IncompleteContents, Index,
    InputEntry, InputKind, Layout, MAX_FILE_LEN, PlacementError, WriteError,
};

use crate::common::{
    DIGEST, build, dir, entry, entry_field, file, parse, reseal, sample, to_usize,
};

/// Keeps the first `keep` bytes and only counts the rest, so multi-GiB packages need no
/// memory or disk.
struct SparseSink {
    kept: Vec<u8>,
    keep: u64,
    position: u64,
    len: u64,
}

impl SparseSink {
    fn at(position: u64, keep: u64) -> Self {
        Self {
            kept: Vec::new(),
            keep,
            position,
            len: position,
        }
    }
}

impl Write for SparseSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let end = self.position + buf.len() as u64;
        if self.position < self.keep {
            let start = to_usize(self.position);
            let stop = to_usize(end.min(self.keep));
            if self.kept.len() < stop {
                self.kept.resize(stop, 0);
            }
            self.kept[start..stop].copy_from_slice(&buf[..stop - start]);
        }
        self.position = end;
        self.len = self.len.max(end);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Seek for SparseSink {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.position = match pos {
            SeekFrom::Start(offset) => offset,
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta).unwrap(),
            SeekFrom::End(delta) => self.len.checked_add_signed(delta).unwrap(),
        };
        Ok(self.position)
    }
}

struct Generated {
    remaining: u64,
    state: u64,
    calls: u64,
    largest_request: Rc<Cell<usize>>,
    hasher: Rc<RefCell<blake3::Hasher>>,
}

impl Read for Generated {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.calls += 1;
        self.largest_request
            .set(self.largest_request.get().max(buf.len()));
        if self.calls.is_multiple_of(97) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let limit = [buf.len(), 1, 4093, 65_536][to_usize(self.calls % 4)].min(buf.len());
        let n = to_usize(self.remaining).min(limit);
        for chunk in buf[..n].chunks_mut(8) {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            chunk.copy_from_slice(&self.state.to_le_bytes()[..chunk.len()]);
        }
        self.hasher.borrow_mut().update(&buf[..n]);
        self.remaining -= n as u64;
        Ok(n)
    }
}

fn big_file(path: &str, size: u64) -> InputEntry {
    let (mut entry, _) = file(path, b"");
    entry.kind = InputKind::File {
        size,
        module: false,
        dll_flag_added: false,
    };
    entry
}

#[test]
fn large_files_stream_through_a_fixed_buffer() {
    // Large enough that buffering a file would be obvious, small enough for debug builds.
    const SIZE: u64 = (256 << 20) + 12_345;
    let (small, small_data) = file("small.txt", b"small");
    let inputs = [dir("d").0, big_file(r"d\large.bin", SIZE), small];
    let layout = Layout::new(&inputs).unwrap();
    let largest_request = Rc::new(Cell::new(0));
    let hasher = Rc::new(RefCell::new(blake3::Hasher::new()));
    let mut sink = SparseSink::at(0, DATA_ALIGNMENT);
    layout
        .write(&mut sink, |input| -> io::Result<Box<dyn Read>> {
            Ok(match input {
                1 => Box::new(Generated {
                    remaining: SIZE,
                    state: 0x9E37_79B9_7F4A_7C15,
                    calls: 0,
                    largest_request: Rc::clone(&largest_request),
                    hasher: Rc::clone(&hasher),
                }),
                2 => Box::new(Cursor::new(small_data.clone())),
                _ => unreachable!("directories have no data"),
            })
        })
        .unwrap();

    assert_eq!(sink.len, layout.package_len());
    assert_eq!(sink.position, layout.package_len());
    assert!(largest_request.get() <= 64 * 1024);
    let index = Index::parse(&sink.kept).unwrap();
    assert_eq!(index.header().package_len(), layout.package_len());
    let large = entry(&index, r"D\LARGE.BIN");
    let expected: [u8; 32] = hasher.borrow().finalize().into();
    assert_eq!(large.size(), SIZE);
    assert_eq!(large.digest(), Some(expected));
    // Breadth-first order puts the root's file before the directory's.
    let small = entry(&index, "small.txt");
    let small_range = small.data_range().unwrap();
    assert_eq!(small_range.start, index.header().data_start());
    let range = large.data_range().unwrap();
    assert_eq!(
        range.start,
        small_range.end.next_multiple_of(DATA_ALIGNMENT)
    );
    assert_eq!(
        layout.package_len(),
        range.end.next_multiple_of(DATA_ALIGNMENT)
    );
}

#[test]
fn sources_must_match_their_declared_size() {
    let inputs = [big_file("a", 10)];
    let layout = Layout::new(&inputs).unwrap();
    let write = |data: &'static [u8]| layout.write(&mut Cursor::new(Vec::new()), |_| Ok(data));
    assert!(matches!(
        write(b"short"),
        Err(WriteError::SourceTooShort {
            input: 0,
            expected: 10,
            actual: 5
        })
    ));
    assert!(matches!(
        write(b"much too long"),
        Err(WriteError::SourceTooLong {
            input: 0,
            expected: 10
        })
    ));
    assert!(write(b"just right").is_ok());

    let failed = layout.write(&mut Cursor::new(Vec::new()), |_| {
        Err::<&[u8], _>(io::Error::other("denied"))
    });
    assert!(matches!(failed, Err(WriteError::Source { input: 0, .. })));
}

#[test]
fn empty_files_must_be_empty_too() {
    let inputs = [big_file("empty", 0)];
    let layout = Layout::new(&inputs).unwrap();
    let result = layout.write(&mut Cursor::new(Vec::new()), |_| Ok(&b"x"[..]));
    assert!(matches!(
        result,
        Err(WriteError::SourceTooLong {
            input: 0,
            expected: 0
        })
    ));
}

#[test]
fn the_package_must_start_aligned_and_end_below_4_gib() {
    let inputs = [big_file("a", 1)];
    let layout = Layout::new(&inputs).unwrap();
    let len = layout.package_len();
    let open = |_: usize| -> io::Result<&'static [u8]> { Ok(b"x") };

    let mut misaligned = SparseSink::at(0x1000, 0);
    assert!(matches!(
        layout.write(&mut misaligned, open),
        Err(WriteError::Placement(PlacementError::Misaligned {
            offset: 0x1000
        }))
    ));
    let mut too_late = SparseSink::at(MAX_FILE_LEN - len, 0);
    assert!(matches!(
        layout.write(&mut too_late, open),
        Err(WriteError::Placement(PlacementError::TooLarge))
    ));
    let mut last_fit = SparseSink::at(MAX_FILE_LEN - len - DATA_ALIGNMENT, 0);
    layout.write(&mut last_fit, open).unwrap();
    assert_eq!(last_fit.len, MAX_FILE_LEN - DATA_ALIGNMENT);
}

#[test]
fn layout_enforces_the_4_gib_limit_from_sizes_alone() {
    let too_large = |sizes: &[u64]| {
        let inputs: Vec<InputEntry> = sizes
            .iter()
            .enumerate()
            .map(|(i, &size)| big_file(&format!("f{i}"), size))
            .collect();
        Layout::new(&inputs).map(|layout| layout.package_len())
    };
    assert_eq!(too_large(&[u64::MAX]), Err(BuildError::TooLarge));
    assert_eq!(too_large(&[u64::from(u32::MAX)]), Err(BuildError::TooLarge));
    assert_eq!(too_large(&[1 << 31, 1 << 31]), Err(BuildError::TooLarge));
    // The largest single file that fits: one 64 KiB slot goes to header and index.
    let largest = MAX_FILE_LEN - 2 * DATA_ALIGNMENT;
    assert_eq!(too_large(&[largest]), Ok(MAX_FILE_LEN - DATA_ALIGNMENT));
    assert_eq!(
        too_large(&[largest + DATA_ALIGNMENT]),
        Err(BuildError::TooLarge)
    );
}

fn verify_in_pieces(bytes: &[u8], piece: usize) -> Vec<ContentError> {
    let index = Index::parse(bytes).unwrap();
    let header = index.header();
    let mut verifier = ContentVerifier::new(index);
    assert_eq!(
        verifier.remaining(),
        header.package_len() - header.index_end()
    );
    let rest = &bytes[to_usize(header.index_end())..];
    for chunk in rest.chunks(piece) {
        verifier.update(chunk);
    }
    assert_eq!(verifier.remaining(), 0);
    verifier.finish().unwrap()
}

#[test]
fn contents_checked_in_pieces_report_every_problem_in_package_order() {
    let mut bytes = build(&sample());
    let index = Index::parse(&bytes).unwrap();
    let index_end = index.header().index_end();
    let empty = entry(&index, "empty.txt").id();
    let changed = entry(&index, r"data\主题.json");
    let changed_data = changed.data_range().unwrap();
    let padded = entry(&index, r"data\Sub\big.bin").data_range().unwrap();
    let changed = changed.id();
    // Slots follow ids, so the empty file comes before the changed one and both before
    // big.bin's padding.
    assert!(empty < changed && changed_data.end < padded.start);

    bytes[to_usize(index_end) + 1] = 1;
    bytes[to_usize(changed_data.start) + 2] ^= 1;
    // Only the first non-zero byte of a padding run is reported.
    bytes[to_usize(padded.end) + 5] = 2;
    bytes[to_usize(padded.end) + 9] = 3;
    // An empty file must record the digest of no data.
    bytes[entry_field(empty, DIGEST)] ^= 1;
    reseal(&mut bytes);
    let expected = [
        ContentError::NonZeroPadding {
            offset: index_end + 1,
        },
        ContentError::DigestMismatch { id: empty },
        ContentError::DigestMismatch { id: changed },
        ContentError::NonZeroPadding {
            offset: padded.end + 5,
        },
    ];

    assert_eq!(parse(&bytes).verify_contents(), expected);
    for piece in [1, 3, 4093, 0x1_0000, 0x1_0001, bytes.len()] {
        assert_eq!(
            verify_in_pieces(&bytes, piece),
            expected,
            "pieces of {piece}"
        );
    }
    let mut followed = bytes.clone();
    followed.extend_from_slice(b"certificates");
    assert_eq!(verify_in_pieces(&followed, 0x1_0000), expected);
}

fn finish_at(bytes: &[u8], end: usize) -> Result<Vec<ContentError>, IncompleteContents> {
    let index = Index::parse(bytes).unwrap();
    let mut verifier = ContentVerifier::new(index);
    verifier.update(&bytes[to_usize(index.header().index_end())..end]);
    assert_eq!(
        verifier.remaining(),
        index.header().package_len() - end as u64
    );
    verifier.finish()
}

fn ended_at(bytes: &[u8], end: usize) -> IncompleteContents {
    IncompleteContents {
        offset: end as u64,
        package_len: bytes.len() as u64,
    }
}

#[test]
fn contents_that_end_early_are_incomplete_not_checked() {
    let mut bytes = build(&sample());
    let index = Index::parse(&bytes).unwrap();
    let index_end = to_usize(index.header().index_end());
    let big = entry(&index, r"data\Sub\big.bin").data_range().unwrap();
    let middle = to_usize(big.start) + 1000;
    let len = bytes.len();
    // A problem before every cut does not make the check complete.
    bytes[index_end + 1] = 1;

    for end in [index_end, index_end + 2, middle, len - 1] {
        assert_eq!(
            finish_at(&bytes, end),
            Err(ended_at(&bytes, end)),
            "{end:#x}"
        );
    }
    assert_eq!(
        finish_at(&bytes, len),
        Ok(vec![ContentError::NonZeroPadding {
            offset: index_end as u64 + 1
        }])
    );
}

#[test]
fn a_package_missing_only_its_last_padding_byte_is_incomplete() {
    let bytes = build(&[file("a.txt", b"short")]);
    let index = Index::parse(&bytes).unwrap();
    let data = entry(&index, "a.txt").data_range().unwrap();
    let len = bytes.len();
    assert!(to_usize(data.end) < len - 1);
    assert_eq!(finish_at(&bytes, len - 1), Err(ended_at(&bytes, len - 1)));
    assert_eq!(
        finish_at(&bytes, to_usize(data.end)),
        Err(ended_at(&bytes, to_usize(data.end)))
    );
    assert_eq!(finish_at(&bytes, len), Ok(Vec::new()));
}

#[test]
fn a_package_of_empty_entries_is_checked_once_its_padding_arrives() {
    let mut bytes = build(&[dir("d"), file("d/none", b""), file("zero", b"")]);
    let index = Index::parse(&bytes).unwrap();
    let header = index.header();
    let (index_end, len) = (to_usize(header.index_end()), bytes.len());
    assert_eq!(header.data_start(), header.package_len());
    assert!(index_end < len);
    for end in [index_end, len - 1] {
        assert_eq!(
            finish_at(&bytes, end),
            Err(ended_at(&bytes, end)),
            "{end:#x}"
        );
    }
    assert_eq!(finish_at(&bytes, len), Ok(Vec::new()));

    // Their digests are checked too, but only in a complete check.
    let zero = entry(&index, "zero").id();
    bytes[entry_field(zero, DIGEST)] ^= 1;
    reseal(&mut bytes);
    assert_eq!(finish_at(&bytes, len - 1), Err(ended_at(&bytes, len - 1)));
    assert_eq!(
        finish_at(&bytes, len),
        Ok(vec![ContentError::DigestMismatch { id: zero }])
    );
}
