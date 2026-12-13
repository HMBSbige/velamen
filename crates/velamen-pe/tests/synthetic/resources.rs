use std::collections::TryReserveError;
use std::ops::Range;

use velamen_pe::ResourceLanguage::Exact;
use velamen_pe::{
    DirectoryIndex, ErrorKind, PeError, PeFile, PeHeaders, ResourceData, ResourceDirectory,
    ResourceId, ResourceKey, ResourceLanguage, ResourceName, StringRange, Structure, message_entry,
    resource_type,
};
use velamen_testkit::pe::resources::{Key, Laid, Node, data, dir, lay_out, leaf, string_block};
use velamen_testkit::pe::{AMD64, Blob, n32, with_data};
use velamen_testkit::utf16;

const RESOURCES: usize = DirectoryIndex::Resource as usize;
const SUBDIR: u32 = 0x8000_0000;

fn directory(d: &mut Blob, at: usize, entries: &[(u32, u32)], named: u16) {
    let id = u16::try_from(entries.len()).unwrap() - named;
    d.u16(at + 12, named).u16(at + 14, id);
    for (i, &(name, target)) in entries.iter().enumerate() {
        d.u32(at + 16 + i * 8, name).u32(at + 20 + i * 8, target);
    }
}

/// `MYTYPE/1/0x409` holds "hello"; `RT_VERSION/1` has languages 0x409 ("abc") and 0x804 (empty).
pub(crate) fn tree() -> Blob {
    let mut d = Blob::new();
    directory(
        &mut d,
        0x00,
        &[(SUBDIR | 0x200, SUBDIR | 0x30), (16, SUBDIR | 0x60)],
        1,
    );
    directory(&mut d, 0x30, &[(1, SUBDIR | 0x90)], 0);
    directory(&mut d, 0x60, &[(1, SUBDIR | 0xC0)], 0);
    directory(&mut d, 0x90, &[(0x409, 0x100)], 0);
    directory(&mut d, 0xC0, &[(0x409, 0x110), (0x804, 0x120)], 0);
    d.u32(0x100, 0x1300).u32(0x104, 5);
    d.u32(0x110, 0x1310).u32(0x114, 3).u32(0x118, 1252);
    d.u32(0x120, 0x1320).u32(0x124, 0);
    d.u16(0x200, 6).utf16(0x202, "MYTYPE");
    d.bytes(0x300, b"hello").bytes(0x310, b"abc");
    d
}

pub(crate) fn build(d: &Blob) -> Vec<u8> {
    with_data(AMD64, d).dir(RESOURCES, 0x1000, 0x400).build()
}

/// Looks a resource up through [`PeHeaders::find_resource_in`], reading the parsed file.
pub(crate) fn find_resource(
    pe: &PeFile<'_>,
    kind: ResourceKey<'_>,
    name: ResourceKey<'_>,
    language: ResourceLanguage<'_>,
) -> Result<Option<ResourceData>, PeError> {
    let data = pe.data();
    pe.find_resource_in(kind, name, language, |at, buf: &mut [u8]| {
        let at = usize::try_from(at).unwrap();
        buf.copy_from_slice(&data[at..at + buf.len()]);
        Ok(())
    })
}

fn walk(directory: &ResourceDirectory<'_>, visited: &mut usize) -> Result<(), ErrorKind> {
    for entry in directory.entries() {
        let entry = entry.map_err(|e| e.kind())?;
        *visited += 1;
        if let Some(sub) = entry.directory() {
            walk(sub, visited)?;
        }
    }
    Ok(())
}

#[test]
fn finds_resources() {
    let data = build(&tree());
    let pe = PeFile::parse(&data).unwrap();
    let mytype = utf16("MYTYPE");

    let hello = find_resource(
        &pe,
        ResourceKey::Name(&mytype),
        ResourceKey::Id(1),
        Exact(0x409),
    )
    .unwrap()
    .unwrap();
    assert_eq!(pe.resource_bytes(&hello).unwrap(), b"hello");

    let version = ResourceKey::Id(resource_type::VERSION);
    let abc = find_resource(&pe, version, ResourceKey::Id(1), Exact(0x409))
        .unwrap()
        .unwrap();
    assert_eq!(
        abc,
        ResourceData {
            entry_offset: 0x110,
            rva: 0x1310,
            size: 3,
            code_page: 1252
        }
    );
    assert_eq!(pe.resource_bytes(&abc).unwrap(), b"abc");
    let empty = find_resource(&pe, version, ResourceKey::Id(1), Exact(0x804))
        .unwrap()
        .unwrap();
    assert_eq!(pe.resource_bytes(&empty).unwrap(), b"");
    assert_eq!(empty.entry_offset, 0x120);

    for (kind, name, language) in [
        (ResourceKey::Id(3), ResourceKey::Id(1), Exact(0x409)),
        (version, ResourceKey::Id(2), Exact(0x409)),
        (version, ResourceKey::Id(1), Exact(0x407)),
        (
            ResourceKey::Name(&utf16("mytype")),
            ResourceKey::Id(1),
            Exact(0x409),
        ),
    ] {
        assert_eq!(find_resource(&pe, kind, name, language).unwrap(), None);
    }

    let root = pe.resources().unwrap().unwrap();
    assert_eq!((root.named_entries, root.id_entries), (1, 1));
    let names: Vec<_> = root.entries().map(|e| e.unwrap().name).collect();
    assert!(
        matches!(names[0], ResourceName::Name(_)),
        "named entries come first"
    );
    assert_eq!(names[1], ResourceName::Id(16));
    let mut visited = 0;
    assert_eq!(walk(&root, &mut visited), Ok(()));
    assert_eq!(visited, 7);
}

#[test]
fn self_referencing_trees_stop_at_the_depth_limit() {
    let mut d = tree();
    // The type directory for RT_VERSION points back at the root.
    d.u32(0x1C, SUBDIR);
    let data = build(&d);
    let pe = PeFile::parse(&data).unwrap();
    let root = pe.resources().unwrap().unwrap();
    let mut visited = 0;
    assert_eq!(walk(&root, &mut visited), Err(ErrorKind::TooDeep));
}

#[test]
fn reports_malformed_trees() {
    let error = |patch: &dyn Fn(&mut Blob)| {
        let mut d = tree();
        patch(&mut d);
        let data = build(&d);
        let pe = PeFile::parse(&data).unwrap();
        let mytype = utf16("MYTYPE");
        let e = find_resource(
            &pe,
            ResourceKey::Name(&mytype),
            ResourceKey::Id(1),
            Exact(0x409),
        )
        .unwrap_err();
        (e.structure(), e.kind())
    };

    // Counts that make the entry array run past the data.
    assert_eq!(
        error(&|d| {
            d.u16(12, u16::MAX).u16(14, u16::MAX);
        }),
        (Structure::Resources, ErrorKind::Truncated)
    );
    // A name string longer than the data.
    assert_eq!(
        error(&|d| {
            d.u16(0x200, u16::MAX);
        }),
        (Structure::Resources, ErrorKind::Truncated)
    );
    // A data entry where the name level should be.
    assert_eq!(
        error(&|d| {
            d.u32(0x14, 0x100);
        }),
        (Structure::Resources, ErrorKind::MisplacedResourceEntry)
    );
    // A subdirectory at the language level.
    assert_eq!(
        error(&|d| {
            d.u32(0xA4, SUBDIR | 0x90);
        }),
        (Structure::Resources, ErrorKind::TooDeep)
    );
    // Offsets past the data.
    assert_eq!(
        error(&|d| {
            d.u32(0x44, SUBDIR | 0x7FFF_FFF0);
        }),
        (Structure::Resources, ErrorKind::Truncated)
    );

    let mut d = tree();
    d.u32(0x100, 0x9000);
    let data = build(&d);
    let pe = PeFile::parse(&data).unwrap();
    let entry = find_resource(
        &pe,
        ResourceKey::Name(&utf16("MYTYPE")),
        ResourceKey::Id(1),
        Exact(0x409),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        pe.resource_bytes(&entry).unwrap_err().kind(),
        ErrorKind::UnmappedRva(0x9000)
    );
    assert_eq!(
        pe.resource_range(&entry).unwrap_err().kind(),
        ErrorKind::UnmappedRva(0x9000)
    );
}

#[test]
fn lookups_depend_only_on_their_path() {
    let found = |patch: &dyn Fn(&mut Blob), kind: ResourceKey<'_>| {
        let mut d = tree();
        patch(&mut d);
        let data = build(&d);
        let pe = PeFile::parse(&data).unwrap();
        find_resource(&pe, kind, ResourceKey::Id(1), Exact(0x409))
            .unwrap()
            .map(|entry| pe.resource_bytes(&entry).unwrap().to_vec())
    };
    let mytype = utf16("MYTYPE");
    let version = ResourceKey::Id(resource_type::VERSION);
    // An identifier is not compared with named entries, whose names are not read.
    assert_eq!(
        found(
            &|d| {
                d.u16(0x200, u16::MAX);
            },
            version
        ),
        Some(b"abc".to_vec())
    );
    // Only the target of the matching entry is followed.
    assert_eq!(
        found(
            &|d| {
                d.u32(0x1C, SUBDIR | 0x7FFF_FFF0);
            },
            ResourceKey::Name(&mytype)
        ),
        Some(b"hello".to_vec())
    );
    // An identifier entry stored among the named ones is not an identifier.
    assert_eq!(
        found(
            &|d| {
                d.u32(0x10, u32::from(resource_type::VERSION));
            },
            version
        ),
        Some(b"abc".to_vec())
    );
    assert_eq!(
        found(
            &|d| {
                d.u16(12, 2).u16(14, 0);
            },
            version
        ),
        None
    );
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    Pe(PeError),
    Memory,
}

impl From<PeError> for Fault {
    fn from(error: PeError) -> Self {
        Self::Pe(error)
    }
}

impl From<TryReserveError> for Fault {
    fn from(_: TryReserveError) -> Self {
        Self::Memory
    }
}

/// Reads the file `bytes` for the lazy lookups, recording each range in `reads`; a range
/// outside the file fails the test.
pub(crate) fn reading<'a>(
    bytes: &'a [u8],
    reads: &'a mut Vec<Range<usize>>,
) -> impl FnMut(u64, &mut [u8]) -> Result<(), Fault> + 'a {
    move |at, buf| {
        let at = usize::try_from(at).unwrap();
        let range = at..at + buf.len();
        assert!(
            !buf.is_empty() && range.end <= bytes.len(),
            "read {range:?} of a {}-byte file",
            bytes.len()
        );
        buf.copy_from_slice(&bytes[range.clone()]);
        reads.push(range);
        Ok(())
    }
}

/// The name 200 units long: `A`s and `last`, so names differ after the first chunk read.
fn long_name(last: char) -> String {
    let mut name = "A".repeat(199);
    name.push(last);
    name
}

/// A long string, so that skipping it moves past the bytes read at once.
pub(crate) fn long_string() -> String {
    "长".repeat(300)
}

/// Types named and numbered, unknown types, many names in one directory, languages, an
/// empty resource, a large one and string tables; like the test plugin, `RT_RCDATA` 201
/// and string 101 in language 0x409.
pub(crate) fn library() -> Node {
    let mut rcdata: Vec<(Key, Node)> = (1..=40)
        .map(|id| (Key::Id(id), leaf(0x409, &[u8::try_from(id).unwrap(); 3])))
        .collect();
    rcdata.extend([
        (
            Key::Id(201),
            dir(vec![
                (Key::Id(0x409), data(b"velamen-plugin-resource")),
                (Key::Id(0x804), data("资源".as_bytes())),
            ]),
        ),
        (Key::Id(202), leaf(0x409, &[0xB1; 0x1000])),
        (Key::Id(203), leaf(0x409, b"")),
    ]);
    let block_7 = string_block(&[
        (0, "first"),
        (1, &long_string()),
        (5, "Velamen 测试插件"),
        (15, "last"),
    ]);
    dir(vec![
        (
            Key::Name("AAAA".into()),
            dir(vec![(Key::Id(1), leaf(0x409, b"short"))]),
        ),
        (
            Key::Name(long_name('Y')),
            dir(vec![(Key::Id(1), leaf(0x409, b"long y"))]),
        ),
        (
            Key::Name(long_name('Z')),
            dir(vec![(Key::Id(1), leaf(0x409, b"long z"))]),
        ),
        (
            Key::Name("MYTYPE".into()),
            dir(vec![(Key::Id(1), leaf(0x409, b"hello"))]),
        ),
        (
            Key::Id(resource_type::STRING),
            dir(vec![
                (Key::Id(1), leaf(0x409, &string_block(&[(3, "three")]))),
                (
                    Key::Id(7),
                    dir(vec![
                        (Key::Id(0x409), data(&block_7)),
                        (Key::Id(0x804), data(&string_block(&[(5, "中文")]))),
                    ]),
                ),
            ]),
        ),
        (Key::Id(resource_type::RCDATA), dir(rcdata)),
        (
            Key::Id(0x1234),
            dir(vec![(Key::Id(1), leaf(0x409, b"unknown"))]),
        ),
    ])
}

pub(crate) const SECTION_RVA: u32 = 0x1000;

pub(crate) fn build_laid(laid: &Laid) -> Vec<u8> {
    let len = n32(laid.bytes.0.len());
    with_data(AMD64, &laid.bytes)
        .dir(RESOURCES, SECTION_RVA, len)
        .build()
}

fn section_offset(file: &[u8]) -> usize {
    let pe = PeFile::parse(file).unwrap();
    pe.rva_to_offset(SECTION_RVA).unwrap()
}

#[test]
fn lookups_by_reading_take_only_their_way() {
    let laid = lay_out(&library(), SECTION_RVA);
    let file = build_laid(&laid);
    let section = section_offset(&file);
    let payload: Vec<Range<usize>> = laid
        .data
        .iter()
        .map(|r| section + r.start..section + r.end)
        .collect();

    let mut reads = Vec::new();
    let mut nt = Vec::new();
    let headers = PeHeaders::read_from(file.len() as u64, &mut nt, reading(&file, &mut reads))
        .unwrap()
        .unwrap();
    let headers_end = headers.header_offsets().section_table_end;
    assert!(reads.iter().all(|r| r.end <= headers_end), "{reads:?}");

    let names = [
        "AAAA".to_owned(),
        long_name('Y'),
        long_name('Z'),
        long_name('X'),
    ];
    let [short, long_y, long_z, long_x] = names.map(|name| utf16(&name));
    let mytype = utf16("MYTYPE");
    let rcdata = ResourceKey::Id(resource_type::RCDATA);
    let id = ResourceKey::Id;
    let cases: [(ResourceKey<'_>, ResourceKey<'_>, u16, Option<&[u8]>); 16] = [
        (ResourceKey::Name(&mytype), id(1), 0x409, Some(b"hello")),
        (ResourceKey::Name(&short), id(1), 0x409, Some(b"short")),
        (ResourceKey::Name(&long_y), id(1), 0x409, Some(b"long y")),
        (ResourceKey::Name(&long_z), id(1), 0x409, Some(b"long z")),
        // Same length, different after the first units compared.
        (ResourceKey::Name(&long_x), id(1), 0x409, None),
        // Names compare as stored: `FindResource` upper-cases them first.
        (ResourceKey::Name(&utf16("mytype")), id(1), 0x409, None),
        (rcdata, id(201), 0x409, Some(b"velamen-plugin-resource")),
        (rcdata, id(201), 0x804, Some("资源".as_bytes())),
        (rcdata, id(201), 0x407, None),
        (rcdata, id(40), 0x409, Some(&[40; 3])),
        (rcdata, id(41), 0x409, None),
        (rcdata, id(203), 0x409, Some(b"")),
        (rcdata, ResourceKey::Name(&mytype), 0x409, None),
        (id(0x1234), id(1), 0x409, Some(b"unknown")),
        (id(resource_type::ICON), id(1), 0x409, None),
        (id(resource_type::STRING), id(7), 0x407, None),
    ];
    for (kind, name, language, expected) in cases {
        reads.clear();
        let found = headers
            .find_resource_in(kind, name, Exact(language), reading(&file, &mut reads))
            .unwrap();
        let bytes = found.map(|data| {
            let range = headers.resource_range(&data).unwrap();
            file[usize::try_from(range.start).unwrap()..usize::try_from(range.end).unwrap()]
                .to_vec()
        });
        let case = format!("{kind:?} {name:?} {language:#x}");
        assert_eq!(bytes.as_deref(), expected, "{case}");
        // Less than the 4 KiB resource 202 alone.
        let read: usize = reads.iter().map(ExactSizeIterator::len).sum();
        assert!(read < 2048, "{case} read {read} bytes");
        assert!(
            reads
                .iter()
                .all(|r| payload.iter().all(|p| r.end <= p.start || p.end <= r.start)),
            "{case} read resource data: {reads:?}"
        );
    }
}

/// `LoadString` numbering: string `id` is entry `id % 16` of block `id / 16 + 1`.
#[test]
fn strings_are_found_by_id_and_language() {
    let laid = lay_out(&library(), SECTION_RVA);
    let file = build_laid(&laid);
    let pe = PeFile::parse(&file).unwrap();
    let mut reads = Vec::new();
    let mut string = |id: u16, language: u16| {
        reads.clear();
        pe.find_string_in(id, Exact(language), reading(&file, &mut reads))
            .unwrap()
            .map(|found| text(&file, &found))
    };
    assert_eq!(string(96, 0x409).as_deref(), Some("first"));
    assert_eq!(string(97, 0x409), Some(long_string()));
    assert_eq!(string(101, 0x409).as_deref(), Some("Velamen 测试插件"));
    assert_eq!(string(102, 0x409).as_deref(), Some(""));
    assert_eq!(string(111, 0x409).as_deref(), Some("last"));
    assert_eq!(string(101, 0x804).as_deref(), Some("中文"));
    assert_eq!(string(101, 0x407), None);
    assert_eq!(string(3, 0x409).as_deref(), Some("three"));
    assert_eq!(string(0, 0x409).as_deref(), Some(""));
    // Block 13 does not exist.
    assert_eq!(string(200, 0x409), None);

    // Skipping the long string does not read it.
    string(111, 0x409);
    let block = find_resource(
        &pe,
        ResourceKey::Id(resource_type::STRING),
        ResourceKey::Id(7),
        Exact(0x409),
    )
    .unwrap()
    .unwrap();
    let block = pe.resource_range(&block).unwrap();
    let start = usize::try_from(block.start).unwrap();
    // "first" takes 12 bytes, the long string's units the next 600 after its length.
    let skipped = start + 0x100..start + 14 + 600;
    assert!(
        reads
            .iter()
            .all(|r| r.end <= skipped.start || skipped.end <= r.start),
        "{reads:?}"
    );

    let found = pe
        .find_string_in(111, Exact(0x409), reading(&file, &mut reads))
        .unwrap()
        .unwrap();
    assert_eq!(found.block, block);
}

/// The UTF-16 string `found` locates in `file`.
pub(crate) fn text(file: &[u8], found: &StringRange) -> String {
    let range = &found.string;
    let bytes = &file[usize::try_from(range.start).unwrap()..usize::try_from(range.end).unwrap()];
    let units: Vec<u16> = bytes
        .as_chunks()
        .0
        .iter()
        .map(|&u| u16::from_le_bytes(u))
        .collect();
    String::from_utf16(&units).unwrap()
}

/// String ids and what each finds: the string, or `None` for an error.
type Lookups<'a> = &'a [(u16, Option<&'a str>)];

#[test]
fn malformed_string_blocks_are_errors() {
    let blocks: [(&[u8], Lookups<'_>); 3] = [
        // The first length runs past the block.
        (&[0xE8, 0x03, 0, 0], &[(0, None), (1, None)]),
        // A string, two empty ones and the end of the block.
        (
            &[1, 0, b'a', 0, 0, 0, 0, 0],
            &[(0, Some("a")), (2, Some("")), (3, None), (15, None)],
        ),
        // No lengths at all.
        (&[], &[(0, None)]),
    ];
    for (block, lookups) in blocks {
        let root = dir(vec![(
            Key::Id(resource_type::STRING),
            dir(vec![(Key::Id(1), dir(vec![(Key::Id(0x409), data(block))]))]),
        )]);
        let file = build_laid(&lay_out(&root, SECTION_RVA));
        let pe = PeFile::parse(&file).unwrap();
        for &(id, expected) in lookups {
            let mut reads = Vec::new();
            let found = pe.find_string_in(id, Exact(0x409), reading(&file, &mut reads));
            match expected {
                Some(text) => {
                    let range = found.unwrap().unwrap().string;
                    let len = usize::try_from(range.end - range.start).unwrap();
                    assert_eq!(len, 2 * text.len(), "{block:?} {id}");
                }
                None => assert_eq!(
                    found.map_err(|e| match e {
                        Fault::Pe(e) => (e.structure(), e.kind()),
                        Fault::Memory => panic!("out of memory"),
                    }),
                    Err((Structure::Resources, ErrorKind::Truncated)),
                    "{block:?} {id}"
                ),
            }
        }
    }
}

#[test]
fn images_without_resources_have_none() {
    let mut reads = Vec::new();
    let file = with_data(AMD64, &Blob(vec![0; 16])).build();
    let pe = PeFile::parse(&file).unwrap();
    let kind = ResourceKey::Id(resource_type::RCDATA);
    let (name, language) = (ResourceKey::Id(1), Exact(0x409));
    assert_eq!(
        pe.find_resource_in(kind, name, language, reading(&file, &mut reads)),
        Ok(None)
    );
    assert_eq!(
        pe.find_string_in(1, language, reading(&file, &mut reads)),
        Ok(None)
    );
    assert_eq!(reads, Vec::new());

    // An empty root directory.
    let file = build(&Blob(vec![0; 16]));
    let pe = PeFile::parse(&file).unwrap();
    assert_eq!(
        pe.find_resource_in(kind, name, language, reading(&file, &mut reads)),
        Ok(None)
    );

    // A resource directory outside every section.
    let file = with_data(AMD64, &Blob(vec![0; 16]))
        .dir(RESOURCES, 0x9000, 16)
        .build();
    let pe = PeFile::parse(&file).unwrap();
    assert_eq!(
        pe.find_resource_in(kind, name, language, reading(&file, &mut reads))
            .map_err(|e| match e {
                Fault::Pe(e) => e.kind(),
                Fault::Memory => panic!("out of memory"),
            }),
        Err(ErrorKind::UnmappedRva(0x9000))
    );
}

#[test]
fn directories_list_their_entries_in_stored_order() {
    let laid = lay_out(&library(), SECTION_RVA);
    let file = build_laid(&laid);
    let mut nt = Vec::new();
    let mut reads = Vec::new();
    let headers = PeHeaders::read_from(file.len() as u64, &mut nt, reading(&file, &mut reads))
        .unwrap()
        .unwrap();
    let mut list = |path: &[ResourceKey<'_>]| {
        headers
            .resource_ids_in(path, reading(&file, &mut reads))
            .unwrap()
    };
    let name = |text: &str| ResourceId::Name(utf16(text).into());
    assert_eq!(
        list(&[]),
        Some(vec![
            name("AAAA"),
            name(&long_name('Y')),
            name(&long_name('Z')),
            name("MYTYPE"),
            ResourceId::Id(resource_type::STRING),
            ResourceId::Id(resource_type::RCDATA),
            ResourceId::Id(0x1234),
        ])
    );
    let rcdata = ResourceKey::Id(resource_type::RCDATA);
    let names = list(&[rcdata]).unwrap();
    assert_eq!(names.len(), 43);
    assert!(names.is_sorted(), "{names:?}");
    assert_eq!(
        list(&[rcdata, ResourceKey::Id(201)]),
        Some(vec![ResourceId::Id(0x409), ResourceId::Id(0x804)])
    );
    assert_eq!(list(&[rcdata, ResourceKey::Id(41)]), None);
    assert_eq!(list(&[ResourceKey::Id(resource_type::ICON)]), None);
    let too_deep = headers.resource_ids_in(
        &[rcdata, ResourceKey::Id(201), ResourceKey::Id(0x409)],
        reading(&file, &mut reads),
    );
    assert!(
        matches!(&too_deep, Err(Fault::Pe(error)) if error.kind() == ErrorKind::TooDeep),
        "{too_deep:?}"
    );

    let file = with_data(AMD64, &Blob(vec![0; 16])).build();
    let pe = PeFile::parse(&file).unwrap();
    assert_eq!(
        pe.resource_ids_in(&[], reading(&file, &mut reads)),
        Ok(None)
    );
}

/// Blocks 1 to 2 and 7, with ANSI texts.
fn message_table() -> Vec<u8> {
    let entry = |text: &str| {
        let mut bytes: Vec<u8> = text.bytes().chain([0]).collect();
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        let mut entry = u16::try_from(bytes.len() + 4)
            .unwrap()
            .to_le_bytes()
            .to_vec();
        entry.extend([0, 0]);
        entry.extend(bytes);
        entry
    };
    let mut table = Vec::new();
    // Two blocks, the first with its entries right after the block table.
    for value in [2, 1, 2, 28, 7, 7, 0] {
        table.extend(u32::to_le_bytes(value));
    }
    table.extend(entry("one"));
    table.extend(entry("two"));
    let seven = u32::try_from(table.len()).unwrap();
    table[24..28].copy_from_slice(&seven.to_le_bytes());
    table.extend(entry("seven"));
    table
}

#[test]
fn messages_are_found_in_their_block() {
    let table = message_table();
    let text = |id| {
        message_entry(&table, id).map(|range| {
            let text = &table[range][4..];
            String::from_utf8_lossy(text)
                .trim_end_matches(char::from(0))
                .to_owned()
        })
    };
    assert_eq!(text(1).as_deref(), Some("one"));
    assert_eq!(text(2).as_deref(), Some("two"));
    assert_eq!(text(7).as_deref(), Some("seven"));
    for missing in [0, 3, 6, 8, u32::MAX] {
        assert_eq!(text(missing), None, "{missing}");
    }

    // An entry that claims more than the table holds, then one shorter than its header.
    let mut long = message_table();
    long[28..30].copy_from_slice(&0x400_u16.to_le_bytes());
    assert_eq!(message_entry(&long, 1), None);
    assert_eq!(message_entry(&long, 2), None);
    let mut short = message_table();
    short[28..30].copy_from_slice(&2_u16.to_le_bytes());
    assert_eq!(message_entry(&short, 2), None);
    // More blocks than the table holds.
    let mut blocks = message_table();
    blocks[..4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(message_entry(&blocks, 9), None);
    assert_eq!(message_entry(&[], 1), None);
}
