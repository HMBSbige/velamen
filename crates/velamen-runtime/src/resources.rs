//! Static Win32 resources of files read as data: nothing is mapped or run, and bytes are copied
//! out through an [`ImageFile`], never referenced in a mapping; package files are read with
//! [`PackageReader::read_at`]. Every read is checked against the file's size, so whatever its
//! headers say, nothing outside the file's own data is read.
#![forbid(unsafe_code)]

use std::collections::TryReserveError;
use std::fmt;
use std::ops::Range;

use velamen_format::{Entry, EntryKind};
use velamen_pe::{DirectoryIndex, PeError, PeHeaders, ResourceKey, ResourceLanguage};
#[cfg(target_arch = "x86_64")]
use velamen_pe::{ResourceId, StringRange};

use crate::package::{Backing, PackageReader, ReadError};

impl<'a, B: Backing> PackageReader<'a, B> {
    pub(crate) fn image_file<'r>(&'r self, id: u32) -> Result<EntryBytes<'r, B>, ResourceError>
    where
        'a: 'r,
    {
        let entry = self.index().entry(id).ok_or(ResourceError::NoFile(id))?;
        if entry.kind() != EntryKind::File {
            return Err(ResourceError::NotFile(id));
        }
        Ok(EntryBytes {
            reader: self,
            entry,
        })
    }
}

pub(crate) trait ImageFile {
    fn size(&self) -> u64;

    /// Fills all of `buf` from `offset`. Callers keep the range inside [`Self::size`], so a file
    /// that cannot fill it has failed.
    fn fill(&self, offset: u64, buf: &mut [u8]) -> Result<(), ResourceError>;
}

pub(crate) struct ImageResources<'r, F> {
    file: F,
    headers: PeHeaders<'r>,
}

impl<'r, F: ImageFile> ImageResources<'r, F> {
    /// Reads the PE headers of `file` into `nt` (cleared first).
    pub(crate) fn read(file: F, nt: &'r mut Vec<u8>) -> Result<Self, ResourceError> {
        let headers = PeHeaders::read_from(file.size(), nt, |offset, buf| file.fill(offset, buf))??;
        Ok(Self { file, headers })
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn file(&self) -> &F {
        &self.file
    }

    pub(crate) fn into_file(self) -> F {
        self.file
    }

    pub(crate) fn has_resources(&self) -> bool {
        self.headers.directory(DirectoryIndex::Resource).is_some()
    }

    /// The data entry offset ([`ResourceData::entry_offset`](velamen_pe::ResourceData)) and the
    /// file range of the resource; `None` when the file has no such resource in the languages
    /// `language` tries. Names compare as stored, so callers emulating `FindResource` pass them
    /// upper-cased.
    pub(crate) fn find(
        &self,
        kind: ResourceKey<'_>,
        name: ResourceKey<'_>,
        language: ResourceLanguage<'_>,
    ) -> Result<Option<(u32, Range<u64>)>, ResourceError> {
        let found = self
            .headers
            .find_resource_in(kind, name, language, |offset, buf| {
                self.file.fill(offset, buf)
            })?;
        let Some(data) = found else {
            return Ok(None);
        };
        Ok(Some((
            data.entry_offset,
            self.headers.resource_range(&data)?,
        )))
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn ids(
        &self,
        path: &[ResourceKey<'_>],
    ) -> Result<Option<Vec<ResourceId>>, ResourceError> {
        self.headers
            .resource_ids_in(path, |offset, buf| self.file.fill(offset, buf))
    }

    /// Where string `id` is ([`PeHeaders::find_string_in`]); `None` when the file has no such
    /// block.
    #[cfg(target_arch = "x86_64")]
    pub(crate) fn find_string(
        &self,
        id: u16,
        language: ResourceLanguage<'_>,
    ) -> Result<Option<StringRange>, ResourceError> {
        self.headers
            .find_string_in(id, language, |offset, buf| self.file.fill(offset, buf))
    }

    /// Copies from `range` at `offset` and returns `min(buf.len(), len - offset)`, zero at or
    /// past the end. Zero-byte results do not touch the file.
    pub(crate) fn read_range(
        &self,
        range: &Range<u64>,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, ResourceError> {
        let start = range.start.saturating_add(offset).min(range.end);
        let available = range.end - start;
        let len =
            usize::try_from(available).map_or(buf.len(), |available| available.min(buf.len()));
        let Some(target) = buf.get_mut(..len).filter(|target| !target.is_empty()) else {
            return Ok(0);
        };
        self.file.fill(start, target)?;
        Ok(len)
    }
}

pub(crate) struct EntryBytes<'r, B> {
    reader: &'r PackageReader<'r, B>,
    entry: Entry<'r>,
}

impl<B: Backing> ImageFile for EntryBytes<'_, B> {
    fn size(&self) -> u64 {
        self.entry.size()
    }

    fn fill(&self, offset: u64, buf: &mut [u8]) -> Result<(), ResourceError> {
        let inside = offset
            .checked_add(buf.len() as u64)
            .is_some_and(|end| end <= self.entry.size());
        // Inside the file, read_at fills the whole buffer or fails.
        if !inside || self.reader.read_at(self.entry.id(), offset, buf)? != buf.len() {
            return Err(ResourceError::OutsideFile);
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) enum ResourceError {
    NoFile(u32),
    /// The entry is a directory, not a file.
    NotFile(u32),
    /// The PE headers or the resource structures on the way are malformed or outside the file.
    Image(PeError),
    /// A read would leave the file's data in the package.
    OutsideFile,
    Read(ReadError),
    /// The file's headers do not fit in memory.
    OutOfMemory,
}

impl fmt::Display for ResourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoFile(id) => write!(f, "the package has no entry {id}"),
            Self::NotFile(id) => write!(f, "package entry {id} is not a file"),
            Self::Image(error) => write!(f, "reading the file's resources failed: {error}"),
            Self::OutsideFile => f.write_str("a read would leave the file's data"),
            Self::Read(error) => error.fmt(f),
            Self::OutOfMemory => f.write_str("not enough memory for the file's headers"),
        }
    }
}

impl std::error::Error for ResourceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Image(error) => Some(error),
            Self::Read(error) => Some(error),
            Self::NoFile(_) | Self::NotFile(_) | Self::OutsideFile | Self::OutOfMemory => None,
        }
    }
}

impl From<PeError> for ResourceError {
    fn from(error: PeError) -> Self {
        Self::Image(error)
    }
}

impl From<ReadError> for ResourceError {
    fn from(error: ReadError) -> Self {
        Self::Read(error)
    }
}

impl From<TryReserveError> for ResourceError {
    fn from(_: TryReserveError) -> Self {
        Self::OutOfMemory
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::sync::{Mutex, PoisonError};

    use velamen_format::Lookup;
    use velamen_pe::ResourceLanguage::Exact;
    use velamen_pe::{ErrorKind, PeFile, Structure, resource_type};
    use velamen_testkit::package::{Item, file, module, write_package};
    use velamen_testkit::pe::resources::{Key, Node, lay_out, leaf, string_block};
    use velamen_testkit::pe::{
        AMD64, HEADERS_SIZE, Image, OPTIONAL_HEADER, SECTION_ALIGNMENT, n32,
    };
    use velamen_testkit::{Scratch, utf16};

    use super::*;
    use crate::{LanguageFallback, PackageFile, Region};

    const RSRC_RVA: u32 = 0x1000;
    const SENTINEL: u8 = 0xEE;
    const BLOB: &[u8] = b"velamen-plugin-resource";

    /// A package in memory that records each range read from it.
    struct Recorded {
        bytes: Vec<u8>,
        reads: Mutex<Vec<Range<u64>>>,
    }

    impl Recorded {
        fn reads(&self) -> Vec<Range<u64>> {
            self.reads
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        }

        fn bytes_read(&self) -> u64 {
            self.reads().iter().map(|read| read.end - read.start).sum()
        }
    }

    impl Backing for Recorded {
        fn size(&self) -> io::Result<u64> {
            Ok(self.bytes.len() as u64)
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            let start = usize::try_from(offset)
                .unwrap_or(usize::MAX)
                .min(self.bytes.len());
            let source = &self.bytes[start..];
            let len = source.len().min(buf.len());
            buf[..len].copy_from_slice(&source[..len]);
            self.reads
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(offset..offset + len as u64);
            Ok(len)
        }
    }

    /// `RT_RCDATA` 201 and string 101 in 0x409 and 0x804, an empty resource and a named type,
    /// before a megabyte of data that no lookup needs.
    fn plugin() -> Vec<u8> {
        let tree = Node::Dir(vec![
            (
                Key::Name("MYTYPE".into()),
                Node::Dir(vec![(Key::Id(1), leaf(0x409, b"hello"))]),
            ),
            (
                Key::Id(resource_type::STRING),
                Node::Dir(vec![(
                    Key::Id(7),
                    Node::Dir(vec![
                        (
                            Key::Id(0x409),
                            Node::Data(string_block(&[(5, "Velamen 测试插件")])),
                        ),
                        (Key::Id(0x804), Node::Data(string_block(&[(5, "中文")]))),
                    ]),
                )]),
            ),
            (
                Key::Id(resource_type::RCDATA),
                Node::Dir(vec![
                    (
                        Key::Id(201),
                        Node::Dir(vec![
                            (Key::Id(0x409), Node::Data(BLOB.to_vec())),
                            (Key::Id(0x804), Node::Data("资源".as_bytes().to_vec())),
                        ]),
                    ),
                    (Key::Id(203), leaf(0x409, b"")),
                ]),
            ),
        ]);
        let rsrc = lay_out(&tree, RSRC_RVA).bytes.0;
        let data_rva = (RSRC_RVA + n32(rsrc.len())).next_multiple_of(SECTION_ALIGNMENT);
        Image::new(AMD64)
            .characteristics(0x2022)
            .base(0x1_8000_0000)
            .subsystem(2)
            .section(".rsrc", RSRC_RVA, rsrc.clone())
            .section(".data", data_rva, vec![0xD7; 0x10_0000])
            .dir(2, RSRC_RVA, n32(rsrc.len()))
            .build()
    }

    fn package(name: &str, items: &[Item]) -> PackageFile<Recorded> {
        let scratch = Scratch::new(name);
        let path = scratch.path("package.bin");
        write_package(&path, items);
        let backing = Recorded {
            bytes: fs::read(&path).unwrap(),
            reads: Mutex::default(),
        };
        PackageFile::load(backing, Region::At(0)).unwrap()
    }

    /// The id of file `path` and where its data is in the package.
    fn locate<B: Backing>(reader: &PackageReader<'_, B>, path: &str) -> (u32, Range<u64>) {
        let Lookup::Entry(entry) = reader.index().find(&utf16(path)) else {
            panic!("{path} is not in the package");
        };
        (entry.id(), entry.data_range().unwrap())
    }

    fn bytes<F: ImageFile>(image: &ImageResources<'_, F>, range: &Range<u64>) -> Vec<u8> {
        let mut buf = vec![SENTINEL; usize::try_from(range.end - range.start).unwrap() + 7];
        let read = image.read_range(range, 0, &mut buf).unwrap();
        assert!(buf[read..].iter().all(|&byte| byte == SENTINEL));
        buf.truncate(read);
        buf
    }

    #[test]
    fn resources_are_found_by_type_name_and_language() {
        let neighbour = |path| file(path, &[0x5A; 3000]);
        let package = package(
            "resources-find",
            &[
                neighbour("a.bin"),
                module("plugin.dll", &plugin()),
                neighbour("z.bin"),
            ],
        );
        let reader = package.mount().unwrap();
        let (id, _) = locate(&reader, "plugin.dll");
        let before = package.backing().bytes_read();
        let mut nt = Vec::new();
        let image = ImageResources::read(reader.image_file(id).unwrap(), &mut nt).unwrap();
        let rcdata = ResourceKey::Id(resource_type::RCDATA);
        let mytype = utf16("MYTYPE");
        let find = |kind, name, language| {
            image
                .find(kind, name, Exact(language))
                .unwrap()
                .map(|(_, range)| bytes(&image, &range))
        };
        assert_eq!(
            find(rcdata, ResourceKey::Id(201), 0x409).as_deref(),
            Some(BLOB)
        );
        assert_eq!(
            find(rcdata, ResourceKey::Id(201), 0x804).as_deref(),
            Some("资源".as_bytes())
        );
        assert_eq!(find(rcdata, ResourceKey::Id(201), 0x407), None);
        assert_eq!(find(rcdata, ResourceKey::Id(202), 0x409), None);
        assert_eq!(find(rcdata, ResourceKey::Id(203), 0x409), Some(Vec::new()));
        assert_eq!(
            find(ResourceKey::Name(&mytype), ResourceKey::Id(1), 0x409).as_deref(),
            Some(&b"hello"[..])
        );
        // Names compare as stored; `FindResource` upper-cases them first.
        let lower = utf16("mytype");
        assert_eq!(
            find(ResourceKey::Name(&lower), ResourceKey::Id(1), 0x409),
            None
        );

        #[cfg(target_arch = "x86_64")]
        {
            let string = |id, language| {
                image
                    .find_string(id, Exact(language))
                    .unwrap()
                    .map(|found| velamen_testkit::utf16_le_text(&bytes(&image, &found.string)))
            };
            assert_eq!(string(101, 0x409).as_deref(), Some("Velamen 测试插件"));
            assert_eq!(string(101, 0x804).as_deref(), Some("中文"));
            assert_eq!(string(102, 0x409).as_deref(), Some(""));
            assert_eq!(string(101, 0x407), None);
            assert_eq!(string(1, 0x409), None);
        }

        let read = package.backing().bytes_read() - before;
        assert!(
            read < 4096,
            "read {read} bytes of a module of over a megabyte"
        );
    }

    #[test]
    fn a_resource_is_read_in_part_and_not_past_its_end() {
        let package = package("resources-partial", &[module("plugin.dll", &plugin())]);
        let reader = package.mount().unwrap();
        let (id, _) = locate(&reader, "plugin.dll");
        let mut nt = Vec::new();
        let image = ImageResources::read(reader.image_file(id).unwrap(), &mut nt).unwrap();
        let (_, blob) = image
            .find(
                ResourceKey::Id(resource_type::RCDATA),
                ResourceKey::Id(201),
                Exact(0x409),
            )
            .unwrap()
            .unwrap();
        assert_eq!(blob.end - blob.start, BLOB.len() as u64);
        let mut buf = [SENTINEL; 4];
        assert_eq!(image.read_range(&blob, 8, &mut buf).unwrap(), 4);
        assert_eq!(&buf, b"plug");
        assert_eq!(image.read_range(&blob, 21, &mut buf).unwrap(), 2);
        assert_eq!(&buf, b"ceug");
        let reads = package.backing().reads().len();
        assert_eq!(image.read_range(&blob, 23, &mut buf).unwrap(), 0);
        assert_eq!(image.read_range(&blob, u64::MAX, &mut buf).unwrap(), 0);
        assert_eq!(image.read_range(&blob, 0, &mut []).unwrap(), 0);
        assert_eq!(
            package.backing().reads().len(),
            reads,
            "an empty read reached the package"
        );
        assert_eq!(&buf, b"ceug");
    }

    /// A module cut short is reported as cut where the lookup runs out of it, and nothing is read
    /// from the package beyond its end.
    #[test]
    fn a_module_is_never_read_past_its_end() {
        let image = plugin();
        let blob_at = image
            .windows(BLOB.len())
            .position(|window| window == BLOB)
            .unwrap();
        let default = LanguageFallback::query(0).unwrap();
        // In the resource data, in the root directory's entries, and in the section table.
        let cuts = [
            (blob_at + 5, Structure::Resources),
            (HEADERS_SIZE as usize + 20, Structure::Resources),
            (OPTIONAL_HEADER + 0xF0 + 50, Structure::SectionTable),
        ];
        for (cut, structure) in cuts {
            let package = package(
                "resources-truncated",
                &[module("plugin.dll", &image[..cut])],
            );
            let reader = package.mount().unwrap();
            let (id, data) = locate(&reader, "plugin.dll");
            let start = package.backing().reads().len();
            for language in [Exact(0x409), default.language()] {
                let mut nt = Vec::new();
                let error = match ImageResources::read(reader.image_file(id).unwrap(), &mut nt) {
                    Ok(image) => image
                        .find(
                            ResourceKey::Id(resource_type::RCDATA),
                            ResourceKey::Id(201),
                            language,
                        )
                        .unwrap_err(),
                    Err(error) => error,
                };
                let ResourceError::Image(error) = error else {
                    panic!("cut at {cut}: {error:?}");
                };
                assert_eq!(
                    (error.structure(), error.kind()),
                    (structure, ErrorKind::Truncated),
                    "cut at {cut}"
                );
            }
            for read in &package.backing().reads()[start..] {
                assert!(
                    data.start <= read.start && read.end <= data.end,
                    "cut at {cut}: read {read:?} outside the module's {data:?}"
                );
            }
        }
    }

    /// The package holds the module's bytes, so what is found there is what is found in them.
    #[test]
    fn lookups_agree_with_the_whole_file() {
        let image = plugin();
        let package = package("resources-whole", &[module("plugin.dll", &image)]);
        let reader = package.mount().unwrap();
        let (id, _) = locate(&reader, "plugin.dll");
        let mut nt = Vec::new();
        let ours = ImageResources::read(reader.image_file(id).unwrap(), &mut nt).unwrap();
        let whole = PeFile::parse(&image).unwrap();
        let read = |offset: u64, buf: &mut [u8]| -> Result<(), PeError> {
            let start = usize::try_from(offset).unwrap();
            buf.copy_from_slice(&image[start..][..buf.len()]);
            Ok(())
        };

        let (mytype, other) = (utf16("MYTYPE"), utf16("OTHER"));
        let id = ResourceKey::Id;
        let rcdata = id(resource_type::RCDATA);
        let string = id(resource_type::STRING);
        let cases = [
            (rcdata, id(201), 0x409),
            (rcdata, id(201), 0x804),
            (rcdata, id(201), 0x407),
            (rcdata, id(202), 0x409),
            (rcdata, id(203), 0x409),
            (ResourceKey::Name(&mytype), id(1), 0x409),
            (ResourceKey::Name(&mytype), id(2), 0x409),
            (ResourceKey::Name(&other), id(1), 0x409),
            (string, id(7), 0x409),
            (string, id(7), 0x804),
            (string, id(1), 0x409),
            (id(resource_type::ICON), id(1), 0x409),
        ];
        let default = LanguageFallback::query(0).unwrap();
        for (kind, name, language) in cases {
            for language in [Exact(language), default.language()] {
                let found = ours
                    .find(kind, name, language)
                    .unwrap()
                    .map(|(_, range)| bytes(&ours, &range));
                let expected = whole
                    .find_resource_in(kind, name, language, read)
                    .unwrap()
                    .map(|data| {
                        let range = whole.resource_range(&data).unwrap();
                        image[usize::try_from(range.start).unwrap()..]
                            [..usize::try_from(range.end - range.start).unwrap()]
                            .to_vec()
                    });
                assert_eq!(found, expected, "{kind:?} {name:?} {language:x?}");
            }
        }
    }
}
