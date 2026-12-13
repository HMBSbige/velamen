use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;

use velamen_format::{InputEntry, InputKind, Layout};
use velamen_path::LogicalPath;
use velamen_pe::PeFile;
use velamen_product::{EntryImage, ProductPlan};
use velamen_testkit::pe::{OPTIONAL_HEADER, Pe};
use velamen_testkit::utf16;

use super::{ProductFailure, check_product, plan, write_product};
use crate::arch::Arch;
use crate::dotnet::EntryBundle;
use crate::runtime::{RuntimeImage, encode_runtime_image};

pub(crate) const CHECK_SUM: usize = OPTIONAL_HEADER + 64;
pub(crate) const ENTRY_POINT: usize = OPTIONAL_HEADER + 16;

/// An x64 EXE without imports and with a free section slot.
pub(crate) fn exe(check_sum: u32, overlay: &[u8]) -> Vec<u8> {
    Pe::dll()
        .exe_flags()
        .checksum(check_sum)
        .overlay(overlay)
        .build()
}

pub(crate) fn image_end() -> usize {
    exe(0, b"").len()
}

enum Data {
    Text(&'static [u8]),
    Noise(u64),
}

struct Noise {
    remaining: u64,
    state: u64,
}

impl Read for Noise {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = usize::try_from(self.remaining).map_or(buf.len(), |r| r.min(buf.len()));
        for byte in &mut buf[..n] {
            self.state ^= self.state << 13;
            self.state ^= self.state >> 7;
            self.state ^= self.state << 17;
            *byte = self.state.to_le_bytes()[3];
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

pub(crate) struct Fixture {
    pub(crate) entry: Vec<u8>,
    bundle: EntryBundle,
    inputs: Vec<InputEntry>,
    data: Vec<Data>,
    layout: Layout,
    pub(crate) plan: ProductPlan<'static>,
}

impl Fixture {
    /// A runtime of `code` (layout-only when empty), a directory, a text file and a file of
    /// `noise` bytes.
    pub(crate) fn new(entry: Vec<u8>, code: &[u8], noise: u64) -> Self {
        let mut inputs = Vec::new();
        let mut data = Vec::new();
        let mut add = |name: &str, kind: InputKind, bytes: Data| {
            inputs.push(InputEntry {
                path: LogicalPath::new(&utf16(name)).unwrap(),
                kind,
                attributes: 0,
                creation_time: 1,
                last_write_time: 2,
            });
            data.push(bytes);
        };
        add("data", InputKind::Directory, Data::Text(b""));
        let text = "配置".as_bytes();
        let size = |len: usize| u64::try_from(len).unwrap();
        add(
            r"data\设置.json",
            InputKind::File {
                size: size(text.len()),
                module: false,
                dll_flag_added: false,
            },
            Data::Text(text),
        );
        add(
            r"data\large.bin",
            InputKind::File {
                size: noise,
                module: false,
                dll_flag_added: false,
            },
            Data::Noise(noise),
        );
        let layout = Layout::new(&inputs).unwrap();
        let runtime = if code.is_empty() {
            RuntimeImage::layout_only(Arch::X64)
        } else {
            // The plan borrows the runtime code for as long as the fixture lives.
            let image = encode_runtime_image(Arch::X64, Some(0), None, code).unwrap();
            RuntimeImage::parse(image.leak()).unwrap()
        };
        let plan = plan(
            &EntryImage::new(PeFile::parse(&entry).unwrap()).unwrap(),
            Path::new("entry.exe"),
            &runtime,
            layout.package_len(),
            &[],
        )
        .unwrap();
        Self {
            bundle: EntryBundle::of(&entry).unwrap(),
            entry,
            inputs,
            data,
            layout,
            plan,
        }
    }

    pub(crate) fn write<F: Read + Write + Seek>(
        &mut self,
        file: &mut F,
    ) -> Result<(), ProductFailure> {
        let data = &self.data;
        write_product(file, &self.entry, &mut self.plan, &self.layout, |input| {
            Ok(match data[input] {
                Data::Text(bytes) => Box::new(bytes) as Box<dyn Read>,
                Data::Noise(len) => Box::new(Noise {
                    remaining: len,
                    state: 0x9E37_79B9_7F4A_7C15,
                }),
            })
        })
    }

    pub(crate) fn check<F: Read + Seek>(&self, file: &mut F) -> Result<(), ProductFailure> {
        check_product(file, &self.entry, &self.bundle, &self.plan, &self.inputs)
    }

    pub(crate) fn product(&mut self) -> Vec<u8> {
        let mut file = Cursor::new(Vec::new());
        self.write(&mut file).unwrap();
        file.into_inner()
    }
}

#[derive(Debug, Default)]
pub(crate) struct Reads {
    pub(crate) bytes: u64,
    /// The largest buffer a read was asked to fill.
    pub(crate) largest: usize,
}

pub(crate) struct Recorder<F> {
    pub(crate) inner: F,
    reads: Reads,
}

impl<F> Recorder<F> {
    pub(crate) fn new(inner: F) -> Self {
        Self {
            inner,
            reads: Reads::default(),
        }
    }

    pub(crate) fn take(&mut self) -> Reads {
        std::mem::take(&mut self.reads)
    }
}

impl<F: Read> Read for Recorder<F> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reads.largest = self.reads.largest.max(buf.len());
        let read = self.inner.read(buf)?;
        self.reads.bytes += read as u64;
        Ok(read)
    }
}

impl<F: Write> Write for Recorder<F> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl<F: Seek> Seek for Recorder<F> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}
