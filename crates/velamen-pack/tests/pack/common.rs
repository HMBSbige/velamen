use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::ops::Range;
use std::path::{Path, PathBuf};

use velamen_format::{Lookup, Package};
use velamen_pack::{
    Arch, FileInfo, Inspection, PackError, PackMode, PackReport, Problem, Runtimes,
    encode_runtime_image,
};
use velamen_pe::PeFile;
use velamen_testkit::{Scratch, utf16};

/// Writes `velamen.toml` with `entry = "app/<entry>"` and the given `files`.
pub(crate) fn manifest(scratch: &Scratch, entry: &str, files: &[&str]) -> PathBuf {
    let files: Vec<String> = files.iter().map(|i| format!("{i:?}")).collect();
    let text = format!("entry = \"app/{entry}\"\nfiles = [{}]\n", files.join(", "));
    scratch.write("velamen.toml", text.as_bytes())
}

/// Not machine code: no test runs a product that carries it.
pub(crate) const STAND_IN_CODE: &[u8] = b"runtime code stand-in";
/// The entry offset of [`runtime_image`], not zero so that tests see it added.
pub(crate) const STAND_IN_ENTRY: u32 = 1;

/// With a TLS preloader, like the real runtime.
pub(crate) fn runtime_image(arch: Arch) -> Vec<u8> {
    encode_runtime_image(arch, Some(STAND_IN_ENTRY), Some(2), STAND_IN_CODE).unwrap()
}

pub(crate) enum OwnedRuntimes {
    LayoutOnly,
    Images { x64: Vec<u8>, arm64: Vec<u8> },
}

impl OwnedRuntimes {
    pub(crate) fn runtime() -> Self {
        Self::Images {
            x64: runtime_image(Arch::X64),
            arm64: runtime_image(Arch::Arm64),
        }
    }

    pub(crate) fn get(&self) -> PackMode<'_> {
        match self {
            Self::LayoutOnly => PackMode::LayoutOnly,
            Self::Images { x64, arm64 } => PackMode::Runtime(Runtimes {
                x64: Some(x64),
                arm64: Some(arm64),
            }),
        }
    }
}

pub(crate) fn pack_with(
    scratch: &Scratch,
    runtimes: &OwnedRuntimes,
    out: &str,
) -> Result<PackReport, PackError> {
    velamen_pack::pack(
        &scratch.path("velamen.toml"),
        &scratch.path(out),
        &runtimes.get(),
        None,
    )
}

pub(crate) fn pack(scratch: &Scratch) -> Result<PackReport, PackError> {
    pack_with(scratch, &OwnedRuntimes::LayoutOnly, "dist/app.exe")
}

pub(crate) fn rejection(result: Result<PackReport, PackError>) -> Vec<Problem> {
    match result {
        Err(PackError::Rejected { problems, .. }) => problems,
        other => panic!("expected a rejection, got {other:?}"),
    }
}

pub(crate) fn codes(problems: &[Problem]) -> Vec<&'static str> {
    problems.iter().map(Problem::code).collect()
}

/// One message per line.
pub(crate) fn messages(problems: &[Problem]) -> String {
    problems
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn assert_rejects(result: Result<PackReport, PackError>, code: &str) -> Vec<Problem> {
    let problems = rejection(result);
    assert!(
        problems.iter().any(|p| p.code() == code),
        "expected {code}, got:\n{}",
        messages(&problems)
    );
    problems
}

pub(crate) fn read(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
}

pub(crate) fn file_info<'a>(inspection: &'a Inspection, path: &str) -> &'a FileInfo {
    inspection
        .files
        .iter()
        .find(|file| file.path == path)
        .unwrap_or_else(|| panic!("{path}: missing from the package"))
}

/// The COFF `Characteristics` of the package file at `path`.
pub(crate) fn package_characteristics(product: &[u8], inspection: &Inspection, path: &str) -> u16 {
    let offset = usize::try_from(inspection.package.offset).unwrap();
    let package = Package::parse(&product[offset..]).unwrap();
    let Lookup::Entry(entry) = package.index().find(&utf16(path)) else {
        panic!("{path}: missing from the package");
    };
    let data = package.data(&entry).unwrap();
    PeFile::parse(data).unwrap().file_header().characteristics.0
}

/// The largest piece of file data read at once.
pub(crate) const PIECE: usize = 0x1_0000;

pub(crate) fn len(range: &Range<u64>) -> u64 {
    range.end - range.start
}

pub(crate) struct Recorder<R> {
    pub(crate) inner: R,
    position: u64,
    pub(crate) reads: Vec<Range<u64>>,
    pub(crate) seeks: usize,
    pub(crate) largest: usize,
}

impl<R> Recorder<R> {
    pub(crate) fn new(inner: R) -> Self {
        Self {
            inner,
            position: 0,
            reads: Vec::new(),
            seeks: 0,
            largest: 0,
        }
    }

    pub(crate) fn bytes_read(&self) -> u64 {
        self.reads.iter().map(len).sum()
    }
}

impl<R: Read> Read for Recorder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.largest = self.largest.max(buf.len());
        let read = self.inner.read(buf)?;
        self.reads.push(self.position..self.position + read as u64);
        self.position += read as u64;
        Ok(read)
    }
}

impl<R: Seek> Seek for Recorder<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.seeks += 1;
        self.position = self.inner.seek(pos)?;
        Ok(self.position)
    }
}

/// Reproducible bytes without zero runs.
pub(crate) fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0] | 1
        })
        .collect()
}
