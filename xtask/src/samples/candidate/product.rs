//! The product is read by range, so that memory does not grow with its length.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use velamen_format::{DESCRIPTOR_LEN, Descriptor, HEADER_LEN, Header, MAX_FILE_LEN};
use velamen_pack::dotnet::{AppModel, Deployment, DotnetInfo, Extraction};
use velamen_pack::{DESCRIPTOR_SECTION, PackageInfo};
use velamen_pe::PeHeaders;

use crate::samples::Model;
use crate::samples::entry::{Run, Runtime, Start};

const PIECE_LEN: usize = 1 << 16;

#[derive(Debug)]
pub(super) struct Product<R> {
    file: R,
    len: u64,
}

impl Product<File> {
    /// Held until dropped, so the checked bytes cannot change.
    pub(super) fn open(path: &Path) -> Result<Self> {
        let file = open_read_only(path)
            .with_context(|| format!("opening {} for reading only", path.display()))?;
        let metadata = file
            .metadata()
            .with_context(|| format!("querying {}", path.display()))?;
        ensure!(
            metadata.is_file(),
            "refused {}; nothing ran: it is not a regular file",
            path.display()
        );
        Self::new(file, metadata.len())
            .with_context(|| format!("refused {}; nothing ran", path.display()))
    }
}

/// While it is open, others may only read it: renaming or replacing the file needs the
/// delete access that `FILE_SHARE_DELETE` would share.
#[cfg(windows)]
fn open_read_only(path: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt as _;

    const FILE_SHARE_READ: u32 = 0x1;
    File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
}

/// The comparison runs on Windows only; elsewhere it stops before opening the product.
#[cfg(not(windows))]
fn open_read_only(path: &Path) -> io::Result<File> {
    File::open(path)
}

impl<R: Read + Seek> Product<R> {
    pub(super) fn new(file: R, len: u64) -> Result<Self> {
        ensure!(
            len < MAX_FILE_LEN,
            "it has {len} bytes, at or above the 4 GiB limit of a product; none of them was read"
        );
        Ok(Self { file, len })
    }

    /// The header and index of `package`, where `inspect` placed it: what
    /// [`Index::parse`](velamen_format::Index::parse) reads.
    pub(super) fn package_index(&mut self, package: &PackageInfo) -> Result<Vec<u8>> {
        let mut bytes = vec![0; usize::try_from(package.len.min(HEADER_LEN as u64))?];
        self.read_at(package.offset, &mut bytes)?;
        let index_end = Header::parse(&bytes)?.index_end();
        ensure!(
            index_end <= package.len,
            "the package index does not fit the package"
        );
        let index_end = usize::try_from(index_end)?;
        bytes.try_reserve_exact(index_end.saturating_sub(bytes.len()))?;
        bytes.resize(index_end, 0);
        let index = bytes.get_mut(HEADER_LEN..).unwrap_or_default();
        self.read_at(package.offset + HEADER_LEN as u64, index)?;
        Ok(bytes)
    }

    /// Both are read in pieces; `range` must lie in `other`.
    pub(super) fn matches(
        &mut self,
        other: &mut (impl Read + Seek),
        range: Range<u64>,
    ) -> io::Result<bool> {
        if range.end > self.len {
            return Ok(false);
        }
        self.file.seek(SeekFrom::Start(range.start))?;
        other.seek(SeekFrom::Start(range.start))?;
        let (mut mine, mut theirs) = (vec![0; PIECE_LEN], vec![0; PIECE_LEN]);
        let mut remaining = range.end.saturating_sub(range.start);
        while remaining > 0 {
            let len = usize::try_from(remaining).map_or(PIECE_LEN, |rest| rest.min(PIECE_LEN));
            let mine = mine.get_mut(..len).unwrap_or_default();
            let theirs = theirs.get_mut(..len).unwrap_or_default();
            self.file.read_exact(mine).map_err(changed)?;
            other.read_exact(theirs).map_err(changed)?;
            if mine != theirs {
                return Ok(false);
            }
            remaining -= len as u64;
        }
        Ok(true)
    }

    /// The descriptor at the start of `.vlmn`, the product's last section.
    pub(super) fn descriptor(&mut self) -> Result<Descriptor> {
        let len = self.len;
        let mut nt = Vec::new();
        let pe = PeHeaders::read_from(len, &mut nt, |offset, buf| {
            read_at(&mut self.file, len, offset, buf)
        })?
        .context("the product's headers")?;
        let section = pe
            .sections()
            .last()
            .filter(|section| section.name == DESCRIPTOR_SECTION)
            .context("the product's last section is not .vlmn")?;
        let mut descriptor = [0; DESCRIPTOR_LEN];
        self.read_at(u64::from(section.pointer_to_raw_data), &mut descriptor)?;
        Ok(Descriptor::parse(&descriptor)?)
    }

    pub(super) fn copy_to(&mut self, out: &mut impl Write) -> io::Result<()> {
        self.file.seek(SeekFrom::Start(0))?;
        let copied = io::copy(&mut (&mut self.file).take(self.len), out)?;
        if copied == self.len {
            Ok(())
        } else {
            Err(changed(io::ErrorKind::UnexpectedEof.into()))
        }
    }

    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        read_at(&mut self.file, self.len, offset, buf)
    }
}

/// `len` is the file's length when it was opened.
pub(super) fn read_at(
    file: &mut (impl Read + Seek),
    len: u64,
    offset: u64,
    buf: &mut [u8],
) -> io::Result<()> {
    if offset
        .checked_add(buf.len() as u64)
        .is_none_or(|end| end > len)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("a read at {offset:#x} reaches past the end of the {len:#x}-byte file"),
        ));
    }
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf).map_err(changed)
}

/// Names a read that came up short: the file changed after its length was taken.
fn changed(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the file ended before its length; it changed while it was read",
        )
    } else {
        error
    }
}

/// Why the product must not run, and where `inspect` placed the package unless it could not
/// read the product.
pub(super) fn check_product<R: Read + Seek>(
    product: &mut Product<R>,
    name: &str,
    run: &Run,
) -> (Vec<String>, Option<PackageInfo>) {
    let mut problems = Vec::new();
    match velamen_pack::verify_reader(&mut product.file, product.len) {
        Ok(verification) => problems.extend(
            verification
                .findings
                .iter()
                .map(|finding| format!("verify: {} finding: {finding}", finding.kind().name())),
        ),
        Err(error) => problems.push(format!("verify: {error}")),
    }
    let inspection = match velamen_pack::inspect_reader(&mut product.file, product.len, name) {
        Ok(inspection) => inspection,
        Err(error) => {
            problems.push(format!("inspect: {error}"));
            return (problems, None);
        }
    };
    if !inspection.runtime.entry {
        problems.push(
            "layout-only product: without a runtime entry it would start as its bare entry EXE"
                .into(),
        );
    }
    if inspection.architecture != velamen_pack::Arch::X64 {
        problems.push(format!("an {} product, not x64", inspection.architecture));
    }
    problems.extend(
        inspection
            .problems
            .iter()
            .map(|problem| format!("inspect: {problem}")),
    );
    if let Err(error) = check_form(inspection.dotnet.as_ref(), run) {
        problems.push(format!("{error:#}"));
    }
    (problems, Some(inspection.package))
}

fn check_form(dotnet: Option<&DotnetInfo>, run: &Run) -> Result<()> {
    let Runtime::Dotnet(version, Start::Published(form)) = run.runtime else {
        ensure!(
            dotnet.is_none(),
            "expected a native entry, got a .NET application"
        );
        return Ok(());
    };
    let model = match form.model() {
        Model::Aot => AppModel::NativeAot,
        Model::SingleFile => AppModel::SingleFile,
        Model::MultiFile => AppModel::MultiFile,
    };
    let dotnet = dotnet.context("inspect recognizes no .NET application")?;
    ensure!(
        dotnet.model == model,
        "expected a {model:?} product, got {:?}",
        dotnet.model
    );
    if model == AppModel::NativeAot {
        return Ok(());
    }
    let framework_dependent = match dotnet.deployment {
        Some(Deployment::FrameworkDependent { .. }) => Some(true),
        Some(Deployment::SelfContained { .. }) => Some(false),
        None => None,
    };
    let extraction = (model == AppModel::SingleFile).then_some(Extraction::No);
    ensure!(
        framework_dependent == Some(form.framework_dependent())
            && dotnet.extraction == extraction
            && dotnet.major_version == Some(version.major()),
        "expected .NET {} with framework-dependent {} and extraction {extraction:?}, got \
         .NET {:?} with framework-dependent {framework_dependent:?} and extraction {:?}",
        version.major(),
        form.framework_dependent(),
        dotnet.major_version,
        dotnet.extraction
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor};
    use std::path::PathBuf;

    use velamen_format::{Index, MAX_FILE_LEN};
    use velamen_testkit::Scratch;

    use super::{PIECE_LEN, Product, check_product};
    use crate::samples::candidate::fixture::{Virtual, packed};
    use crate::samples::entry::{Run, Runtime, Start};
    use crate::samples::{Arch, Dotnet, Form};

    fn run() -> Run {
        Run {
            arch: Arch::X64,
            runtime: Runtime::Dotnet(Dotnet::Net10, Start::Published(Form::Aot)),
            name: "driver",
            dir: PathBuf::new(),
        }
    }

    #[test]
    fn refuses_4_gib_before_reading() {
        for len in [MAX_FILE_LEN, MAX_FILE_LEN + 1, u64::MAX] {
            let mut file = Virtual::new(Vec::new(), len);
            let error = Product::new(&mut file, len).unwrap_err().to_string();
            assert!(error.contains("4 GiB limit"), "{error}");
            assert_eq!(file.calls, 0);
        }
        let len = MAX_FILE_LEN - 1;
        Product::new(Virtual::new(Vec::new(), len), len).unwrap();
    }

    #[test]
    fn refuses_a_sparse_file_after_its_first_bytes() {
        let len = MAX_FILE_LEN - 1;
        let mut file = Virtual::new(Vec::new(), len);
        let mut product = Product::new(&mut file, len).unwrap();
        let (refusals, package) = check_product(&mut product, "Driver.exe", &run());
        assert_eq!(refusals.len(), 2, "{refusals:?}");
        assert!(
            refusals[0].starts_with("verify: structure finding"),
            "{refusals:?}"
        );
        assert!(refusals[1].starts_with("inspect: "), "{refusals:?}");
        assert!(package.is_none());
        assert!(file.read <= 128, "{} bytes read", file.read);
    }

    #[test]
    fn checks_a_product_by_range() {
        let scratch = Scratch::new("candidate");
        let (_, bytes) = packed(&scratch);
        let len = MAX_FILE_LEN - 1;
        let mut file = Virtual::new(bytes.clone(), len);
        let mut product = Product::new(&mut file, len).unwrap();
        let (refusals, package) = check_product(&mut product, "Driver.exe", &run());
        assert_eq!(
            refusals,
            [
                "layout-only product: without a runtime entry it would start as its bare entry EXE",
                "inspect recognizes no .NET application",
            ]
        );
        let index = product.package_index(&package.unwrap()).unwrap();
        assert_eq!(Index::parse(&index).unwrap().entries().count(), 3);
        assert!(
            file.read < 3 * bytes.len() as u64,
            "{} bytes read of a {}-byte product",
            file.read,
            bytes.len()
        );
        assert!(
            file.longest <= PIECE_LEN,
            "a read of {} bytes",
            file.longest
        );
    }

    #[test]
    fn compares_every_piece() {
        let bytes: Vec<u8> = (0..=u8::MAX).cycle().take(3 * PIECE_LEN + 5).collect();
        let len = bytes.len() as u64;
        let mut product = Product::new(Cursor::new(bytes.clone()), len).unwrap();
        assert!(product.matches(&mut Cursor::new(&bytes), 1..len).unwrap());
        let mut other = bytes.clone();
        *other.last_mut().unwrap() ^= 1;
        assert!(!product.matches(&mut Cursor::new(&other), 1..len).unwrap());
        assert!(
            product
                .matches(&mut Cursor::new(&other), 1..len - 1)
                .unwrap()
        );
        other.push(0);
        assert!(
            !product
                .matches(&mut Cursor::new(&other), 0..len + 1)
                .unwrap()
        );
    }

    #[test]
    fn copies_the_whole_file_it_holds() {
        let bytes: Vec<u8> = (0..=u8::MAX).cycle().take(3 * PIECE_LEN + 5).collect();
        let len = bytes.len() as u64 + 7;
        let mut product = Product::new(Virtual::new(bytes.clone(), len), len).unwrap();
        // The checks left the file elsewhere; the copy starts at its beginning.
        assert!(product.matches(&mut Cursor::new(&bytes), 100..200).unwrap());
        let mut out = Cursor::new(Vec::new());
        product.copy_to(&mut out).unwrap();
        let mut expected = bytes;
        expected.resize(expected.len() + 7, 0);
        assert_eq!(out.into_inner(), expected);

        let mut shrunk = Product::new(Cursor::new([1; 10]), 11).unwrap();
        let error = shrunk.copy_to(&mut io::sink()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert!(
            error.to_string().contains("changed while it was read"),
            "{error}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn holds_the_file_against_changes() {
        use std::fs::{self, File};

        const ERROR_SHARING_VIOLATION: i32 = 32;
        let scratch = Scratch::new("candidate");
        let path = scratch.join("Driver.exe");
        fs::write(&path, b"MZ").unwrap();
        let other = scratch.join("other.exe");
        fs::write(&other, b"other").unwrap();

        let product = Product::open(&path).unwrap();
        assert_eq!(product.len, 2);
        assert_eq!(fs::read(&path).unwrap(), b"MZ");
        let errors = [
            File::options().write(true).open(&path).unwrap_err(),
            File::options().append(true).open(&path).unwrap_err(),
            fs::remove_file(&path).unwrap_err(),
            fs::rename(&path, scratch.join("moved.exe")).unwrap_err(),
        ];
        let codes = errors.map(|error| error.raw_os_error());
        assert_eq!(codes, [Some(ERROR_SHARING_VIOLATION); 4]);
        // Replacing it fails too, as access denied.
        fs::rename(&other, &path).unwrap_err();
        assert_eq!(fs::read(&path).unwrap(), b"MZ");
        drop(product);
        fs::rename(&other, &path).unwrap();

        let error = Product::open(&scratch).unwrap_err();
        assert!(format!("{error:#}").contains(&scratch.display().to_string()));
    }
}
