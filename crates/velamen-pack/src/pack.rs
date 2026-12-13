use std::ffi::OsStr;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::Serialize;
use velamen_format::{BuildError, InputEntry, InputKind, Layout};
use velamen_path::eq_ignore_case;
use velamen_pe::DllCharacteristics;

use crate::analysis::{
    AnalysisError, AppFile, EntryExe, EntryName, FileData, analyze, package_static_imports,
};
use crate::arch::Arch;
use crate::classify::{DllFlagPatch, check_entry};
use crate::collect::{Item, ItemKind, collect, name_units, read_entry};
use crate::diagnostics::{Problem, Warning};
use crate::dotnet::{DotnetInfo, EntryBundle};
use crate::error::{PackError, SelfCheckError, io_at};
use crate::host_file;
use crate::manifest::Manifest;
use crate::output::{Inputs, OutputGuard, resolved};
use crate::product::{ProductFailure, check_product, plan, write_product};
use crate::runtime::{MAX_RUNTIME_IMAGE_LEN, RuntimeImage};

/// The runtime images a build of Velamen carries, by architecture.
#[derive(Debug, Clone, Copy, Default)]
pub struct Runtimes<'a> {
    /// The x64 runtime image.
    pub x64: Option<&'a [u8]>,
    /// The ARM64 runtime image.
    pub arm64: Option<&'a [u8]>,
}

impl<'a> Runtimes<'a> {
    #[must_use]
    pub(crate) const fn get(&self, arch: Arch) -> Option<&'a [u8]> {
        match arch {
            Arch::X64 => self.x64,
            Arch::Arm64 => self.arm64,
        }
    }
}

/// What [`pack`] makes.
#[derive(Debug, Clone, Copy)]
pub enum PackMode<'a> {
    /// Carries the image for the entry's architecture, which must exist and have an entry.
    Runtime(Runtimes<'a>),
    /// Like `Runtime`, with a development image from this file, which the output may not
    /// replace under any name.
    RuntimeFile(&'a Path),
    /// No runtime: the product starts as the bare entry EXE. For layout and format tests
    /// only.
    LayoutOnly,
}

#[derive(Debug)]
struct RuntimeFile<'a> {
    path: &'a Path,
    /// Names the file read.
    resolved: PathBuf,
    metadata: Metadata,
    bytes: Vec<u8>,
}

impl<'a> RuntimeFile<'a> {
    /// One byte more than the largest valid image lets parsing refuse a longer file. Only a
    /// regular file is opened, since opening a pipe or device may block or have side effects.
    fn read(path: &'a Path) -> Result<Self, PackError> {
        let resolved = resolved(path).map_err(io_at(path))?;
        let metadata = fs::metadata(&resolved).map_err(io_at(path))?;
        if !host_file::is_regular_file(&metadata) {
            let error = io::Error::new(io::ErrorKind::InvalidInput, "not a regular file");
            return Err(io_at(path)(error));
        }
        let mut bytes = Vec::new();
        File::open(&resolved)
            .and_then(|file| file.take(MAX_RUNTIME_IMAGE_LEN + 1).read_to_end(&mut bytes))
            .map_err(io_at(path))?;
        Ok(Self {
            path,
            resolved,
            metadata,
            bytes,
        })
    }
}

#[derive(Debug)]
enum RuntimeSource<'a> {
    Images(Runtimes<'a>),
    File(Box<RuntimeFile<'a>>),
    LayoutOnly,
}

impl<'a> RuntimeSource<'a> {
    fn new(mode: &PackMode<'a>) -> Result<Self, PackError> {
        Ok(match *mode {
            PackMode::Runtime(images) => Self::Images(images),
            PackMode::RuntimeFile(path) => Self::File(Box::new(RuntimeFile::read(path)?)),
            PackMode::LayoutOnly => Self::LayoutOnly,
        })
    }

    fn image(&self, arch: Arch) -> Result<RuntimeImage<'_>, PackError> {
        let runtime = match self {
            Self::Images(images) => {
                let bytes = images.get(arch).ok_or(PackError::RuntimeMissing(arch))?;
                RuntimeImage::parse(bytes).map_err(PackError::RuntimeInvalid)?
            }
            Self::File(file) => {
                RuntimeImage::parse(&file.bytes).map_err(|error| PackError::RuntimeFileInvalid {
                    path: file.path.to_owned(),
                    error,
                })?
            }
            Self::LayoutOnly => return Ok(RuntimeImage::layout_only(arch)),
        };
        if runtime.arch() != arch {
            return Err(PackError::RuntimeArchitecture {
                runtime: runtime.arch(),
                entry: arch,
            });
        }
        if runtime.entry().is_none() {
            return Err(PackError::RuntimeWithoutEntry(arch));
        }
        Ok(runtime)
    }

    fn file(&self) -> Option<(&Path, &Metadata)> {
        match self {
            Self::File(file) => Some((&file.resolved, &file.metadata)),
            Self::Images(_) | Self::LayoutOnly => None,
        }
    }
}

/// What `pack` produced.
#[derive(Debug, Clone, Serialize)]
pub struct PackReport {
    /// The product.
    pub output: PathBuf,
    /// Its architecture.
    pub architecture: Arch,
    /// Whether the product starts a runtime; `false` for a layout-only product.
    pub starts_runtime: bool,
    /// Size of the product in bytes.
    pub product_len: u64,
    /// Size of the package in bytes.
    pub package_len: u64,
    /// Number of package entries.
    pub entries: usize,
    /// Number of package modules among them.
    pub modules: usize,
    /// The .NET application, if it is one.
    pub dotnet: Option<DotnetInfo>,
    /// Everything worth knowing that did not stop packing.
    pub warnings: Vec<Warning>,
}

fn rejected(problems: Vec<Problem>, warnings: Vec<Warning>) -> PackError {
    PackError::Rejected { problems, warnings }
}

fn os_units(name: &OsStr) -> Vec<u16> {
    name_units(name).unwrap_or_else(|| name.to_string_lossy().encode_utf16().collect())
}

fn item_source(items: &[Item], index: usize) -> io::Result<&Path> {
    items
        .get(index)
        .map(|item| item.source.as_path())
        .ok_or_else(|| io::Error::other("no such input"))
}

fn named(path: &Path) -> impl FnOnce(io::Error) -> io::Error + '_ {
    move |error| io::Error::new(error.kind(), format!("{}: {error}", path.display()))
}

struct DiskData<'i> {
    items: &'i [Item],
}

impl FileData for DiskData<'_> {
    fn starts_with_mz(&mut self, index: usize) -> io::Result<bool> {
        let path = item_source(self.items, index)?;
        let file = File::open(path).map_err(named(path))?;
        has_mz_magic(file).map_err(named(path))
    }

    fn read(&mut self, index: usize) -> io::Result<Vec<u8>> {
        let path = item_source(self.items, index)?;
        fs::read(path).map_err(named(path))
    }
}

fn has_mz_magic(mut reader: impl Read) -> io::Result<bool> {
    let mut magic = [0; 2];
    match reader.read_exact(&mut magic) {
        Ok(()) => Ok(magic == *b"MZ"),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(error),
    }
}

struct TempFile {
    // Declared first, so that the file is closed before its path is removed.
    file: File,
    path: TempPath,
}

/// Removed when dropped unless emptied.
struct TempPath(PathBuf);

impl Drop for TempPath {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            // Best effort: the publish already failed, and its error is what matters.
            let _ = fs::remove_file(&self.0);
        }
    }
}

impl TempFile {
    fn create(dir: &Path, name: &OsStr) -> io::Result<Self> {
        let pid = std::process::id();
        for attempt in 0_u32.. {
            let mut file_name = OsStr::new(".").to_owned();
            file_name.push(name);
            file_name.push(format!(".velamen-{pid}-{attempt}.tmp"));
            let path = dir.join(file_name);
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => {
                    return Ok(Self {
                        file,
                        path: TempPath(path),
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists && attempt < 100 => {}
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::other("no free temporary file name"))
    }

    fn publish(self, target: &Path) -> io::Result<()> {
        let Self { file, mut path } = self;
        let synced = file.sync_all();
        drop(file);
        synced?;
        fs::rename(&path.0, target)?;
        path.0 = PathBuf::new();
        Ok(())
    }
}

fn package_inputs(
    items: &[Item],
    modules: &[bool],
    dll_flags: &[Option<DllFlagPatch>],
) -> Vec<InputEntry> {
    items
        .iter()
        .zip(modules)
        .zip(dll_flags)
        .map(|((item, &module), flag)| InputEntry {
            path: item.path.clone(),
            kind: match item.kind {
                ItemKind::File { size } => InputKind::File {
                    size,
                    module,
                    dll_flag_added: flag.is_some(),
                },
                ItemKind::Directory => InputKind::Directory,
            },
            attributes: item.attributes,
            creation_time: item.creation_time,
            last_write_time: item.last_write_time,
        })
        .collect()
}

/// Renames the temporary file `write` filled over `target` only when `write` succeeds;
/// `write` gets the temporary path for errors.
fn publish(
    target: &Path,
    write: impl FnOnce(&mut File, &Path) -> Result<(), PackError>,
) -> Result<(), PackError> {
    let out_dir = target.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(out_dir).map_err(io_at(out_dir))?;
    let mut temp = TempFile::create(out_dir, target.file_name().unwrap_or_default())
        .map_err(io_at(out_dir))?;
    write(&mut temp.file, &temp.path.0)?;
    temp.publish(target).map_err(io_at(target))
}

/// Applies `patch` while reading, so the input file is never written.
struct PackageFile {
    file: File,
    patch: Option<DllFlagPatch>,
    position: u64,
}

impl PackageFile {
    fn open(items: &[Item], input: usize, patch: Option<DllFlagPatch>) -> io::Result<Self> {
        let source = item_source(items, input)?;
        Ok(Self {
            file: File::open(source).map_err(named(source))?,
            patch,
            position: 0,
        })
    }
}

impl Read for PackageFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.file.read(buf)?;
        if let Some(patch) = &self.patch {
            let filled = buf.get_mut(..read).unwrap_or_default();
            for (offset, &value) in (patch.offset..).zip(&patch.value) {
                if let Some(byte) = offset
                    .checked_sub(self.position)
                    .and_then(|at| usize::try_from(at).ok())
                    .and_then(|at| filled.get_mut(at))
                {
                    *byte = value;
                }
            }
        }
        self.position += read as u64;
        Ok(read)
    }
}

fn product_error(path: &Path) -> impl FnOnce(ProductFailure) -> PackError + '_ {
    move |failure| match failure {
        ProductFailure::Io(error) => io_at(path)(error),
        ProductFailure::Package(velamen_format::WriteError::Source { error, .. }) => {
            PackError::Read(error)
        }
        ProductFailure::Package(error) => PackError::SelfCheck(SelfCheckError::Package(error)),
        ProductFailure::Mismatch(mismatch) => {
            PackError::SelfCheck(SelfCheckError::Mismatch(mismatch))
        }
    }
}

fn shadowing<'i>(items: &'i [Item], output: &Path) -> impl Iterator<Item = Problem> + 'i {
    let product_name = os_units(output.file_name().unwrap_or_default());
    items
        .iter()
        .filter(move |item| {
            item.path.components().nth(1).is_none()
                && eq_ignore_case(item.path.as_units(), &product_name)
        })
        .map(|item| Problem::ShadowsProduct {
            path: item.path.clone(),
        })
}

fn signing_warnings(warnings: &mut Vec<Warning>, stripped: bool, flags: DllCharacteristics) {
    if stripped {
        warnings.push(Warning::SignatureRemoved);
    }
    if flags.contains(DllCharacteristics::FORCE_INTEGRITY) {
        warnings.push(Warning::ForceIntegrity);
    }
}

/// Packs the application `manifest_path` describes into `output`. File times later than
/// `latest_time` are recorded as `latest_time`, so that inputs differing only in such times
/// give the same product. A failure leaves any existing `output` untouched.
///
/// # Errors
///
/// [`PackError::Rejected`] lists every problem with the input.
pub fn pack(
    manifest_path: &Path,
    output: &Path,
    mode: &PackMode<'_>,
    latest_time: Option<SystemTime>,
) -> Result<PackReport, PackError> {
    let runtimes = RuntimeSource::new(mode)?;
    let text = fs::read_to_string(manifest_path).map_err(io_at(manifest_path))?;
    let base = manifest_path.parent().unwrap_or_else(|| Path::new(""));
    let manifest = Manifest::parse(&text, base)
        .map_err(|error| rejected(vec![Problem::Manifest(error)], Vec::new()))?;
    let source = read_entry(&manifest.entry)?;
    let entry = &source.bytes;
    let (arch, image) = check_entry(&manifest.entry, entry).map_err(|p| rejected(p, Vec::new()))?;
    let runtime = runtimes.image(arch)?;
    let started = runtime.entry().is_some();
    let inputs = Inputs {
        manifest_path,
        manifest: &manifest,
        entry_dir: source.dir,
        entry: &source.metadata,
        runtime_file: runtimes.file(),
    };
    let output_guard = OutputGuard::new(output, &inputs)?;

    let mut problems = Vec::new();
    let mut warnings: Vec<Warning> = Warning::for_runtime(arch, started).into_iter().collect();
    let items = collect(
        &manifest,
        source.dir,
        &os_units(source.name),
        &output_guard,
        latest_time,
        &mut problems,
    )?;
    problems.extend(shadowing(&items, output));
    let files: Vec<AppFile> = items
        .iter()
        .map(|item| AppFile {
            path: item.path.clone(),
            is_file: item.kind != ItemKind::Directory,
        })
        .collect();
    let entry_exe = EntryExe {
        module_name: &output.file_name().unwrap_or_default().to_string_lossy(),
        file_name: EntryName::Known(&source.name.to_string_lossy()),
        pe: *image.pe(),
        redirected_imports: &[],
        bundle: EntryBundle::of(entry).map_err(PackError::Read)?,
    };
    let analysis = analyze(
        &entry_exe,
        arch,
        &files,
        &mut DiskData { items: &items },
        &mut problems,
        &mut warnings,
    )
    .map_err(|error| match error {
        AnalysisError::Read(error) => PackError::Read(error),
        AnalysisError::Catalog(error) => PackError::Read(io::Error::other(error)),
    })?;

    if !problems.is_empty() {
        return Err(rejected(problems, warnings));
    }
    let package_imports = package_static_imports(&analysis);
    let inputs = package_inputs(&items, &analysis.modules, &analysis.dll_flags);
    let layout = match Layout::new(&inputs) {
        Ok(layout) => layout,
        Err(BuildError::TooLarge) => return Err(rejected(vec![Problem::TooLarge], warnings)),
        // Collection already rejected conflicts and missing parents.
        Err(error) => return Err(PackError::SelfCheck(SelfCheckError::Layout(error))),
    };
    let mut plan = plan(
        &image,
        &manifest.entry,
        &runtime,
        layout.package_len(),
        &package_imports,
    )
    .map_err(|problem| rejected(vec![problem], warnings.clone()))?;
    signing_warnings(
        &mut warnings,
        plan.certificate_removed(),
        entry_exe.pe.optional_header().dll_characteristics,
    );

    let dll_flags = &analysis.dll_flags;
    publish(output_guard.target(), |file, path| {
        write_product(file, entry, &mut plan, &layout, |input| {
            PackageFile::open(&items, input, dll_flags.get(input).copied().flatten())
        })
        .and_then(|()| check_product(file, entry, &entry_exe.bundle, &plan, &inputs))
        .map_err(product_error(path))
    })?;

    Ok(PackReport {
        output: output.to_owned(),
        architecture: arch,
        starts_runtime: started,
        product_len: plan.product_len(),
        package_len: plan.descriptor().package_len,
        entries: inputs.len(),
        modules: analysis.modules.iter().filter(|&&m| m).count(),
        dotnet: analysis.dotnet,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Seek, SeekFrom, Write};

    use super::*;
    use crate::product::Mismatch;
    use crate::product::fixture::{Fixture, exe, image_end};
    use velamen_testkit::Scratch;
    use velamen_testkit::pack_temp;

    struct Unreadable<'f>(&'f mut File);

    impl Read for Unreadable<'_> {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("injected read failure"))
        }
    }

    impl Seek for Unreadable<'_> {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            self.0.seek(pos)
        }
    }

    #[test]
    fn the_mz_magic_is_read_across_short_reads() {
        assert!(has_mz_magic(b"M".chain(&b"Z\x90"[..])).unwrap());
        assert!(!has_mz_magic(&b"M"[..]).unwrap());
        assert!(!has_mz_magic(&b"ZM"[..]).unwrap());
        let error = has_mz_magic(Unreadable(
            &mut File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap(),
        ))
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
    }

    /// The tests that check `pack` leaves no temporary file behind find them by name.
    #[test]
    fn the_testkit_recognizes_the_temporary_file_names() {
        let dir = Scratch::new("temporary-name");
        let temp = TempFile::create(&dir, OsStr::new("app.exe")).unwrap();
        assert_eq!(
            pack_temp::leftovers(&dir, OsStr::new("app.exe")),
            [temp.path.0.file_name().unwrap()]
        );
    }

    #[test]
    fn products_that_fail_their_check_are_not_published() {
        let dir = Scratch::new("publish");
        let target = dir.join("app.exe");
        fs::write(&target, b"previous product").unwrap();
        let leftovers = || pack_temp::leftovers(&dir, OsStr::new("app.exe"));
        let mut fixture = Fixture::new(exe(0, b"overlay"), b"", 0x1_0000);

        let result = publish(&target, |file, path| {
            fixture.write(file).map_err(product_error(path))?;
            file.seek(SeekFrom::Start(image_end() as u64 + 1)).unwrap();
            file.write_all(b"?").unwrap();
            fixture.check(file).map_err(product_error(path))
        });
        assert!(
            matches!(
                result,
                Err(PackError::SelfCheck(SelfCheckError::Mismatch(
                    Mismatch::Original(_)
                )))
            ),
            "{result:?}"
        );
        assert_eq!(fs::read(&target).unwrap(), b"previous product");
        assert!(
            leftovers().is_empty(),
            "temporary files left: {:?}",
            leftovers()
        );

        let result = publish(&target, |file, path| {
            fixture.write(file).map_err(product_error(path))?;
            fixture
                .check(&mut Unreadable(file))
                .map_err(product_error(path))
        });
        assert!(matches!(result, Err(PackError::Io { .. })), "{result:?}");
        assert_eq!(fs::read(&target).unwrap(), b"previous product");
        assert!(
            leftovers().is_empty(),
            "temporary files left: {:?}",
            leftovers()
        );

        publish(&target, |file, path| {
            fixture.write(file).map_err(product_error(path))?;
            fixture.check(file).map_err(product_error(path))
        })
        .unwrap();
        assert_eq!(fs::read(&target).unwrap(), fixture.product());
        assert!(
            leftovers().is_empty(),
            "temporary files left: {:?}",
            leftovers()
        );
    }
}
