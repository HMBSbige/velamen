use std::ffi::OsStr;
use std::fmt;
use std::fs::File;
use std::io::{self, Cursor, Read, Seek};
use std::ops::Range;
use std::path::Path;

use serde::Serialize;
use velamen_format::{Entry, EntryKind, Name, VERSION};
use velamen_modules::{Binding, ImportRef, ImportedModule, SymbolRef};
use velamen_path::LogicalPath;
use velamen_pe::{DirectoryIndex, PeFile};
use velamen_product::{ProductError, RedirectedImport, RedirectedSymbol, read_redirected_imports};

use crate::analysis::{
    AnalysisError, AppFile, EntryExe, EntryName, FileData, ImportInfo, ModuleInfo, analyze,
    file_stem,
};
use crate::arch::Arch;
use crate::classify::FileClass;
use crate::diagnostics::{Problem, StructureError, Warning};
use crate::dotnet::{DotnetInfo, EntryBundle};
use crate::error::InspectError;
use crate::product::{locate_in, parse_index, read_index, starts_runtime};
use crate::source::Source;

/// The runtime embedded in a product.
#[derive(Debug, Clone, Serialize)]
pub struct RuntimeInfo {
    /// Length of its code; zero for a layout-only product.
    pub code_len: u32,
    /// Whether the product starts its runtime, at the entry point or from the TLS
    /// preloader.
    pub entry: bool,
    /// Whether the runtime starts from a TLS preloader before the entry point.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub tls_preloader: bool,
}

/// Where the package lies.
#[derive(Debug, Clone, Serialize)]
pub struct PackageInfo {
    /// Package format version.
    pub format_version: u32,
    /// File offset.
    pub offset: u64,
    /// Length in bytes.
    pub len: u64,
    /// Number of entries.
    pub entries: u32,
}

/// What a package entry is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileKind {
    /// A file.
    File,
    /// A directory.
    Directory,
}

/// One package entry.
#[derive(Debug, Clone, Serialize)]
pub struct FileInfo {
    /// The logical path.
    pub path: String,
    /// A file or a directory.
    pub kind: FileKind,
    /// Size in bytes; zero for directories.
    pub size: u64,
    /// Whether the entry is a package module.
    pub module: bool,
    /// Whether the packer set `IMAGE_FILE_DLL`, so the bytes differ from the input file's.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub dll_flag_added: bool,
    /// What the file is, by its headers.
    pub class: FileClass,
    /// Win32 attributes as stored.
    pub attributes: u32,
}

/// The entry's optional header `Subsystem`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Subsystem {
    /// A Windows GUI program.
    Gui,
    /// A Windows console program.
    Console,
    /// Another subsystem, which only a product `pack` did not write can have.
    #[serde(untagged)]
    Other(u16),
}

impl From<velamen_pe::Subsystem> for Subsystem {
    fn from(subsystem: velamen_pe::Subsystem) -> Self {
        match subsystem {
            velamen_pe::Subsystem::WINDOWS_GUI => Self::Gui,
            velamen_pe::Subsystem::WINDOWS_CUI => Self::Console,
            other => Self::Other(other.0),
        }
    }
}

impl fmt::Display for Subsystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Gui => f.write_str("gui"),
            Self::Console => f.write_str("console"),
            Self::Other(value) => write!(f, "subsystem {value}"),
        }
    }
}

/// What `inspect` reports.
#[derive(Debug, Clone, Serialize)]
pub struct Inspection {
    /// The product architecture.
    pub architecture: Arch,
    /// The kind of program the entry is.
    pub subsystem: Subsystem,
    /// Whether products for the architecture are verified to work; `None` for a layout-only product,
    /// which starts no runtime.
    pub verified: Option<bool>,
    /// Whether the product carries an Authenticode certificate table.
    pub signed: bool,
    /// Size of the product in bytes.
    pub product_len: u64,
    /// Descriptor version.
    pub descriptor_version: u32,
    /// The embedded runtime.
    pub runtime: RuntimeInfo,
    /// The package.
    pub package: PackageInfo,
    /// The package entries in package order.
    pub files: Vec<FileInfo>,
    /// The entry's imports as declared before packing: those still in its import directory,
    /// then the redirected ones, then delay-load and forwarder imports.
    pub entry_imports: Vec<ImportInfo>,
    /// The package modules and their imports.
    pub modules: Vec<ModuleInfo>,
    /// The .NET application, if it is one.
    pub dotnet: Option<DotnetInfo>,
    /// Warnings, including an unverified architecture.
    pub warnings: Vec<Warning>,
    /// Problems the input checks would report now; empty for a product `pack` made with
    /// this version.
    pub problems: Vec<Problem>,
}

type PackageEntry<'a> = (LogicalPath, Entry<'a>);

struct PackageData<'s, R> {
    source: &'s mut Source<R>,
    /// The file range of each file's data; `None` for directories.
    ranges: Vec<Option<Range<u64>>>,
}

impl<'s, R> PackageData<'s, R> {
    fn new(source: &'s mut Source<R>, package: &Range<u64>, entries: &[PackageEntry<'_>]) -> Self {
        // `parse_index` keeps every data range inside the package, which lies in the file.
        let ranges = entries
            .iter()
            .map(|(_, entry)| {
                let range = entry.data_range()?;
                Some(
                    package.start.checked_add(range.start)?
                        ..package.start.checked_add(range.end)?,
                )
            })
            .collect();
        Self { source, ranges }
    }

    fn range(&self, index: usize) -> io::Result<Range<u64>> {
        self.ranges
            .get(index)
            .cloned()
            .flatten()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no data for package entry"))
    }
}

impl<R: Read + Seek> FileData for PackageData<'_, R> {
    fn starts_with_mz(&mut self, index: usize) -> io::Result<bool> {
        let range = self.range(index)?;
        let mut magic = [0; 2];
        if range.end - range.start < magic.len() as u64 {
            return Ok(false);
        }
        self.source.read_at(range.start, &mut magic)?;
        Ok(magic == *b"MZ")
    }

    fn read(&mut self, index: usize) -> io::Result<Vec<u8>> {
        let range = self.range(index)?;
        self.source.read(range)
    }
}

/// The stem naming the sidecar JSON files: the product's, unless the root holds no
/// `<stem>.runtimeconfig.json` but exactly one other.
fn sidecar_stem(entries: &[PackageEntry<'_>], product_name: &str) -> String {
    let stem = file_stem(product_name);
    let mut own: Vec<u16> = stem.encode_utf16().collect();
    own.extend(".runtimeconfig.json".encode_utf16());
    let mut config = None;
    for (_, entry) in entries {
        if entry.parent().is_some() || entry.kind() != EntryKind::File {
            continue;
        }
        let name = entry.name();
        if name.cmp_ignore_case(&own).is_eq() {
            return stem.to_owned();
        }
        if let Some(config_stem) = strip_ascii_suffix(name, b".runtimeconfig.json")
            && config
                .replace(String::from_utf16_lossy(&config_stem))
                .is_some()
        {
            return stem.to_owned();
        }
    }
    config.unwrap_or_else(|| stem.to_owned())
}

fn strip_ascii_suffix(name: Name<'_>, suffix: &[u8]) -> Option<Vec<u16>> {
    let stem_len = name.len().checked_sub(suffix.len())?;
    let matches = name
        .units()
        .skip(stem_len)
        .zip(suffix)
        .all(|(unit, &byte)| unit == u16::from(byte));
    matches.then(|| name.units().take(stem_len).collect())
}

/// Describes the product at `path`, named by its file name.
///
/// # Errors
///
/// [`InspectError::Io`] when the file cannot be read or changes length; the others when it
/// is not a product with a readable package.
pub fn inspect_file(path: &Path) -> Result<Inspection, InspectError> {
    let mut file = File::open(path).map_err(InspectError::Io)?;
    let len = file.metadata().map_err(InspectError::Io)?.len();
    let name = path.file_name().map_or_default(OsStr::to_string_lossy);
    inspect_reader(&mut file, len, &name)
}

/// Describes `product`, whose file name is `product_name`.
///
/// # Errors
///
/// When the bytes are not a product with a readable package.
pub fn inspect(product: &[u8], product_name: &str) -> Result<Inspection, InspectError> {
    inspect_reader(Cursor::new(product), product.len() as u64, product_name)
}

/// Describes the product of `len` bytes read through `product`.
///
/// Imports find the entry by `product_name`, and the .NET sidecar files are found by it or
/// else as the only `*.runtimeconfig.json` in the root, since the entry's own name is not
/// recorded. Reads never pass `len` and skip the runtime code, the bundled files, the
/// certificate table and all but two bytes of each data file.
///
/// # Errors
///
/// [`InspectError::Io`] when a read fails or comes up short of `len`; the others when the
/// bytes are not a product with a readable package.
pub fn inspect_reader<R: Read + Seek>(
    product: R,
    len: u64,
    product_name: &str,
) -> Result<Inspection, InspectError> {
    let mut source = Source::new(product, len);
    let mut nt = Vec::new();
    let found = locate_in(&mut source, &mut nt)
        .map_err(InspectError::Io)?
        .map_err(InspectError::Product)?;
    let placement = &found.placement;
    let package = &placement.package;
    let index_bytes = read_index(&mut source, package).map_err(InspectError::Io)?;
    let index =
        parse_index(&index_bytes, package.end - package.start).map_err(InspectError::Format)?;
    let machine = found.pe.file_header().machine;
    let arch = Arch::from_machine(machine).ok_or(InspectError::UnsupportedMachine(machine.0))?;
    let descriptor = &placement.descriptor;
    let started = starts_runtime(descriptor);

    let mut problems = Vec::new();
    if let Err(error) = descriptor.check_package(index.header()) {
        problems.push(Problem::ProductStructure(StructureError::Package(error)));
    }
    let entries: Vec<PackageEntry<'_>> = index
        .entries()
        .filter_map(|entry| Some((LogicalPath::new(&entry.path()).ok()?, entry)))
        .collect();
    let files: Vec<AppFile> = entries
        .iter()
        .map(|(path, entry)| AppFile {
            path: path.clone(),
            is_file: entry.kind() == EntryKind::File,
        })
        .collect();
    let file_name = format!("{}.exe", sidecar_stem(&entries, product_name));

    let image = source
        .read(0..found.entry_image_end())
        .map_err(InspectError::Io)?;
    let pe = PeFile::parse(&image)
        .map_err(|error| InspectError::Product(ProductError::InvalidPe(error)))?;
    let bundle =
        EntryBundle::read(&mut source, &image, found.entry_end()).map_err(InspectError::Io)?;
    let unverified = Warning::for_runtime(arch, started);
    let verified = started.then_some(unverified.is_none());
    let mut warnings: Vec<Warning> = unverified.into_iter().collect();
    let redirected = match read_redirected_imports(&pe) {
        Ok(imports) => imports.unwrap_or_default(),
        Err(error) => {
            problems.push(Problem::ProductStructure(
                StructureError::RedirectedImports(error),
            ));
            Vec::new()
        }
    };
    let redirected_imports = static_imports(&redirected);
    let entry = EntryExe {
        module_name: product_name,
        file_name: EntryName::Inferred(&file_name),
        pe,
        redirected_imports: &redirected_imports,
        bundle,
    };
    let analysis = analyze(
        &entry,
        arch,
        &files,
        &mut PackageData::new(&mut source, package, &entries),
        &mut problems,
        &mut warnings,
    )
    .map_err(|error| match error {
        AnalysisError::Read(error) => InspectError::Io(error),
        AnalysisError::Catalog(error) => InspectError::Analysis(io::Error::other(error)),
    })?;

    Ok(Inspection {
        architecture: arch,
        subsystem: found.pe.optional_header().subsystem.into(),
        verified,
        signed: found.pe.directory(DirectoryIndex::Security).is_some(),
        product_len: len,
        descriptor_version: velamen_format::DESCRIPTOR_VERSION,
        runtime: RuntimeInfo {
            code_len: descriptor.runtime_len,
            entry: started,
            tls_preloader: descriptor.flags & velamen_format::descriptor_flags::TLS_ENTRY != 0,
        },
        package: PackageInfo {
            format_version: VERSION,
            offset: descriptor.package_offset,
            len: descriptor.package_len,
            entries: index.header().entry_count(),
        },
        files: file_infos(&entries, &analysis.classes),
        entry_imports: analysis.entry_imports,
        modules: analysis.module_infos,
        dotnet: analysis.dotnet,
        warnings,
        problems,
    })
}

/// One module per run of redirected imports: the extension keeps no descriptor boundaries,
/// so adjacent descriptors of the same module read as one.
fn static_imports(redirected: &[RedirectedImport]) -> Vec<ImportedModule<'_>> {
    redirected
        .chunk_by(|a, b| a.module == b.module)
        .filter_map(|run| {
            Some(ImportedModule {
                name: run.first()?.module.as_bytes(),
                binding: Binding::Static,
                symbols: run
                    .iter()
                    .map(|import| match &import.symbol {
                        RedirectedSymbol::Name { name, hint } => ImportRef {
                            symbol: SymbolRef::Name(name),
                            hint: Some(*hint),
                        },
                        RedirectedSymbol::Ordinal(ordinal) => SymbolRef::Ordinal(*ordinal).into(),
                    })
                    .collect(),
            })
        })
        .collect()
}

fn file_infos(entries: &[PackageEntry<'_>], classes: &[FileClass]) -> Vec<FileInfo> {
    entries
        .iter()
        .zip(classes)
        .map(|((_, entry), &class)| FileInfo {
            path: String::from_utf16_lossy(&entry.path()),
            kind: match entry.kind() {
                EntryKind::File => FileKind::File,
                EntryKind::Directory => FileKind::Directory,
            },
            size: entry.size(),
            module: entry.is_module(),
            dll_flag_added: entry.dll_flag_added(),
            class,
            attributes: entry.attributes(),
        })
        .collect()
}
