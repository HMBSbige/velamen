use std::fmt;
use std::path::PathBuf;

use serde::{Serialize, Serializer};
use velamen_format::DescriptorError;
use velamen_modules::{ImportName, Symbol};
use velamen_path::{LogicalNameError, LogicalPath};
use velamen_pe::{Architecture, LayoutError, Machine, PeError, ReadyToRunTarget};
use velamen_product::{GuardCfgError, ImportRedirectError, RedirectedImportsError};

use crate::analysis::ImportBinding;
use crate::arch::{Arch, is_verified};
use crate::dotnet::bundle::BundleError;
use crate::dotnet::json::JsonError;
use crate::manifest::ManifestError;

/// A file or directory a diagnostic names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiagnosticPath {
    /// A path on the host.
    Host(PathBuf),
    /// A package file or directory, by logical path.
    Package(LogicalPath),
    /// The entry EXE as the import graph names it: by file name.
    Entry(String),
}

impl fmt::Display for DiagnosticPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host(path) => path.display().fmt(f),
            Self::Package(path) => path.fmt(f),
            Self::Entry(name) => f.write_str(name),
        }
    }
}

/// A path through imports, rendered `a.exe -> b.dll -> c.dll`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportChain(pub Vec<DiagnosticPath>);

impl fmt::Display for ImportChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut nodes = self.0.iter();
        if let Some(first) = nodes.next() {
            first.fmt(f)?;
        }
        nodes.try_for_each(|node| write!(f, " -> {node}"))
    }
}

/// Why a file is not a valid PE image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageError {
    /// A structure is malformed.
    Malformed(PeError),
    /// The headers break a layout rule.
    Layout(LayoutError),
}

impl From<PeError> for ImageError {
    fn from(error: PeError) -> Self {
        Self::Malformed(error)
    }
}

impl From<LayoutError> for ImageError {
    fn from(error: LayoutError) -> Self {
        Self::Layout(error)
    }
}

impl fmt::Display for ImageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(error) => error.fmt(f),
            Self::Layout(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ImageError {}

/// What the code of an image targets, when that is not the product's architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeTarget {
    /// Native code for this architecture: a mixed-mode assembly's C++/CLI code.
    Native(Architecture),
    /// `ReadyToRun` code for this platform.
    ReadyToRun(ReadyToRunTarget),
    /// `ReadyToRun` code whose stored COFF `Machine` names no platform .NET targets.
    UnknownReadyToRun(Machine),
}

impl fmt::Display for CodeTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Native(architecture) => architecture.fmt(f),
            Self::ReadyToRun(target) => write!(
                f,
                "ReadyToRun {:?} machine {:#06x}",
                target.os, target.machine.0
            ),
            Self::UnknownReadyToRun(machine) => {
                write!(f, "unknown ReadyToRun machine {:#06x}", machine.0)
            }
        }
    }
}

/// What keeps the entry's layout from taking the sections the packer adds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayoutObstacle {
    /// `SectionAlignment` is below a page, so file and memory layouts coincide.
    SectionAlignment,
    /// An address or a size in the image would overflow its field.
    ImageTooLarge,
    /// Two changes to the entry overlap, or a part does not fill the place planned for it.
    Overlap,
}

impl fmt::Display for LayoutObstacle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SectionAlignment => {
                "section alignment is below a page, so file and memory layouts coincide"
            }
            Self::ImageTooLarge => "an address or a size in the image would overflow its field",
            Self::Overlap => {
                "two changes to the entry overlap, or a part does not fill its planned place"
            }
        })
    }
}

/// What `inspect` finds inconsistent in a product's structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StructureError {
    /// The package is not the one the descriptor records.
    Package(DescriptorError),
    /// The entry import redirection cannot be read.
    RedirectedImports(RedirectedImportsError),
}

impl fmt::Display for StructureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Package(error) => error.fmt(f),
            Self::RedirectedImports(error) => write!(f, "entry import redirection: {error}"),
        }
    }
}

impl std::error::Error for StructureError {}

/// A Windows module that takes the name of a DLL in the package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemModule {
    /// A known DLL.
    KnownDll,
    /// An API set.
    ApiSet,
}

impl fmt::Display for SystemModule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::KnownDll => "known DLL",
            Self::ApiSet => "API set",
        })
    }
}

/// A reason the input cannot be packed (exit code 1).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Problem {
    /// The manifest is invalid.
    Manifest(ManifestError),
    /// The entry does not exist.
    MissingEntry {
        /// The host path.
        path: PathBuf,
    },
    /// A file or directory `files` declares does not exist.
    MissingInput {
        /// The logical path.
        path: LogicalPath,
    },
    /// The entry is a directory.
    EntryNotAFile {
        /// The host path.
        path: PathBuf,
    },
    /// A symbolic link, junction or other reparse point, which the packer does not follow.
    ReparsePoint {
        /// The host path.
        path: PathBuf,
    },
    /// Neither a regular file nor a directory (a device, socket or pipe).
    UnsupportedFileType {
        /// The host path.
        path: PathBuf,
    },
    /// A name cannot be a package entry name.
    InvalidName {
        /// The host path.
        path: PathBuf,
        /// Why.
        error: LogicalNameError,
    },
    /// A name is not Unicode (non-Windows hosts only).
    NonUnicodeName {
        /// The host path.
        path: PathBuf,
    },
    /// Two inputs have the same logical path ignoring case.
    PathConflict {
        /// One logical path.
        path: LogicalPath,
        /// The other spelling.
        other: LogicalPath,
    },
    /// The entry EXE is listed as a package entry; `"."` excludes it by itself.
    EntryListed {
        /// The logical path.
        path: LogicalPath,
    },
    /// An entry has the product's own name in the root and would hide it.
    ShadowsProduct {
        /// The logical path.
        path: LogicalPath,
    },
    /// A PE file is malformed.
    InvalidPe {
        /// The path.
        path: DiagnosticPath,
        /// What is wrong.
        error: ImageError,
    },
    /// The entry is not an executable image (a DLL, or not marked executable).
    EntryNotExecutable {
        /// The host path.
        path: PathBuf,
    },
    /// The entry targets neither x64 nor ARM64.
    UnsupportedArchitecture {
        /// The host path.
        path: PathBuf,
        /// The COFF `Machine`.
        machine: u16,
    },
    /// The entry is not a Windows GUI or console program.
    UnsupportedSubsystem {
        /// The host path.
        path: PathBuf,
        /// The optional header `Subsystem`.
        subsystem: u16,
    },
    /// The entry is a managed EXE (.NET Framework or an IL-only EXE), not an apphost.
    ManagedEntry {
        /// The host path.
        path: PathBuf,
    },
    /// An ARM64EC, ARM64X or CHPE image.
    HybridBinary {
        /// The path.
        path: DiagnosticPath,
        /// Which hybrid it is.
        kind: Architecture,
    },
    /// A native PE or `ReadyToRun` code for another architecture.
    ArchitectureMismatch {
        /// The logical path.
        path: LogicalPath,
        /// What it targets.
        found: CodeTarget,
        /// The product architecture.
        expected: Arch,
    },
    /// An import that neither the package nor Windows provides.
    MissingModule {
        /// How it is reached.
        chain: ImportChain,
        /// The module name imported.
        import: ImportName,
        /// How it is bound.
        binding: ImportBinding,
    },
    /// An import names the entry by its file name, which the main module does not have at
    /// run time.
    RenamedEntryImport {
        /// How it is reached.
        chain: ImportChain,
        /// The module name imported.
        import: ImportName,
        /// How it is bound.
        binding: ImportBinding,
        /// The product's file name.
        product: String,
    },
    /// A package module lacks an imported symbol.
    MissingExport {
        /// How it is reached.
        chain: ImportChain,
        /// The module name imported.
        import: ImportName,
        /// The module that lacks it.
        provider: LogicalPath,
        /// The symbol.
        symbol: Symbol,
    },
    /// Export forwarders loop.
    ForwarderLoop {
        /// How it is reached.
        chain: ImportChain,
        /// The module name imported.
        import: ImportName,
        /// Where the loop was cut.
        provider: LogicalPath,
    },
    /// An import names a module with a non-ASCII name.
    NonAsciiImport {
        /// How it is reached.
        chain: ImportChain,
        /// The module name.
        import: ImportName,
    },
    /// An import reaches an export forwarder that names a module with a non-ASCII name.
    NonAsciiForwarder {
        /// How it is reached.
        chain: ImportChain,
        /// The module name imported.
        import: ImportName,
        /// The module holding the forwarder.
        provider: LogicalPath,
    },
    /// The entry's manifest depends on a private side-by-side assembly, which Windows looks
    /// for on disk when it creates the process.
    PrivateAssembly {
        /// The assembly name.
        assembly: String,
        /// The package file Windows would look for.
        path: LogicalPath,
    },
    /// A `runtimeconfig.json` the host reads is invalid.
    InvalidJson {
        /// The name the host reads it by: `<entry stem>.runtimeconfig.json`.
        path: String,
        /// What is wrong.
        error: JsonError,
    },
    /// The entry's certificate table is not at the end of the file.
    CertificateNotAtEnd,
    /// Stripping the certificate table would also remove part of the entry image.
    CertificateOverlapsImage {
        /// The entry's host path.
        path: PathBuf,
    },
    /// The section table has no free slot for the sections the packer adds.
    NoFreeSectionSlot,
    /// The entry's layout cannot take the sections the packer adds without moving data.
    UnsupportedLayout(LayoutObstacle),
    /// The product would reach the 4 GiB limit.
    TooLarge,
    /// The entry is guarded, but its Control Flow Guard metadata cannot be carried.
    GuardCfg(GuardCfgError),
    /// The entry's static package imports cannot be redirected.
    ImportRedirect(ImportRedirectError),
    /// A product's structure is inconsistent (`inspect` only).
    ProductStructure(StructureError),
}

impl fmt::Display for Problem {
    #[expect(clippy::too_many_lines, reason = "one message per problem")]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Manifest(error) => write!(f, "manifest: {error}"),
            Self::MissingEntry { path } => write!(
                f,
                "{}: declared in `entry` but does not exist",
                path.display()
            ),
            Self::MissingInput { path } => {
                write!(f, "{path}: declared in `files` but does not exist")
            }
            Self::EntryNotAFile { path } => {
                write!(f, "{}: the entry is not a file", path.display())
            }
            Self::ReparsePoint { path } => write!(
                f,
                "{}: is a symbolic link, junction or other reparse point, which pack does not follow",
                path.display()
            ),
            Self::UnsupportedFileType { path } => write!(
                f,
                "{}: is neither a regular file nor a directory",
                path.display()
            ),
            Self::InvalidName { path, error } => write!(
                f,
                "{}: cannot be a package entry: {error}",
                path.display()
            ),
            Self::NonUnicodeName { path } => {
                write!(f, "{}: file name is not Unicode", path.display())
            }
            Self::PathConflict { path, other } => write!(
                f,
                "{path} and {other}: logical paths conflict (names compare ignoring case)"
            ),
            Self::EntryListed { path } => write!(
                f,
                "{path}: the entry EXE cannot also be a package entry"
            ),
            Self::ShadowsProduct { path } => write!(
                f,
                "{path}: would hide the product itself, which has the same name"
            ),
            Self::InvalidPe { path, error } => write!(f, "{path}: invalid PE: {error}"),
            Self::EntryNotExecutable { path } => write!(
                f,
                "{}: the entry is not an executable image",
                path.display()
            ),
            Self::UnsupportedArchitecture { path, machine } => write!(
                f,
                "{}: machine {machine:#06x} is not supported; the entry must be x64 or ARM64",
                path.display()
            ),
            Self::UnsupportedSubsystem { path, subsystem } => write!(
                f,
                "{}: subsystem {subsystem} is not supported; the entry must be a Windows GUI or console program",
                path.display()
            ),
            Self::ManagedEntry { path } => write!(
                f,
                "{}: managed EXEs (.NET Framework, IL-only) are not supported; publish with an apphost",
                path.display()
            ),
            Self::HybridBinary { path, kind } => {
                write!(f, "{path}: {kind} hybrid binaries are not supported")
            }
            Self::ArchitectureMismatch {
                path,
                found,
                expected,
            } => write!(f, "{path}: targets {found}, but the product is {expected}"),
            Self::MissingModule {
                chain,
                import,
                binding,
            } => write!(
                f,
                "{chain}: {binding} import {import} is neither in the package nor part of Windows"
            ),
            Self::RenamedEntryImport {
                chain,
                import,
                binding,
                product,
            } => write!(
                f,
                "{chain}: {binding} import {import} would not find the entry, which runs as \
                 {product}; name the product like the entry"
            ),
            Self::MissingExport {
                chain,
                import,
                provider,
                symbol,
            } => write!(
                f,
                "{chain}: imports {symbol} from {import}, which {provider} does not export"
            ),
            Self::ForwarderLoop {
                chain,
                import,
                provider,
            } => write!(
                f,
                "{chain}: an import from {import} runs into a forwarder loop at {provider}"
            ),
            Self::NonAsciiImport { chain, import } => write!(
                f,
                "{chain}: imports {import}, whose non-ASCII name depends on the target's code page"
            ),
            Self::NonAsciiForwarder {
                chain,
                import,
                provider,
            } => write!(
                f,
                "{chain}: an import from {import} reaches a forwarder in {provider} to a module \
                 whose non-ASCII name depends on the target's code page"
            ),
            Self::PrivateAssembly { assembly, path } => write!(
                f,
                "{path}: the entry's manifest depends on the private side-by-side assembly \
                 {assembly}, which Windows looks for on disk before the runtime starts; the \
                 product would not start"
            ),
            Self::InvalidJson { path, error } => write!(f, "{path}: {error}"),
            Self::CertificateNotAtEnd => f.write_str(
                "the entry's certificate table is not at the end of the file; it cannot be removed without moving data",
            ),
            Self::CertificateOverlapsImage { path } => write!(
                f,
                "{}: the certificate table overlaps the PE headers or section data",
                path.display()
            ),
            Self::NoFreeSectionSlot => f.write_str(
                "the entry's section table has no free slot for the sections the packer adds; moving data to make room is not allowed",
            ),
            Self::UnsupportedLayout(reason) => {
                write!(f, "the entry's layout cannot take the sections the packer adds: {reason}")
            }
            Self::TooLarge => f.write_str("the product would reach the 4 GiB limit"),
            Self::GuardCfg(error) => write!(f, "Control Flow Guard metadata: {error}"),
            Self::ImportRedirect(error) => write!(f, "entry import redirection: {error}"),
            Self::ProductStructure(error) => write!(f, "product: {error}"),
        }
    }
}

impl Problem {
    /// A stable kebab-case identifier for machine-readable output.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Manifest(_) => "manifest",
            Self::MissingEntry { .. } | Self::MissingInput { .. } => "missing-input",
            Self::EntryNotAFile { .. } => "entry-not-a-file",
            Self::ReparsePoint { .. } => "reparse-point",
            Self::UnsupportedFileType { .. } => "unsupported-file-type",
            Self::InvalidName { .. } => "invalid-name",
            Self::NonUnicodeName { .. } => "non-unicode-name",
            Self::PathConflict { .. } => "path-conflict",
            Self::EntryListed { .. } => "entry-listed",
            Self::ShadowsProduct { .. } => "shadows-product",
            Self::InvalidPe { .. } => "invalid-pe",
            Self::EntryNotExecutable { .. } => "entry-not-executable",
            Self::UnsupportedArchitecture { .. } => "unsupported-architecture",
            Self::UnsupportedSubsystem { .. } => "unsupported-subsystem",
            Self::ManagedEntry { .. } => "managed-entry",
            Self::HybridBinary { .. } => "hybrid-binary",
            Self::ArchitectureMismatch { .. } => "architecture-mismatch",
            Self::MissingModule { .. } => "missing-module",
            Self::RenamedEntryImport { .. } => "renamed-entry-import",
            Self::MissingExport { .. } => "missing-export",
            Self::ForwarderLoop { .. } => "forwarder-loop",
            Self::NonAsciiImport { .. } => "non-ascii-import",
            Self::NonAsciiForwarder { .. } => "non-ascii-forwarder",
            Self::PrivateAssembly { .. } => "private-assembly",
            Self::InvalidJson { .. } => "invalid-json",
            Self::CertificateNotAtEnd => "certificate-not-at-end",
            Self::CertificateOverlapsImage { .. } => "certificate-overlaps-image",
            Self::NoFreeSectionSlot => "no-free-section-slot",
            Self::UnsupportedLayout(_) => "unsupported-layout",
            Self::TooLarge => "too-large",
            Self::GuardCfg(_) => "guard-cfg",
            Self::ImportRedirect(_) => "import-redirect",
            Self::ProductStructure(_) => "product-structure",
        }
    }
}

/// Something worth knowing that does not stop packing.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Warning {
    /// A layout-only product: no runtime starts, so it runs as the bare entry EXE.
    LayoutOnly,
    /// Products for the architecture are not verified to work yet.
    ArchitectureNotVerified {
        /// The architecture.
        arch: Arch,
    },
    /// The single-file bundle extracts files to disk when it runs.
    SelfExtraction {
        /// Compatibility mode: every file is extracted
        /// (`IncludeAllContentForSelfExtract`).
        all_content: bool,
    },
    /// Whether the bundle extracts cannot be determined, because the bundle cannot be read.
    BundleUndetermined(BundleError),
    /// A native DLL has the name of a known DLL or API set, which Windows loads instead;
    /// it is packed as a plain file.
    SystemModuleName {
        /// The logical path.
        path: LogicalPath,
        /// The Windows module of that name.
        system: SystemModule,
    },
    /// A native image of an architecture the product's process cannot load, such as the
    /// other architectures' libraries of a portable .NET publish; it is packed as a plain
    /// file.
    ForeignArchitecture {
        /// The logical path.
        path: LogicalPath,
        /// What it targets.
        found: Architecture,
        /// The product architecture.
        product: Arch,
    },
    /// The entry has no embedded manifest, and its external one is a package file, which
    /// Windows does not read: the product runs without it.
    ExternalManifest {
        /// The logical path.
        path: LogicalPath,
    },
    /// A private copy of a side-by-side assembly the entry's manifest depends on, which
    /// Windows looks for on disk when it creates the process; it uses an installed copy.
    PrivateAssemblyCopy {
        /// The assembly name.
        assembly: String,
        /// The package file Windows would look for.
        path: LogicalPath,
    },
    /// A problem with a module the entry does not import, which would reject the input if
    /// the entry did; the module is packed, and loading it may fail.
    ModuleImport(Box<Problem>),
    /// An import resolves to a package module outside the application directory, which the
    /// standard search order reaches only in some ways of loading.
    OutsideApplicationDirectory {
        /// How it is reached.
        chain: ImportChain,
        /// The module.
        module: LogicalPath,
    },
    /// The entry's Authenticode signature was removed; re-sign the product.
    SignatureRemoved,
    /// The entry requires a valid signature (`FORCE_INTEGRITY`): the product does not
    /// start until it is signed.
    ForceIntegrity,
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LayoutOnly => f.write_str(
                "layout-only product: it carries no Velamen runtime and starts as the bare entry \
                 EXE, without the package or packaged DLLs; it serves layout and format tests \
                 and is not for distribution",
            ),
            Self::ArchitectureNotVerified { arch } => write!(
                f,
                "{arch} products are not verified to work yet"
            ),
            Self::SelfExtraction { all_content } => {
                let (what, option, base_directory) = if *all_content {
                    (
                        "all its files",
                        "IncludeAllContentForSelfExtract",
                        " (AppContext.BaseDirectory becomes the EXE directory again)",
                    )
                } else {
                    (
                        "native libraries",
                        "IncludeNativeLibrariesForSelfExtract or similar",
                        "",
                    )
                };
                write!(
                    f,
                    "the single-file bundle extracts {what} to disk when it runs ({option}); this \
                     overlaps with Velamen, and publishing without the option avoids writing to \
                     disk, though behavior may differ{base_directory}"
                )
            }
            Self::BundleUndetermined(error) => write!(
                f,
                "cannot determine whether the single-file bundle extracts files: {error}"
            ),
            Self::SystemModuleName { path, system } => write!(
                f,
                "{path}: has the name of a Windows {system}, which Windows loads instead; it \
                 cannot be loaded from the package"
            ),
            Self::ForeignArchitecture {
                path,
                found,
                product,
            } => write!(
                f,
                "{path}: targets {found}, which an {product} process cannot load; it is packed \
                 as a plain file"
            ),
            Self::ExternalManifest { path } => write!(
                f,
                "{path}: the entry has no embedded manifest, and Windows reads this one from \
                 disk beside the EXE, so the product runs without it; embed it in the entry, or \
                 place it beside the product named after the product"
            ),
            Self::PrivateAssemblyCopy { assembly, path } => write!(
                f,
                "{path}: Windows looks for this copy of the side-by-side assembly {assembly} on \
                 disk before the runtime starts; the product starts only where the assembly is \
                 installed"
            ),
            Self::ModuleImport(problem) => write!(
                f,
                "{problem}; the entry does not import it, so it is packed and loading it may fail"
            ),
            Self::OutsideApplicationDirectory { chain, module } => write!(
                f,
                "{chain}: resolves to {module} outside the application directory, which the \
                 standard search order reaches only with an altered search path or an already \
                 loaded module"
            ),
            Self::SignatureRemoved => f.write_str(
                "the entry's Authenticode signature was removed; sign the product to publish it",
            ),
            Self::ForceIntegrity => f.write_str(
                "the entry requires a valid signature (FORCE_INTEGRITY); the product starts only after it is signed",
            ),
        }
    }
}

impl Warning {
    pub(crate) fn for_runtime(arch: Arch, starts_runtime: bool) -> Option<Self> {
        if !starts_runtime {
            Some(Self::LayoutOnly)
        } else if is_verified(arch) {
            None
        } else {
            Some(Self::ArchitectureNotVerified { arch })
        }
    }

    /// A stable kebab-case identifier for machine-readable output.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::LayoutOnly => "layout-only",
            Self::ArchitectureNotVerified { .. } => "architecture-not-verified",
            Self::SelfExtraction { .. } => "self-extraction",
            Self::BundleUndetermined(_) => "bundle-undetermined",
            Self::SystemModuleName { .. } => "system-module-name",
            Self::ForeignArchitecture { .. } => "foreign-architecture",
            Self::ExternalManifest { .. } => "external-manifest",
            Self::PrivateAssemblyCopy { .. } => "private-assembly-copy",
            Self::ModuleImport(_) => "module-import",
            Self::OutsideApplicationDirectory { .. } => "outside-application-directory",
            Self::SignatureRemoved => "signature-removed",
            Self::ForceIntegrity => "force-integrity",
        }
    }
}

#[derive(Serialize)]
struct Diagnostic<'a> {
    code: &'static str,
    message: fmt::Arguments<'a>,
}

impl Serialize for Problem {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Diagnostic {
            code: self.code(),
            message: format_args!("{self}"),
        }
        .serialize(serializer)
    }
}

impl Serialize for Warning {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Diagnostic {
            code: self.code(),
            message: format_args!("{self}"),
        }
        .serialize(serializer)
    }
}
