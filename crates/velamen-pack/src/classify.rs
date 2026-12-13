use std::path::Path;

use serde::Serialize;
use velamen_path::LogicalPath;
use velamen_pe::{
    Architecture, CliFlags, FileCharacteristics, NativeHeader, PeFile, Subsystem, TargetOs,
};
use velamen_product::EntryImage;

use crate::arch::Arch;
use crate::diagnostics::{CodeTarget, DiagnosticPath, ImageError, Problem, Warning};

/// What a file is, judged by its headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum FileClass {
    /// Not a PE image, or a native image of another architecture.
    Data,
    /// A native image without a CLI header.
    Native {
        /// `IMAGE_FILE_DLL` is set.
        dll: bool,
    },
    /// A managed assembly.
    Managed {
        /// Has a `ReadyToRun` header.
        ready_to_run: bool,
    },
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Classified {
    pub(crate) class: FileClass,
    pub(crate) dll_flag: Option<DllFlagPatch>,
}

impl Classified {
    const fn plain(class: FileClass) -> Self {
        Self {
            class,
            dll_flag: None,
        }
    }
}

/// Sets `IMAGE_FILE_DLL` on a managed assembly in the package: the CLR rejects EXE
/// characteristics when it reads the image through the package; the loader accepts both.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DllFlagPatch {
    /// File offset of the COFF `Characteristics` field.
    pub(crate) offset: u64,
    pub(crate) value: [u8; 2],
}

impl FileClass {
    #[must_use]
    pub(crate) const fn is_native_dll(self) -> bool {
        matches!(self, Self::Native { dll: true })
    }

    #[must_use]
    pub(crate) const fn is_managed(self) -> bool {
        matches!(self, Self::Managed { .. })
    }
}

pub(crate) fn classify(
    path: &LogicalPath,
    bytes: &[u8],
    arch: Arch,
    problems: &mut Vec<Problem>,
    warnings: &mut Vec<Warning>,
) -> Classified {
    let invalid = |error: ImageError| Problem::InvalidPe {
        path: DiagnosticPath::Package(path.clone()),
        error,
    };
    let Ok(pe) = PeFile::parse(bytes) else {
        return Classified::plain(FileClass::Data);
    };
    let cli = match pe.cli_header() {
        Ok(cli) => cli,
        Err(error) => {
            problems.push(invalid(error.into()));
            return Classified::plain(FileClass::Data);
        }
    };
    let dll = pe.is_dll();
    if (dll || cli.is_some())
        && let Err(error) = pe.validate_layout()
    {
        problems.push(invalid(error.into()));
    }
    let Some(cli) = cli else {
        return match pe.architecture() {
            Err(error) => {
                problems.push(invalid(error.into()));
                Classified::plain(FileClass::Data)
            }
            Ok(found) => {
                if found.is_hybrid() {
                    problems.push(Problem::HybridBinary {
                        path: DiagnosticPath::Package(path.clone()),
                        kind: found,
                    });
                } else if found != native(arch) {
                    warnings.push(Warning::ForeignArchitecture {
                        path: path.clone(),
                        found,
                        product: arch,
                    });
                    return Classified::plain(FileClass::Data);
                }
                Classified::plain(FileClass::Native { dll })
            }
        };
    };
    let ready_to_run = match pe.native_header(&cli) {
        Err(error) => {
            problems.push(invalid(error.into()));
            false
        }
        Ok(NativeHeader::ReadyToRun(header)) => {
            let matches = header
                .target
                .is_some_and(|t| t.os == TargetOs::Windows && t.machine == arch.machine());
            if !matches {
                problems.push(Problem::ArchitectureMismatch {
                    path: path.clone(),
                    found: header.target.map_or(
                        CodeTarget::UnknownReadyToRun(pe.file_header().machine),
                        CodeTarget::ReadyToRun,
                    ),
                    expected: arch,
                });
            }
            true
        }
        Ok(NativeHeader::None | NativeHeader::Unrecognized) => false,
    };
    // ReadyToRun compilers clear `ILONLY` too (they set `IL_LIBRARY`), so only an image
    // with native code that is not ReadyToRun is C++/CLI, whose native code must match.
    if !cli.flags.contains(CliFlags::IL_ONLY)
        && !ready_to_run
        && let Ok(found) = pe.architecture()
        && found != native(arch)
    {
        problems.push(Problem::ArchitectureMismatch {
            path: path.clone(),
            found: CodeTarget::Native(found),
            expected: arch,
        });
    }
    let dll_flag = (!dll).then(|| DllFlagPatch {
        offset: pe.header_offsets().characteristics() as u64,
        value: (pe.file_header().characteristics.0 | FileCharacteristics::DLL.0).to_le_bytes(),
    });
    Classified {
        class: FileClass::Managed { ready_to_run },
        dll_flag,
    }
}

const fn native(arch: Arch) -> Architecture {
    match arch {
        Arch::X64 => Architecture::X64,
        Arch::Arm64 => Architecture::Arm64,
    }
}

pub(crate) fn check_entry<'a>(
    path: &Path,
    bytes: &'a [u8],
) -> Result<(Arch, EntryImage<'a>), Vec<Problem>> {
    let invalid = |error: ImageError| {
        vec![Problem::InvalidPe {
            path: DiagnosticPath::Host(path.to_owned()),
            error,
        }]
    };
    let pe = PeFile::parse(bytes).map_err(|e| invalid(e.into()))?;
    let image = EntryImage::new(pe).map_err(|e| invalid(e.into()))?;
    let found = pe.architecture().map_err(|e| invalid(e.into()))?;
    let mut problems = Vec::new();
    let arch = match found {
        Architecture::X64 => Some(Arch::X64),
        Architecture::Arm64 => Some(Arch::Arm64),
        other => {
            problems.push(if other.is_hybrid() {
                Problem::HybridBinary {
                    path: DiagnosticPath::Host(path.to_owned()),
                    kind: other,
                }
            } else {
                Problem::UnsupportedArchitecture {
                    path: path.to_owned(),
                    machine: pe.file_header().machine.0,
                }
            });
            None
        }
    };
    let characteristics = pe.file_header().characteristics;
    if pe.is_dll() || !characteristics.contains(FileCharacteristics::EXECUTABLE_IMAGE) {
        problems.push(Problem::EntryNotExecutable {
            path: path.to_owned(),
        });
    }
    let subsystem = pe.optional_header().subsystem;
    if subsystem != Subsystem::WINDOWS_GUI && subsystem != Subsystem::WINDOWS_CUI {
        problems.push(Problem::UnsupportedSubsystem {
            path: path.to_owned(),
            subsystem: subsystem.0,
        });
    }
    match pe.cli_header() {
        Ok(None) => {}
        Ok(Some(_)) => problems.push(Problem::ManagedEntry {
            path: path.to_owned(),
        }),
        Err(error) => problems.extend(invalid(error.into())),
    }
    match arch {
        Some(arch) if problems.is_empty() => Ok((arch, image)),
        _ => Err(problems),
    }
}
