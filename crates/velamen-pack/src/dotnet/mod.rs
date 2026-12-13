//! Recognition of .NET publish output.

use std::borrow::Cow;
use std::io::{self, Cursor, Read, Seek};
use std::ops::ControlFlow;

use serde::Serialize;
use velamen_pe::PeFile;

use crate::diagnostics::{Problem, Warning};
use crate::source::Source;

pub mod bundle;
pub mod json;

use bundle::{Bundle, BundleError, BundleMarker, MarkerSearch, Partial, read_bundle_part};
use json::{Framework, RuntimeOptions};

/// How the application was published.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AppModel {
    /// `PublishSingleFile`: an apphost carrying a bundle.
    SingleFile,
    /// Default multi-file publish: an apphost beside the assemblies and JSON files.
    MultiFile,
    /// `PublishAot`: a native EXE with the `NativeAOT` runtime linked in.
    NativeAot,
}

/// Framework-dependent or self-contained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case", tag = "mode")]
pub enum Deployment {
    /// Needs these shared frameworks installed on the target.
    FrameworkDependent {
        /// The framework references.
        frameworks: Vec<Framework>,
    },
    /// Carries these frameworks.
    SelfContained {
        /// The included frameworks.
        frameworks: Vec<Framework>,
    },
}

/// Whether running a single-file bundle extracts files to disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Extraction {
    /// It does.
    Yes,
    /// It does not.
    No,
    /// The bundle format is unknown or the bundle does not parse.
    Undetermined,
}

/// What the packer recognized of a .NET application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DotnetInfo {
    /// The publishing model.
    pub model: AppModel,
    /// The .NET major version, when `runtimeconfig.json` tells.
    pub major_version: Option<u32>,
    /// The deployment mode, when `runtimeconfig.json` tells.
    pub deployment: Option<Deployment>,
    /// For a single-file bundle: whether it extracts.
    pub extraction: Option<Extraction>,
    /// For a single-file bundle of a known format: the header and manifest.
    pub bundle: Option<Bundle>,
}

/// The .NET 10 and .NET 11 diagnostics contracts (dotnet/runtime
/// `src/coreclr/nativeaot/Runtime/DebugHeader.cpp`, `src/native/managed/cdacreader`). The
/// single-file host also exports the latter, but its bundle marker is recognized first.
const NATIVE_AOT_EXPORTS: [&[u8]; 2] = [
    b"DotNetRuntimeDebugHeader",
    b"DotNetRuntimeContractDescriptor",
];

pub(crate) type Sidecar<'s> = dyn FnMut(&str) -> io::Result<Option<Vec<u8>>> + 's;

/// Doubled until the bundle header and manifest fit.
const FIRST_MANIFEST_READ: u64 = 0x1_0000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EntryBundle {
    /// Not an apphost: every apphost has a bundle marker.
    NoMarker,
    Unbundled,
    Bundled {
        marker: BundleMarker,
        read: Result<Bundle, BundleError>,
        runtimeconfig: Option<Vec<u8>>,
    },
}

impl EntryBundle {
    pub(crate) fn of(bytes: &[u8]) -> io::Result<Self> {
        let len = bytes.len() as u64;
        Self::read(&mut Source::new(Cursor::new(bytes), len), bytes, len)
    }

    /// The entry file is the first `end` bytes of `source`; `image` is its start, at least
    /// through the section data. The marker is the first signature in the file. The bundled
    /// files, except `runtimeconfig.json`, are never read.
    pub(crate) fn read<R: Read + Seek>(
        source: &mut Source<R>,
        image: &[u8],
        end: u64,
    ) -> io::Result<Self> {
        let marker = match MarkerSearch::start(image) {
            ControlFlow::Break(found) => found,
            ControlFlow::Continue(mut search) => {
                let rest = (image.len() as u64).min(end)..end;
                match source.try_for_each_piece(rest, |piece| search.feed(piece))? {
                    ControlFlow::Break(found) => found,
                    ControlFlow::Continue(()) => None,
                }
            }
        };
        let Some(marker) = marker else {
            return Ok(Self::NoMarker);
        };
        if marker.header_offset == 0 {
            return Ok(Self::Unbundled);
        }
        let read = read_manifest(source, marker, end)?;
        let runtimeconfig = match &read {
            // Reading the bundle checked that the location lies in the file.
            Ok(bundle) if bundle.runtimeconfig_json.size != 0 => {
                let location = bundle.runtimeconfig_json;
                location
                    .offset
                    .checked_add(location.size)
                    .map(|end| source.read(location.offset..end))
                    .transpose()?
            }
            _ => None,
        };
        Ok(Self::Bundled {
            marker,
            read,
            runtimeconfig,
        })
    }
}

pub(crate) fn read_manifest<R: Read + Seek>(
    source: &mut Source<R>,
    marker: BundleMarker,
    end: u64,
) -> io::Result<Result<Bundle, BundleError>> {
    let start = marker.header_offset;
    let mut header = Vec::new();
    let mut wanted = start.saturating_add(FIRST_MANIFEST_READ);
    loop {
        // `header` holds the file bytes from `start` up to `have`, which never passes `end`.
        let have = start + header.len() as u64;
        let to = wanted.min(end);
        if to > have {
            source.append(have..to, &mut header)?;
        }
        match read_bundle_part(&header, end, marker) {
            Partial::Read(read) => return Ok(read),
            // A read past the bytes at hand needs more of the file, so `have` grows.
            Partial::Wants(at) => {
                wanted = at.max(start.saturating_add(2 * header.len() as u64));
            }
        }
    }
}

pub(crate) fn analyze(
    pe: &PeFile<'_>,
    bundle: &EntryBundle,
    stem: &str,
    sidecar: &mut Sidecar<'_>,
    problems: &mut Vec<Problem>,
    warnings: &mut Vec<Warning>,
) -> io::Result<Option<DotnetInfo>> {
    let config_name = format!("{stem}.runtimeconfig.json");
    let mut info = DotnetInfo {
        model: AppModel::NativeAot,
        major_version: None,
        deployment: None,
        extraction: None,
        bundle: None,
    };
    let config = match bundle {
        EntryBundle::Bundled {
            read,
            runtimeconfig,
            ..
        } => {
            info.model = AppModel::SingleFile;
            let extraction = match read {
                Ok(bundle) => {
                    info.bundle = Some(bundle.clone());
                    if bundle.extracts() {
                        warnings.push(Warning::SelfExtraction {
                            all_content: bundle.compat_mode(),
                        });
                        Extraction::Yes
                    } else {
                        Extraction::No
                    }
                }
                Err(error) => {
                    warnings.push(Warning::BundleUndetermined(*error));
                    Extraction::Undetermined
                }
            };
            info.extraction = Some(extraction);
            match runtimeconfig {
                Some(bytes) => Some(Cow::Borrowed(bytes.as_slice())),
                None => sidecar(&config_name)?.map(Cow::Owned),
            }
        }
        EntryBundle::Unbundled => {
            info.model = AppModel::MultiFile;
            sidecar(&config_name)?.map(Cow::Owned)
        }
        EntryBundle::NoMarker => {
            let exports = pe.exports().ok().flatten();
            let aot = exports.is_some_and(|exports| {
                NATIVE_AOT_EXPORTS
                    .iter()
                    .any(|name| matches!(exports.by_name(name), Ok(Some(_))))
            });
            if !aot {
                return Ok(None);
            }
            None
        }
    };
    let options = match config.map(|bytes| RuntimeOptions::parse(&bytes)) {
        Some(Ok(options)) => Some(options),
        Some(Err(error)) => {
            problems.push(Problem::InvalidJson {
                path: config_name,
                error,
            });
            None
        }
        None => None,
    };
    if let Some(options) = options {
        info.major_version = options.major_version();
        info.deployment = if options.included_frameworks.is_empty() {
            let frameworks = options.framework_references();
            (!frameworks.is_empty()).then_some(Deployment::FrameworkDependent { frameworks })
        } else {
            Some(Deployment::SelfContained {
                frameworks: options.included_frameworks,
            })
        };
    }
    Ok(Some(info))
}
