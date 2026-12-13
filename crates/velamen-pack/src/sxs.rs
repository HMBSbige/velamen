//! Windows builds the activation context from the entry's manifest when it creates the
//! process, before the runtime starts, so it reads from disk, never the package (measured on
//! Windows 11 build 26300): a private assembly only in the package makes `CreateProcess` fail
//! with `ERROR_SXS_CANT_GEN_ACTCTX`, and an external manifest only in the package is not
//! read. Windows reads `<EXE>.manifest` only for an EXE without an embedded manifest.

use std::borrow::Cow;

use velamen_path::{LogicalPath, eq_ignore_case};
use velamen_pe::{PeFile, ResourceKey, resource_type};

use crate::analysis::AppFile;
use crate::diagnostics::{Problem, Warning};

/// The `RT_MANIFEST` resource Windows reads for a process.
const PROCESS_MANIFEST: u16 = 1;

/// A private assembly copy in the package is a problem when the assembly has no public key
/// token, so it can only be private; with one, Windows may find it installed: a warning.
pub(crate) fn check(
    pe: &PeFile<'_>,
    name: &str,
    files: &[AppFile],
    problems: &mut Vec<Problem>,
    warnings: &mut Vec<Warning>,
) {
    let Some(bytes) = manifest(pe) else {
        let external = format!("{name}.manifest");
        if let Some(path) = package_file(files, &external) {
            warnings.push(Warning::ExternalManifest { path });
        }
        return;
    };
    let Some(text) = decode(bytes) else {
        return;
    };
    let Ok(document) = roxmltree::Document::parse(text.trim_end_matches('\0')) else {
        return;
    };
    let identities = document
        .descendants()
        .filter(|node| node.has_tag_name("dependentAssembly"))
        .filter_map(|node| {
            node.children()
                .find(|child| child.has_tag_name("assemblyIdentity"))
        });
    for identity in identities {
        let Some(name) = identity.attribute("name") else {
            continue;
        };
        let Some(path) = private_copy(name, identity.attribute("language"), files) else {
            continue;
        };
        let assembly = name.to_owned();
        if identity.attribute("publicKeyToken").is_some() {
            warnings.push(Warning::PrivateAssemblyCopy { assembly, path });
        } else {
            problems.push(Problem::PrivateAssembly { assembly, path });
        }
    }
}

fn manifest<'a>(pe: &PeFile<'a>) -> Option<&'a [u8]> {
    let kind = pe
        .resources()
        .ok()??
        .find(ResourceKey::Id(resource_type::MANIFEST))
        .ok()??;
    let name = kind
        .directory()?
        .find(ResourceKey::Id(PROCESS_MANIFEST))
        .ok()??;
    let language = name.directory()?.entries().next()?.ok()?;
    pe.resource_bytes(language.data()?).ok()
}

fn decode(bytes: &[u8]) -> Option<Cow<'_, str>> {
    if let Some(utf16) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        // An odd last byte is ignored.
        let units = utf16.as_chunks::<2>().0.as_flattened();
        return String::from_utf16le(units).ok().map(Cow::Owned);
    }
    let utf8 = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    str::from_utf8(utf8).ok().map(Cow::Borrowed)
}

/// The package file where Windows would look for the private assembly `name`: in the
/// application directory or the culture's subdirectory, as `<name>.dll` or `<name>.manifest`,
/// beside the EXE or in a directory named after the assembly.
fn private_copy(name: &str, language: Option<&str>, files: &[AppFile]) -> Option<LogicalPath> {
    let culture = language.filter(|language| !language.is_empty() && *language != "*");
    let directories = std::iter::once(String::new())
        .chain(culture.map(|culture| format!("{culture}\\")))
        .flat_map(|culture| {
            let assembly = format!("{culture}{name}\\");
            [culture, assembly]
        });
    directories
        .flat_map(|directory| {
            ["dll", "manifest"].map(|extension| format!("{directory}{name}.{extension}"))
        })
        .find_map(|candidate| package_file(files, &candidate))
}

fn package_file(files: &[AppFile], path: &str) -> Option<LogicalPath> {
    let units: Vec<u16> = path.encode_utf16().collect();
    files
        .iter()
        .find(|file| file.is_file && eq_ignore_case(file.path.as_units(), &units))
        .map(|file| file.path.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_manifest_encodings() {
        assert_eq!(decode(b"\xFF\xFEa\0b\0c").as_deref(), Some("ab"));
        assert_eq!(decode(b"\xFF\xFE\x00\xD8a\0"), None);
        assert!(matches!(
            decode(b"\xEF\xBB\xBFab"),
            Some(Cow::Borrowed("ab"))
        ));
        assert_eq!(decode(b"\xFFab"), None);
    }
}
