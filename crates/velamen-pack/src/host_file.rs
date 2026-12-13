use std::fs::Metadata;
use std::io;
use std::path::{Path, PathBuf};

pub(crate) fn is_reparse_point(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.is_symlink()
    }
}

/// Windows reports a Unix-domain socket as both a file and a reparse point.
pub(crate) fn is_regular_file(metadata: &Metadata) -> bool {
    metadata.is_file() && !is_reparse_point(metadata)
}

/// Refuses devices and IPC endpoints without opening them, which `canonicalize` would do on
/// Windows.
pub(crate) fn absolute(path: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    #[cfg(windows)]
    if !in_file_namespace(&path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a filesystem path",
        ));
    }
    Ok(path)
}

#[cfg(windows)]
fn in_file_namespace(path: &Path) -> bool {
    use std::ffi::OsStr;
    use std::path::{Component, Prefix};

    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return false;
    };
    let disk_share = |name: &OsStr| {
        !["pipe", "mailslot", "IPC$"]
            .iter()
            .any(|share| name.eq_ignore_ascii_case(share))
    };
    match prefix.kind() {
        Prefix::Disk(_) => path.has_root(),
        // Path::has_root() also accepts the raw volume handle spelling `\\?\C:`.
        Prefix::VerbatimDisk(_) => {
            path.as_os_str()
                .as_encoded_bytes()
                .get(prefix.as_os_str().len())
                == Some(&b'\\')
        }
        Prefix::UNC(_, share) | Prefix::VerbatimUNC(_, share) => disk_share(share),
        Prefix::DeviceNS(name) | Prefix::Verbatim(name) => {
            let mut names = components.filter_map(|c| match c {
                Component::Normal(name) => Some(name),
                _ => None,
            });
            if name.eq_ignore_ascii_case("UNC") {
                return names.nth(1).is_some_and(disk_share);
            }
            let bytes = name.as_encoded_bytes();
            let drive = matches!(bytes, [letter, b':'] if letter.is_ascii_alphabetic());
            let volume = bytes.split_at_checked(7).is_some_and(|(prefix, rest)| {
                prefix.eq_ignore_ascii_case(b"volume{")
                    && rest.strip_suffix(b"}").is_some_and(|guid| {
                        guid.len() == 36
                            && guid.iter().enumerate().all(|(i, byte)| match i {
                                8 | 13 | 18 | 23 => *byte == b'-',
                                _ => byte.is_ascii_hexdigit(),
                            })
                    })
            });
            (drive || volume) && names.next().is_some()
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn devices_are_refused_without_opening_them() {
        for path in [
            r"COM1",
            r"NUL",
            r"\\.\C:",
            r"\\?\C:",
            r"\\.\pipe\name",
            r"\\server\pipe\name",
            r"\\server\IPC$\name",
            r"\\?\GLOBALROOT\Device\name",
        ] {
            assert_eq!(
                absolute(Path::new(path)).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{path}"
            );
        }
        for path in [
            r"regular.exe",
            r"\\?\C:\dir\file",
            r"\\.\C:\dir\file",
            r"\\server\share\file",
            r"\\?\Volume{01234567-0123-4567-89ab-0123456789ab}\file",
        ] {
            assert!(absolute(Path::new(path)).is_ok(), "{path}");
        }
    }
}
