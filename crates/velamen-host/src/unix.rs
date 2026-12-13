use std::fs::{self, Metadata};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::FileId;

pub(super) type Identifier = u64;

#[expect(
    clippy::unnecessary_wraps,
    reason = "the signature is shared with Windows, whose metadata holds no identity"
)]
pub(crate) fn from_metadata(metadata: &Metadata) -> Option<FileId> {
    Some(identity(metadata))
}

fn identity(metadata: &Metadata) -> FileId {
    FileId {
        volume: metadata.dev(),
        file: metadata.ino(),
    }
}

pub(crate) fn file_id(path: &Path) -> io::Result<FileId> {
    fs::symlink_metadata(path).map(|metadata| identity(&metadata))
}

pub(crate) fn native_machine() -> io::Result<u16> {
    Err(io::ErrorKind::Unsupported.into())
}
