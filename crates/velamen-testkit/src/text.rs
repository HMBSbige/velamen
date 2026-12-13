use std::borrow::Cow;

use velamen_path::{CurrentDirectories, NoCurrentDirectory, VirtualRoot, full_path};

/// The UTF-16 code units of `text`.
pub fn utf16(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

/// The text whose UTF-16 code units `bytes` holds, little end first.
///
/// # Panics
///
/// If the units are not UTF-16.
#[must_use]
pub fn utf16_le_text(bytes: &[u8]) -> String {
    String::from_utf16le(bytes.as_chunks::<2>().0.as_flattened()).unwrap()
}

/// `text` as a NUL-terminated UTF-16 string.
pub fn wide_z(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// `text` as a NUL-terminated byte string.
pub fn ascii_z(text: &str) -> Vec<u8> {
    text.bytes().chain([0]).collect()
}

/// A process current directory, and none for any drive.
#[derive(Debug)]
pub struct CurrentDirs(Vec<u16>);

impl CurrentDirs {
    /// `directory` as the process current directory.
    pub fn process(directory: &str) -> Self {
        Self(utf16(directory))
    }
}

impl CurrentDirectories for CurrentDirs {
    fn process(&self) -> &[u16] {
        &self.0
    }

    fn drive(&self, _: u16) -> Option<Cow<'_, [u16]>> {
        None
    }
}

/// The absolute directory `directory` as a root to mount a package at.
pub fn virtual_root(directory: &str) -> VirtualRoot {
    VirtualRoot::new(full_path(&utf16(directory), &NoCurrentDirectory).unwrap()).unwrap()
}
