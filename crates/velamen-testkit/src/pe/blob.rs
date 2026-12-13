/// Little-endian bytes written at offsets; writing past the end grows the buffer with zeros.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Blob(pub Vec<u8>);

impl Blob {
    /// An empty buffer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Writes `bytes` at `at`.
    pub fn bytes(&mut self, at: usize, bytes: &[u8]) -> &mut Self {
        if self.0.len() < at + bytes.len() {
            self.0.resize(at + bytes.len(), 0);
        }
        self.0[at..at + bytes.len()].copy_from_slice(bytes);
        self
    }

    /// Writes a `u16` at `at`.
    pub fn u16(&mut self, at: usize, value: u16) -> &mut Self {
        self.bytes(at, &value.to_le_bytes())
    }

    /// Writes a `u32` at `at`.
    pub fn u32(&mut self, at: usize, value: u32) -> &mut Self {
        self.bytes(at, &value.to_le_bytes())
    }

    /// Writes a `u64` at `at`.
    pub fn u64(&mut self, at: usize, value: u64) -> &mut Self {
        self.bytes(at, &value.to_le_bytes())
    }

    /// Writes a pointer-sized value at `at`: 8 bytes for PE32+, 4 for PE32.
    pub fn addr(&mut self, at: usize, value: u64, pe32_plus: bool) -> &mut Self {
        if pe32_plus {
            self.u64(at, value)
        } else {
            self.u32(at, u32::try_from(value).unwrap())
        }
    }

    /// Writes `text` NUL-terminated at `at`.
    pub fn cstr(&mut self, at: usize, text: &str) -> &mut Self {
        self.bytes(at, text.as_bytes()).bytes(at + text.len(), &[0])
    }

    /// Writes `text` as UTF-16 at `at`, without a terminator.
    pub fn utf16(&mut self, at: usize, text: &str) -> &mut Self {
        let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        self.bytes(at, &bytes)
    }

    /// Appends `bytes` at the next multiple of 8 and returns their offset.
    pub(crate) fn push(&mut self, bytes: &[u8]) -> usize {
        let at = self.0.len().next_multiple_of(8);
        self.bytes(at, bytes);
        at
    }

    /// Appends `len` zero bytes at the next multiple of 8 and returns their offset.
    pub(crate) fn reserve(&mut self, len: usize) -> usize {
        self.push(&vec![0; len])
    }

    /// Appends `text` NUL-terminated at the next multiple of 8 and returns its offset.
    pub(crate) fn push_cstr(&mut self, text: &str) -> usize {
        self.push(&[text.as_bytes(), &[0]].concat())
    }
}
