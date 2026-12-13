use std::fmt;

use crate::arch::Arch;

/// First eight bytes of a runtime image.
pub const RUNTIME_MAGIC: [u8; 8] = *b"VLMNRTIM";
/// The contract version this packer writes.
pub const RUNTIME_CONTRACT_VERSION: u32 = 1;
/// Length of the runtime image header.
pub const RUNTIME_HEADER_LEN: usize = 28;
/// Largest runtime code the packer accepts; far above any real runtime, it keeps a bad
/// image from producing an absurd section.
pub const MAX_RUNTIME_CODE_LEN: u32 = 64 << 20;
pub(crate) const MAX_RUNTIME_IMAGE_LEN: u64 =
    RUNTIME_HEADER_LEN as u64 + MAX_RUNTIME_CODE_LEN as u64;

/// Bits of the runtime image flags.
pub mod runtime_flags {
    /// The code has a bootstrap entry, which the product's entry point is redirected to.
    pub const ENTRY: u8 = 0x1;
    /// The code has a TLS preloader, a callback that starts the runtime before the entry
    /// point, gives the slot it took back the descriptor's
    /// [`tls_callback`](velamen_format::Descriptor::tls_callback), or zero, and continues to
    /// what the slot then holds.
    pub const PRELOADER: u8 = 0x2;
    /// Every defined bit.
    pub const ALL: u8 = ENTRY | PRELOADER;
}

/// Why a runtime image is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeError {
    /// Shorter than its header.
    Truncated,
    /// Does not start with [`RUNTIME_MAGIC`].
    BadMagic,
    /// A contract version other than [`RUNTIME_CONTRACT_VERSION`].
    UnsupportedVersion(u32),
    /// The machine is not x64 or ARM64.
    UnsupportedMachine(u16),
    /// The zero byte is not zero.
    NonZeroField,
    /// Undefined flag bits, or an entry without code.
    InvalidFlags(u8),
    /// The entry offset is not inside the code.
    EntryOutsideCode,
    /// The preloader offset is not inside the code.
    PreloaderOutsideCode,
    /// The code length disagrees with the file length or exceeds [`MAX_RUNTIME_CODE_LEN`].
    CodeLength,
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("runtime image is truncated"),
            Self::BadMagic => f.write_str("not a Velamen runtime image"),
            Self::UnsupportedVersion(version) => write!(
                f,
                "runtime image uses contract version {version}, this packer implements {RUNTIME_CONTRACT_VERSION}"
            ),
            Self::UnsupportedMachine(machine) => {
                write!(
                    f,
                    "runtime image targets unsupported machine {machine:#06x}"
                )
            }
            Self::NonZeroField => f.write_str("runtime image has a non-zero reserved byte"),
            Self::InvalidFlags(flags) => write!(f, "runtime image has invalid flags {flags:#04x}"),
            Self::EntryOutsideCode => f.write_str("runtime entry lies outside the runtime code"),
            Self::PreloaderOutsideCode => {
                f.write_str("runtime preloader lies outside the runtime code")
            }
            Self::CodeLength => f.write_str("runtime code length is inconsistent or too large"),
        }
    }
}

impl std::error::Error for RuntimeError {}

/// A parsed runtime image.
///
/// | Offset | Size | Field |
/// | --- | --- | --- |
/// | 0 | 8 | magic, [`RUNTIME_MAGIC`] (`VLMNRTIM`) |
/// | 8 | 4 | contract version, [`RUNTIME_CONTRACT_VERSION`] |
/// | 12 | 2 | machine: `0x8664` (x64) or `0xAA64` (ARM64) |
/// | 14 | 1 | zero |
/// | 15 | 1 | [`runtime_flags`] |
/// | 16 | 4 | entry offset into the code; zero without [`runtime_flags::ENTRY`] |
/// | 20 | 4 | TLS preloader offset into the code; zero without [`runtime_flags::PRELOADER`] |
/// | 24 | 4 | code length |
/// | 28 | … | code, exactly the code length |
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeImage<'a> {
    arch: Arch,
    entry: Option<u32>,
    preloader: Option<u32>,
    code: &'a [u8],
}

impl<'a> RuntimeImage<'a> {
    pub(crate) const fn layout_only(arch: Arch) -> Self {
        Self {
            arch,
            entry: None,
            preloader: None,
            code: &[],
        }
    }

    /// Parses and checks a runtime image. An image without an entry parses, but
    /// [`crate::pack()`] refuses it.
    ///
    /// # Errors
    ///
    /// Returns the first [`RuntimeError`] that applies.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, RuntimeError> {
        let (header, code) = bytes
            .split_first_chunk::<RUNTIME_HEADER_LEN>()
            .ok_or(RuntimeError::Truncated)?;
        let u16_at = |at| u16::from_le_bytes(field(header, at));
        let u32_at = |at| u32::from_le_bytes(field(header, at));
        if !header.starts_with(&RUNTIME_MAGIC) {
            return Err(RuntimeError::BadMagic);
        }
        let version = u32_at(8);
        if version != RUNTIME_CONTRACT_VERSION {
            return Err(RuntimeError::UnsupportedVersion(version));
        }
        let machine = u16_at(12);
        let arch = Arch::from_machine(velamen_pe::Machine(machine))
            .ok_or(RuntimeError::UnsupportedMachine(machine))?;
        if header[14] != 0 {
            return Err(RuntimeError::NonZeroField);
        }
        let flags = header[15];
        let code_len = u32_at(24);
        if code_len > MAX_RUNTIME_CODE_LEN || code.len() != code_len as usize {
            return Err(RuntimeError::CodeLength);
        }
        if flags & !runtime_flags::ALL != 0 {
            return Err(RuntimeError::InvalidFlags(flags));
        }
        let offset = |flag: u8, at: usize, outside: RuntimeError| {
            let offset = u32_at(at);
            if flags & flag == 0 {
                if offset == 0 {
                    Ok(None)
                } else {
                    Err(RuntimeError::InvalidFlags(flags))
                }
            } else if offset < code_len {
                Ok(Some(offset))
            } else {
                Err(outside)
            }
        };
        let entry = offset(runtime_flags::ENTRY, 16, RuntimeError::EntryOutsideCode)?;
        let preloader = offset(
            runtime_flags::PRELOADER,
            20,
            RuntimeError::PreloaderOutsideCode,
        )?;
        Ok(Self {
            arch,
            entry,
            preloader,
            code,
        })
    }

    /// The architecture the runtime is built for.
    #[must_use]
    pub const fn arch(&self) -> Arch {
        self.arch
    }

    /// The bootstrap entry as an offset into [`Self::code`], if the runtime has one.
    #[must_use]
    pub const fn entry(&self) -> Option<u32> {
        self.entry
    }

    /// The TLS preloader as an offset into [`Self::code`], if the runtime has one.
    #[must_use]
    pub const fn preloader(&self) -> Option<u32> {
        self.preloader
    }

    /// The position-independent code.
    #[must_use]
    pub const fn code(&self) -> &'a [u8] {
        self.code
    }
}

fn field<const N: usize>(header: &[u8], at: usize) -> [u8; N] {
    header
        .get(at..)
        .and_then(<[u8]>::first_chunk)
        .copied()
        .unwrap_or([0; N])
}

/// Encodes a runtime image; `xtask` builds runtime images with it.
///
/// # Errors
///
/// When the code is too large or the entry or preloader lies outside it.
pub fn encode_runtime_image(
    arch: Arch,
    entry: Option<u32>,
    preloader: Option<u32>,
    code: &[u8],
) -> Result<Vec<u8>, RuntimeError> {
    let code_len = u32::try_from(code.len())
        .ok()
        .filter(|&len| len <= MAX_RUNTIME_CODE_LEN)
        .ok_or(RuntimeError::CodeLength)?;
    if entry.is_some_and(|entry| entry >= code_len) {
        return Err(RuntimeError::EntryOutsideCode);
    }
    if preloader.is_some_and(|preloader| preloader >= code_len) {
        return Err(RuntimeError::PreloaderOutsideCode);
    }
    let mut out = Vec::with_capacity(RUNTIME_HEADER_LEN + code.len());
    out.extend_from_slice(&RUNTIME_MAGIC);
    out.extend_from_slice(&RUNTIME_CONTRACT_VERSION.to_le_bytes());
    out.extend_from_slice(&arch.machine().0.to_le_bytes());
    out.push(0);
    out.push(
        entry.map_or(0, |_| runtime_flags::ENTRY)
            | preloader.map_or(0, |_| runtime_flags::PRELOADER),
    );
    out.extend_from_slice(&entry.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&preloader.unwrap_or(0).to_le_bytes());
    out.extend_from_slice(&code_len.to_le_bytes());
    out.extend_from_slice(code);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let bytes = encode_runtime_image(Arch::Arm64, Some(3), Some(1), &[1, 2, 3, 4]).unwrap();
        let image = RuntimeImage::parse(&bytes).unwrap();
        assert_eq!(image.arch(), Arch::Arm64);
        assert_eq!(image.entry(), Some(3));
        assert_eq!(image.preloader(), Some(1));
        assert_eq!(image.code(), &[1, 2, 3, 4]);

        let bytes = encode_runtime_image(Arch::X64, None, None, &[]).unwrap();
        assert_eq!(
            RuntimeImage::parse(&bytes),
            Ok(RuntimeImage::layout_only(Arch::X64))
        );
    }

    #[test]
    fn rejects_each_rule() {
        let good = encode_runtime_image(Arch::X64, Some(0), None, &[0xC3]).unwrap();
        let mutate = |at: usize, value: u8| {
            let mut bytes = good.clone();
            bytes[at] = value;
            RuntimeImage::parse(&bytes).map(|image| image.entry())
        };
        assert_eq!(
            RuntimeImage::parse(&good[..10]),
            Err(RuntimeError::Truncated)
        );
        assert_eq!(mutate(14, 0), Ok(Some(0)));
        assert_eq!(mutate(0, 0), Err(RuntimeError::BadMagic));
        assert_eq!(mutate(8, 2), Err(RuntimeError::UnsupportedVersion(2)));
        assert_eq!(
            mutate(13, 0x01),
            Err(RuntimeError::UnsupportedMachine(0x0164))
        );
        assert_eq!(mutate(14, 1), Err(RuntimeError::NonZeroField));
        assert_eq!(mutate(15, 0x4), Err(RuntimeError::InvalidFlags(4)));
        assert_eq!(mutate(16, 1), Err(RuntimeError::EntryOutsideCode));
        assert_eq!(mutate(24, 2), Err(RuntimeError::CodeLength));
        assert_eq!(
            encode_runtime_image(Arch::X64, Some(1), None, &[0]),
            Err(RuntimeError::EntryOutsideCode)
        );
        assert_eq!(
            encode_runtime_image(Arch::X64, Some(0), Some(1), &[0]),
            Err(RuntimeError::PreloaderOutsideCode)
        );
        let mut preloader_past_code = good.clone();
        preloader_past_code[15] = runtime_flags::PRELOADER;
        preloader_past_code[16..20].copy_from_slice(&0_u32.to_le_bytes());
        preloader_past_code[20..24].copy_from_slice(&1_u32.to_le_bytes());
        assert_eq!(
            RuntimeImage::parse(&preloader_past_code),
            Err(RuntimeError::PreloaderOutsideCode)
        );
        let mut no_entry = good.clone();
        no_entry[15] = 0;
        no_entry[16] = 0;
        assert!(RuntimeImage::parse(&no_entry).unwrap().entry().is_none());
        no_entry[16] = 1;
        assert_eq!(
            RuntimeImage::parse(&no_entry),
            Err(RuntimeError::InvalidFlags(0))
        );
    }
}
