//! ARM64EC images store `AMD64` and ARM64X images `ARM64` in `Machine`; the loader tells them by
//! their load configuration. Either a CHPE metadata pointer (as LLVM's `getMachine` reads it) or
//! ARM64X dynamic relocations mark an image hybrid, so an image with only one is not taken as
//! plain.

use std::fmt;

use crate::error::Result;
use crate::headers::Machine;
use crate::image::PeFile;

/// The architecture an image runs as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Architecture {
    /// 32-bit x86.
    X86,
    /// x86 with CHPE (compiled hybrid portable executable) code for ARM64 hosts.
    ChpeX86,
    /// x64.
    X64,
    /// Classic ARM64.
    Arm64,
    /// ARM64EC: presents as x64 and mixes ARM64EC and x64 code.
    Arm64Ec,
    /// ARM64X: one file with an ARM64 view and an ARM64EC/x64 view.
    Arm64X,
    /// Any other machine, as stored.
    Other(Machine),
}

impl Architecture {
    /// Whether the image mixes code for more than one architecture.
    #[must_use]
    pub const fn is_hybrid(self) -> bool {
        matches!(self, Self::ChpeX86 | Self::Arm64Ec | Self::Arm64X)
    }
}

impl fmt::Display for Architecture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::X86 => f.write_str("x86"),
            Self::ChpeX86 => f.write_str("CHPE x86"),
            Self::X64 => f.write_str("x64"),
            Self::Arm64 => f.write_str("ARM64"),
            Self::Arm64Ec => f.write_str("ARM64EC"),
            Self::Arm64X => f.write_str("ARM64X"),
            Self::Other(machine) => write!(f, "machine {:#06x}", machine.0),
        }
    }
}

impl PeFile<'_> {
    /// Both markers are read, so a malformed one is an error even when the other is present.
    fn has_hybrid_markers(&self) -> Result<bool> {
        let Some(config) = self.load_config()? else {
            return Ok(false);
        };
        let chpe_metadata = config.has_chpe_metadata()?;
        let arm64x_relocations = match config.dynamic_relocations()? {
            Some(table) => table.has_arm64x()?,
            None => false,
        };
        Ok(chpe_metadata || arm64x_relocations)
    }

    /// The architecture the image runs as, looking past `Machine` for hybrid images.
    ///
    /// # Errors
    ///
    /// Returns an error for an x86, x64 or ARM64 image whose load configuration, CHPE metadata
    /// header or dynamic value relocation table is malformed, since the image may then be
    /// hybrid.
    pub fn architecture(&self) -> Result<Architecture> {
        let machine = self.file_header().machine;
        let hybrid = || self.has_hybrid_markers();
        Ok(match machine {
            Machine::I386 if hybrid()? => Architecture::ChpeX86,
            Machine::I386 => Architecture::X86,
            Machine::AMD64 if hybrid()? => Architecture::Arm64Ec,
            Machine::AMD64 => Architecture::X64,
            Machine::ARM64 if hybrid()? => Architecture::Arm64X,
            Machine::ARM64 => Architecture::Arm64,
            Machine::CHPE_X86 => Architecture::ChpeX86,
            Machine::ARM64EC => Architecture::Arm64Ec,
            Machine::ARM64X => Architecture::Arm64X,
            other => Architecture::Other(other),
        })
    }
}
