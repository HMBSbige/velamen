//! The target architectures and which are verified to work; packing only warns about the rest.

use std::fmt;

use serde::Serialize;
use velamen_pe::Machine;

/// A product architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Arch {
    /// x64.
    X64,
    /// ARM64 (classic, not ARM64EC or ARM64X).
    Arm64,
}

impl Arch {
    const ALL: [Self; 2] = [Self::X64, Self::Arm64];

    #[must_use]
    pub(crate) const fn machine(self) -> Machine {
        match self {
            Self::X64 => Machine::AMD64,
            Self::Arm64 => Machine::ARM64,
        }
    }

    #[must_use]
    pub(crate) fn from_machine(machine: Machine) -> Option<Self> {
        Self::ALL.into_iter().find(|arch| arch.machine() == machine)
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::X64 => "x64",
            Self::Arm64 => "arm64",
        })
    }
}

/// Add one only once products are verified to work on it.
const VERIFIED: &[Arch] = &[Arch::X64];

#[must_use]
pub(crate) fn is_verified(arch: Arch) -> bool {
    VERIFIED.contains(&arch)
}
