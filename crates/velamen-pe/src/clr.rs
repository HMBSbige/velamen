//! The runtime's `PEDecoder::FindReadyToRunHeader` treats an image as R2R only when
//! `ManagedNativeHeader` is at least `sizeof(READYTORUN_HEADER)` bytes and starts with
//! `READYTORUN_SIGNATURE`. For non-Windows targets the stored `Machine` is combined by XOR with an
//! OS value (`IMAGE_FILE_MACHINE_NATIVE_OS_OVERRIDE` in `pedecoder.h`).

use crate::error::{ErrorKind, Result, Structure};
use crate::headers::{DataDirectory, DirectoryIndex, Machine, flags};
use crate::image::PeFile;
use crate::view::offset;

const READY_TO_RUN_SIGNATURE: u32 = 0x0052_5452;
const READY_TO_RUN_HEADER_SIZE: u32 = 16;

flags! {
    /// `COMIMAGE_FLAGS_*` bits of the CLI header `Flags` field.
    CliFlags(u32) {
        /// `COMIMAGE_FLAGS_ILONLY`: no native code besides R2R; clear in mixed-mode
        /// (C++/CLI) assemblies.
        IL_ONLY = 0x0000_0001;
        /// `COMIMAGE_FLAGS_IL_LIBRARY`: set by R2R compilers.
        IL_LIBRARY = 0x0000_0004;
        /// `COMIMAGE_FLAGS_NATIVE_ENTRYPOINT`.
        NATIVE_ENTRY_POINT = 0x0000_0010;
    }
}

/// `IMAGE_COR20_HEADER`. Directories are kept as stored, including zero ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CliHeader {
    /// `cb`: the header size.
    pub cb: u32,
    /// `MajorRuntimeVersion`, `MinorRuntimeVersion`.
    pub runtime_version: (u16, u16),
    /// `MetaData`.
    pub metadata: DataDirectory,
    /// `Flags`.
    pub flags: CliFlags,
    /// `EntryPointToken` or, with [`CliFlags::NATIVE_ENTRY_POINT`], `EntryPointRVA`.
    pub entry_point: u32,
    /// `Resources`.
    pub resources: DataDirectory,
    /// `StrongNameSignature`.
    pub strong_name_signature: DataDirectory,
    /// `CodeManagerTable`.
    pub code_manager_table: DataDirectory,
    /// `VTableFixups`.
    pub vtable_fixups: DataDirectory,
    /// `ExportAddressTableJumps`.
    pub export_address_table_jumps: DataDirectory,
    /// `ManagedNativeHeader`.
    pub managed_native_header: DataDirectory,
}

impl CliHeader {
    /// Size of `IMAGE_COR20_HEADER` in bytes.
    pub const SIZE: usize = 72;
}

/// Operating system a R2R image targets, decoded from its `Machine` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TargetOs {
    /// Windows (no override).
    Windows,
    /// Linux (`0x7B79`).
    Linux,
    /// macOS and other Apple platforms (`0x4644`).
    Apple,
    /// FreeBSD (`0xADC4`).
    FreeBsd,
    /// OpenBSD (`0xADC5`).
    OpenBsd,
    /// NetBSD (`0x1993`).
    NetBsd,
    /// illumos and Solaris (`0x1992`).
    SunOs,
}

impl TargetOs {
    const ALL: [(Self, u16); 7] = [
        (Self::Windows, 0),
        (Self::Linux, 0x7B79),
        (Self::Apple, 0x4644),
        (Self::FreeBsd, 0xADC4),
        (Self::OpenBsd, 0xADC5),
        (Self::NetBsd, 0x1993),
        (Self::SunOs, 0x1992),
    ];
}

const READY_TO_RUN_MACHINES: [Machine; 6] = [
    Machine::I386,
    Machine::AMD64,
    Machine::ARMNT,
    Machine::ARM64,
    Machine::RISCV64,
    Machine::LOONGARCH64,
];

/// The platform a R2R image's native code targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReadyToRunTarget {
    /// The operating system.
    pub os: TargetOs,
    /// The machine with the OS override removed.
    pub machine: Machine,
}

impl ReadyToRunTarget {
    /// Decodes a stored `Machine`, or returns `None` when no OS override yields a machine
    /// the .NET runtime targets.
    #[must_use]
    fn decode(stored: Machine) -> Option<Self> {
        TargetOs::ALL.into_iter().find_map(|(os, xor)| {
            let machine = Machine(stored.0 ^ xor);
            READY_TO_RUN_MACHINES
                .contains(&machine)
                .then_some(Self { os, machine })
        })
    }
}

/// What a `READYTORUN_HEADER` says about the image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadyToRun {
    /// The target platform, or `None` when the stored `Machine` does not decode.
    pub target: Option<ReadyToRunTarget>,
}

/// What `ManagedNativeHeader` holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeHeader {
    /// Nothing: the assembly is IL only (or mixed-mode, see [`CliFlags::IL_ONLY`]).
    None,
    /// A R2R header.
    ReadyToRun(ReadyToRun),
    /// Something without the R2R signature, such as a legacy native image header.
    Unrecognized,
}

impl PeFile<'_> {
    /// The CLI header, or `None` when the image is not a managed assembly.
    ///
    /// # Errors
    ///
    /// Returns an error when the header is not in the file or `cb` is smaller than the
    /// 72 bytes that end with `ManagedNativeHeader`.
    pub fn cli_header(&self) -> Result<Option<CliHeader>> {
        let Some(dir) = self.directory(DirectoryIndex::ClrRuntime) else {
            return Ok(None);
        };
        let view = self
            .mapping()
            .view(dir.virtual_address, Structure::CliHeader)?;
        let cb = view.u32(0)?;
        if offset(cb) < CliHeader::SIZE {
            return Err(view.err(ErrorKind::InvalidSize(cb.into())));
        }
        let view = view.sub(0, CliHeader::SIZE)?;
        let dir = |at| DataDirectory::parse(view, at);
        Ok(Some(CliHeader {
            cb,
            runtime_version: (view.u16(4)?, view.u16(6)?),
            metadata: dir(8)?,
            flags: CliFlags(view.u32(16)?),
            entry_point: view.u32(20)?,
            resources: dir(24)?,
            strong_name_signature: dir(32)?,
            code_manager_table: dir(40)?,
            vtable_fixups: dir(48)?,
            export_address_table_jumps: dir(56)?,
            managed_native_header: dir(64)?,
        }))
    }

    /// What the CLI header's `ManagedNativeHeader` holds.
    ///
    /// # Errors
    ///
    /// Returns an error when a header of R2R size is not in the file.
    pub fn native_header(&self, cli: &CliHeader) -> Result<NativeHeader> {
        let dir = cli.managed_native_header;
        if dir.virtual_address == 0 || dir.size < READY_TO_RUN_HEADER_SIZE {
            return Ok(if dir.virtual_address == 0 && dir.size == 0 {
                NativeHeader::None
            } else {
                NativeHeader::Unrecognized
            });
        }
        let view = self
            .mapping()
            .view(dir.virtual_address, Structure::ReadyToRunHeader)?;
        if view.u32(0)? != READY_TO_RUN_SIGNATURE {
            return Ok(NativeHeader::Unrecognized);
        }
        view.slice(0, offset(READY_TO_RUN_HEADER_SIZE))?;
        Ok(NativeHeader::ReadyToRun(ReadyToRun {
            target: ReadyToRunTarget::decode(self.file_header().machine),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_target_decodes_uniquely() {
        for (os, xor) in TargetOs::ALL {
            for machine in READY_TO_RUN_MACHINES {
                let stored = Machine(machine.0 ^ xor);
                assert_eq!(
                    ReadyToRunTarget::decode(stored),
                    Some(ReadyToRunTarget { os, machine }),
                    "{os:?} {machine:?}"
                );
            }
        }
    }
}
