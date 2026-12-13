use std::fmt;

use crate::error::{ErrorKind, Result};
use crate::view::View;

/// The COFF `Machine` field.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Machine(pub u16);

impl fmt::Debug for Machine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Machine({:#06X})", self.0)
    }
}

impl Machine {
    /// `IMAGE_FILE_MACHINE_I386`.
    pub const I386: Self = Self(0x014C);
    /// `IMAGE_FILE_MACHINE_ARMNT` (Thumb-2).
    pub const ARMNT: Self = Self(0x01C4);
    /// `IMAGE_FILE_MACHINE_AMD64`.
    pub const AMD64: Self = Self(0x8664);
    /// `IMAGE_FILE_MACHINE_ARM64`.
    pub const ARM64: Self = Self(0xAA64);
    /// `IMAGE_FILE_MACHINE_ARM64EC`; images carry [`Self::AMD64`] instead.
    pub const ARM64EC: Self = Self(0xA641);
    /// `IMAGE_FILE_MACHINE_ARM64X`; images carry [`Self::ARM64`] instead.
    pub const ARM64X: Self = Self(0xA64E);
    /// `IMAGE_FILE_MACHINE_CHPE_X86`; images carry [`Self::I386`] instead.
    pub const CHPE_X86: Self = Self(0x3A64);
    /// `IMAGE_FILE_MACHINE_RISCV64`.
    pub const RISCV64: Self = Self(0x5064);
    /// `IMAGE_FILE_MACHINE_LOONGARCH64`.
    pub const LOONGARCH64: Self = Self(0x6264);
}

macro_rules! flags {
    ($(#[$meta:meta])* $name:ident($int:ty) { $($(#[$fmeta:meta])* $flag:ident = $value:expr;)* }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub $int);

        impl $name {
            $($(#[$fmeta])* pub const $flag: Self = Self($value);)*

            /// Whether every bit of `other` is set.
            #[must_use]
            pub const fn contains(self, other: Self) -> bool {
                self.0 & other.0 == other.0
            }
        }
    };
}

pub(crate) use flags;

flags! {
    /// The COFF `Characteristics` field.
    FileCharacteristics(u16) {
        /// `IMAGE_FILE_RELOCS_STRIPPED`.
        RELOCS_STRIPPED = 0x0001;
        /// `IMAGE_FILE_EXECUTABLE_IMAGE`.
        EXECUTABLE_IMAGE = 0x0002;
        /// `IMAGE_FILE_LARGE_ADDRESS_AWARE`.
        LARGE_ADDRESS_AWARE = 0x0020;
        /// `IMAGE_FILE_32BIT_MACHINE`.
        MACHINE_32BIT = 0x0100;
        /// `IMAGE_FILE_DLL`.
        DLL = 0x2000;
    }
}

flags! {
    /// The optional header `DllCharacteristics` field.
    DllCharacteristics(u16) {
        /// `IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA`.
        HIGH_ENTROPY_VA = 0x0020;
        /// `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` (ASLR).
        DYNAMIC_BASE = 0x0040;
        /// `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY`.
        FORCE_INTEGRITY = 0x0080;
        /// `IMAGE_DLLCHARACTERISTICS_NX_COMPAT` (DEP).
        NX_COMPAT = 0x0100;
        /// `IMAGE_DLLCHARACTERISTICS_GUARD_CF` (Control Flow Guard).
        GUARD_CF = 0x4000;
        /// `IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE`.
        TERMINAL_SERVER_AWARE = 0x8000;
    }
}

flags! {
    /// The section header `Characteristics` field.
    SectionCharacteristics(u32) {
        /// `IMAGE_SCN_CNT_CODE`.
        CODE = 0x0000_0020;
        /// `IMAGE_SCN_CNT_INITIALIZED_DATA`.
        INITIALIZED_DATA = 0x0000_0040;
        /// `IMAGE_SCN_MEM_EXECUTE`.
        EXECUTE = 0x2000_0000;
        /// `IMAGE_SCN_MEM_READ`.
        READ = 0x4000_0000;
        /// `IMAGE_SCN_MEM_WRITE`.
        WRITE = 0x8000_0000;
    }
}

/// The optional header `Subsystem` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Subsystem(pub u16);

impl Subsystem {
    /// `IMAGE_SUBSYSTEM_WINDOWS_GUI`.
    pub const WINDOWS_GUI: Self = Self(2);
    /// `IMAGE_SUBSYSTEM_WINDOWS_CUI`.
    pub const WINDOWS_CUI: Self = Self(3);
}

/// `IMAGE_FILE_HEADER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileHeader {
    /// Target machine as stored; see [`crate::PeFile::architecture`] for hybrid images.
    pub machine: Machine,
    /// `NumberOfSections`.
    pub number_of_sections: u16,
    /// `TimeDateStamp`.
    pub time_date_stamp: u32,
    /// `PointerToSymbolTable`.
    pub pointer_to_symbol_table: u32,
    /// `NumberOfSymbols`.
    pub number_of_symbols: u32,
    /// `SizeOfOptionalHeader`.
    pub size_of_optional_header: u16,
    /// `Characteristics`.
    pub characteristics: FileCharacteristics,
}

impl FileHeader {
    /// Size of `IMAGE_FILE_HEADER` in bytes.
    pub const SIZE: usize = 20;
    /// Most sections the Windows loader maps; an image with more does not load.
    pub const MAX_SECTIONS: u16 = 96;
    pub(crate) const NUMBER_OF_SECTIONS: usize = 2;
    pub(crate) const CHARACTERISTICS: usize = 18;

    pub(crate) fn parse(view: View<'_>) -> Result<Self> {
        Ok(Self {
            machine: Machine(view.u16(0)?),
            number_of_sections: view.u16(Self::NUMBER_OF_SECTIONS)?,
            time_date_stamp: view.u32(4)?,
            pointer_to_symbol_table: view.u32(8)?,
            number_of_symbols: view.u32(12)?,
            size_of_optional_header: view.u16(16)?,
            characteristics: FileCharacteristics(view.u16(Self::CHARACTERISTICS)?),
        })
    }
}

/// Which optional header layout the image uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OptionalHeaderKind {
    /// `IMAGE_OPTIONAL_HEADER32`, magic `0x10B`: 32-bit addresses.
    Pe32,
    /// `IMAGE_OPTIONAL_HEADER64`, magic `0x20B`: 64-bit addresses.
    Pe32Plus,
}

/// `IMAGE_OPTIONAL_HEADER32` or `IMAGE_OPTIONAL_HEADER64`, with addresses widened to 64 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OptionalHeader {
    /// Layout selected by `Magic`.
    pub kind: OptionalHeaderKind,
    /// `MajorLinkerVersion`, `MinorLinkerVersion`.
    pub linker_version: (u8, u8),
    /// `SizeOfCode`.
    pub size_of_code: u32,
    /// `SizeOfInitializedData`.
    pub size_of_initialized_data: u32,
    /// `SizeOfUninitializedData`.
    pub size_of_uninitialized_data: u32,
    /// `AddressOfEntryPoint` (RVA; zero when absent).
    pub address_of_entry_point: u32,
    /// `BaseOfCode`.
    pub base_of_code: u32,
    /// `BaseOfData`, present only in PE32.
    pub base_of_data: Option<u32>,
    /// `ImageBase`.
    pub image_base: u64,
    /// `SectionAlignment`.
    pub section_alignment: u32,
    /// `FileAlignment`.
    pub file_alignment: u32,
    /// `MajorOperatingSystemVersion`, `MinorOperatingSystemVersion`.
    pub operating_system_version: (u16, u16),
    /// `MajorImageVersion`, `MinorImageVersion`.
    pub image_version: (u16, u16),
    /// `MajorSubsystemVersion`, `MinorSubsystemVersion`.
    pub subsystem_version: (u16, u16),
    /// `Win32VersionValue`.
    pub win32_version_value: u32,
    /// `SizeOfImage`.
    pub size_of_image: u32,
    /// `SizeOfHeaders`.
    pub size_of_headers: u32,
    /// `CheckSum`.
    pub check_sum: u32,
    /// `Subsystem`.
    pub subsystem: Subsystem,
    /// `DllCharacteristics`.
    pub dll_characteristics: DllCharacteristics,
    /// `SizeOfStackReserve`.
    pub size_of_stack_reserve: u64,
    /// `SizeOfStackCommit`.
    pub size_of_stack_commit: u64,
    /// `SizeOfHeapReserve`.
    pub size_of_heap_reserve: u64,
    /// `SizeOfHeapCommit`.
    pub size_of_heap_commit: u64,
    /// `LoaderFlags`.
    pub loader_flags: u32,
    /// `NumberOfRvaAndSizes` as stored; only the first 16 directories are read.
    pub number_of_rva_and_sizes: u32,
}

impl OptionalHeader {
    /// Size of `IMAGE_OPTIONAL_HEADER32` without its data directories.
    pub const PE32_FIXED_SIZE: usize = 96;
    /// Size of `IMAGE_OPTIONAL_HEADER64` without its data directories.
    pub const PE32_PLUS_FIXED_SIZE: usize = 112;
    // The same in PE32 and PE32+.
    pub(crate) const SIZE_OF_CODE: usize = 4;
    pub(crate) const SIZE_OF_INITIALIZED_DATA: usize = 8;
    pub(crate) const ADDRESS_OF_ENTRY_POINT: usize = 16;
    pub(crate) const SIZE_OF_IMAGE: usize = 56;
    pub(crate) const SIZE_OF_HEADERS: usize = 60;
    pub(crate) const CHECK_SUM: usize = 64;
    pub(crate) const DLL_CHARACTERISTICS: usize = 70;

    pub(crate) const fn image_base_offset(kind: OptionalHeaderKind) -> usize {
        match kind {
            OptionalHeaderKind::Pe32 => 28,
            OptionalHeaderKind::Pe32Plus => 24,
        }
    }

    /// Bytes before the data directories.
    #[must_use]
    pub(crate) const fn fixed_size(&self) -> usize {
        Self::fixed_size_of(self.kind)
    }

    const fn fixed_size_of(kind: OptionalHeaderKind) -> usize {
        match kind {
            OptionalHeaderKind::Pe32 => Self::PE32_FIXED_SIZE,
            OptionalHeaderKind::Pe32Plus => Self::PE32_PLUS_FIXED_SIZE,
        }
    }

    pub(crate) fn parse(view: View<'_>) -> Result<Self> {
        let kind = match view.u16(0)? {
            0x10B => OptionalHeaderKind::Pe32,
            0x20B => OptionalHeaderKind::Pe32Plus,
            other => return Err(view.err(ErrorKind::UnsupportedOptionalHeader(other))),
        };
        let plus = kind == OptionalHeaderKind::Pe32Plus;
        let view = view.sub(0, Self::fixed_size_of(kind))?;
        // Past `Subsystem`, PE32+ widens the four stack and heap sizes to 8 bytes.
        let (sizes, width) = (72, if plus { 8 } else { 4 });
        let loader_flags = sizes + 4 * width;
        Ok(Self {
            kind,
            linker_version: (view.u8(2)?, view.u8(3)?),
            size_of_code: view.u32(Self::SIZE_OF_CODE)?,
            size_of_initialized_data: view.u32(Self::SIZE_OF_INITIALIZED_DATA)?,
            size_of_uninitialized_data: view.u32(12)?,
            address_of_entry_point: view.u32(Self::ADDRESS_OF_ENTRY_POINT)?,
            base_of_code: view.u32(20)?,
            base_of_data: if plus { None } else { Some(view.u32(24)?) },
            image_base: if plus {
                view.u64(Self::image_base_offset(kind))?
            } else {
                view.u32(Self::image_base_offset(kind))?.into()
            },
            section_alignment: view.u32(32)?,
            file_alignment: view.u32(36)?,
            operating_system_version: (view.u16(40)?, view.u16(42)?),
            image_version: (view.u16(44)?, view.u16(46)?),
            subsystem_version: (view.u16(48)?, view.u16(50)?),
            win32_version_value: view.u32(52)?,
            size_of_image: view.u32(Self::SIZE_OF_IMAGE)?,
            size_of_headers: view.u32(Self::SIZE_OF_HEADERS)?,
            check_sum: view.u32(Self::CHECK_SUM)?,
            subsystem: Subsystem(view.u16(68)?),
            dll_characteristics: DllCharacteristics(view.u16(Self::DLL_CHARACTERISTICS)?),
            size_of_stack_reserve: view.address(sizes, plus)?,
            size_of_stack_commit: view.address(sizes + width, plus)?,
            size_of_heap_reserve: view.address(sizes + 2 * width, plus)?,
            size_of_heap_commit: view.address(sizes + 3 * width, plus)?,
            loader_flags: view.u32(loader_flags)?,
            number_of_rva_and_sizes: view.u32(loader_flags + 4)?,
        })
    }
}

/// Index into the data directory array.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum DirectoryIndex {
    /// `IMAGE_DIRECTORY_ENTRY_EXPORT`.
    Export = 0,
    /// `IMAGE_DIRECTORY_ENTRY_IMPORT`.
    Import = 1,
    /// `IMAGE_DIRECTORY_ENTRY_RESOURCE`.
    Resource = 2,
    /// `IMAGE_DIRECTORY_ENTRY_EXCEPTION`.
    Exception = 3,
    /// `IMAGE_DIRECTORY_ENTRY_SECURITY`; its address is a file offset, not an RVA.
    Security = 4,
    /// `IMAGE_DIRECTORY_ENTRY_BASERELOC`.
    BaseReloc = 5,
    /// `IMAGE_DIRECTORY_ENTRY_DEBUG`.
    Debug = 6,
    /// `IMAGE_DIRECTORY_ENTRY_ARCHITECTURE`.
    Architecture = 7,
    /// `IMAGE_DIRECTORY_ENTRY_GLOBALPTR`.
    GlobalPtr = 8,
    /// `IMAGE_DIRECTORY_ENTRY_TLS`.
    Tls = 9,
    /// `IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG`.
    LoadConfig = 10,
    /// `IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT`.
    BoundImport = 11,
    /// `IMAGE_DIRECTORY_ENTRY_IAT`.
    Iat = 12,
    /// `IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`.
    DelayImport = 13,
    /// `IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR` (the CLI header).
    ClrRuntime = 14,
    /// The reserved sixteenth entry.
    Reserved = 15,
}

impl DirectoryIndex {
    /// Number of directories the loader reads.
    pub const COUNT: u32 = 16;
    /// Every directory, in table order.
    pub const ALL: [Self; 16] = [
        Self::Export,
        Self::Import,
        Self::Resource,
        Self::Exception,
        Self::Security,
        Self::BaseReloc,
        Self::Debug,
        Self::Architecture,
        Self::GlobalPtr,
        Self::Tls,
        Self::LoadConfig,
        Self::BoundImport,
        Self::Iat,
        Self::DelayImport,
        Self::ClrRuntime,
        Self::Reserved,
    ];
}

/// `IMAGE_DATA_DIRECTORY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DataDirectory {
    /// `VirtualAddress`: an RVA, except for [`DirectoryIndex::Security`] where it is a file offset.
    pub virtual_address: u32,
    /// `Size`.
    pub size: u32,
}

impl DataDirectory {
    /// Size of `IMAGE_DATA_DIRECTORY` in bytes.
    pub const SIZE: usize = 8;

    pub(crate) fn parse(view: View<'_>, offset: usize) -> Result<Self> {
        Ok(Self {
            virtual_address: view.u32(offset)?,
            size: view.u32(offset + 4)?,
        })
    }

    /// Whether `rva` lies in `[virtual_address, virtual_address + size)`.
    #[must_use]
    pub(crate) const fn contains(self, rva: u32) -> bool {
        rva >= self.virtual_address && (rva - self.virtual_address) < self.size
    }
}

/// `IMAGE_SECTION_HEADER`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionHeader {
    /// `Name`, NUL-padded; long names of object files are not resolved.
    pub name: [u8; 8],
    /// `VirtualSize` (`Misc.VirtualSize`).
    pub virtual_size: u32,
    /// `VirtualAddress`.
    pub virtual_address: u32,
    /// `SizeOfRawData`.
    pub size_of_raw_data: u32,
    /// `PointerToRawData`.
    pub pointer_to_raw_data: u32,
    /// `PointerToRelocations`.
    pub pointer_to_relocations: u32,
    /// `PointerToLinenumbers`.
    pub pointer_to_linenumbers: u32,
    /// `NumberOfRelocations`.
    pub number_of_relocations: u16,
    /// `NumberOfLinenumbers`.
    pub number_of_linenumbers: u16,
    /// `Characteristics`.
    pub characteristics: SectionCharacteristics,
}

impl SectionHeader {
    /// Size of `IMAGE_SECTION_HEADER` in bytes.
    pub const SIZE: usize = 40;

    pub(crate) fn parse(view: View<'_>) -> Result<Self> {
        Ok(Self {
            name: view.array(0)?,
            virtual_size: view.u32(8)?,
            virtual_address: view.u32(12)?,
            size_of_raw_data: view.u32(16)?,
            pointer_to_raw_data: view.u32(20)?,
            pointer_to_relocations: view.u32(24)?,
            pointer_to_linenumbers: view.u32(28)?,
            number_of_relocations: view.u16(32)?,
            number_of_linenumbers: view.u16(34)?,
            characteristics: SectionCharacteristics(view.u32(36)?),
        })
    }

    /// The name without its NUL padding.
    #[must_use]
    pub fn name_bytes(&self) -> &[u8] {
        self.name.split(|&b| b == 0).next().unwrap_or(&self.name)
    }

    /// Bytes the section occupies in memory; a zero `VirtualSize` means `SizeOfRawData`.
    #[must_use]
    pub const fn virtual_extent(&self) -> u32 {
        if self.virtual_size == 0 {
            self.size_of_raw_data
        } else {
            self.virtual_size
        }
    }

    /// Bytes of the section that come from the file; the rest of the extent is zero-filled.
    #[must_use]
    pub const fn file_backed_size(&self) -> u32 {
        let extent = self.virtual_extent();
        if self.size_of_raw_data < extent {
            self.size_of_raw_data
        } else {
            extent
        }
    }

    /// File range of the raw data, or `None` when the section has none. The end never wraps but
    /// may lie past the end of the file.
    #[must_use]
    pub fn raw_range(&self) -> Option<std::ops::Range<u64>> {
        (self.size_of_raw_data != 0).then(|| {
            let start = u64::from(self.pointer_to_raw_data);
            start..start + u64::from(self.size_of_raw_data)
        })
    }

    /// Whether `rva` lies in the section's memory extent.
    #[must_use]
    pub const fn contains_rva(&self, rva: u32) -> bool {
        rva >= self.virtual_address && (rva - self.virtual_address) < self.virtual_extent()
    }
}
