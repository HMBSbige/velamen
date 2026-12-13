use velamen_pe::{DllCharacteristics, FileCharacteristics, SectionCharacteristics, Subsystem};

use super::resources::{self, Key, Node};
use super::{AMD64, Blob, DLL_CHARACTERISTICS, EXE, I386, Image, Section, n32};

const SECTION_RVA: u32 = 0x1000;
const CODE: u32 = SectionCharacteristics::CODE.0
    | SectionCharacteristics::EXECUTE.0
    | SectionCharacteristics::READ.0;
const DLL: u16 = EXE | FileCharacteristics::DLL.0;
/// A PE32+ load configuration long enough for the CHPE metadata pointer.
const LOAD_CONFIG_SIZE: usize = 0x140;
// The offsets of `GuardCFFunctionTable`, `GuardCFFunctionCount`, `GuardFlags` and
// `CHPEMetadataPointer` in a PE32+ load configuration.
const GUARD_TABLE: usize = 128;
const GUARD_COUNT: usize = 136;
const GUARD_FLAGS: usize = 144;
const CHPE_POINTER: usize = 200;
/// `IMAGE_GUARD_CF_INSTRUMENTED | IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT`.
const GUARD_INSTRUMENTED: u32 = 0x100 | 0x400;
/// The size of `IMAGE_COR20_HEADER`.
const CLI_HEADER_SIZE: usize = 72;

/// An imported symbol.
#[derive(Debug, Clone)]
pub enum Sym {
    /// By name, with hint 0.
    Name(&'static str),
    /// By name, with this hint.
    Hinted(&'static str, u16),
    /// By ordinal.
    Ordinal(u16),
}

/// An export, at the next ordinal from the [base](Pe::ordinal_base), with a `ret` of its own.
#[derive(Debug, Clone)]
pub enum ExportDef {
    /// Code, exported by name.
    Named(&'static str),
    /// Code, exported by ordinal only.
    Unnamed,
    /// A named forwarder to `module.symbol`.
    Forward(&'static str, &'static str),
}

/// The Control Flow Guard metadata of an image that sets `GUARD_CF`.
#[derive(Debug, Clone)]
pub enum GuardCf {
    /// A load configuration whose function table holds `entries` RVAs, each followed by
    /// `extra` metadata bytes.
    Table {
        /// The RVAs of the valid call targets.
        entries: Vec<u32>,
        /// The metadata bytes after each RVA.
        extra: u32,
    },
    /// No load configuration directory.
    NoLoadConfig,
    /// A function table pointer outside the image.
    OutOfRange,
    /// A load configuration without a function table.
    NoTable,
    /// A load configuration too short to hold `GuardFlags`.
    NoFlags,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NameOrder {
    /// By byte value, which the loader's binary search needs.
    Sorted,
    Added,
}

#[derive(Debug, Clone, Copy)]
struct Cli {
    il_only: bool,
    ready_to_run: bool,
}

/// A DLL or EXE with one code section that holds everything it declares: its code, then
/// imports, delay imports, exports, the CLI header, the load configuration, extra data
/// and resources.
#[derive(Debug, Clone)]
#[must_use]
pub struct Pe {
    machine: u16,
    exe: bool,
    subsystem: u16,
    checksum: u32,
    force_integrity: bool,
    imports: Vec<(&'static str, Vec<Sym>)>,
    delay_imports: Vec<(&'static str, Vec<Sym>)>,
    exports: Vec<ExportDef>,
    name_order: NameOrder,
    ordinal_base: u32,
    cli: Option<Cli>,
    hybrid: bool,
    guard_cf: Option<GuardCf>,
    data: Vec<u8>,
    resources: Option<Node>,
    overlay: Vec<u8>,
}

impl Pe {
    /// An x64 DLL.
    pub fn dll() -> Self {
        Self {
            machine: AMD64,
            exe: false,
            subsystem: Subsystem::WINDOWS_CUI.0,
            checksum: 0,
            force_integrity: false,
            imports: Vec::new(),
            delay_imports: Vec::new(),
            exports: Vec::new(),
            name_order: NameOrder::Sorted,
            ordinal_base: 1,
            cli: None,
            hybrid: false,
            guard_cf: None,
            data: Vec::new(),
            resources: None,
            overlay: Vec::new(),
        }
    }

    /// An x64 console EXE that imports `ExitProcess` from `KERNEL32.dll`.
    pub fn exe() -> Self {
        Self::dll()
            .exe_flags()
            .import("KERNEL32.dll", &[Sym::Name("ExitProcess")])
    }

    /// Sets the machine; x86 images get a PE32 optional header.
    pub fn machine(mut self, machine: u16) -> Self {
        self.machine = machine;
        self
    }

    /// Marks the image as an EXE, without `IMAGE_FILE_DLL` and with an entry point, as an
    /// application's own managed assembly is too.
    pub fn exe_flags(mut self) -> Self {
        self.exe = true;
        self
    }

    /// Imports `symbols` from `module`.
    pub fn import(mut self, module: &'static str, symbols: &[Sym]) -> Self {
        self.imports.push((module, symbols.to_vec()));
        self
    }

    /// Delay-imports `symbols` from `module`.
    pub fn delay_import(mut self, module: &'static str, symbols: &[Sym]) -> Self {
        self.delay_imports.push((module, symbols.to_vec()));
        self
    }

    /// Adds `export`.
    pub fn export(mut self, export: ExportDef) -> Self {
        self.exports.push(export);
        self
    }

    /// Exports code by each of `names`.
    pub fn exports(self, names: &[&'static str]) -> Self {
        names
            .iter()
            .fold(self, |pe, name| pe.export(ExportDef::Named(name)))
    }

    /// Stores the export names in the order they were added instead of sorted, so the loader's
    /// binary search may miss some.
    pub fn unsorted_names(mut self) -> Self {
        self.name_order = NameOrder::Added;
        self
    }

    /// Sets the export directory's `Base`, the ordinal of the first export; 1 by default.
    pub fn ordinal_base(mut self, base: u32) -> Self {
        self.ordinal_base = base;
        self
    }

    /// Adds a CLI header: an IL-only or a mixed-mode assembly.
    pub fn managed(mut self, il_only: bool) -> Self {
        self.cli = Some(Cli {
            il_only,
            ready_to_run: false,
        });
        self
    }

    /// Adds a `ReadyToRun` header to the CLI header of a [`managed`](Self::managed)
    /// assembly.
    pub fn ready_to_run(mut self) -> Self {
        self.cli.as_mut().unwrap().ready_to_run = true;
        self
    }

    /// Sets `Subsystem`.
    pub fn subsystem(mut self, subsystem: u16) -> Self {
        self.subsystem = subsystem;
        self
    }

    /// Adds a load configuration with a CHPE metadata pointer: ARM64EC for x64, ARM64X for
    /// ARM64.
    pub fn hybrid(mut self) -> Self {
        self.hybrid = true;
        self
    }

    /// Sets `CheckSum`.
    pub fn checksum(mut self, checksum: u32) -> Self {
        self.checksum = checksum;
        self
    }

    /// Sets `FORCE_INTEGRITY`.
    pub fn force_integrity(mut self) -> Self {
        self.force_integrity = true;
        self
    }

    /// Sets `GUARD_CF` with `metadata`.
    pub fn guard_cf(mut self, metadata: GuardCf) -> Self {
        self.guard_cf = Some(metadata);
        self
    }

    /// Bytes at the end of the section, such as an apphost's bundle marker.
    pub fn data(mut self, bytes: &[u8]) -> Self {
        self.data = bytes.to_vec();
        self
    }

    /// An `RT_MANIFEST` resource with identifier 1, the one Windows reads for a process.
    pub fn manifest(mut self, xml: &str) -> Self {
        self.resources = Some(resources::dir(vec![(
            Key::Id(24),
            resources::dir(vec![(Key::Id(1), resources::leaf(0x409, xml.as_bytes()))]),
        )]));
        self
    }

    /// Bytes appended after the image, such as a single-file bundle.
    pub fn overlay(mut self, bytes: &[u8]) -> Self {
        self.overlay = bytes.to_vec();
        self
    }

    /// The image file.
    pub fn build(&self) -> Vec<u8> {
        self.image().build()
    }

    /// The laid-out image, to build or to extend.
    pub fn image(&self) -> Image {
        let pe32_plus = self.machine != I386;
        let base = Image::new(self.machine).image_base();
        let mut section = Layout {
            data: Blob::new(),
            directories: Vec::new(),
            pe32_plus,
            base,
        };
        let code = section.data.push(&vec![0xC3; self.exports.len().max(16)]);
        section.imports(&self.imports);
        section.delay_imports(&self.delay_imports);
        section.exports(&self.exports, self.name_order, self.ordinal_base, code);
        if let Some(cli) = self.cli {
            section.cli(cli);
        }
        if self.hybrid {
            section.chpe();
        }
        if let Some(guard_cf) = &self.guard_cf {
            section.guard_cf(guard_cf);
        }
        if !self.data.is_empty() {
            section.data.push(&self.data);
        }
        if let Some(root) = &self.resources {
            section.resources(root);
        }

        let mut dll_characteristics = DLL_CHARACTERISTICS;
        if self.force_integrity {
            dll_characteristics |= DllCharacteristics::FORCE_INTEGRITY.0;
        }
        if self.guard_cf.is_some() {
            dll_characteristics |= DllCharacteristics::GUARD_CF.0;
        }
        let size_of_code = n32(section.data.0.len()).next_multiple_of(super::FILE_ALIGNMENT);
        let image = Image::new(self.machine)
            .characteristics(if self.exe { EXE } else { DLL })
            .dll_characteristics(dll_characteristics)
            .subsystem(self.subsystem)
            .entry_point(if self.exe { SECTION_RVA } else { 0 })
            .size_of_code(size_of_code)
            .checksum(self.checksum)
            .with_section(Section::new(".text", SECTION_RVA, section.data.0).characteristics(CODE))
            .overlay(&self.overlay);
        section
            .directories
            .into_iter()
            .fold(image, |image, (index, rva, size)| {
                image.dir(index, rva, size)
            })
    }
}

struct Layout {
    data: Blob,
    directories: Vec<(usize, u32, u32)>,
    pe32_plus: bool,
    base: u64,
}

fn rva(offset: usize) -> u32 {
    SECTION_RVA + n32(offset)
}

impl Layout {
    fn pointer_size(&self) -> usize {
        if self.pe32_plus { 8 } else { 4 }
    }

    fn thunks(&mut self, symbols: &[Sym]) -> usize {
        let ordinal_flag = if self.pe32_plus { 1 << 63 } else { 1 << 31 };
        let entries: Vec<u64> = symbols
            .iter()
            .map(|symbol| match symbol {
                Sym::Ordinal(ordinal) => ordinal_flag | u64::from(*ordinal),
                Sym::Name(name) => self.name_entry(0, name),
                Sym::Hinted(name, hint) => self.name_entry(*hint, name),
            })
            .collect();
        let width = self.pointer_size();
        let table = self.data.reserve(width * (entries.len() + 1));
        for (i, entry) in entries.into_iter().enumerate() {
            self.data.addr(table + width * i, entry, self.pe32_plus);
        }
        table
    }

    /// An `IMAGE_IMPORT_BY_NAME`, as a lookup entry.
    fn name_entry(&mut self, hint: u16, name: &str) -> u64 {
        let at = self
            .data
            .push(&[&hint.to_le_bytes()[..], name.as_bytes(), &[0]].concat());
        u64::from(rva(at))
    }

    fn imports(&mut self, imports: &[(&str, Vec<Sym>)]) {
        if imports.is_empty() {
            return;
        }
        let descriptors: Vec<_> = imports
            .iter()
            .map(|(module, symbols)| {
                let name = self.data.push_cstr(module);
                let lookup = self.thunks(symbols);
                // As a linker writes it: an IAT the loader has not bound equals the lookup
                // table.
                let len = self.pointer_size() * (symbols.len() + 1);
                let iat = self.data.reserve(len);
                self.data.0.copy_within(lookup..lookup + len, iat);
                (lookup, name, iat)
            })
            .collect();
        let table = self.data.reserve(20 * (descriptors.len() + 1));
        for (i, (lookup, name, iat)) in descriptors.into_iter().enumerate() {
            let at = table + 20 * i;
            self.data
                .u32(at, rva(lookup))
                .u32(at + 12, rva(name))
                .u32(at + 16, rva(iat));
        }
        self.directories
            .push((1, rva(table), n32(20 * (imports.len() + 1))));
    }

    fn delay_imports(&mut self, imports: &[(&str, Vec<Sym>)]) {
        if imports.is_empty() {
            return;
        }
        let width = self.pointer_size();
        let descriptors: Vec<_> = imports
            .iter()
            .map(|(module, symbols)| {
                let name = self.data.push_cstr(module);
                let handle = self.data.reserve(width);
                let names = self.thunks(symbols);
                let iat = self.data.reserve(width * (symbols.len() + 1));
                (name, handle, iat, names)
            })
            .collect();
        let table = self.data.reserve(32 * (descriptors.len() + 1));
        for (i, (name, handle, iat, names)) in descriptors.into_iter().enumerate() {
            let at = table + 32 * i;
            // Attributes: the fields hold RVAs.
            self.data
                .u32(at, 1)
                .u32(at + 4, rva(name))
                .u32(at + 8, rva(handle))
                .u32(at + 12, rva(iat))
                .u32(at + 16, rva(names));
        }
        self.directories
            .push((13, rva(table), n32(32 * (imports.len() + 1))));
    }

    fn exports(&mut self, exports: &[ExportDef], order: NameOrder, base: u32, code: usize) {
        if exports.is_empty() {
            return;
        }
        let start = self.data.reserve(40);
        let functions = self.data.reserve(4 * exports.len());
        let mut named: Vec<(&str, usize)> = Vec::new();
        for (i, export) in exports.iter().enumerate() {
            let target = match export {
                ExportDef::Named(name) => {
                    named.push((name, i));
                    rva(code + i)
                }
                ExportDef::Unnamed => rva(code + i),
                ExportDef::Forward(name, to) => {
                    named.push((name, i));
                    rva(self.data.push_cstr(to))
                }
            };
            self.data.u32(functions + 4 * i, target);
        }
        if order == NameOrder::Sorted {
            named.sort_by_key(|&(name, _)| name);
        }
        let strings: Vec<usize> = named
            .iter()
            .map(|(name, _)| self.data.push_cstr(name))
            .collect();
        let name_table = self.data.reserve(4 * named.len());
        let ordinals = self.data.reserve(2 * named.len());
        for (i, ((_, index), string)) in named.iter().zip(&strings).enumerate() {
            self.data
                .u32(name_table + 4 * i, rva(*string))
                .u16(ordinals + 2 * i, u16::try_from(*index).unwrap());
        }
        let end = self.data.0.len();
        self.data
            .u32(start + 16, base)
            .u32(start + 20, n32(exports.len()))
            .u32(start + 24, n32(named.len()))
            .u32(start + 28, rva(functions))
            .u32(start + 32, rva(name_table))
            .u32(start + 36, rva(ordinals));
        self.directories.push((0, rva(start), n32(end - start)));
    }

    fn cli(&mut self, cli: Cli) {
        let header = self.data.reserve(CLI_HEADER_SIZE);
        // The header's size and runtime version 2.5.
        self.data
            .u32(header, n32(CLI_HEADER_SIZE))
            .u16(header + 4, 2)
            .u16(header + 6, 5)
            .u32(header + 16, u32::from(cli.il_only));
        if cli.ready_to_run {
            // `RTR` and major version 9.
            let native = self.data.reserve(16);
            self.data.u32(native, 0x0052_5452).u16(native + 4, 9);
            self.data.u32(header + 64, rva(native)).u32(header + 68, 16);
        }
        self.directories
            .push((14, rva(header), n32(CLI_HEADER_SIZE)));
    }

    fn load_config(&mut self, size: usize) -> usize {
        assert!(self.pe32_plus, "a load configuration needs a PE32+ image");
        let config = self.data.reserve(size);
        self.data.u32(config, n32(size));
        self.directories.push((10, rva(config), 0x40));
        config
    }

    fn chpe(&mut self) {
        let config = self.load_config(LOAD_CONFIG_SIZE);
        let metadata = self.data.reserve(12);
        self.data
            .u64(config + CHPE_POINTER, self.base + u64::from(rva(metadata)))
            .u32(metadata, 2);
    }

    fn guard_cf(&mut self, metadata: &GuardCf) {
        match metadata {
            GuardCf::NoLoadConfig => {}
            GuardCf::Table { entries, extra } => {
                let config = self.load_config(LOAD_CONFIG_SIZE);
                let mut table = Vec::new();
                for entry in entries {
                    table.extend_from_slice(&entry.to_le_bytes());
                    table.resize(table.len() + *extra as usize, 0);
                }
                let table = self.data.push(&table);
                self.data
                    .u64(config + GUARD_TABLE, self.base + u64::from(rva(table)))
                    .u64(config + GUARD_COUNT, entries.len() as u64)
                    .u32(config + GUARD_FLAGS, GUARD_INSTRUMENTED | (extra << 28));
            }
            GuardCf::OutOfRange => {
                let config = self.load_config(LOAD_CONFIG_SIZE);
                self.data
                    .u64(config + GUARD_TABLE, self.base + 0x7FFF_FFFF)
                    .u64(config + GUARD_COUNT, 1)
                    .u32(config + GUARD_FLAGS, GUARD_INSTRUMENTED);
            }
            GuardCf::NoTable => {
                let config = self.load_config(LOAD_CONFIG_SIZE);
                self.data.u32(config + GUARD_FLAGS, GUARD_INSTRUMENTED);
            }
            GuardCf::NoFlags => {
                // Covers the function table and count, not `GuardFlags`.
                let config = self.load_config(GUARD_FLAGS);
                self.data
                    .u64(config + GUARD_TABLE, self.base + u64::from(rva(config)))
                    .u64(config + GUARD_COUNT, 1);
            }
        }
    }

    fn resources(&mut self, root: &Node) {
        let start = self.data.0.len().next_multiple_of(8);
        let laid = resources::lay_out(root, rva(start));
        self.data.bytes(start, &laid.bytes.0);
        self.directories
            .push((2, rva(start), n32(laid.bytes.0.len())));
    }
}
