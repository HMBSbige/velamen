use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::hash::Hash;

use velamen_pe::write::TlsDirectory64;
use velamen_pe::{
    DataDirectory, DirectoryIndex, FileCharacteristics, ImportDescriptor, ImportedSymbol, Machine,
    PeFile, SectionCharacteristics,
};

use super::relocs::{Relocations, slot_relocations_len};
use super::tls::{TlsPlan, plan_tls};
use super::{ImportRedirectError, TLS_DIRECTORY_LEN, module_matches};
use crate::cfg::CfgTable;
use crate::extension::{
    EXTENSION_HEADER_LEN, ExtensionHeader, IMPORT_ENTRY_LEN, ImportEntry, SLOT_LEN,
};
use crate::plan::{
    CODE_SECTION, INITIALIZED_DATA_SECTION, PlanError, Planner, PreloaderSlot, ProductPlan,
    SectionContent, Start, Write,
};
use crate::{
    DESCRIPTOR_SECTION, IMPORT_METADATA_SECTION, RESOLVED_SLOTS_SECTION, RUNTIME_CODE_OFFSET,
};

const IMPORT_DESCRIPTOR_LEN: usize = 20;
/// `jmp qword ptr [rip + slot]`, padded with `int3`.
const TRAMPOLINE_LEN: u32 = 16;
/// `mov eax, 127` (`ERROR_PROC_NOT_FOUND`); `mov dword ptr gs:[68h], eax`
/// (`TEB.LastErrorValue`); `xor eax, eax`; `ret`.
const FAIL_THUNK: [u8; 16] = [
    0xB8, 0x7F, 0x00, 0x00, 0x00, 0x65, 0x89, 0x04, 0x25, 0x68, 0x00, 0x00, 0x00, 0x33, 0xC0, 0xC3,
];

const WRITABLE_DATA_SECTION: u32 = INITIALIZED_DATA_SECTION | SectionCharacteristics::WRITE.0;

/// `None` when the entry imports none of `package_modules`. The runtime's preloader takes the
/// first slot of the entry's TLS callback array ([`FirstCallback`](super::tls::FirstCallback)),
/// with a relocation of its own if the slot was empty, or is the only callback of an array and
/// directory of `.vlmnt`'s own.
#[expect(
    clippy::too_many_lines,
    reason = "one pass that lays out, places and fills the three added sections"
)]
pub(crate) fn plan_redirect<'a>(
    planner: &Planner<'_, 'a>,
    runtime_entry: u32,
    package_modules: &[&str],
) -> Result<Option<ProductPlan<'a>>, PlanError> {
    planner.free_slots(3)?;
    let pe = planner.entry;
    let image_end = planner.image_end();
    let Facts {
        imports,
        mut relocations,
        cfg,
        tls,
    } = Facts::of(pe, package_modules, image_end)?;
    if imports.specs.is_empty() {
        return Ok(None);
    }
    let count = imports.specs.len();
    let names = build_names(&imports.specs).map_err(PlanError::ImportRedirect)?;
    let preloader = planner
        .runtime
        .preloader
        .map(|offset| {
            RUNTIME_CODE_OFFSET
                .checked_add(offset)
                .ok_or(PlanError::ImageTooLarge)
        })
        .transpose()?;
    let chained = preloader.and(tls.first());
    let own_tls = preloader.is_some() && chained.is_none();

    let mut code = planner.runtime_content()?;
    let trampolines = code.reserve(
        TRAMPOLINE_LEN,
        items(count, TRAMPOLINE_LEN)?,
        "the trampolines",
    )?;
    let fail_thunk = code.push(1, &FAIL_THUNK[..], "the fail thunk")?;

    let mut slots = SectionContent::new();
    let resolved = slots.reserve(1, items(count, SLOT_LEN)?, "the resolved slots")?;
    // The TLS index stays zero until the loader stores it.
    let tls_index = (own_tls && !tls.has_directory())
        .then(|| slots.reserve(4, 4, "the TLS index"))
        .transpose()?;

    let mut metadata = SectionContent::new();
    let header = metadata.reserve(
        4,
        EXTENSION_HEADER_LEN as usize,
        "the import extension header",
    )?;
    let entries = metadata.reserve(4, items(count, IMPORT_ENTRY_LEN)?, "the import entries")?;
    let names_part = metadata.push(1, names.bytes, "the import names")?;
    // The preloader and a terminating zero.
    let own_parts = own_tls
        .then(|| -> Result<_, PlanError> {
            Ok((
                metadata.reserve(8, TlsDirectory64::SIZE, "the TLS directory")?,
                metadata.reserve(8, 2 * SLOT_LEN as usize, "the TLS callbacks")?,
            ))
        })
        .transpose()?;
    let (metadata_rva, metadata_raw) = planner.place(None)?;
    let own_relocations = own_parts.into_iter().flat_map(|(directory, callbacks)| {
        tls.relocated_fields()
            .map(move |field| {
                directory
                    .rva(metadata_rva)?
                    .checked_add(field)
                    .ok_or(PlanError::ImageTooLarge)
            })
            .chain([callbacks.rva(metadata_rva)])
    });
    let required = imports
        .specs
        .iter()
        .map(|spec| Ok(spec.iat_rva))
        .chain(own_relocations)
        .chain(chained.map(|first| Ok(first.slot_rva)))
        .chain(cfg.as_ref().map(|cfg| Ok(cfg.table_field_rva)));
    for rva in required {
        relocations
            .require(rva?)
            .map_err(PlanError::ImportRedirect)?;
    }
    // Every added section starts a page, so the relocations of the resolved slots fill blocks
    // of their own and the table's length is known before `.vlmnd` is placed.
    let relocation_len = relocations.len() + slot_relocations_len(count)?;
    let relocation_part = metadata.reserve(4, relocation_len, "the base relocation table")?;
    let start = match (preloader, chained) {
        (None, _) => Start::EntryPoint(runtime_entry),
        (Some(_), None) => Start::Tls(PreloaderSlot::Own),
        (Some(_), Some(first)) if first.callback_rva == 0 => Start::Tls(PreloaderSlot::Empty),
        (Some(_), Some(first)) => Start::Tls(PreloaderSlot::Callback(first.callback_rva)),
    };
    // The trampolines, and the preloader or the runtime entry.
    let new_targets = count + 1;
    let cfg_part = cfg
        .as_ref()
        .map(|cfg| metadata.reserve(4, cfg.len(new_targets), "the CFG function table"))
        .transpose()?;

    let mut metadata = planner.section(
        IMPORT_METADATA_SECTION,
        metadata_rva,
        metadata_raw,
        metadata,
        INITIALIZED_DATA_SECTION,
    )?;
    let (slots_rva, raw) = planner.place(Some(&metadata.header))?;
    let mut slots = planner.section(
        RESOLVED_SLOTS_SECTION,
        slots_rva,
        raw,
        slots,
        WRITABLE_DATA_SECTION,
    )?;
    let (code_rva, raw) = planner.place(Some(&slots.header))?;
    let mut code = planner.section(DESCRIPTOR_SECTION, code_rva, raw, code, CODE_SECTION)?;

    let image_base = pe.optional_header().image_base;
    let va = |rva: u32| {
        image_base
            .checked_add(u64::from(rva))
            .ok_or(PlanError::ImageTooLarge)
    };
    let fail_va = va(fail_thunk.rva(code_rva)?)?;
    slots
        .content
        .fill(resolved, fail_va.to_le_bytes().repeat(count))?;
    let names_rva = names_part.rva(metadata_rva)?;
    let mut writes = vec![Write::new(
        imports.descriptors.0,
        imports.descriptors.1,
        "the import descriptors",
    )];
    let mut trampoline_bytes = Vec::with_capacity(items(count, TRAMPOLINE_LEN)?);
    let mut entry_bytes = Vec::with_capacity(items(count, IMPORT_ENTRY_LEN)?);
    let mut targets = Vec::with_capacity(new_targets);
    for (index, (spec, (module, symbol))) in imports.specs.iter().zip(&names.offsets).enumerate() {
        let resolved_slot_rva = resolved.item_rva(slots_rva, index, SLOT_LEN)?;
        relocations
            .require(resolved_slot_rva)
            .map_err(PlanError::ImportRedirect)?;
        let trampoline_rva = trampolines.item_rva(code_rva, index, TRAMPOLINE_LEN)?;
        let displacement = i64::from(resolved_slot_rva) - (i64::from(trampoline_rva) + 6);
        let displacement = i32::try_from(displacement).map_err(|_| PlanError::ImageTooLarge)?;
        trampoline_bytes.extend_from_slice(&[0xFF, 0x25]);
        trampoline_bytes.extend_from_slice(&displacement.to_le_bytes());
        trampoline_bytes.extend_from_slice(&[0xCC; 10]);
        let name_at = |offset: u32| {
            names_rva
                .checked_add(offset)
                .ok_or(PlanError::ImageTooLarge)
        };
        entry_bytes.extend_from_slice(
            &ImportEntry {
                iat_rva: spec.iat_rva,
                resolved_slot_rva,
                module_name_rva: name_at(*module)?,
                symbol_name_rva: symbol.map_or(Ok(0), name_at)?,
                ordinal: spec.ordinal.unwrap_or(0),
                hint: spec.hint,
            }
            .encode(),
        );
        writes.push(Write::new(
            spec.iat_offset,
            va(trampoline_rva)?.to_le_bytes().to_vec(),
            "an IAT slot",
        ));
        targets.push(trampoline_rva);
    }
    code.content.fill(trampolines, trampoline_bytes)?;
    metadata.content.fill(entries, entry_bytes)?;

    let mut tls_directory_rva = 0;
    match preloader {
        Some(preloader) => {
            let rva = code_rva
                .checked_add(preloader)
                .ok_or(PlanError::ImageTooLarge)?;
            targets.push(rva);
            let callback = va(rva)?.to_le_bytes();
            if let Some(first) = chained {
                writes.push(Write::new(
                    first.slot_offset,
                    callback.to_vec(),
                    "the first TLS callback",
                ));
            }
            if let Some((directory_part, callbacks_part)) = own_parts {
                metadata
                    .content
                    .fill(callbacks_part, [callback, [0; 8]].concat())?;
                let index = tls_index.map(|part| va(part.rva(slots_rva)?)).transpose()?;
                let callbacks = va(callbacks_part.rva(metadata_rva)?)?;
                let directory = tls.directory(index.unwrap_or_default(), callbacks);
                metadata
                    .content
                    .fill(directory_part, directory.encode().to_vec())?;
                tls_directory_rva = directory_part.rva(metadata_rva)?;
            }
        }
        None => targets.push(
            code_rva
                .checked_add(RUNTIME_CODE_OFFSET)
                .and_then(|rva| rva.checked_add(runtime_entry))
                .ok_or(PlanError::ImageTooLarge)?,
        ),
    }

    let relocation_table = relocations.encode().map_err(PlanError::ImportRedirect)?;
    let relocation_directory = DataDirectory {
        virtual_address: relocation_part.rva(metadata_rva)?,
        size: u32::try_from(relocation_table.len()).map_err(|_| PlanError::ImageTooLarge)?,
    };
    metadata.content.fill(relocation_part, relocation_table)?;
    if let (Some(cfg), Some(part)) = (&cfg, cfg_part) {
        let (table, count) = cfg.with_targets(&targets);
        let table_va = va(part.rva(metadata_rva)?)?;
        metadata.content.fill(part, table)?;
        writes.extend(cfg.fields(table_va, count).map_err(PlanError::GuardCfg)?);
    }
    let extension = ExtensionHeader {
        imports: u32::try_from(count).map_err(|_| PlanError::ImageTooLarge)?,
        entries: entries.rva(metadata_rva)?,
        names: names_rva,
        tls: tls_directory_rva,
        reloc: relocation_directory.virtual_address,
        reloc_size: relocation_directory.size,
    };
    metadata.content.fill(header, extension.encode().to_vec())?;

    let offsets = pe.header_offsets();
    writes.push(Write::new(
        offsets.data_directory(DirectoryIndex::BaseReloc),
        relocation_directory.encode().to_vec(),
        "the base relocation directory",
    ));
    if tls_directory_rva != 0 {
        let tls_entry = DataDirectory {
            virtual_address: tls_directory_rva,
            size: TLS_DIRECTORY_LEN,
        };
        writes.push(Write::new(
            offsets.data_directory(DirectoryIndex::Tls),
            tls_entry.encode().to_vec(),
            "the TLS directory entry",
        ));
    }
    planner
        .finish(vec![metadata, slots], code, writes, start)
        .map(Some)
}

fn items(count: usize, len: u32) -> Result<usize, PlanError> {
    count
        .checked_mul(len as usize)
        .ok_or(PlanError::ImageTooLarge)
}

struct Facts<'a> {
    imports: CollectedImports<'a>,
    relocations: Relocations,
    cfg: Option<CfgTable<'a>>,
    tls: TlsPlan,
}

impl<'a> Facts<'a> {
    fn of(pe: &PeFile<'a>, package_modules: &[&str], image_end: u64) -> Result<Self, PlanError> {
        let redirect = PlanError::ImportRedirect;
        Self::checked(pe).map_err(redirect)?;
        Ok(Self {
            imports: collect_imports(pe, package_modules).map_err(redirect)?,
            relocations: Relocations::of(pe, image_end).map_err(redirect)?,
            cfg: CfgTable::of(pe, image_end).map_err(PlanError::GuardCfg)?,
            tls: plan_tls(pe).map_err(redirect)?,
        })
    }

    fn checked(pe: &PeFile<'_>) -> Result<(), ImportRedirectError> {
        if !pe.is_pe32_plus() {
            return Err(ImportRedirectError::NotPe32Plus);
        }
        if pe.file_header().machine != Machine::AMD64 {
            return Err(ImportRedirectError::NotX64);
        }
        if pe
            .file_header()
            .characteristics
            .contains(FileCharacteristics::RELOCS_STRIPPED)
        {
            return Err(ImportRedirectError::RelocsStripped);
        }
        if pe.directory(DirectoryIndex::BoundImport).is_some() {
            return Err(ImportRedirectError::BoundImports);
        }
        // The plan writes the base relocation and TLS directory entries; an optional
        // header with fewer entries has the section table where they would go.
        if pe.optional_header().number_of_rva_and_sizes <= u32::from(DirectoryIndex::Tls as u8) {
            return Err(ImportRedirectError::NoTlsDirectoryEntry);
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct ImportSpec<'a> {
    module: &'a str,
    symbol: Option<&'a [u8]>,
    ordinal: Option<u16>,
    hint: u16,
    iat_rva: u32,
    iat_offset: usize,
}

/// The module names in UTF-16 and the symbol names one unit per byte, each stored once.
#[derive(Debug, Clone)]
struct NameTable {
    bytes: Vec<u8>,
    /// Per import, the offsets of its module name and of its symbol name, if any.
    offsets: Vec<(u32, Option<u32>)>,
}

#[derive(Debug, Clone)]
struct CollectedImports<'a> {
    specs: Vec<ImportSpec<'a>>,
    /// The file offset of the import descriptors and the descriptors that remain, followed
    /// by zeros up to the original array's length.
    descriptors: (usize, Vec<u8>),
}

fn collect_imports<'a>(
    pe: &PeFile<'a>,
    package_modules: &[&str],
) -> Result<CollectedImports<'a>, ImportRedirectError> {
    let directory = pe
        .directory(DirectoryIndex::Import)
        .ok_or(ImportRedirectError::NoImportDirectory)?;
    let tail = pe
        .read_rva_tail(directory.virtual_address)
        .map_err(ImportRedirectError::ImportDirectory)?;
    let directory_offset = pe
        .rva_to_offset(directory.virtual_address)
        .ok_or(ImportRedirectError::Truncated("the import directory"))?;
    let descriptors: Vec<ImportDescriptor<'_>> = pe
        .imports()
        .map_err(ImportRedirectError::Imports)?
        .collect::<Result<_, _>>()
        .map_err(ImportRedirectError::Imports)?;
    let original_len = descriptors
        .len()
        .checked_add(1)
        .and_then(|count| count.checked_mul(IMPORT_DESCRIPTOR_LEN))
        .ok_or(ImportRedirectError::Overflow("the import descriptor array"))?;
    let descriptor_bytes = tail
        .get(..original_len)
        .ok_or(ImportRedirectError::MissingImportTerminator)?;

    let mut specs: Vec<ImportSpec<'a>> = Vec::new();
    let mut iat_slots: HashMap<u32, usize> = HashMap::new();
    let mut kept = Vec::new();
    for (index, descriptor) in descriptors.iter().enumerate() {
        let offset = index
            .checked_mul(IMPORT_DESCRIPTOR_LEN)
            .ok_or(ImportRedirectError::Overflow("the import descriptor"))?;
        let bytes = descriptor_bytes
            .get(offset..offset + IMPORT_DESCRIPTOR_LEN)
            .ok_or(ImportRedirectError::MissingImportTerminator)?;
        let module = descriptor
            .name
            .to_str()
            .map_err(|_| ImportRedirectError::InvalidName)?;
        if !module_matches(module, package_modules) {
            kept.push(bytes);
            continue;
        }
        for entry in descriptor.entries().map_err(ImportRedirectError::Imports)? {
            let entry = entry.map_err(ImportRedirectError::Imports)?;
            let (symbol, ordinal, hint) = match entry.symbol {
                ImportedSymbol::Name { name, hint } => (Some(name.to_bytes()), None, hint),
                ImportedSymbol::Ordinal(ordinal) => (None, Some(ordinal), 0),
            };
            if let Some(&existing_index) = iat_slots.get(&entry.iat_rva) {
                let existing = specs
                    .get(existing_index)
                    .ok_or(ImportRedirectError::Overflow("the import slots"))?;
                if existing.module == module
                    && existing.symbol == symbol
                    && existing.ordinal == ordinal
                    && existing.hint == hint
                {
                    continue;
                }
                return Err(ImportRedirectError::DuplicateIatSlot(entry.iat_rva));
            }
            iat_slots.insert(entry.iat_rva, specs.len());
            pe.read_rva(entry.iat_rva, SLOT_LEN as usize)
                .map_err(ImportRedirectError::Imports)?;
            let iat_offset = pe
                .rva_to_offset(entry.iat_rva)
                .ok_or(ImportRedirectError::Truncated("an IAT slot"))?;
            specs.push(ImportSpec {
                module,
                symbol,
                ordinal,
                hint,
                iat_rva: entry.iat_rva,
                iat_offset,
            });
        }
    }
    let mut rewritten = Vec::with_capacity(original_len);
    rewritten.extend(kept.into_iter().flatten());
    // The terminator, then zeros in place of the removed descriptors.
    rewritten.resize(original_len, 0);
    Ok(CollectedImports {
        specs,
        descriptors: (directory_offset, rewritten),
    })
}

fn build_names(specs: &[ImportSpec<'_>]) -> Result<NameTable, ImportRedirectError> {
    let mut bytes = Vec::new();
    let mut modules = HashMap::new();
    let mut symbols = HashMap::new();
    let mut offsets = Vec::with_capacity(specs.len());
    for spec in specs {
        let module = intern(
            &mut modules,
            &mut bytes,
            spec.module,
            spec.module.encode_utf16(),
        )?;
        let symbol = spec
            .symbol
            .map(|symbol| {
                let units = symbol.iter().map(|&byte| u16::from(byte));
                intern(&mut symbols, &mut bytes, symbol, units)
            })
            .transpose()?;
        offsets.push((module, symbol));
    }
    Ok(NameTable { bytes, offsets })
}

fn intern<'a, T: Eq + Hash + ?Sized>(
    interned: &mut HashMap<&'a T, u32>,
    bytes: &mut Vec<u8>,
    name: &'a T,
    units: impl Iterator<Item = u16>,
) -> Result<u32, ImportRedirectError> {
    let entry = match interned.entry(name) {
        Entry::Occupied(entry) => return Ok(*entry.get()),
        Entry::Vacant(entry) => entry,
    };
    let offset =
        u32::try_from(bytes.len()).map_err(|_| ImportRedirectError::Overflow("the name block"))?;
    for unit in units.chain([0]) {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    Ok(*entry.insert(offset))
}
