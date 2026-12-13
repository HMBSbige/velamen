//! Windows builds a guarded image's valid call targets before the runtime runs, so a redirected
//! entry point, trampoline or TLS callback missing from the CFG function table fails fast
//! (`0xC0000409`). The entry's table cannot grow in place (its metadata, and often an
//! address-taken IAT table, follow it), so the product writes a copy with its own targets in a
//! section it adds.
//!
//! Only `GuardCFFunctionTable` and `GuardCFFunctionCount` change, in place: copying the whole
//! load configuration would drop the base relocations that cover it, which the loader needs at
//! a non-preferred image base.

use std::fmt;
use std::ops::Range;

use velamen_pe::{DirectoryIndex, DllCharacteristics, GuardFunctions, PeError, PeFile};

use crate::plan::Write;

/// Why a guarded image's Control Flow Guard metadata cannot be carried into a product.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GuardCfgError {
    /// The image has `GUARD_CF` but no load configuration directory.
    NoLoadConfig,
    /// The load configuration is malformed.
    LoadConfig(PeError),
    /// The fields of the load configuration that the product changes are not backed by
    /// file data.
    LoadConfigLocation,
    /// The load configuration does not cover the CFG function table fields.
    MissingFields,
    /// The load configuration records no CFG function table.
    NoFunctionTable,
    /// The load configuration does not cover `GuardFlags`, so the entry stride is unknown.
    MissingGuardFlags,
    /// The CFG function table is malformed or not entirely backed by file data.
    FunctionTable(PeError),
    /// The table lists this RVA, outside the image, where the product adds its sections.
    TargetOutsideImage(u32),
    /// The new table lies beyond the reach of the entry's 32-bit pointers.
    NoRoom,
}

impl fmt::Display for GuardCfgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoLoadConfig => {
                f.write_str("the image has the Control Flow Guard flag but no load configuration")
            }
            Self::LoadConfig(error) => write!(f, "the load configuration is malformed: {error}"),
            Self::LoadConfigLocation => f.write_str(
                "the load configuration's fields cannot be located in the file",
            ),
            Self::MissingFields => f.write_str(
                "the load configuration does not record the Control Flow Guard function table and its count",
            ),
            Self::NoFunctionTable => f.write_str(
                "the load configuration has no Control Flow Guard function table",
            ),
            Self::MissingGuardFlags => f.write_str(
                "the load configuration does not record GuardFlags, so the CFG function table entry size is unknown",
            ),
            Self::FunctionTable(error) => {
                write!(f, "the Control Flow Guard function table is unreadable: {error}")
            }
            Self::TargetOutsideImage(rva) => write!(
                f,
                "the Control Flow Guard function table lists RVA {rva:#x}, outside the image"
            ),
            Self::NoRoom => f.write_str(
                "the new Control Flow Guard function table would lie beyond the entry's 32-bit pointers",
            ),
        }
    }
}

impl std::error::Error for GuardCfgError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::LoadConfig(error) | Self::FunctionTable(error) => Some(error),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CfgTable<'a> {
    /// The entries: an RVA and `stride - 4` metadata bytes each.
    functions: GuardFunctions<'a>,
    /// File offset of `GuardCFFunctionTable`.
    table_field: usize,
    /// File offset of `GuardCFFunctionCount`.
    count_field: usize,
    /// RVA of `GuardCFFunctionTable`, which holds a VA and so needs a relocation.
    pub(crate) table_field_rva: u32,
    pointer_size: usize,
}

impl<'a> CfgTable<'a> {
    /// `None` without `GUARD_CF`: the loader then ignores the table, and a product changes no
    /// CFG field.
    fn read(pe: &PeFile<'a>) -> Result<Option<Self>, GuardCfgError> {
        if !pe
            .optional_header()
            .dll_characteristics
            .contains(DllCharacteristics::GUARD_CF)
        {
            return Ok(None);
        }
        let directory = pe
            .directory(DirectoryIndex::LoadConfig)
            .ok_or(GuardCfgError::NoLoadConfig)?;
        let config = pe
            .load_config()
            .map_err(GuardCfgError::LoadConfig)?
            .ok_or(GuardCfgError::NoLoadConfig)?;
        let (Some(address), Some(count)) = (
            config.guard_cf_function_table(),
            config.guard_cf_function_count(),
        ) else {
            return Err(GuardCfgError::MissingFields);
        };
        if address == 0 || count == 0 {
            return Err(GuardCfgError::NoFunctionTable);
        }
        // `guard_cf_functions` takes its stride from `GuardFlags`.
        config
            .guard_flags()
            .ok_or(GuardCfgError::MissingGuardFlags)?;
        let functions = config
            .guard_cf_functions()
            .map_err(GuardCfgError::FunctionTable)?;

        let pointer_size = if pe.is_pe32_plus() { 8 } else { 4 };
        let load_config = pe
            .rva_to_offset(directory.virtual_address)
            .ok_or(GuardCfgError::LoadConfigLocation)?;
        let offset = |field: Option<Range<usize>>| {
            let field = field.ok_or(GuardCfgError::MissingFields)?;
            load_config
                .checked_add(field.start)
                .filter(|&start| start + pointer_size <= pe.data().len())
                .ok_or(GuardCfgError::LoadConfigLocation)
        };
        let table_field = offset(config.guard_cf_function_table_field())?;
        let count_field = offset(config.guard_cf_function_count_field())?;
        let table_field_rva = u32::try_from(table_field - load_config)
            .ok()
            .and_then(|offset| directory.virtual_address.checked_add(offset))
            .ok_or(GuardCfgError::LoadConfigLocation)?;
        Ok(Some(Self {
            functions,
            table_field,
            count_field,
            table_field_rva,
            pointer_size,
        }))
    }

    /// The product's own targets follow `image_end`, so every target of the entry must lie
    /// before it.
    pub(crate) fn of(entry: &PeFile<'a>, image_end: u64) -> Result<Option<Self>, GuardCfgError> {
        let Some(table) = Self::read(entry)? else {
            return Ok(None);
        };
        if let Some(rva) = table.targets().find(|&rva| u64::from(rva) >= image_end) {
            return Err(GuardCfgError::TargetOutsideImage(rva));
        }
        Ok(Some(table))
    }

    pub(crate) fn targets(&self) -> impl Iterator<Item = u32> {
        self.functions.clone().map(|function| function.rva)
    }

    pub(crate) const fn len(&self, added: usize) -> usize {
        self.functions.as_bytes().len() + added * self.functions.stride()
    }

    pub(crate) fn with_targets(&self, targets: &[u32]) -> (Vec<u8>, u64) {
        let stride = self.functions.stride();
        let metadata = vec![0; stride - 4];
        let mut entries: Vec<(u32, &[u8])> = self
            .functions
            .as_bytes()
            .chunks_exact(stride)
            .filter_map(|entry| {
                let (rva, metadata) = entry.split_first_chunk()?;
                Some((u32::from_le_bytes(*rva), metadata))
            })
            .collect();
        for &rva in targets {
            if !entries.iter().any(|&(existing, _)| existing == rva) {
                entries.push((rva, &metadata));
            }
        }
        entries.sort_by_key(|&(rva, _)| rva);
        let mut bytes = Vec::with_capacity(entries.len() * stride);
        for (rva, metadata) in &entries {
            bytes.extend_from_slice(&rva.to_le_bytes());
            bytes.extend_from_slice(metadata);
        }
        (bytes, entries.len() as u64)
    }

    /// Points the load configuration at a new table at the VA `table`.
    pub(crate) fn fields(
        &self,
        table: u64,
        count: u64,
    ) -> Result<[Write<'static>; 2], GuardCfgError> {
        let field = |offset: usize, value: u64, what| {
            let bytes = value.to_le_bytes();
            let (bytes, _) = bytes
                .split_at_checked(self.pointer_size)
                .filter(|(_, high)| high.iter().all(|&byte| byte == 0))
                .ok_or(GuardCfgError::NoRoom)?;
            Ok(Write::new(offset, bytes.to_vec(), what))
        };
        Ok([
            field(self.table_field, table, "GuardCFFunctionTable")?,
            field(self.count_field, count, "GuardCFFunctionCount")?,
        ])
    }
}
