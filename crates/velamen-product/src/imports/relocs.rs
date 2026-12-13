use std::collections::HashMap;

use velamen_pe::write::RelocationTable;
use velamen_pe::{BaseRelocation, PeFile, RelocationKind};

use super::ImportRedirectError;
use crate::extension::SLOT_LEN;
use crate::plan::PlanError;

#[derive(Debug)]
pub(super) struct Relocations {
    table: RelocationTable,
    kinds: HashMap<u32, RelocationKind>,
}

impl Relocations {
    /// The entry's relocations must lie before `image_end`: past it, the loader would apply
    /// them to the sections the product adds.
    pub(super) fn of(pe: &PeFile<'_>, image_end: u64) -> Result<Self, ImportRedirectError> {
        let mut table = RelocationTable::new();
        let mut kinds = HashMap::new();
        for relocation in pe
            .base_relocations()
            .map_err(ImportRedirectError::Relocations)?
        {
            let relocation = relocation.map_err(ImportRedirectError::Relocations)?;
            if relocation.kind == RelocationKind::ABSOLUTE {
                continue;
            }
            if u64::from(relocation.rva) >= image_end {
                return Err(ImportRedirectError::RelocationOutsideImage(relocation.rva));
            }
            kinds.insert(relocation.rva, relocation.kind);
            table
                .push(relocation)
                .map_err(ImportRedirectError::Relocations)?;
        }
        Ok(Self { table, kinds })
    }

    pub(super) fn require(&mut self, rva: u32) -> Result<(), ImportRedirectError> {
        match self.kinds.get(&rva) {
            Some(&RelocationKind::DIR64) => Ok(()),
            Some(_) => Err(ImportRedirectError::RelocationConflict(rva)),
            None => {
                self.kinds.insert(rva, RelocationKind::DIR64);
                self.table
                    .push(dir64(rva))
                    .map_err(ImportRedirectError::Relocations)
            }
        }
    }

    pub(super) fn len(&self) -> usize {
        self.table.len()
    }

    pub(super) fn encode(self) -> Result<Vec<u8>, ImportRedirectError> {
        self.table
            .encode()
            .map_err(ImportRedirectError::Relocations)
    }
}

/// The length the relocations of `count` resolved slots add to the table: the slots start
/// a page, so their blocks are their own.
pub(super) fn slot_relocations_len(count: usize) -> Result<usize, PlanError> {
    let mut table = RelocationTable::new();
    for index in 0..count {
        let rva = u32::try_from(index)
            .ok()
            .and_then(|index| index.checked_mul(SLOT_LEN))
            .ok_or(PlanError::ImageTooLarge)?;
        table
            .push(dir64(rva))
            .map_err(|error| PlanError::ImportRedirect(ImportRedirectError::Relocations(error)))?;
    }
    Ok(table.len())
}

const fn dir64(rva: u32) -> BaseRelocation {
    BaseRelocation {
        rva,
        kind: RelocationKind::DIR64,
        high_adj_low: None,
    }
}
