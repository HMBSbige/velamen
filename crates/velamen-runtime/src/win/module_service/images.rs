use std::sync::{Arc, OnceLock};

use velamen_modules::{Catalog, ImageSource, ModuleId};

use crate::win::file_service::FileService;

#[derive(Debug)]
pub(super) struct Images {
    pub(super) files: &'static FileService,
    catalog: Catalog,
    slots: Vec<OnceLock<Arc<Vec<u8>>>>,
}

impl Images {
    pub(super) fn new(files: &'static FileService, catalog: Catalog) -> Self {
        let slots = catalog.ids().map(|_| OnceLock::new()).collect();
        Self {
            files,
            catalog,
            slots,
        }
    }

    pub(super) fn prepare(&self, module: ModuleId) -> bool {
        let Some(slot) = self.slots.get(module.index()) else {
            return false;
        };
        if slot.get().is_some() {
            return true;
        }
        let Some(path) = self.catalog.path(module) else {
            return false;
        };
        let Some(bytes) = self.files.module_bytes(path.as_units()) else {
            return false;
        };
        // Another thread may have set it meanwhile, to the same bytes.
        let _ = slot.set(Arc::new(bytes));
        true
    }

    /// Serves `image` for `module`, which the package does not hold.
    pub(super) fn set(&self, module: ModuleId, image: Vec<u8>) {
        if let Some(slot) = self.slots.get(module.index()) {
            let _ = slot.set(Arc::new(image));
        }
    }

    pub(super) fn shared(&self, module: ModuleId) -> Option<Arc<Vec<u8>>> {
        self.slots.get(module.index())?.get().cloned()
    }
}

impl ImageSource for Images {
    fn image(&self, module: ModuleId) -> Option<&[u8]> {
        self.slots
            .get(module.index())?
            .get()
            .map(|bytes| bytes.as_slice())
    }
}
