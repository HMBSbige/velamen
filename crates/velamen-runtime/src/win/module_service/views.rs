//! A `LOAD_LIBRARY_AS_DATAFILE[_EXCLUSIVE]` or `LOAD_LIBRARY_AS_IMAGE_RESOURCE` load of a
//! package module not loaded as an image gets a tagged handle with its own lifetime; nothing
//! is mapped or initialized. As on Windows, a view is not in the loader's module list:
//! `GetModuleHandle[Ex]` does not find it by name or address and `GetProcAddress` fails. A
//! data load of a module already loaded as an image references the image instead.
//!
//! What the service learned of an image Windows loaded stays until Windows unloads it, which
//! its loader notification reports. A lookup learns without the lock; an unload meanwhile
//! changes the map's generation, and what was learned is then not kept.

use std::collections::HashMap;
use std::sync::Arc;

use velamen_modules::{DataView, ModuleId};
use velamen_status::Win32Error;
use windows_sys::Win32::Foundation::HMODULE;

use super::ModuleService;
use super::resources::HandleResources;
use crate::win::outcome::Outcome;

const VIEW_DATA_TAG: usize = 1;
const VIEW_IMAGE_TAG: usize = 2;

#[derive(Debug)]
pub(super) struct ViewState {
    pub(super) module: ModuleId,
    pub(super) resources: HandleResources,
}

/// What the service serves of a package image's resources.
#[derive(Debug)]
pub(super) enum ImageState {
    /// Nothing: Windows serves them all.
    Windows,
    /// Those of a language-neutral image that its satellites hold.
    Satellites(HandleResources),
}

impl ImageState {
    pub(super) fn resources(&self) -> Option<&HandleResources> {
        match self {
            Self::Windows => None,
            Self::Satellites(resources) => Some(resources),
        }
    }
}

/// The handles whose resources the service serves.
#[derive(Debug, Default)]
pub(super) struct ViewMap {
    views: HashMap<usize, Box<ViewState>>,
    /// Images a lookup has looked at, until they unload.
    images: HashMap<usize, ImageState>,
    /// How many images unloaded.
    generation: u64,
}

impl ViewMap {
    pub(super) fn view(&self, handle: HMODULE) -> Option<&ViewState> {
        self.views.get(&(handle as usize)).map(Box::as_ref)
    }

    pub(super) fn image(&self, handle: HMODULE) -> Option<&ImageState> {
        self.images.get(&(handle as usize))
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    /// Keeps what the first lookup of an image found, unless an image unloaded since
    /// `generation`: the handle may name another image by now.
    pub(super) fn add_image(
        &mut self,
        handle: HMODULE,
        state: ImageState,
        generation: u64,
    ) -> Option<&ImageState> {
        (generation == self.generation)
            .then(|| &*self.images.entry(handle as usize).or_insert(state))
    }

    pub(super) fn unloaded(&mut self, base: usize) {
        self.images.remove(&base);
        self.generation += 1;
    }

    pub(super) fn resources(&self, handle: HMODULE) -> Option<&HandleResources> {
        match self.view(handle) {
            Some(view) => Some(&view.resources),
            None => self.image(handle)?.resources(),
        }
    }

    pub(super) fn resources_mut(&mut self, handle: HMODULE) -> Option<&mut HandleResources> {
        let handle = handle as usize;
        match self.views.get_mut(&handle) {
            Some(view) => Some(&mut view.resources),
            None => match self.images.get_mut(&handle)? {
                ImageState::Windows => None,
                ImageState::Satellites(resources) => Some(resources),
            },
        }
    }
}

impl ModuleService {
    /// `path` is the module's path in the merged view.
    pub(super) fn create_view(
        &self,
        module: ModuleId,
        path: Arc<[u16]>,
        view: DataView,
    ) -> Outcome<HMODULE, Win32Error> {
        let boxed = Box::new(ViewState {
            module,
            resources: HandleResources::new(path),
        });
        let tag = if view.image_resource {
            VIEW_IMAGE_TAG
        } else {
            VIEW_DATA_TAG
        };
        let handle = (&raw const *boxed as usize) | tag;
        self.views().views.insert(handle, boxed);
        Outcome::Done(handle as HMODULE)
    }

    pub(super) fn free_view(&self, handle: HMODULE) -> Outcome<(), Win32Error> {
        match self.views().views.remove(&(handle as usize)) {
            Some(_) => Outcome::Done(()),
            None => Outcome::PassThrough,
        }
    }
}
