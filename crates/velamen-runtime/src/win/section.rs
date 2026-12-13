//! `CreateFileMapping` and `NtCreateSection` on a package file hand the application an identity
//! handle, not the section that maps the product: that section starts at offset zero of the
//! product, so its holder could read the product's headers and filler before the package.
//!
//! A view holds its own reference to the section's seal, so closing the section handle and
//! the file handle leaves it readable. The application's own unmap call unmaps a view, so that
//! Windows checks its arguments; the table only forgets the views that call unmapped.

use std::collections::HashMap;
use std::ffi::c_void;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Memory::{MEMORY_BASIC_INFORMATION, VirtualQuery};

use super::handle::{Identity, PublishError, live_key};
use super::outcome::Outcome;
use super::sys::{self, files::CloseHandle};
use crate::mapping::{DataSection, DataView};

/// A package section and the `SECTION_*` rights its handle grants.
#[derive(Clone)]
pub(crate) struct PackageSection {
    pub(crate) section: Arc<DataSection>,
    pub(crate) rights: u32,
}

struct SectionBinding {
    identity: Identity,
    section: PackageSection,
}

#[derive(Default)]
pub(crate) struct SectionTable {
    /// Consulted by every close in the process, under a shared lock.
    sections: RwLock<HashMap<usize, SectionBinding>>,
    views: Mutex<HashMap<usize, DataView>>,
}

impl SectionTable {
    pub(crate) fn publish(
        &self,
        section: DataSection,
        rights: u32,
    ) -> Result<HANDLE, PublishError> {
        let (handle, identity) = Identity::create().map_err(PublishError::Io)?;
        let key = handle as usize;
        let mut sections = self.write_sections();
        if sections.try_reserve(1).is_err() {
            drop(sections);
            // SAFETY: `Identity::create` just returned the handle, and nothing else has it.
            let _ = unsafe { CloseHandle::call(handle) };
            sys::scoped(|| drop(section));
            return Err(PublishError::OutOfMemory);
        }
        sections.insert(
            key,
            SectionBinding {
                identity,
                section: PackageSection {
                    section: Arc::new(section),
                    rights,
                },
            },
        );
        Ok(handle)
    }

    #[must_use]
    pub(crate) fn section(&self, handle: HANDLE) -> Option<PackageSection> {
        let key = live_key(handle)?;
        {
            let sections = self.read_sections();
            let binding = sections.get(&key)?;
            if binding.identity.is_live(handle) {
                return Some(binding.section.clone());
            }
        }
        let stale = {
            let mut sections = self.write_sections();
            let stale = sections
                .get(&key)
                .is_some_and(|binding| !binding.identity.is_live(handle));
            stale.then(|| sections.remove(&key)).flatten()
        };
        if let Some(stale) = stale {
            sys::scoped(|| drop(stale));
        }
        None
    }

    #[must_use]
    pub(crate) fn owns(&self, handle: HANDLE) -> bool {
        self.section(handle).is_some()
    }

    /// Closes an identity handle with `close`, the original `CloseHandle` or `NtClose` the
    /// application called.
    #[must_use]
    pub(crate) fn close<E>(
        &self,
        handle: HANDLE,
        close: impl FnOnce(HANDLE) -> Result<(), E>,
    ) -> Outcome<(), E> {
        let Some(key) = live_key(handle).filter(|key| self.read_sections().contains_key(key))
        else {
            return Outcome::PassThrough;
        };
        let mut removed = None;
        let result = {
            let mut sections = self.write_sections();
            let Some(binding) = sections.get(&key) else {
                return Outcome::PassThrough;
            };
            if binding.identity.is_live(handle) {
                match close(handle) {
                    Ok(()) => {
                        removed = sections.remove(&key);
                        Outcome::Done(())
                    }
                    Err(error) => Outcome::Fail(error),
                }
            } else {
                removed = sections.remove(&key);
                Outcome::PassThrough
            }
        };
        if let Some(removed) = removed {
            sys::scoped(|| drop(removed));
        }
        result
    }

    /// Fails only when the table cannot grow, and then unmaps the view.
    pub(crate) fn insert_view(&self, view: DataView) -> Result<(), ()> {
        let key = view.as_ptr() as usize;
        let mut views = self.lock_views();
        if views.try_reserve(1).is_err() {
            drop(views);
            sys::scoped(|| drop(view));
            return Err(());
        }
        let replaced = views.insert(key, view);
        drop(views);
        if let Some(replaced) = replaced {
            sys::scoped(|| drop(replaced));
        }
        Ok(())
    }

    /// Runs `unmap`, the application's call that unmaps the view holding `address`, and forgets
    /// the package view there when `unmapped` says the call succeeded.
    pub(crate) fn unmap<T>(
        &self,
        address: *const c_void,
        unmap: impl FnOnce() -> T,
        unmapped: impl FnOnce(&T) -> bool,
    ) -> T {
        let mut views = self.lock_views();
        let key = if views.contains_key(&(address as usize)) {
            Some(address as usize)
        } else if views.is_empty() {
            None
        } else {
            // Windows unmaps a view by any address inside it (measured).
            allocation_base(address).filter(|base| views.contains_key(base))
        };
        let Some(key) = key else {
            drop(views);
            return unmap();
        };
        // Under the lock: no other package view can be recorded at the address until the call
        // has left it unmapped or mapped.
        let result = unmap();
        let released = if unmapped(&result) {
            views.remove(&key)
        } else {
            None
        };
        drop(views);
        if let Some(view) = released {
            sys::scoped(|| view.release_unmapped());
        }
        result
    }

    fn read_sections(&self) -> RwLockReadGuard<'_, HashMap<usize, SectionBinding>> {
        self.sections.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write_sections(&self) -> RwLockWriteGuard<'_, HashMap<usize, SectionBinding>> {
        self.sections
            .write()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_views(&self) -> MutexGuard<'_, HashMap<usize, DataView>> {
        self.views.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The base of the allocation holding `address`, which for a mapped view is the view's base.
fn allocation_base(address: *const c_void) -> Option<usize> {
    let mut information = MEMORY_BASIC_INFORMATION::default();
    // SAFETY: the structure is writable for its size; any address may be queried.
    let written = unsafe {
        VirtualQuery(
            address,
            &raw mut information,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    (written != 0).then_some(information.AllocationBase as usize)
}

impl fmt::Debug for SectionTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SectionTable")
            .field("sections", &self.read_sections().len())
            .field("views", &self.lock_views().len())
            .finish()
    }
}
