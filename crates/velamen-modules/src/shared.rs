use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, ThreadId};

use crate::catalog::ModuleId;
use crate::error::LoadError;
use crate::registry::{Instance, Registry, Release, UnloadPlan};

/// A [`Registry`] shared by the threads of a process, with two locks mirroring the Windows
/// loader's module list lock and loader lock:
///
/// - The **state lock** is held only inside one registry call, never while foreign code runs,
///   so lookups, references to loaded modules, pins and releases that leave the module loaded
///   never wait for another thread's `DllMain`.
/// - The **loader lock** is reentrant per thread and held across a whole transaction,
///   including every `DllMain` call, so plans never overlap and a `DllMain` may nest
///   `LoadLibrary` or `FreeLibrary`.
///
/// A thread that finds its module in another thread's transaction takes the loader lock, which
/// waits for that transaction to end, and asks again.
#[derive(Debug)]
pub struct SharedRegistry {
    state: Mutex<Registry>,
    owner: Mutex<Option<(ThreadId, usize)>>,
    released: Condvar,
}

/// Holds the loader lock; released on drop.
#[derive(Debug)]
#[must_use = "the loader lock is released when the guard is dropped"]
pub struct LoaderGuard<'a> {
    shared: &'a SharedRegistry,
}

/// The result of [`SharedRegistry::release`].
#[derive(Debug)]
pub enum Released<'a> {
    /// The module stays loaded.
    Retained {
        /// Whether this release dropped an explicit reference.
        released: bool,
    },
    /// Modules to unload: process the plan, call [`Registry::finish_unload`], then drop
    /// the guard.
    Unload(LoaderGuard<'a>, UnloadPlan),
}

impl SharedRegistry {
    /// Shares `registry`.
    #[must_use]
    pub const fn new(registry: Registry) -> Self {
        Self {
            state: Mutex::new(registry),
            owner: Mutex::new(None),
            released: Condvar::new(),
        }
    }

    /// The registry, for one short operation. Registry calls never panic, so a poisoned lock
    /// comes from a caller's panic between calls and is recovered.
    pub fn state(&self) -> MutexGuard<'_, Registry> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the loader lock, waiting while another thread holds it.
    pub fn loader(&self) -> LoaderGuard<'_> {
        let me = thread::current().id();
        let mut owner = self.owner.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            match owner.as_mut() {
                None => {
                    *owner = Some((me, 1));
                    break;
                }
                Some((thread, depth)) if *thread == me => {
                    *depth += 1;
                    break;
                }
                Some(_) => {
                    owner = self
                        .released
                        .wait(owner)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            }
        }
        LoaderGuard { shared: self }
    }

    /// Adds a reference to a loaded module, waiting for a transaction of another thread
    /// that is loading or unloading it.
    ///
    /// # Errors
    ///
    /// [`LoadError::NotLoaded`] when the module is not loaded (any more).
    pub fn add_reference(&self, module: ModuleId) -> Result<Instance, LoadError> {
        self.once_ready(module, |state| state.add_reference(module))
    }

    /// Makes a loaded module a dependency of a loaded importer, waiting like
    /// [`add_reference`](Self::add_reference).
    ///
    /// # Errors
    ///
    /// [`LoadError::NotLoaded`] when either module is not loaded (any more).
    pub fn add_import(&self, importer: ModuleId, module: ModuleId) -> Result<Instance, LoadError> {
        self.once_ready(module, |state| state.add_import(importer, module))
    }

    /// Pins a loaded module, waiting like [`add_reference`](Self::add_reference).
    ///
    /// # Errors
    ///
    /// [`LoadError::NotLoaded`] when the module is not loaded (any more).
    pub fn pin(&self, module: ModuleId) -> Result<Instance, LoadError> {
        self.once_ready(module, |state| state.pin(module))
    }

    /// Runs `call` at once when `module` is ready, else under the loader lock, once any
    /// transaction of another thread has ended.
    fn once_ready<T>(&self, module: ModuleId, call: impl Fn(&mut Registry) -> T) -> T {
        {
            let mut state = self.state();
            if state.is_ready(module) {
                return call(&mut state);
            }
        }
        let guard = self.loader();
        call(&mut guard.state())
    }

    /// Drops an explicit reference; when that unloads modules, returns the plan together
    /// with the loader lock it must be processed under.
    ///
    /// # Errors
    ///
    /// The errors of [`Registry::release`].
    pub fn release(&self, module: ModuleId) -> Result<Released<'_>, LoadError> {
        {
            let mut state = self.state();
            if let Some((references, pinned)) = state.references(module)
                && state.is_ready(module)
                && (pinned || references != 1)
            {
                // Cannot reach zero, so cannot unload.
                return match state.release(module)? {
                    Release::Retained { released } => Ok(Released::Retained { released }),
                    // Unreachable under the condition above; finish it like any unload.
                    Release::Unload(plan) => {
                        drop(state);
                        Ok(Released::Unload(self.loader(), plan))
                    }
                };
            }
        }
        let guard = self.loader();
        let release = guard.state().release(module)?;
        Ok(match release {
            Release::Retained { released } => Released::Retained { released },
            Release::Unload(plan) => Released::Unload(guard, plan),
        })
    }
}

impl LoaderGuard<'_> {
    /// The registry, for one short operation inside the transaction.
    pub fn state(&self) -> MutexGuard<'_, Registry> {
        self.shared.state()
    }
}

impl Drop for LoaderGuard<'_> {
    fn drop(&mut self) {
        let mut owner = self
            .shared
            .owner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some((_, depth)) = owner.as_mut() {
            *depth -= 1;
            if *depth == 0 {
                *owner = None;
                self.shared.released.notify_all();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use velamen_testkit::virtual_root;

    use super::*;
    use crate::catalog::Catalog;

    fn shared() -> SharedRegistry {
        SharedRegistry::new(Registry::new(
            Catalog::new([]).unwrap(),
            virtual_root(r"C:\app"),
        ))
    }

    #[test]
    fn loader_lock_is_reentrant_and_exclusive() {
        let shared = Arc::new(shared());
        let outer = shared.loader();
        let inner = shared.loader();
        let entered = Arc::new(AtomicUsize::new(0));
        let thread = {
            let (shared, entered) = (Arc::clone(&shared), Arc::clone(&entered));
            thread::spawn(move || {
                let _guard = shared.loader();
                entered.fetch_add(1, Ordering::SeqCst);
            })
        };
        drop(inner);
        thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(
            entered.load(Ordering::SeqCst),
            0,
            "still held by the outer guard"
        );
        drop(outer);
        thread.join().unwrap();
        assert_eq!(entered.load(Ordering::SeqCst), 1);
    }
}
