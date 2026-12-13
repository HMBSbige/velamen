use std::ffi::c_void;
use std::mem;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use velamen_modules::{LoadEnvironment, ModuleId};
use velamen_path::eq_ignore_case;
use velamen_status::Win32Error;
use windows_sys::Win32::Foundation::{HMODULE, RtlNtStatusToDosError};
use windows_sys::Win32::System::LibraryLoader::{
    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_PIN,
};
use windows_sys::Win32::System::Threading::GetCurrentThreadId;

use super::ModuleService;
use super::exports::{ProcSymbol, system_proc};
use super::loading::image_size;
use crate::win::hook::{DllEvent, DllNotifications};
use crate::win::outcome::Outcome;
use crate::win::sys::modules::{FreeLibrary, GetModuleHandleExW, LoadLibraryExW};
use crate::win::wide;

/// Why Windows did not load the entry's imports of package modules.
#[derive(Debug)]
pub(crate) struct EntryImportsFailure {
    pub(crate) error: Win32Error,
    /// The import that keeps Windows from binding them, as the images show it.
    pub(crate) unbound: Option<String>,
}

impl From<Win32Error> for EntryImportsFailure {
    fn from(error: Win32Error) -> Self {
        Self {
            error,
            unbound: None,
        }
    }
}

/// The load of the image binding the entry's imports while Windows initializes it.
#[derive(Debug)]
pub(super) struct EntryInitialization {
    thread: u32,
    /// NUL-terminated: the path Windows knows the image by.
    placeholder: Vec<u16>,
}

/// The load of the binding image as its notifications report it.
struct BindingLoad<F> {
    /// Until the binding image is reported.
    bound: Option<F>,
    /// The bases of the modules reported before it.
    graph: Vec<usize>,
}

impl ModuleService {
    /// Has Windows load the image whose imports are the entry's imports of package modules,
    /// whose IAT slots are at the RVAs `slots`: it maps what they reach, binds them and
    /// initializes the modules as it would for the entry, failing as it would.
    ///
    /// `bound` gets the image once Windows has bound its imports and before it initializes any
    /// module of the load, as Windows binds the entry's own imports before it initializes any
    /// DLL: it reports every module of a load loaded, its imports bound, in initialization
    /// order, the root last, before it runs the first initializer (measured on build 26300). It
    /// runs once, when the load succeeds, under the loader lock: it must not load modules or
    /// wait.
    ///
    /// The image is unloaded once loaded, so that no module list, name or path finds it later;
    /// what the entry's own imports would keep loaded for the rest of the process is pinned
    /// first: every module its load reported, each package module it imports, directly or
    /// through forwarders, and the module of each address it bound. Should a pin fail, the
    /// image stays and keeps them.
    pub(crate) fn load_entry_imports(
        &self,
        slots: &[u32],
        bound: impl FnOnce(HMODULE) + Send + 'static,
    ) -> Result<(), EntryImportsFailure> {
        let module = self.entry_imports.ok_or(Win32Error::MOD_NOT_FOUND)?;
        let path = self
            .shared
            .state()
            .resolver()
            .deployed_path(module)
            .ok_or(Win32Error::MOD_NOT_FOUND)?;
        let logical = self
            .catalog
            .path(module)
            .ok_or(Win32Error::MOD_NOT_FOUND)?
            .clone();
        let load = Arc::new(Mutex::new(BindingLoad {
            bound: Some(bound),
            graph: Vec::new(),
        }));
        let reported = Arc::clone(&load);
        // SAFETY: the call has no preconditions.
        let thread = unsafe { GetCurrentThreadId() };
        let notifications = DllNotifications::register(move |event| {
            let DllEvent::Loaded(loaded) = event else {
                return;
            };
            // SAFETY: as above.
            if unsafe { GetCurrentThreadId() } != thread {
                return;
            }
            let bound = {
                let mut load = reported.lock().unwrap_or_else(PoisonError::into_inner);
                if load.bound.is_none() {
                    return;
                }
                // Windows knows the image by its placeholder path.
                let placeholder = ModuleService::current()
                    .and_then(|service| service.placeholders.get()?.path_units(logical.as_units()));
                let binding = placeholder.filter(|placeholder| {
                    let placeholder: Vec<u16> = placeholder.as_os_str().encode_wide().collect();
                    eq_ignore_case(&placeholder, loaded.name)
                });
                let Some(placeholder) = binding else {
                    load.graph.push(loaded.base as usize);
                    return;
                };
                if let Some(service) = ModuleService::current() {
                    *service.entry_initialization() = Some(EntryInitialization {
                        thread,
                        placeholder: wide::from_path(&placeholder),
                    });
                }
                load.bound.take()
            };
            if let Some(bound) = bound {
                bound(loaded.base.cast());
            }
        })
        // SAFETY: the conversion only reads its argument.
        .map_err(|error| Win32Error(unsafe { RtlNtStatusToDosError(error.status()) }))?;
        // The search state the load starts with, which a `DllMain` of it may change before it
        // fails; the user directories are read now, as the rest is.
        let env = self.environment();
        let _ = env.user_directories().count();
        let loaded = self.load_required(path.as_units());
        drop(notifications);
        *self.entry_initialization() = None;
        let handle = loaded.map_err(|error| EntryImportsFailure {
            error,
            unbound: self.unbound_entry_import(&env, error),
        })?;
        let (late, graph) = {
            let mut load = load.lock().unwrap_or_else(PoisonError::into_inner);
            (load.bound.take(), mem::take(&mut load.graph))
        };
        // Late, should Windows not have reported the image.
        if let Some(bound) = late {
            bound(handle);
        }
        let size = image_size(handle);
        let addresses = slots
            .iter()
            .map(|&slot| slot as usize)
            .filter(|&slot| slot.checked_add(8).is_some_and(|end| end <= size))
            .map(|slot| {
                let slot = handle.wrapping_byte_add(slot).cast::<usize>();
                // SAFETY: the slot lies inside the loaded image.
                unsafe { slot.read_unaligned() }
            });
        // Every one is pinned, whether or not another fails.
        let pinned = graph
            .into_iter()
            .chain(addresses)
            .fold(true, |all, address| self.pin_at(address) & all);
        let imports: Vec<ModuleId> = self.instance_of(handle).map_or_else(Vec::new, |instance| {
            self.shared.state().imports(instance.module).to_vec()
        });
        let pinned = pinned
            && imports
                .into_iter()
                .all(|module| self.shared.pin(module).is_ok());
        // Unloaded, it is found by no path or name, as the package did not have it; one that
        // stays keeps what it imports and is found as the package module it is.
        if pinned && matches!(self.free_library(handle), Outcome::Done(())) {
            self.shared.state().withdraw(module);
        }
        Ok(())
    }

    fn entry_initialization(&self) -> MutexGuard<'_, Option<EntryInitialization>> {
        self.entry_initialization
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// `GetProcAddress` in the process's image `image`, given what a forwarder into a package
    /// module the export is gives, that gives the entry what Windows gives a `DllMain` of its
    /// imports: the first lookup that finds an export initializes the entry's imports Windows
    /// has not initialized yet, the entry being initialized itself only after them, and fails
    /// as one that finds none fails when one of them fails; a later lookup finds the export
    /// (measured: an imported DLL's `DllMain` that finds an export of the EXE has the EXE's
    /// next import initialized before the call returns, and one that does not find it does
    /// not). The image binding the entry's imports stands in for the entry: loading it again
    /// has Windows initialize the rest of its load (measured).
    pub(super) fn entry_proc_address(
        &self,
        image: HMODULE,
        symbol: ProcSymbol<'_>,
        forwarded: Option<Result<*const c_void, Win32Error>>,
    ) -> Outcome<*const c_void, Win32Error> {
        // SAFETY: the call has no preconditions.
        let thread = unsafe { GetCurrentThreadId() };
        let initializing = |initialization: &EntryInitialization| initialization.thread == thread;
        let found = match forwarded {
            Some(found) => found,
            None if self
                .entry_initialization()
                .as_ref()
                .is_some_and(initializing) =>
            {
                system_proc(image, symbol.into())
            }
            None => return Outcome::PassThrough,
        };
        let address = match found {
            Ok(address) => address,
            Err(error) => return Outcome::Fail(error),
        };
        let Some(initialization) = self.entry_initialization().take_if(|i| initializing(i)) else {
            return Outcome::Done(address);
        };
        // SAFETY: the placeholder path is NUL-terminated, and no file handle is passed.
        let binding = unsafe {
            LoadLibraryExW::call(initialization.placeholder.as_ptr(), ptr::null_mut(), 0)
        };
        if binding.is_null() {
            return Outcome::Fail(symbol.not_found());
        }
        // SAFETY: the reference just taken is released once.
        unsafe { FreeLibrary::call(binding) };
        Outcome::Done(address)
    }

    fn pin_at(&self, address: usize) -> bool {
        if let Some(instance) = self.instance_at(address) {
            return self.shared.pin(instance.module).is_ok();
        }
        let mut handle = ptr::null_mut();
        // SAFETY: with `FROM_ADDRESS` the name is an address, and `handle` is a valid output.
        let pinned = unsafe {
            GetModuleHandleExW::call(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                ptr::without_provenance(address),
                &raw mut handle,
            )
        };
        pinned != 0
    }
}
