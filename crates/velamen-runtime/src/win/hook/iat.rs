//! Import address table patches.
//!
//! A set patches system modules like any other: they call the replaced functions for the
//! application through imports bound before the hooks exist, as the UCRT's file functions and
//! kernelbase's `Nt*` file calls do. The replaced file and version functions load no module, so
//! they also serve a thread that holds the DLL notification lock, as it does around load
//! notifications and shim engine callbacks, and under which Windows maps no new image.

use std::ffi::CStr;
use std::fmt;
use std::io;
use std::mem;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use velamen_pe::DirectoryIndex;
use windows_sys::Win32::System::SystemServices::IMAGE_ORDINAL_FLAG64;

use super::memory;
use super::module::{MAX_MODULE_NAME, MAX_SYMBOL_NAME, Module, ModuleError, ModuleReference};
use super::notify::{DllEvent, DllNotifications, NotificationError};

const MAX_DESCRIPTORS: usize = 4096;
const MAX_IMPORTS: usize = 65_536;
const MAX_EXPORTS: usize = 65_536;

/// One import to replace.
#[derive(Debug, Clone)]
pub struct ImportTarget {
    module: Box<str>,
    symbol: Box<str>,
    replacement: *const (),
}

impl ImportTarget {
    /// `module` matches case-insensitively and may omit `.dll`; `symbol` matches exactly.
    ///
    /// # Safety
    ///
    /// `replacement` must be a function with the signature and calling convention of
    /// `module!symbol`, and must stay valid while a hook set installs the target.
    pub unsafe fn new(
        module: &str,
        symbol: &str,
        replacement: *const (),
    ) -> Result<Self, IatError> {
        let invalid = |name: &str| name.is_empty() || name.contains('\0');
        if invalid(module) || invalid(symbol) || replacement.is_null() {
            return Err(IatError::InvalidTarget);
        }
        Ok(Self {
            module: module.into(),
            symbol: symbol.into(),
            replacement,
        })
    }

    #[must_use]
    pub fn replacement(&self) -> *const () {
        self.replacement
    }

    fn matches(&self, module: &[u8], symbol: &CStr) -> bool {
        module_eq(self.module.as_bytes(), module) && symbol.to_bytes() == self.symbol.as_bytes()
    }
}

// SAFETY: an import target is immutable and its address is process-wide code.
unsafe impl Send for ImportTarget {}

// SAFETY: as above.
unsafe impl Sync for ImportTarget {}

/// Import targets sorted by symbol, so an import is matched against the targets of its symbol
/// only, in the order they were given.
#[derive(Debug)]
pub struct ImportTargets(Box<[ImportTarget]>);

impl ImportTargets {
    #[must_use]
    pub fn new(mut targets: Vec<ImportTarget>) -> Self {
        // Stable, so the targets of one symbol keep their order.
        targets.sort_by(|a, b| a.symbol.cmp(&b.symbol));
        Self(targets.into_boxed_slice())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The targets that match the import of `symbol` from `module`, in the order given.
    pub fn matching<'a>(
        &'a self,
        module: &'a [u8],
        symbol: &'a CStr,
    ) -> impl Iterator<Item = &'a ImportTarget> {
        let symbol = symbol.to_bytes();
        let start = self
            .0
            .partition_point(|target| target.symbol.as_bytes() < symbol);
        self.0
            .get(start..)
            .unwrap_or_default()
            .iter()
            .take_while(move |target| target.symbol.as_bytes() == symbol)
            .filter(move |target| module_eq(target.module.as_bytes(), module))
    }
}

/// One replaced IAT slot.
pub struct IatPatch {
    module: Module,
    slot: *mut usize,
    original: usize,
    replacement: usize,
}

impl IatPatch {
    /// The address the slot held before the patch.
    #[must_use]
    pub fn original(&self) -> *const () {
        self.original as *const ()
    }

    /// Fails if a later patch replaced the slot.
    pub fn restore(&mut self) -> Result<(), IatError> {
        if !memory::image_contains(
            self.module.base_address(),
            self.module.size(),
            self.slot as usize,
            size_of::<usize>(),
        ) {
            return Err(IatError::ModuleUnloaded);
        }
        let current = memory::read_slot(self.slot);
        if current == self.original {
            return Ok(());
        }
        if current != self.replacement {
            return Err(IatError::SlotChanged);
        }
        memory::write_slot(self.slot, self.original).map_err(IatError::Write)
    }
}

// SAFETY: patches cross threads only inside a `Mutex`, and their slots are process image
// memory.
unsafe impl Send for IatPatch {}

// SAFETY: as above; a shared patch is only read through methods that take `&self`.
unsafe impl Sync for IatPatch {}

impl Drop for IatPatch {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

impl fmt::Debug for IatPatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IatPatch")
            .field("module", &self.module)
            .field("slot", &self.slot)
            .field("original", &(self.original as *const ()))
            .field("replacement", &(self.replacement as *const ()))
            .finish()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ImportSlot {
    slot: *mut usize,
    value: usize,
}

impl ImportSlot {
    #[must_use]
    pub fn address(&self) -> *mut usize {
        self.slot
    }

    #[must_use]
    pub fn value(&self) -> *const () {
        self.value as *const ()
    }
}

#[must_use]
pub fn locate(module: &Module, target: &ImportTarget) -> Option<ImportSlot> {
    let mut found = None;
    visit(module, |dll, symbol, slot, value| {
        if target.matches(dll, symbol) {
            found = Some(ImportSlot { slot, value });
            return false;
        }
        true
    });
    found
}

/// Appends to `patches`; slots that cannot be made writable are skipped.
pub fn patch_module(
    module: &Module,
    targets: &ImportTargets,
    patches: &mut Vec<IatPatch>,
) -> Result<usize, IatError> {
    let mut applied = 0;
    let mut out_of_memory = false;
    let mut exports = None;
    visit(module, |dll, symbol, slot, _value| {
        for target in targets.matching(dll, symbol) {
            if !slot.is_aligned() {
                continue;
            }
            let current = memory::read_slot(slot);
            if current == target.replacement as usize || current == 0 {
                continue;
            }
            // A module that exports `symbol` forwards it through its own import (`version.dll`
            // does for the API-set version APIs); patching that slot recurses through the
            // hook's pass-through until the stack overflows.
            let own = exports.get_or_insert_with(|| export_names(module));
            let forwarded = own.binary_search(&symbol.to_bytes()).is_ok()
                || (module.base_address()..module.base_address().wrapping_add(module.size()))
                    .contains(&current);
            if forwarded {
                continue;
            }
            if patches.try_reserve(1).is_err() {
                out_of_memory = true;
                return false;
            }
            if memory::write_slot(slot, target.replacement as usize).is_err() {
                continue;
            }
            patches.push(IatPatch {
                module: *module,
                slot,
                original: current,
                replacement: target.replacement as usize,
            });
            applied += 1;
        }
        true
    });
    if out_of_memory {
        return Err(IatError::OutOfMemory);
    }
    Ok(applied)
}

/// Patches matching imports in loaded and later-loaded modules, and gives up the patches of a
/// module that unloads. Only one set can be installed at a time, because overlapping sets could
/// restore each other's slots.
pub struct IatHookSet {
    shared: Arc<Shared>,
    notifications: Option<DllNotifications>,
    installation: Option<Installation>,
}

struct Shared {
    targets: ImportTargets,
    /// Only patches of modules still loaded: Windows maps the next module where an unloaded one
    /// was, and a patch of the unloaded one would restore into it. `None` once restored, which
    /// stops load notifications from patching.
    patches: Mutex<Option<Vec<IatPatch>>>,
}

impl Shared {
    fn patches(&self) -> MutexGuard<'_, Option<Vec<IatPatch>>> {
        self.patches.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn notify(&self, event: DllEvent<'_>) {
        match event {
            DllEvent::Loaded(loaded) => {
                if let (Some(module), Some(patches)) = (loaded.module(), self.patches().as_mut()) {
                    let _ = patch_module(&module, &self.targets, patches);
                }
            }
            DllEvent::Unloaded(base) => {
                if let Some(patches) = self.patches().as_mut() {
                    patches
                        .extract_if(.., |patch| patch.module.base_address() == base)
                        .for_each(mem::forget);
                }
            }
        }
    }
}

static INSTALLED: AtomicBool = AtomicBool::new(false);

struct Installation;

impl Installation {
    fn claim() -> Result<Self, IatError> {
        INSTALLED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self)
            .map_err(|_| IatError::AlreadyInstalled)
    }
}

impl Drop for Installation {
    fn drop(&mut self) {
        INSTALLED.store(false, Ordering::Release);
    }
}

impl IatHookSet {
    /// # Errors
    ///
    /// A partial installation is restored before the error is returned.
    pub fn install(targets: Vec<ImportTarget>) -> Result<Self, IatError> {
        let installation = Installation::claim()?;
        let shared = Arc::new(Shared {
            targets: ImportTargets::new(targets),
            patches: Mutex::new(Some(Vec::new())),
        });
        let callback = Arc::clone(&shared);
        let notifications = DllNotifications::register(move |event| callback.notify(event))
            .map_err(IatError::Notification)?;
        let set = Self {
            shared,
            notifications: Some(notifications),
            installation: Some(installation),
        };
        set.patch_loaded()?;
        Ok(set)
    }

    /// Patches the modules loaded now; a restored set patches nothing.
    pub fn patch_loaded(&self) -> Result<usize, IatError> {
        let modules = Module::loaded().map_err(IatError::Module)?;
        let mut applied = 0;
        for listed in modules {
            // The snapshot may list a module that has unloaded since, maybe for another one at
            // its base. The reference keeps whichever module is there loaded until its patches
            // are in the set, where its unload notification finds them.
            let Ok(module) = ModuleReference::containing(listed.base().cast_const().cast()) else {
                continue;
            };
            // Released before the reference, whose release may run the unload notification.
            let mut patches = self.shared.patches();
            let Some(patches) = patches.as_mut() else {
                break;
            };
            applied += patch_module(&module, &self.shared.targets, patches)?;
        }
        Ok(applied)
    }

    #[must_use]
    pub fn patch_count(&self) -> usize {
        self.shared.patches().as_ref().map_or(0, Vec::len)
    }

    /// # Errors
    ///
    /// The first error; the remaining slots are still restored. A slot whose image is gone is
    /// not an error.
    pub fn restore(&mut self) -> Result<(), IatError> {
        let mut first_error = None;
        {
            // Restored under the lock while the notifications are registered: a module that
            // unloads meanwhile waits for the lock in its unload notification, which Windows
            // sends before it unmaps the image, so every patch still in the set is of a mapped
            // module. Nothing here waits for the loader lock that notification holds.
            let mut patches = self.shared.patches();
            let Some(taken) = patches.take() else {
                return Ok(());
            };
            for mut patch in taken {
                match patch.restore() {
                    Ok(()) | Err(IatError::ModuleUnloaded) => {}
                    Err(error) => {
                        first_error.get_or_insert(error);
                    }
                }
                mem::forget(patch);
            }
        }
        // A notification waits for the patch lock while holding the loader lock, which
        // unregistering may need, so the lock is released first; a notification that still
        // runs finds the set restored.
        if let Some(mut notifications) = self.notifications.take()
            && let Err(error) = notifications.unregister()
        {
            first_error.get_or_insert(IatError::Notification(error));
        }
        self.installation.take();
        first_error.map_or(Ok(()), Err)
    }
}

impl Drop for IatHookSet {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

impl fmt::Debug for IatHookSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IatHookSet")
            .field("targets", &self.shared.targets.len())
            .field("patches", &self.patch_count())
            .finish_non_exhaustive()
    }
}

/// `visitor` gets the DLL name, symbol, slot and slot value of each bound import, and returns
/// `false` to stop.
#[expect(
    clippy::cast_ptr_alignment,
    reason = "the slot is checked for pointer alignment before it is cast"
)]
fn visit(module: &Module, mut visitor: impl FnMut(&[u8], &CStr, *mut usize, usize) -> bool) {
    let Some(headers) = module.headers() else {
        return;
    };
    // A `usize` slot would write past a PE32 image's 4-byte IAT entry.
    if !headers.is_pe32_plus() {
        return;
    }
    let Some(directory) = headers.directory(DirectoryIndex::Import) else {
        return;
    };
    let mut descriptor = directory.virtual_address;
    for _ in 0..MAX_DESCRIPTORS {
        let (Some(name_rva), Some(first_thunk), Some(original_thunk)) = (
            read_at(module, descriptor, 12),
            read_at(module, descriptor, 16),
            read_at(module, descriptor, 0),
        ) else {
            return;
        };
        if name_rva == 0 || first_thunk == 0 {
            return;
        }
        // Without the lookup table the loaded IAT holds resolved addresses, not names.
        if original_thunk != 0
            && let Some(dll) = module.cstr(name_rva, MAX_MODULE_NAME)
        {
            for index in 0..MAX_IMPORTS {
                let Some(entry) = thunk_at(original_thunk, index) else {
                    return;
                };
                let Some(value) = module.read_u64(entry) else {
                    break;
                };
                if value == 0 {
                    break;
                }
                if value & IMAGE_ORDINAL_FLAG64 != 0 {
                    continue;
                }
                let Some(name_rva) = u32::try_from(value & 0x7FFF_FFFF).ok() else {
                    continue;
                };
                let Some(symbol) = name_rva
                    .checked_add(2)
                    .and_then(|rva| module.cstr(rva, MAX_SYMBOL_NAME))
                else {
                    continue;
                };
                let Some(slot_rva) = thunk_at(first_thunk, index) else {
                    return;
                };
                let Some(slot) = module.address_of(slot_rva, size_of::<usize>()) else {
                    continue;
                };
                let slot = slot.cast::<usize>();
                if !slot.is_aligned() {
                    continue;
                }
                let current = memory::read_slot(slot);
                // Windows has not bound the import, as in a module loaded with
                // `DONT_RESOLVE_DLL_REFERENCES`: the slot holds the lookup entry (measured: the
                // hint/name RVA), which is no address. A module still loading is patched by its
                // load notification, which comes once its imports are bound.
                if u64::try_from(current) == Ok(value) {
                    continue;
                }
                if !visitor(dll.to_bytes(), symbol, slot, current) {
                    return;
                }
            }
        }
        let Some(next) = descriptor.checked_add(20) else {
            return;
        };
        descriptor = next;
    }
}

/// Sorted; ordinal-only exports are missing, so the caller also checks for slots that resolve
/// into the module.
fn export_names(module: &Module) -> Vec<&[u8]> {
    let Some(headers) = module.headers() else {
        return Vec::new();
    };
    let Some(directory) = headers.directory(DirectoryIndex::Export) else {
        return Vec::new();
    };
    let Some(count) = read_at(module, directory.virtual_address, 24) else {
        return Vec::new();
    };
    let Some(names) = read_at(module, directory.virtual_address, 32) else {
        return Vec::new();
    };
    let count = usize::try_from(count).unwrap_or(0).min(MAX_EXPORTS);
    let mut exported = Vec::new();
    if exported.try_reserve(count).is_err() {
        return Vec::new();
    }
    for index in 0..count {
        let Some(offset) = index
            .checked_mul(4)
            .and_then(|offset| u32::try_from(offset).ok())
        else {
            break;
        };
        let Some(rva) = read_at(module, names, offset) else {
            break;
        };
        let Some(name) = module.cstr(rva, MAX_SYMBOL_NAME) else {
            continue;
        };
        exported.push(name.to_bytes());
    }
    // Linear for the sorted tables linkers write.
    exported.sort_unstable();
    exported
}

fn read_at(module: &Module, base: u32, offset: u32) -> Option<u32> {
    base.checked_add(offset)
        .and_then(|rva| module.read_u32(rva))
}

/// The RVA of entry `index` of the PE32+ thunk table at `base`.
fn thunk_at(base: u32, index: usize) -> Option<u32> {
    let index = u32::try_from(index).ok()?;
    base.checked_add(index.checked_mul(8)?)
}

fn module_eq(a: &[u8], b: &[u8]) -> bool {
    strip_dll(a).eq_ignore_ascii_case(strip_dll(b))
}

fn strip_dll(name: &[u8]) -> &[u8] {
    match name.split_last_chunk::<4>() {
        Some((stem, extension)) if extension.eq_ignore_ascii_case(b".dll") => stem,
        _ => name,
    }
}

#[derive(Debug)]
pub enum IatError {
    AlreadyInstalled,
    InvalidTarget,
    Module(ModuleError),
    Notification(NotificationError),
    OutOfMemory,
    SlotChanged,
    ModuleUnloaded,
    Write(io::Error),
}

impl fmt::Display for IatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyInstalled => f.write_str("another IAT hook set is installed"),
            Self::InvalidTarget => f.write_str("the import target is invalid"),
            Self::Module(error) => error.fmt(f),
            Self::Notification(error) => error.fmt(f),
            Self::OutOfMemory => f.write_str("not enough memory for imported patches"),
            Self::SlotChanged => f.write_str("the import slot changed"),
            Self::ModuleUnloaded => f.write_str("the module was unloaded"),
            Self::Write(error) => write!(f, "writing the import slot failed: {error}"),
        }
    }
}

impl std::error::Error for IatError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Write(error) => Some(error),
            Self::Module(error) => Some(error),
            Self::Notification(error) => Some(error),
            Self::AlreadyInstalled
            | Self::InvalidTarget
            | Self::OutOfMemory
            | Self::SlotChanged
            | Self::ModuleUnloaded => None,
        }
    }
}

impl From<std::collections::TryReserveError> for IatError {
    fn from(_: std::collections::TryReserveError) -> Self {
        Self::OutOfMemory
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "system" fn first() {}

    extern "system" fn second() {}

    type Key<'a> = (&'a str, &'a str, *const ());

    fn key(target: &ImportTarget) -> Key<'_> {
        (&target.module, &target.symbol, target.replacement)
    }

    fn linear<'a>(targets: &'a [ImportTarget], dll: &[u8], symbol: &CStr) -> Vec<Key<'a>> {
        targets
            .iter()
            .filter(|target| target.matches(dll, symbol))
            .map(key)
            .collect()
    }

    #[test]
    fn the_targets_of_an_import_match_in_the_order_given() {
        let (first, second) = (first as *const (), second as *const ());
        let targets: Vec<_> = [
            ("kernel32", "ReadFile", first),
            ("api-ms-win-core-file-l1-1-0", "CreateFileW", first),
            ("KERNEL32.DLL", "ReadFile", second),
            ("kernelbase", "ReadFile", first),
            ("kernel32.dll", "ReadFile", first),
            ("kernel32", "ReadFileEx", second),
        ]
        .into_iter()
        // SAFETY: the targets are only matched, never installed.
        .map(|(module, symbol, replacement)| unsafe {
            ImportTarget::new(module, symbol, replacement).unwrap()
        })
        .collect();
        let index = ImportTargets::new(targets.clone());
        for (dll, symbol) in [
            (&b"KERNEL32.dll"[..], c"ReadFile"),
            (b"kernel32", c"ReadFile"),
            (b"KernelBase.dll", c"ReadFile"),
            (b"api-ms-win-core-file-l1-1-0.dll", c"CreateFileW"),
            (b"kernel32.dll", c"ReadFileEx"),
            (b"kernel32.dll", c"ReadFil"),
            (b"kernel32.dll", c"WriteFile"),
            (b"kernel33.dll", c"ReadFile"),
        ] {
            let indexed: Vec<_> = index.matching(dll, symbol).map(key).collect();
            assert_eq!(indexed, linear(&targets, dll, symbol), "{symbol:?}");
        }
        assert_eq!(
            index.matching(b"kernel32.dll", c"ReadFile").count(),
            3,
            "every spelling of the module and every replacement matches"
        );
    }

    #[test]
    fn the_runtime_targets_match_system_imports_as_a_linear_search_does() {
        let targets = crate::win::hooks::targets().unwrap();
        let index = ImportTargets::new(targets.clone());
        let mut imports = 0;
        let mut matched = 0;
        for module in [
            Module::by_name("ntdll"),
            Module::by_name("kernelbase"),
            Module::by_name("kernel32"),
            Module::current(),
        ] {
            visit(&module.unwrap(), |dll, symbol, _, _| {
                let expected = linear(&targets, dll, symbol);
                let indexed: Vec<_> = index.matching(dll, symbol).map(key).collect();
                assert_eq!(indexed, expected, "{}!{symbol:?}", dll.escape_ascii());
                imports += 1;
                matched += expected.len();
                true
            });
        }
        assert!(imports > 1000, "{imports} imports");
        assert!(matched > 100, "{matched} matches");
    }
}
