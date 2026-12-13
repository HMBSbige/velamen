//! The composition root. [`RuntimeHooks::install`] resolves the original system functions,
//! publishes the services, then patches imports and finally exports: an entry that runs while
//! patches are applied finds complete services, and pass-through uses addresses resolved before
//! a slot changed. [`RuntimeHooks::restore`] unpublishes first, so new calls pass through while
//! the patches are removed.

use std::borrow::Cow;
use std::fmt;
use std::iter;
#[cfg(target_arch = "x86_64")]
use std::sync::Arc;
use std::sync::{Mutex, PoisonError};

use super::file_service::FileService;
#[cfg(target_arch = "x86_64")]
use super::hook::ModuleReference;
use super::hook::{ExportError, ExportPatch, IatError, IatHookSet, ImportTarget};
#[cfg(target_arch = "x86_64")]
use super::module_service::ModuleService;
#[cfg(target_arch = "x86_64")]
pub use super::module_service::ModuleServiceError;
use super::sys::{self, ResolveError};

static INSTALL: Mutex<()> = Mutex::new(());

struct Binding {
    name: &'static str,
    #[cfg(target_arch = "x86_64")]
    exports: &'static [&'static str],
    imports: &'static [&'static [&'static str]],
    entry: *const (),
}

impl Binding {
    /// Every name the function is exported and imported by. ntdll exports each `Nt` system
    /// service a second time with a `Zw` name and an export slot of its own, and system modules
    /// import either name: apphelp opens files through `ZwCreateFile`.
    fn names(&self) -> impl Iterator<Item = Cow<'static, str>> {
        let alias = self
            .name
            .strip_prefix("Nt")
            .map(|service| Cow::Owned(format!("Zw{service}")));
        iter::once(Cow::Borrowed(self.name)).chain(alias)
    }
}

/// An entry whose signature differs from the table's does not compile.
macro_rules! bindings {
    ($(
        $origin:ident [$($imports:ident),+] {$(
            $(#[$attribute:ident])?
            $scope:ident $kind:ident fn $name:ident($($arg:ident: $type:ty),* $(,)?) -> $output:ty
                $(= $failure:expr)? => $family:ident::$entry:ident;
        )*}
    )*) => {
        &[$({
            use $crate::win::sys::types::*;

            const IMPORTS: &[&[&str]] = &[$(sys::$imports),+];
            &[$(Binding {
                name: stringify!($name),
                #[cfg(target_arch = "x86_64")]
                exports: sys::$origin,
                imports: IMPORTS,
                entry: {
                    const ENTRY: unsafe extern "system" fn($($type),*) -> $output =
                        $crate::win::abi::$family::$entry;
                    ENTRY as *const ()
                },
            }),*]
        }),*]
    };
}

const FILES: &[&[Binding]] = sys::files::functions!(bindings);
const VERSION: &[&[Binding]] = sys::version::functions!(bindings);
#[cfg(target_arch = "x86_64")]
const MODULES: &[&[Binding]] = sys::modules::functions!(bindings);
#[cfg(not(target_arch = "x86_64"))]
const MODULES: &[&[Binding]] = &[];

fn bindings() -> impl Iterator<Item = &'static Binding> {
    [FILES, VERSION, MODULES]
        .into_iter()
        .flatten()
        .copied()
        .flatten()
}

fn unpublish() {
    FileService::set_published(false);
    #[cfg(target_arch = "x86_64")]
    ModuleService::set_published(None);
}

pub struct RuntimeHooks {
    iat: Option<IatHookSet>,
    exports: Vec<ExportPatch>,
    restored: bool,
}

impl RuntimeHooks {
    /// Mount `files` first: mounting must reach the system directly, which is unambiguous only
    /// before the hooks exist.
    ///
    /// # Errors
    ///
    /// The first failure, after everything applied so far is restored.
    pub fn install(files: &'static FileService) -> Result<Self, HookError> {
        Self::install_with(
            files,
            #[cfg(target_arch = "x86_64")]
            None,
        )
    }

    /// [`Self::install`], with the module service serving `entry_imports`, an image whose
    /// imports are the entry's imports of package modules.
    pub(crate) fn install_with(
        #[cfg_attr(
            not(target_arch = "x86_64"),
            expect(unused_variables, reason = "read by the x64 module service")
        )]
        files: &'static FileService,
        #[cfg(target_arch = "x86_64")] entry_imports: Option<Vec<u8>>,
    ) -> Result<Self, HookError> {
        let _guard = INSTALL.lock().unwrap_or_else(PoisonError::into_inner);
        if FileService::current().is_some() {
            return Err(HookError::AlreadyInstalled);
        }
        sys::files::resolve()?;
        #[cfg(target_arch = "x86_64")]
        sys::modules::resolve()?;
        // A version function no loaded module exports has no export to patch either; it
        // resolves on first call from the version.dll loaded by then.
        let _ = sys::version::resolve();
        #[cfg(target_arch = "x86_64")]
        let modules = Arc::new(ModuleService::new(files, entry_imports)?);
        FileService::set_published(true);
        #[cfg(target_arch = "x86_64")]
        ModuleService::set_published(Some(modules));
        let mut iat = targets().and_then(IatHookSet::install).map_err(|error| {
            unpublish();
            HookError::Iat(error)
        })?;
        let mut exports = Vec::new();
        if let Err(error) = patch_exports(&mut exports) {
            for patch in exports.iter_mut().rev() {
                let _ = patch.restore();
            }
            let _ = iat.restore();
            unpublish();
            return Err(HookError::Export(error));
        }
        Ok(Self {
            iat: Some(iat),
            exports,
            restored: false,
        })
    }

    #[must_use]
    pub fn patch_count(&self) -> usize {
        self.iat.as_ref().map_or(0, IatHookSet::patch_count)
    }

    /// # Errors
    ///
    /// The first error; the remaining patches are still restored.
    pub fn restore(&mut self) -> Result<(), HookError> {
        if self.restored {
            return Ok(());
        }
        self.restored = true;
        let _guard = INSTALL.lock().unwrap_or_else(PoisonError::into_inner);
        unpublish();
        let mut first = None;
        for patch in self.exports.iter_mut().rev() {
            if let Err(error) = patch.restore()
                && first.is_none()
            {
                first = Some(HookError::Export(error));
            }
        }
        self.exports.clear();
        if let Some(mut iat) = self.iat.take()
            && let Err(error) = iat.restore()
            && first.is_none()
        {
            first = Some(HookError::Iat(error));
        }
        first.map_or(Ok(()), Err)
    }
}

impl Drop for RuntimeHooks {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

impl fmt::Debug for RuntimeHooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RuntimeHooks")
            .field("patch_count", &self.patch_count())
            .field("restored", &self.restored)
            .finish_non_exhaustive()
    }
}

pub(crate) fn targets() -> Result<Vec<ImportTarget>, IatError> {
    let mut targets = Vec::new();
    for binding in bindings() {
        for name in binding.names() {
            for module in binding.imports.iter().copied().flatten() {
                targets.try_reserve(1)?;
                // SAFETY: `bindings!` checks the entry's signature, and this image is never
                // unloaded.
                targets.push(unsafe { ImportTarget::new(module, &name, binding.entry) }?);
            }
        }
    }
    Ok(targets)
}

#[cfg(target_arch = "x86_64")]
fn patch_exports(patches: &mut Vec<ExportPatch>) -> Result<(), ExportError> {
    for binding in bindings() {
        for name in binding.names() {
            for module in binding
                .exports
                .iter()
                .filter_map(|module| ModuleReference::by_name(module).ok())
            {
                // SAFETY: as for the import targets.
                match unsafe { ExportPatch::patch(module, &name, binding.entry) } {
                    Ok(patch) => patches.push(patch),
                    // Not every Windows build exports every name from every module.
                    Err(ExportError::NotFound) => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
    Ok(())
}

#[cfg(not(target_arch = "x86_64"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the x86_64 implementation can fail; both targets keep one signature"
)]
fn patch_exports(_patches: &mut Vec<ExportPatch>) -> Result<(), ExportError> {
    Ok(())
}

#[derive(Debug)]
pub enum HookError {
    AlreadyInstalled,
    /// A loaded system module does not export this replaced function.
    Resolve(&'static str),
    #[cfg(target_arch = "x86_64")]
    Modules(ModuleServiceError),
    Iat(IatError),
    Export(ExportError),
}

impl fmt::Display for HookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyInstalled => f.write_str("the hooks are already installed"),
            Self::Resolve(name) => write!(f, "resolving the original {name} failed"),
            #[cfg(target_arch = "x86_64")]
            Self::Modules(error) => error.fmt(f),
            Self::Iat(error) => error.fmt(f),
            Self::Export(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for HookError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::AlreadyInstalled | Self::Resolve(_) => None,
            #[cfg(target_arch = "x86_64")]
            Self::Modules(error) => Some(error),
            Self::Iat(error) => Some(error),
            Self::Export(error) => Some(error),
        }
    }
}

impl From<ResolveError> for HookError {
    fn from(error: ResolveError) -> Self {
        Self::Resolve(error.0)
    }
}

#[cfg(target_arch = "x86_64")]
impl From<ModuleServiceError> for HookError {
    fn from(error: ModuleServiceError) -> Self {
        Self::Modules(error)
    }
}
