use std::ffi::{CString, c_void};
use std::ptr;

use velamen_modules::{
    Dependency, Export, ImageSource, Instance, LoadFlags, MAX_FORWARDER_HOPS, ModuleImage,
    ModuleName, SearchContext, Selection, SymbolRef, Target,
};
use velamen_pe::{ExportTarget, Forwarder};
use velamen_status::Win32Error;
use windows_sys::Win32::Foundation::HMODULE;

use super::ModuleService;
use super::environment::Environment;
use crate::win::hook::{ExportSymbol, Module, abi as hook_abi, export_forwarder};
use crate::win::outcome::Outcome;
use crate::win::sys::modules::{GetModuleHandleW, GetProcAddress};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProcSymbol<'a> {
    Ordinal(u16),
    /// A NUL-free export name.
    Name(&'a [u8]),
}

impl ProcSymbol<'_> {
    /// The error `GetProcAddress` fails with when the module lacks the export.
    pub(super) const fn not_found(self) -> Win32Error {
        match self {
            Self::Ordinal(_) => Win32Error::INVALID_ORDINAL,
            Self::Name(_) => Win32Error::PROC_NOT_FOUND,
        }
    }
}

impl<'a> From<ProcSymbol<'a>> for ExportSymbol<'a> {
    fn from(symbol: ProcSymbol<'a>) -> Self {
        match symbol {
            ProcSymbol::Ordinal(ordinal) => Self::Ordinal(ordinal),
            ProcSymbol::Name(name) => Self::Name(name),
        }
    }
}

impl<'a> From<ProcSymbol<'a>> for SymbolRef<'a> {
    fn from(symbol: ProcSymbol<'a>) -> Self {
        match symbol {
            ProcSymbol::Ordinal(ordinal) => Self::Ordinal(ordinal),
            ProcSymbol::Name(name) => Self::Name(name),
        }
    }
}

impl ModuleService {
    /// Only a forwarder into a package module, of a package module or of the process's image,
    /// and a lookup in the entry while Windows initializes the load binding its imports, are
    /// handled here; everything else goes to the original call.
    pub(crate) fn get_proc_address(
        &self,
        handle: HMODULE,
        symbol: ProcSymbol<'_>,
    ) -> Outcome<*const c_void, Win32Error> {
        let Some(instance) = self.instance_of(handle) else {
            if self.views().view(handle).is_some() {
                return Outcome::Fail(Win32Error::MOD_NOT_FOUND);
            }
            // SAFETY: a null name asks for the process's image.
            let image = unsafe { GetModuleHandleW::call(ptr::null()) };
            // Windows looks an export of a null module up in the process's image.
            if !handle.is_null() && handle != image {
                return Outcome::PassThrough;
            }
            let forwarded = self.image_forwarded(image, symbol);
            return self.entry_proc_address(image, symbol, forwarded);
        };
        let first = self.forwarder(instance, symbol.into());
        match self.forwarded_proc(self.follow_forwarders(Some(instance), first), symbol) {
            Some(Ok(function)) => Outcome::Done(function),
            Some(Err(error)) => Outcome::Fail(error),
            None => Outcome::PassThrough,
        }
    }

    /// The export `symbol` of the process's image `image` where it forwards to a package module,
    /// which Windows would not find; `None` for any other export.
    fn image_forwarded(
        &self,
        image: HMODULE,
        symbol: ProcSymbol<'_>,
    ) -> Option<Result<*const c_void, Win32Error>> {
        // SAFETY: the process's image stays mapped for the rest of the process.
        let module = unsafe { Module::from_base(image.cast(), 0) }.ok()?;
        let forwarder = Forwarder::parse(export_forwarder(&module, symbol.into())?)?;
        let first = forwarded(ExportTarget::Forwarder(forwarder).into());
        self.forwarded_proc(self.follow_forwarders(None, first), symbol)
    }

    /// What a lookup of `symbol` that [`Self::follow_forwarders`] answered with `followed`
    /// returns; `None` when no package module is reached. Measured: a lookup by ordinal that
    /// forwarders fail fails with `ERROR_INVALID_ORDINAL`, and one by name as the last lookup
    /// along them fails, by name or by ordinal, or with `ERROR_PROC_NOT_FOUND` where a module
    /// does not load.
    fn forwarded_proc(
        &self,
        followed: Result<Option<Reached<'_>>, Win32Error>,
        symbol: ProcSymbol<'_>,
    ) -> Option<Result<*const c_void, Win32Error>> {
        let reached = match followed {
            Ok(reached) => reached?,
            Err(_) => return Some(Err(symbol.not_found())),
        };
        Some(
            system_proc(reached.handle, reached.symbol).map_err(|error| match symbol {
                ProcSymbol::Ordinal(_) => Win32Error::INVALID_ORDINAL,
                // Looked up by ordinal, an export that forwards outside the package fails with
                // `ERROR_INVALID_ORDINAL` whatever fails past it, even through
                // `LdrGetProcedureAddress`; by its name, as that does. One without a name keeps
                // that error: no exported function tells which module its forwarder bound.
                ProcSymbol::Name(_) => self
                    .export_name(reached.instance, reached.symbol)
                    .and_then(|name| system_proc(reached.handle, SymbolRef::Name(name)).err())
                    .unwrap_or(error),
            }),
        )
    }

    /// The name of the export `symbol` of `instance` names by ordinal.
    fn export_name(&self, instance: Instance, symbol: SymbolRef<'_>) -> Option<&[u8]> {
        let SymbolRef::Ordinal(ordinal) = symbol else {
            return None;
        };
        let exports = self.parsed_image(instance)?.pe().exports().ok()??;
        exports.names().find_map(|export| {
            let export = export.ok()?;
            (export.ordinal == u32::from(ordinal)).then(|| export.name.to_bytes())
        })
    }

    /// Follows forwarders from the `first` one of `importer`, or of the process's image, while
    /// they lead to package modules, loading each as a dependency of the importer, as Windows
    /// does (measured: a chain `a → b → c` makes both `b` and `c` dependencies of `a`, and `c`
    /// is searched for with `a`'s search context, not `b`'s; one of the image is searched for as
    /// a load without flags is when it is looked up). Returns the last module reached and the
    /// symbol Windows looks up there; `None` when `first` does not lead to a package module.
    fn follow_forwarders<'s>(
        &'s self,
        importer: Option<Instance>,
        first: Option<(ModuleName<'static>, SymbolRef<'s>)>,
    ) -> Result<Option<Reached<'s>>, Win32Error> {
        // Built only for a forwarder: the environment reads the current directory.
        let mut context = None;
        let mut reached = None;
        let mut hop = first;
        for _ in 0..MAX_FORWARDER_HOPS {
            let Some((name, symbol)) = hop else {
                return Ok(reached);
            };
            let (env, search) = context.get_or_insert_with(|| {
                let env = self.environment();
                let search = importer.map_or_else(
                    || SearchContext::for_request(LoadFlags(0), &[], &env),
                    |importer| self.search_context(importer),
                );
                (env, search)
            });
            let Some(target) = self.forwarder_target(&name, search, env) else {
                return Ok(reached);
            };
            let handle = match importer {
                Some(importer) => self.load_forwarded(importer.module, &target, env)?,
                None => self.load_for_image(&target, env)?,
            };
            let instance = self.instance_of(handle).ok_or(Win32Error::MOD_NOT_FOUND)?;
            reached = Some(Reached {
                instance,
                handle,
                symbol,
            });
            hop = self.forwarder(instance, symbol);
        }
        Err(Win32Error::PROC_NOT_FOUND)
    }

    fn parsed_image(&self, instance: Instance) -> Option<ModuleImage<'_>> {
        ModuleImage::parse(self.images.image(instance.module)?).ok()
    }

    fn forwarder<'s>(
        &'s self,
        instance: Instance,
        symbol: SymbolRef<'_>,
    ) -> Option<(ModuleName<'static>, SymbolRef<'s>)> {
        forwarded(self.parsed_image(instance)?.export(symbol).ok()??)
    }

    /// The search context the imports of `instance` are found with.
    fn search_context(&self, instance: Instance) -> SearchContext {
        self.handles()
            .live(instance)
            .map_or_else(SearchContext::standard, |live| live.search)
    }

    /// The package module a forwarder to `name` leads to when searched for with `search`.
    fn forwarder_target(
        &self,
        name: &ModuleName<'_>,
        search: &SearchContext,
        env: &Environment<'_>,
    ) -> Option<Selection> {
        let state = self.shared.state();
        let resolver = state.resolver();
        let (Dependency::Package(module), path) =
            resolver.resolve_dependency(name, search, &*state, env)
        else {
            return None;
        };
        Some(Selection {
            module,
            target: Target::Image,
            path: path.or_else(|| resolver.deployed_path(module))?,
            search: search.clone(),
        })
    }
}

/// The last package module a chain of forwarders reaches, and the symbol Windows looks up there.
struct Reached<'s> {
    instance: Instance,
    handle: HMODULE,
    symbol: SymbolRef<'s>,
}

/// The module `export` forwards to, in an image of any kind, and the symbol to look up there.
fn forwarded(export: Export<'_>) -> Option<(ModuleName<'static>, SymbolRef<'_>)> {
    let Export::Forwarder { module, symbol } = export else {
        return None;
    };
    // The loader converts a non-ASCII name with the ANSI code page; it is Windows' to find.
    Some((ModuleName::from_import(module)?, symbol))
}

pub(super) fn system_proc(
    handle: HMODULE,
    symbol: SymbolRef<'_>,
) -> Result<*const c_void, Win32Error> {
    let pointer = match symbol {
        SymbolRef::Ordinal(ordinal) => {
            // SAFETY: `handle` is a loaded module, and an ordinal is passed as the low word
            // of the name pointer.
            unsafe { GetProcAddress::call(handle, ptr::without_provenance(ordinal.into())) }
        }
        SymbolRef::Name(name) => {
            let Ok(name) = CString::new(name) else {
                return Err(Win32Error::PROC_NOT_FOUND);
            };
            // SAFETY: `handle` is a loaded module and `name` is NUL-terminated.
            unsafe { GetProcAddress::call(handle, name.as_ptr().cast::<u8>()) }
        }
    };
    if pointer.is_null() {
        let code = hook_abi::last_error();
        Err(Win32Error(if code == 0 {
            Win32Error::PROC_NOT_FOUND.0
        } else {
            code
        }))
    } else {
        Ok(pointer)
    }
}
