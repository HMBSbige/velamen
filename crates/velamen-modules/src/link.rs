use std::fmt;

use velamen_pe::PeError;

use crate::catalog::ModuleId;
use crate::image::{Export, ImportRef, ModuleImage, Symbol, SymbolRef};
use crate::locate::{Locate, locate};
use crate::name::ModuleName;
use crate::push_unique;

/// Forwarder hops followed before giving up; Windows has no limit and overflows its stack
/// on a loop, which no valid image contains.
pub const MAX_FORWARDER_HOPS: usize = 32;

/// Why an import cannot be bound in the package module that provides it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindError {
    /// The provider, after following forwarders, does not export the symbol.
    MissingExport {
        /// The module that lacks it.
        provider: ModuleId,
        /// The symbol.
        symbol: Symbol,
    },
    /// Forwarders lead from export to export without reaching code.
    ForwarderLoop {
        /// The module where the chain was cut.
        provider: ModuleId,
    },
    /// A forwarder names a module with a non-ASCII name, which depends on the ANSI code
    /// page.
    NonAsciiForwarder {
        /// The module holding the forwarder.
        provider: ModuleId,
    },
}

impl fmt::Display for BindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingExport { provider, symbol } => {
                write!(f, "module {} does not export {symbol}", provider.index())
            }
            Self::ForwarderLoop { provider } => {
                write!(f, "forwarders loop at module {}", provider.index())
            }
            Self::NonAsciiForwarder { provider } => write!(
                f,
                "a forwarder in module {} names a module with a non-ASCII name",
                provider.index()
            ),
        }
    }
}

impl std::error::Error for BindError {}

#[derive(Debug)]
pub(crate) enum BindFailure {
    Bind(BindError),
    /// `None`: the image is unavailable.
    Image {
        provider: ModuleId,
        error: Option<PeError>,
    },
}

#[derive(Debug)]
pub(crate) struct Linked<'i, T> {
    /// Package modules the forwarders of bound symbols lead to, each once; the loader loads
    /// each as a dependency of the importer.
    pub(crate) forwarded_to: Vec<ModuleId>,
    /// Each module a forwarder names, where it is found, and the symbol looked up there.
    pub(crate) forwarders: Vec<(ModuleName<'static>, T, SymbolRef<'i>)>,
    pub(crate) failures: Vec<BindFailure>,
}

pub(crate) fn link<'i, L: Locate>(
    strategy: &L,
    provider: ModuleId,
    symbols: impl IntoIterator<Item = ImportRef<'i>>,
    images: &mut impl FnMut(ModuleId) -> Option<Result<ModuleImage<'i>, PeError>>,
) -> Linked<'i, L::Target> {
    let mut linked = Linked {
        forwarded_to: Vec::new(),
        forwarders: Vec::new(),
        failures: Vec::new(),
    };
    for import in symbols {
        let reached = linked.forwarded_to.len();
        if let Err(failure) = bind(strategy, provider, import, images, &mut linked) {
            // Only bound symbols load what their forwarders lead to.
            linked.forwarded_to.truncate(reached);
            linked.failures.push(failure);
        }
    }
    linked
}

fn bind<'i, L: Locate>(
    strategy: &L,
    mut provider: ModuleId,
    import: ImportRef<'i>,
    images: &mut impl FnMut(ModuleId) -> Option<Result<ModuleImage<'i>, PeError>>,
    linked: &mut Linked<'i, L::Target>,
) -> Result<(), BindFailure> {
    let malformed = |provider, error| BindFailure::Image {
        provider,
        error: Some(error),
    };
    let mut symbol = import.symbol;
    for hop in 0..MAX_FORWARDER_HOPS {
        let image = images(provider)
            .ok_or(BindFailure::Image {
                provider,
                error: None,
            })?
            .map_err(|error| malformed(provider, error))?;
        // Forwarders are looked up by name or ordinal only.
        let export = if hop == 0 {
            image.bound_export(import)
        } else {
            image.export(symbol)
        };
        let (module, next) = match export.map_err(|error| malformed(provider, error))? {
            None => {
                return Err(BindFailure::Bind(BindError::MissingExport {
                    provider,
                    symbol: symbol.to_symbol(),
                }));
            }
            Some(Export::Local) => return Ok(()),
            Some(Export::Forwarder { module, symbol }) => (module, symbol),
        };
        let name = ModuleName::from_import(module)
            .ok_or(BindFailure::Bind(BindError::NonAsciiForwarder { provider }))?;
        let target = locate(strategy, &name);
        let next_provider = L::package(&target);
        linked.forwarders.push((name, target, next));
        let Some(next_provider) = next_provider else {
            return Ok(());
        };
        push_unique(&mut linked.forwarded_to, next_provider);
        provider = next_provider;
        symbol = next;
    }
    Err(BindFailure::Bind(BindError::ForwarderLoop { provider }))
}
