use velamen_modules::{
    BindError, ImageSource, ImportFailure, LoadFlags, ModuleId, Request, Resolution, Unbound,
};
use velamen_status::Win32Error;

use super::ModuleService;
use super::environment::Environment;
use super::images::Images;

impl ModuleService {
    /// Once Windows failed to bind the entry's imports of package modules with `error`, the
    /// import that keeps it from binding them, as the images show it under `env`, the search
    /// state the load started with; `None` when they show none that fails so, as when a
    /// `DllMain` failed. Reads files and loads nothing, so nothing that runs sees it.
    pub(super) fn unbound_entry_import(
        &self,
        env: &Environment<'_>,
        error: Win32Error,
    ) -> Option<String> {
        // Windows fails a load with these before it initializes any module of it.
        let binding_errors = [
            Win32Error::MOD_NOT_FOUND,
            Win32Error::PROC_NOT_FOUND,
            Win32Error::INVALID_ORDINAL,
            Win32Error::INVALID_PARAMETER,
            Win32Error::BAD_EXE_FORMAT,
        ];
        if !binding_errors.contains(&error) {
            return None;
        }
        let root = self.entry_imports?;
        let state = self.shared.state();
        let resolver = state.resolver();
        let path = resolver.deployed_path(root)?;
        let request = Request {
            name: path.as_units(),
            flags: LoadFlags(0),
        };
        let Ok(Resolution::Package(selection)) = resolver.resolve(request, &*state, env) else {
            return None;
        };
        let unbound = state.unbound(root, &selection.search, &Read(&self.images), env, env)?;
        fails_with(&unbound, error).then(|| self.describe(&unbound))
    }

    fn describe(&self, unbound: &Unbound) -> String {
        let name = |module: ModuleId| {
            if Some(module) == self.entry_imports {
                return "the entry".to_owned();
            }
            self.catalog.path(module).map_or_else(
                || format!("module {}", module.index()),
                |path| String::from_utf16_lossy(path.as_units()),
            )
        };
        let (importer, module, symbol, failure) = match unbound {
            Unbound::Image {
                module,
                error: Some(error),
            } => return format!("{} is malformed: {error}", name(*module)),
            Unbound::Image {
                module,
                error: None,
            } => return format!("{} cannot be read", name(*module)),
            Unbound::Import {
                importer,
                module,
                symbol,
                failure,
            } => (name(*importer), module, symbol, failure),
        };
        let failure = match failure {
            ImportFailure::NotFound(module) => format!("{module} is not found"),
            ImportFailure::MissingExport { module, symbol } => {
                format!("{module} does not export {symbol}")
            }
            ImportFailure::Bind(BindError::MissingExport { provider, symbol }) => {
                format!("{} does not export {symbol}", name(*provider))
            }
            ImportFailure::Bind(BindError::ForwarderLoop { provider }) => {
                format!("forwarders loop at {}", name(*provider))
            }
            ImportFailure::Bind(BindError::NonAsciiForwarder { provider }) => format!(
                "a forwarder in {} names a module with a non-ASCII name",
                name(*provider)
            ),
        };
        match symbol {
            Some(symbol) => format!("{importer} imports {symbol} from {module}: {failure}"),
            None => format!("{importer} imports {module}: {failure}"),
        }
    }
}

/// The package images, each read from the package when first asked for.
struct Read<'a>(&'a Images);

impl ImageSource for Read<'_> {
    fn image(&self, module: ModuleId) -> Option<&[u8]> {
        self.0
            .prepare(module)
            .then(|| self.0.image(module))
            .flatten()
    }
}

fn fails_with(unbound: &Unbound, error: Win32Error) -> bool {
    let missing = [
        Win32Error::PROC_NOT_FOUND,
        Win32Error::INVALID_ORDINAL,
        // An import of ordinal 0 (measured).
        Win32Error::INVALID_PARAMETER,
    ];
    match unbound {
        Unbound::Import {
            failure: ImportFailure::NotFound(_),
            ..
        }
        | Unbound::Image { error: None, .. } => error == Win32Error::MOD_NOT_FOUND,
        Unbound::Import { .. } => missing.contains(&error),
        Unbound::Image { error: Some(_), .. } => error == Win32Error::BAD_EXE_FORMAT,
    }
}
