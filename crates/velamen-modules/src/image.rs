use std::fmt;

use velamen_pe::{
    CliFlags, ExportTarget, ForwardedSymbol, ImportedSymbol, NativeHeader, PeError, PeFile,
};

/// What kind of module an image is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImageKind {
    /// A native DLL or EXE.
    Native,
    /// A managed assembly (an image with a CLI header).
    Managed {
        /// `COMIMAGE_FLAGS_ILONLY`.
        il_only: bool,
        /// Has a ready-to-run header.
        ready_to_run: bool,
    },
}

impl ImageKind {
    /// Whether the Windows loader resolves the image's imports and calls its entry point.
    ///
    /// Measured on Windows 11 build 26300: loading an IL-only assembly that imports
    /// `mscoree.dll!_CorDllMain` does not load `mscoree.dll`.
    #[must_use]
    pub const fn has_native_imports(self) -> bool {
        !matches!(self, Self::Managed { il_only: true, .. })
    }
}

/// How an import is bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Binding {
    /// Through the import table, when the importer loads.
    Static,
    /// Through the delay-load table, when first called. The MSVC helper then calls
    /// `LoadLibraryExA(name, NULL, 0)`, an ordinary load request.
    Delay,
    /// Through an export forwarder of a module that is itself imported.
    Forwarder,
}

/// A symbol as an import names it, borrowed from an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SymbolRef<'a> {
    /// By ordinal.
    Ordinal(u16),
    /// By name.
    Name(&'a [u8]),
}

impl SymbolRef<'_> {
    #[must_use]
    pub(crate) fn to_symbol(self) -> Symbol {
        match self {
            Self::Ordinal(ordinal) => Symbol::Ordinal(ordinal),
            Self::Name(name) => Symbol::Name(name.into()),
        }
    }
}

/// A symbol an import table entry names, as its loader looks it up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ImportRef<'a> {
    /// The symbol.
    pub symbol: SymbolRef<'a>,
    /// The `Hint` of a static import by name: the index in the provider's name table that the
    /// loader compares first. `None` for an import by ordinal, and for a delay-load import,
    /// whose MSVC helper looks the name up with `GetProcAddress`.
    pub hint: Option<u16>,
}

impl<'a> From<SymbolRef<'a>> for ImportRef<'a> {
    fn from(symbol: SymbolRef<'a>) -> Self {
        Self { symbol, hint: None }
    }
}

/// A symbol as an import names it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Symbol {
    /// By ordinal.
    Ordinal(u16),
    /// By name.
    Name(Box<[u8]>),
}

impl fmt::Display for Symbol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ordinal(ordinal) => write!(f, "#{ordinal}"),
            Self::Name(name) => f.write_str(&String::from_utf8_lossy(name)),
        }
    }
}

/// The imports of one module from one other module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedModule<'a> {
    /// The module name as stored.
    pub name: &'a [u8],
    /// [`Binding::Static`] or [`Binding::Delay`].
    pub binding: Binding,
    /// The imported symbols in table order.
    pub symbols: Vec<ImportRef<'a>>,
}

/// Where an export leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Export<'a> {
    /// Code or data in the module itself.
    Local,
    /// Another module's export.
    Forwarder {
        /// The module part of the forwarder string, without extension.
        module: &'a [u8],
        /// The symbol in that module.
        symbol: SymbolRef<'a>,
    },
}

impl<'a> From<ExportTarget<'a>> for Export<'a> {
    fn from(target: ExportTarget<'a>) -> Self {
        match target {
            ExportTarget::Rva(_) => Self::Local,
            ExportTarget::Forwarder(forwarder) => Self::Forwarder {
                module: forwarder.module,
                symbol: match forwarder.symbol {
                    ForwardedSymbol::Name(name) => SymbolRef::Name(name),
                    ForwardedSymbol::Ordinal(ordinal) => SymbolRef::Ordinal(ordinal),
                },
            },
        }
    }
}

/// A parsed module image.
#[derive(Debug, Clone, Copy)]
pub struct ModuleImage<'a> {
    pe: PeFile<'a>,
    kind: ImageKind,
}

impl<'a> ModuleImage<'a> {
    /// Parses the headers and classifies the image.
    ///
    /// # Errors
    ///
    /// Returns the [`PeError`] of a malformed header or CLI header.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, PeError> {
        let pe = PeFile::parse(bytes)?;
        let kind = match pe.cli_header()? {
            None => ImageKind::Native,
            Some(cli) => ImageKind::Managed {
                il_only: cli.flags.contains(CliFlags::IL_ONLY),
                ready_to_run: matches!(pe.native_header(&cli)?, NativeHeader::ReadyToRun(_)),
            },
        };
        Ok(Self { pe, kind })
    }

    /// The parsed PE file.
    #[must_use]
    pub const fn pe(&self) -> &PeFile<'a> {
        &self.pe
    }

    /// The kind of module.
    #[must_use]
    pub const fn kind(&self) -> ImageKind {
        self.kind
    }

    /// Static then delay-load imports, each in table order; empty when
    /// [`ImageKind::has_native_imports`] is false.
    ///
    /// # Errors
    ///
    /// Returns the first [`PeError`] in either table.
    pub fn imports(&self) -> Result<Vec<ImportedModule<'a>>, PeError> {
        let mut modules = Vec::new();
        if !self.kind.has_native_imports() {
            return Ok(modules);
        }
        for descriptor in self.pe.imports()? {
            let descriptor = descriptor?;
            modules.push(ImportedModule {
                name: descriptor.name.to_bytes(),
                binding: Binding::Static,
                symbols: symbols(descriptor.entries()?, Binding::Static)?,
            });
        }
        for descriptor in self.pe.delay_imports()? {
            let descriptor = descriptor?;
            modules.push(ImportedModule {
                name: descriptor.name.to_bytes(),
                binding: Binding::Delay,
                symbols: symbols(descriptor.entries()?, Binding::Delay)?,
            });
        }
        Ok(modules)
    }

    /// The export `import` binds to, or `None` when the module does not export it: a static
    /// import by name is found from its hint
    /// ([`ExportDirectory::by_import`](velamen_pe::ExportDirectory::by_import)), any other
    /// import by name as `GetProcAddress` finds it, and an import by ordinal at its ordinal,
    /// 0 included.
    ///
    /// # Errors
    ///
    /// Returns a [`PeError`] when the export directory, an entry the lookup visits or a
    /// forwarder string is malformed.
    pub(crate) fn bound_target(
        &self,
        import: ImportRef<'_>,
    ) -> Result<Option<ExportTarget<'a>>, PeError> {
        let Some(exports) = self.pe.exports()? else {
            return Ok(None);
        };
        Ok(match (import.symbol, import.hint) {
            (SymbolRef::Name(name), Some(hint)) => {
                exports.by_import(hint, name)?.map(|export| export.target)
            }
            (SymbolRef::Name(name), None) => exports.by_name(name)?.map(|export| export.target),
            (SymbolRef::Ordinal(ordinal), _) => exports.by_ordinal(ordinal.into())?,
        })
    }

    /// Where the export [`bound_target`](Self::bound_target) finds leads.
    ///
    /// # Errors
    ///
    /// As for [`bound_target`](Self::bound_target).
    pub(crate) fn bound_export(
        &self,
        import: ImportRef<'_>,
    ) -> Result<Option<Export<'a>>, PeError> {
        Ok(self.bound_target(import)?.map(Export::from))
    }

    /// The export an import of `symbol` without a hint, as a forwarder names it, binds to.
    ///
    /// # Errors
    ///
    /// Returns a [`PeError`] when the export directory, an entry the lookup visits or a
    /// forwarder string is malformed.
    pub fn export(&self, symbol: SymbolRef<'_>) -> Result<Option<Export<'a>>, PeError> {
        self.bound_export(symbol.into())
    }
}

fn symbols<'a>(
    entries: impl Iterator<Item = velamen_pe::Result<velamen_pe::Import<'a>>>,
    binding: Binding,
) -> Result<Vec<ImportRef<'a>>, PeError> {
    entries
        .map(|entry| {
            entry.map(|import| match import.symbol {
                ImportedSymbol::Ordinal(ordinal) => SymbolRef::Ordinal(ordinal).into(),
                ImportedSymbol::Name { hint, name } => ImportRef {
                    symbol: SymbolRef::Name(name.to_bytes()),
                    hint: (binding == Binding::Static).then_some(hint),
                },
            })
        })
        .collect()
}
