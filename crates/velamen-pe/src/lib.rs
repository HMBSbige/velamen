//! Zero-copy parsing of PE images from untrusted bytes, and encoders for what a tool writes into
//! one. Nothing here panics on malformed input.
#![forbid(unsafe_code)]

mod arch;
mod clr;
mod error;
mod exports;
mod headers;
mod image;
mod imports;
mod layout;
mod load_config;
mod relocs;
mod resources;
mod security;
mod tls;
mod view;
pub mod write;

pub use arch::Architecture;
pub use clr::{CliFlags, CliHeader, NativeHeader, ReadyToRun, ReadyToRunTarget, TargetOs};
pub use error::{ErrorKind, PeError, Result, Structure};
pub use exports::{
    ExportDirectory, ExportTarget, ForwardedSymbol, Forwarder, NamedExport, search_export_names,
};
pub use headers::{
    DataDirectory, DirectoryIndex, DllCharacteristics, FileCharacteristics, FileHeader, Machine,
    OptionalHeader, OptionalHeaderKind, SectionCharacteristics, SectionHeader, Subsystem,
};
pub use image::{HeaderOffsets, PAGE_SIZE, PeFile, PeHeaders};
pub use imports::{
    DelayImportDescriptor, DelayImportDescriptors, Import, ImportDescriptor, ImportDescriptors,
    ImportEntries, ImportedSymbol,
};
pub use layout::LayoutError;
pub use load_config::{GuardFunction, GuardFunctions, LoadConfig, guard_flags};
pub use relocs::{BaseRelocation, BaseRelocations, RelocationKind};
pub use resources::{
    ResourceData, ResourceDirectory, ResourceEntry, ResourceId, ResourceKey, ResourceLanguage,
    ResourceName, ResourceString, ResourceTarget, StringRange, message_entry, resource_type,
    string_block,
};
pub use tls::{TlsCallbacks, TlsDirectory};
