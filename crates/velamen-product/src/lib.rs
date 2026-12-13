//! The product layout, shared by the packer and the runtime. No I/O; all input is untrusted.
//!
//! # Layout
//!
//! A product is the entry EXE with its bytes at their original offsets, after removing an
//! Authenticode certificate table at its end, and the sections the packer adds:
//!
//! ```text
//! 0                    entry EXE, unchanged except header fields (the packer lists them)
//! original end         zeros up to FileAlignment
//! .vlmnt (imports)     extension header, import entries, names, TLS, relocations, CFG table
//! .vlmnd (imports)     resolved import slots and the TLS index
//! .vlmn raw data       product descriptor (80 bytes), runtime code, then with redirected
//!                      imports a trampoline per import and the fail thunk, otherwise a CFG
//!                      function table when the entry is guarded; zeros to FileAlignment
//! 64 KiB boundary      the package (velamen-format), up to its recorded length
//! (end)                where a later signature's certificate table goes
//! ```
//!
//! `.vlmnt` and `.vlmnd` exist only when the entry statically imports package modules and the
//! product has a runtime entry. The descriptor section, [`DESCRIPTOR_SECTION`], is always the
//! last section, and its raw data follows the headers and the raw data of every other section,
//! which keep the places and order the entry gave them.
//!
//! A runtime with a TLS preloader starts from the first TLS callback. Where the entry has TLS
//! callbacks, the preloader takes the first slot of their array, which the loader keeps reading
//! from the entry's image. The runtime puts the callback the slot held, the descriptor's
//! `tls_callback`, back in the slot before any package module initializes, and the preloader
//! continues to what the slot then holds. With redirected imports it also takes an empty first
//! slot with file data, where Windows maps the slots after it up to an empty one readable, with a
//! relocation of its own and
//! [`EMPTY_TLS_SLOT`](velamen_format::descriptor_flags::EMPTY_TLS_SLOT), and the runtime stands
//! in for the slots after it until the loader has passed them; otherwise `.vlmnt` holds a TLS
//! directory whose callback array holds the preloader alone.
//!
//! A `GUARD_CF` entry's function table is copied with the targets the product adds, and the
//! load configuration points at the copy: in `.vlmn` with the runtime entry or the preloader,
//! or, when imports are redirected, one table in `.vlmnt` with every trampoline and the TLS
//! preloader or runtime entry. Locating reads neither table.
//!
//! # Locating
//!
//! The first failing check gives the [`ProductError`]. Without an entry flag, and with
//! [`TLS_ENTRY`](velamen_format::descriptor_flags::TLS_ENTRY), `AddressOfEntryPoint` must be
//! the descriptor's `original_entry_point`; with
//! [`RUNTIME_ENTRY`](velamen_format::descriptor_flags::RUNTIME_ENTRY) it must lie in the runtime
//! code. Either flag requires the descriptor section to be executable, readable and not
//! writable; a flag alone does not make a product start its runtime.
//!
//! Locating reads nothing of the package: [`Descriptor::check_package`] and
//! [`Index::parse`](velamen_format::Index::parse) are every reader's next steps.
//!
//! [`Descriptor::check_package`]: velamen_format::Descriptor::check_package
#![forbid(unsafe_code)]

mod binding;
mod cfg;
mod consistency;
mod error;
mod extension;
mod imports;
mod locate;
mod plan;

pub use binding::{BindingError, BindingImage};
pub use cfg::GuardCfgError;
pub use consistency::Inconsistency;
pub use error::ProductError;
pub use extension::{
    EXTENSION_HEADER_LEN, EXTENSION_MAGIC, EXTENSION_VERSION, EntryProblem, ExtensionError,
    ExtensionHeader, ExtensionSections, IMPORT_ENTRY_LEN, ImportEntry, ImportExtension,
    MAX_IMPORTS, NameProblem, RedirectedImport, RedirectedSymbol,
};
pub use imports::{ImportRedirectError, RedirectedImportsError, read_redirected_imports};
pub use locate::{Located, Placement, ProductHeaders, locate, locate_in};
pub use plan::{EntryImage, Piece, PieceKind, PlanError, ProductPlan, RuntimeCode, plan_product};
use velamen_format::DESCRIPTOR_LEN;

/// Name of the descriptor section, the last section the packer adds: the product descriptor,
/// then the runtime code.
pub const DESCRIPTOR_SECTION: [u8; 8] = *b".vlmn\0\0\0";
/// Name of the read-only section that holds the entry import extension.
pub const IMPORT_METADATA_SECTION: [u8; 8] = *b".vlmnt\0\0";
/// Name of the writable section that holds the resolved import slots.
pub const RESOLVED_SLOTS_SECTION: [u8; 8] = *b".vlmnd\0\0";
/// Offset of the runtime code in the descriptor section, right after the descriptor.
pub const RUNTIME_CODE_OFFSET: u32 = 80;
const _: () = assert!(RUNTIME_CODE_OFFSET as usize == DESCRIPTOR_LEN);
